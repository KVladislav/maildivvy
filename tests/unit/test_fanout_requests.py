"""What is true of the request handlers without a machine: the queue's shape, the one
selector, the order of destruction, and the names on disk.

Everything that needs real rows, a real archive and a real Dovecot is driven on the
test VM. What is tested here is what a machine
cannot show as cheaply: that the bound of a range is spelt once and read by both the
count and the delivery, that names taken out of a mailbox that stays go before
their rows while a mailbox deleted whole loses its rows first and its
directories after the commit, once its sessions have ended, that every kind the
schema allows has a handler, and that a per-message act carries none of the bulk
selector's spam condition.
"""

import contextlib
import datetime
import inspect
import json
import os
import re
import threading
import time
import types
from functools import partial
from pathlib import Path

import pytest

import postgres
from bulk_world import Lossy, named
from maildivvy.admin import journal
from maildivvy.admin.screens import common
from maildivvy.fanout import (deletions, handling, ledger, linking, pass_, provider,
                              requests)
from maildivvy.fetch import locks, runner
from maildivvy.lib import adminlock, fetchpaths, store

SCHEMA = Path(__file__).resolve().parents[2] / "schema" / "0001_initial.sql"
# every module a request is performed by: what must be spelt once, or nowhere, is read in all
MODULES = (requests, handling, linking, deletions, provider)


def the_source():
    return "\n".join(Path(module.__file__).read_text() for module in MODULES)


# --- the queue: one request per transaction -------------------------------------------


class Cursor:
    def __init__(self, answers=()):
        self.answers = list(answers)
        self.statements = []
        self.rowcount = 0

    def execute(self, sql, params=None):
        self.statements.append((" ".join(sql.split()), params))

    def fetchone(self):
        return self.answers.pop(0)

    def fetchall(self):
        return self.answers.pop(0)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Connection:
    """A connection that records the order of its commits and rollbacks."""

    def __init__(self, answers=()):
        self.cursor_ = Cursor(answers)
        self.calls = []

    def cursor(self):
        return self.cursor_

    def commit(self):
        self.calls.append("commit")

    def rollback(self):
        self.calls.append("rollback")

    def close(self):
        self.calls.append("close")


def queued(conn, *rows, draining=True, left=()):
    """The drainer's lock, the requests a stopped run left `running` (none) and what earlier
    deletions left (`left`), both read only while it holds the lock, then the claim's
    answers: one row per request, then None for the empty queue."""
    conn.cursor_.answers = [(draining,), *([[], list(left)] if draining else []), *rows, None]


ROW = (7, "connect", "ivan@alpha", {"mailbox_id": 1}, "olga", False)


def outcome(conn):
    """The parameters of the one statement that wrote a request's outcome."""
    written = [params for statement, params in conn.cursor_.statements
               if statement == " ".join(requests.FINISH.split())]
    assert len(written) == 1, written
    return written[0]


def test_the_claim_takes_one_row_with_skip_locked_and_the_oldest_first():
    sql = " ".join(requests.CLAIM.split()).upper()
    assert "FOR UPDATE SKIP LOCKED LIMIT 1" in sql
    assert "CREATED_AT, ID FOR UPDATE" in sql
    assert "STATE = 'RUNNING'" in sql and "STATE = 'QUEUED'" in sql


def test_the_claim_commits_before_the_handler_runs(monkeypatch):
    conn = Connection()
    queued(conn, ROW)
    seen = []
    monkeypatch.setitem(requests.HANDLERS, "connect",
                        lambda cur, request, context: seen.append(conn.calls[:]) or "done it")
    assert requests.drain(conn) == (1, 0)
    assert seen == [["commit", "commit"]], "the handler ran inside the claim's own transaction"
    # the lock and the reset, the claim, the handler, the outcome - and the claim that
    # finds the queue empty
    assert conn.calls == ["commit", "commit", "commit", "commit", "commit"]


def test_the_passs_drain_claims_nothing_more_once_its_budget_is_spent(monkeypatch, capsys):
    """Every domain's next fan-out waits for this run: a queue of top-ups of hundreds of
    thousands of messages held it for hours (measured). A request under way that is not
    linking in batches runs to its end; the ones after it wait in the queue for the next
    run."""
    conn = Connection()
    queued(conn, ROW, (8, "connect", "olga@alpha", {"mailbox_id": 2}, "olga", False))
    now = [0.0]

    def slow(cur, request, context):
        now[0] += 100
        return "done it"

    monkeypatch.setitem(requests.HANDLERS, "connect", slow)
    assert requests.drain(conn, budget=150, clock=lambda: now[0]) == (2, 0)
    assert "waits for the next run" in capsys.readouterr().err
    # two in the budget, and past it a claim of a top-up alone: there is none
    assert [params[2] for statement, params in conn.cursor_.statements
            if statement.startswith("UPDATE request SET state = 'running'")] == [False, False, True]
    # the pass's half is bounded, the provider drainer's is not: it holds no fan-out
    seen, again = {}, []
    monkeypatch.setattr(pass_.requests, "drain", lambda conn, context, provider=False,
                        budget=None, reconnect=None: (seen.setdefault(provider, budget),
                                                      again.append(reconnect)))
    pass_.drain(None, pass_.parse_args([]))
    pass_.drain(None, pass_.parse_args(["--provider-requests"]))
    assert seen == {False: requests.DRAIN_BUDGET, True: None}
    assert requests.DRAIN_BUDGET <= 300
    # and either drainer can write an outcome on a second connection, made as its first was
    monkeypatch.setattr(pass_, "connect", lambda args: ("a connection for", args.etc))
    assert [make() for make in again] == [("a connection for", "/etc/maildivvy")] * 2


def test_a_failed_handler_is_rolled_back_and_its_reason_written_afterwards(monkeypatch):
    conn = Connection()
    queued(conn, ROW)

    def explode(cur, request, context):
        raise handling.RequestFailed("no mailbox 1")

    monkeypatch.setitem(requests.HANDLERS, "connect", explode)
    assert requests.drain(conn) == (0, 1)
    assert conn.calls == ["commit", "commit", "rollback", "commit", "commit"]
    assert outcome(conn) == ("failed", "no mailbox 1", 7)


def test_an_unknown_kind_fails_the_request_and_is_never_skipped():
    conn = Connection()
    queued(conn, (7, "invent_a_domain", None, {}, "olga", False))
    assert requests.drain(conn) == (0, 1)
    params = outcome(conn)
    assert params[0] == "failed" and "invent_a_domain" in params[1]


def test_a_reason_longer_than_the_column_keeps_is_cut_to_it(monkeypatch):
    conn = Connection()
    queued(conn, ROW)
    monkeypatch.setitem(requests.HANDLERS, "connect",
                        lambda cur, request, context: (_ for _ in ()).throw(
                            handling.RequestFailed("x" * 5000)))
    requests.drain(conn)
    assert len(outcome(conn)[1]) == handling.REASON_MAX == 2000


def test_an_error_that_is_not_a_refusal_is_named_by_its_kind(monkeypatch):
    conn = Connection()
    queued(conn, ROW)
    monkeypatch.setitem(requests.HANDLERS, "connect",
                        lambda cur, request, context: (_ for _ in ()).throw(KeyError("uid")))
    assert requests.drain(conn) == (0, 1)
    assert outcome(conn)[1].startswith("KeyError:")


def test_an_empty_queue_does_nothing_at_all():
    conn = Connection()
    queued(conn)
    assert requests.drain(conn) == (0, 0)
    assert conn.calls == ["commit", "commit"]  # the reset's and the claim's, and no handler


@pytest.mark.parametrize("provider", [False, True])
def test_a_request_a_stopped_run_left_running_is_finished_before_the_drain_claims_anything(
        provider):
    """The claim commits before its handler runs, so a run killed inside a handler leaves
    the row `running` and nothing else would ever finish it. A drainer holding its own
    lock knows no other run of it is performing anything: every `running` row of its
    kinds is one a stopped run left. The other drainer's kinds are its own business."""
    conn = Connection()
    queued(conn)
    assert requests.drain(conn, provider=provider) == (0, 0)
    (lock, lock_params), (reset, reset_params), (left, left_params), (claim, _) = \
        conn.cursor_.statements
    assert lock == "SELECT pg_try_advisory_lock(%s, %s)"
    assert lock_params == (requests.DRAINING, int(provider))
    assert reset == " ".join(requests.LEFT_RUNNING.split())
    assert "WHERE state = 'running' AND (kind = ANY(%s)) = %s" in reset
    assert reset_params == ("the pass was stopped while performing it",
                            sorted(requests.PROVIDER), provider)
    # what earlier deletions of its kinds left, read in the same transaction
    assert left == " ".join(deletions.LEFT.split())
    assert left_params == (sorted(requests.PROVIDER), provider)
    assert claim == " ".join(requests.CLAIM.split())
    assert conn.calls == ["commit", "commit"], "the reset was not committed before the claim"


def test_what_a_stopped_run_left_is_done_when_its_row_says_it_committed(database):
    """One with directories left is failed all the same: that is where the next step finds it."""
    rows = [
        ("committed", "transfer", "transferred it", {"committed": True}),
        ("left", "delete_mailbox", "deleted it", {"committed": True, "gone": [["a", "b"]]}),
        ("batches", "top_up", "4 linked so far", {"linked": 4}),
        ("nothing", "connect", None, {}),
        ("theirs", "refetch", "fetched", {"committed": True})]
    asked = {name: database.value(
        "INSERT INTO request (kind, target, asked_by, state, result) VALUES "
        "(%s, 'x', 'olga', 'running', %s) RETURNING id", (kind, result))
        for name, kind, result, _ in rows}
    for name, _, _, payload in rows:   # as the pipeline writes it: none is inserted with `gone`
        database.sql("UPDATE request SET payload = %s WHERE id = %s",
                     (json.dumps(payload), asked[name]))
    with postgres.Closing(database.connect("pipeline")) as conn, conn.cursor() as cur:
        cur.execute(requests.LEFT_RUNNING, (requests.STOPPED, sorted(requests.PROVIDER), False))
        conn.commit()
    assert {name: database.one("SELECT state, result, finished_at IS NOT NULL FROM request "
                               "WHERE id = %s", (each,)) for name, each in asked.items()} == {
        "committed": ("done", "transferred it", True),
        "left": ("failed", f"{requests.STOPPED}; it had said: deleted it", True),
        "batches": ("failed", f"{requests.STOPPED}; it had said: 4 linked so far", True),
        "nothing": ("failed", requests.STOPPED, True),
        "theirs": ("running", "fetched", False)}


@pytest.mark.parametrize("provider", [False, True])
def test_a_second_run_of_the_same_drainer_leaves_the_queue_to_the_one_draining(provider):
    """A pass run by hand while the timer's drains: its lock is taken, so the rows
    `running` are that run's, and this one neither resets nor claims anything."""
    conn = Connection()
    queued(conn, ROW, draining=False)
    assert requests.drain(conn, provider=provider) == (0, 0)
    ((lock, params),) = conn.cursor_.statements
    assert lock == "SELECT pg_try_advisory_lock(%s, %s)" and params[1] == int(provider)


def test_the_drainers_lock_is_a_namespace_no_other_lock_uses():
    from maildivvy.admin.screens import common  # noqa: PLC0415 - the interface's side
    assert requests.DRAINING not in {locks.NAMESPACE, locks.SNAPSHOT, adminlock.NAMESPACE,
                                     common.ONCE}
    # the snapshot's lock is its own too, so a slice never holds up the fetch,
    # and so is the import's
    assert len({locks.NAMESPACE, locks.SNAPSHOT, locks.IMPORT, adminlock.NAMESPACE, common.ONCE,
                requests.DRAINING}) == 6


def schema_kinds():
    """The queue's closed list as the newest migration that sets it has it."""
    found = None
    for path in sorted(SCHEMA.parent.glob("[0-9][0-9][0-9][0-9]_*.sql")):
        for listed in re.findall(r"CHECK \(kind IN \((.*?)\)\)", path.read_text(), re.S):
            found = set(re.findall(r"'([a-z_]+)'", listed))
    return found


def test_every_kind_the_schema_allows_has_a_handler_and_every_handler_a_kind():
    kinds = schema_kinds()
    assert "carry_uid_list" in kinds  # the control: the newest list, 0013's
    assert kinds == set(requests.HANDLERS), "the queue's kinds and its handlers disagree"


# --- the drain point: after the fan-out, never before it ----------------------------


def test_the_pass_drains_the_queue_after_the_fan_out_and_never_before_it(monkeypatch):
    order = []
    monkeypatch.setattr(pass_, "connect",
                        lambda args: Connection([[(1, "alpha", True), (2, "beta", True)]]))
    monkeypatch.setattr(pass_, "fan_out",
                        lambda conn, domain, args: order.append(f"fan out {domain.label}"))
    monkeypatch.setattr(pass_, "drain", lambda conn, args: order.append("drain") or (0, 0))
    assert pass_.main([]) == 0
    assert order == ["fan out alpha", "fan out beta", "drain"]


def test_a_queue_that_cannot_be_drained_at_all_fails_the_run(monkeypatch):
    monkeypatch.setattr(pass_, "connect", lambda args: Connection([[]]))
    monkeypatch.setattr(pass_, "drain", lambda conn, args: (_ for _ in ()).throw(
        RuntimeError("the connection went away")))
    assert pass_.main([]) == 1


def test_a_failed_request_does_not_fail_the_run(monkeypatch):
    monkeypatch.setattr(pass_, "connect", lambda args: Connection([[]]))
    monkeypatch.setattr(pass_, "drain", lambda conn, args: (0, 3))
    assert pass_.main([]) == 0


# --- the one selector, and its one bound -----------------------------------------


def test_the_count_and_the_delivery_read_the_same_text_and_the_same_parameters():
    assert linking.SELECTOR in linking.SELECT_FOR
    assert linking.SELECTOR in linking.COUNT_FOR
    # the only difference between the two is what is selected, never a condition
    # nor a page: the rows above an id, in the order of the ids, so many of them
    assert linking.SELECT_FOR.replace(linking.SELECTOR, "") \
        == "SELECT m.id, m.archive_base, m.state AND m.id > %s ORDER BY m.id LIMIT %s"
    assert linking.COUNT_FOR.replace(linking.SELECTOR, "") == "SELECT count(*)"
    assert linking.selector_params(1, 2, "a", "b") == linking.selector_params(1, 2, "a", "b")


def test_the_end_of_a_range_is_a_whole_calendar_day_and_the_bound_is_in_the_query():
    assert "m.received_at < (%s::date + 1)" in linking.SELECTOR
    assert "<=" not in linking.SELECTOR, "the end read as an instant is the measured defect"
    # and nothing composes a bound of its own: no module of them names a time of day
    text = the_source()
    assert "23:59" not in text


def test_all_of_it_is_a_wide_pair_of_plain_dates_and_never_an_absent_one():
    assert linking.WIDE_UNTIL == "9999-12-31"
    assert datetime.date.fromisoformat(linking.WIDE_UNTIL)  # a calendar date, no time of day
    for missing in ({"since": "2026-09-01"}, {"until": "2026-09-01"}, {},
                    {"since": "", "until": "2026-09-01"},
                    {"since": "2026-09-01", "until": None}):
        with pytest.raises(handling.RequestFailed):
            handling.need_date(missing, "since")
            handling.need_date(missing, "until")


def test_both_ends_are_calendar_dates_and_an_instant_is_refused():
    assert handling.need_date({"since": "2026-09-17"}, "since") == datetime.date(2026, 9, 17)
    assert handling.need_date({"since": datetime.date(2026, 9, 17)}, "since") \
        == datetime.date(2026, 9, 17)
    for wrong in ("2026-09-17 12:00:00", "17/09/2026", "yesterday", "2026-13-01"):
        with pytest.raises(handling.RequestFailed):
            handling.need_date({"since": wrong}, "since")
    with pytest.raises(handling.RequestFailed):
        handling.need_date({"since": datetime.datetime(2026, 9, 17, 12)}, "since")


def test_the_bulk_selector_takes_only_what_the_archive_holds_and_this_mailbox_has_not_had():
    sql = " ".join(linking.SELECTOR.split())
    assert "m.state = ANY(%s)" in sql and linking.DELIVERABLE == ("delivered", "released")
    assert "m.archive_base IS NOT NULL" in sql
    assert "NOT EXISTS (SELECT 1 FROM delivery dl" in sql
    assert "dl.state" not in sql, "a row in ANY state stops it, never only a linked one"
    assert "m.sender" not in sql, "nothing is excluded by sender (the operator, 2026-09-14)"
    assert "m.spam_score" not in sql, "the stored verdict, never the stored score"


def test_the_spam_condition_is_the_bulk_selectors_and_is_written_exactly_once():
    text = the_source()
    assert "(d.spam_reaches_people OR NOT m.is_spam)" in linking.SELECTOR
    # once in the selector, and once more only in the prose that says why (the docstring)
    assert text.count("d.spam_reaches_people") == 1, "a second spelling of the spam condition"
    for name in ("deliver_one", "release"):
        source = inspect.getsource(getattr(linking, name))
        assert "SELECT_FOR" not in source and "select_for" not in source
        assert "is_spam" not in source and "spam_reaches_people" not in source


def test_only_a_deliver_one_relinks_over_a_row_that_is_already_linked():
    assert "DO UPDATE SET state = 'linked'" in linking.RELINK
    assert "DO NOTHING" in ledger.LINK
    assert "relink=True" in inspect.getsource(linking.deliver_one)
    for name in ("connect", "top_up", "release"):
        assert "relink=True" not in inspect.getsource(getattr(linking, name))


# --- a UID counts in the mailbox it was given in --------------------------------------


def test_a_withheld_or_released_messages_number_counts_in_the_quarantine():
    # the ledger's own reading of a row's folder, the one the requests look a UID up by
    assert ledger.folder_of("delivered") == linking.INBOX
    assert ledger.folder_of("withheld") == store.QUARANTINE
    # ⛔ a released message's file never moved: its number still counts in the quarantine
    assert ledger.folder_of("released") == store.QUARANTINE


# --- destruction: a name before its row; a whole mailbox's rows before its directories


def maildir(root, domain, account, folder=None):
    box = store.maildir(store.home(domain, account, root), folder)
    for part in ("cur", "new", "tmp"):
        (box / part).mkdir(parents=True, exist_ok=True)
    return box


def context_of(tmp_path):
    return handling.Context(store_root=tmp_path / "store", index_root=tmp_path / "index",
                            moved=[], aside=[])


def test_a_failed_request_takes_back_the_names_it_made_and_only_those(tmp_path, monkeypatch):
    """The rows of a failed request are rolled back, so the names
    it made account for nothing - for a release, a withheld message in people's mailboxes.
    A name that was there before the request is somebody's, and stays."""
    source = tmp_path / "archive-file"
    source.write_text("the message")
    boxes = [store.maildir(tmp_path / who) for who in ("ivan", "olga", "petro")]
    for box in boxes:
        for part in ("cur", "new", "tmp"):
            (box / part).mkdir(parents=True)
    os.link(source, boxes[1] / "new" / source.name)  # olga had it already
    conn = Connection()
    queued(conn, ROW)

    def half_way(cur, request, context):
        store.link_into(source, boxes[:2], tmp_path, made=context.made)
        # ivan reads it in between: his name moves to cur/ with its flags
        os.rename(boxes[0] / "new" / source.name, boxes[0] / "cur" / f"{source.name}:2,S")
        store.link_into(source, boxes[2:], tmp_path, made=context.made)
        raise handling.RequestFailed("the third receiver could not be linked")

    monkeypatch.setitem(requests.HANDLERS, "connect", half_way)
    assert requests.drain(conn) == (0, 1)
    assert source.stat().st_nlink == 2  # the archive's own name, and olga's from before
    assert (boxes[1] / "new" / source.name).exists()
    assert outcome(conn) == ("failed", "the third receiver could not be linked", 7)


def test_the_names_a_client_has_moved_are_taken_back_with_one_listing_of_their_folder(
        tmp_path, monkeypatch):
    # a batch is 10,000 names, and a listing of a large `cur/` up to a second: one for each
    # name moved held every domain's mail for hours
    box = store.maildir(tmp_path / "ivan")
    for part in ("cur", "new", "tmp"):
        (box / part).mkdir(parents=True)
    made = [box / "new" / f"170000000{n}.M1P1.host" for n in range(5)]
    for path in made[:4]:           # the fifth, the person has deleted already
        (box / "cur" / f"{path.name}:2,S").write_text("moved by the client")
    (box / "cur" / "1600000000.M1P1.host:2,S").write_text("the person's own")
    listed = []

    def counted(real):
        def listing(path=".", *args):
            listed.append(str(path))
            there = real(path, *args)
            if len(listed) == 1:    # and one is flagged between the listing and its turn
                os.rename(f"{box}/cur/{made[2].name}:2,S", f"{box}/cur/{made[2].name}:2,FS")
            return there
        return listing

    monkeypatch.setattr(os, "listdir", counted(os.listdir))
    monkeypatch.setattr(os, "scandir", counted(os.scandir))
    said = handling.take_back(made)
    monkeypatch.undo()
    assert said is None and made == []
    assert os.listdir(box / "cur") == ["1600000000.M1P1.host:2,S"]
    assert listed == [str(box / "cur")] * 2, "one listing, and one more for the name flagged since"


def test_a_release_takes_the_reports_names_away_before_it_deletes_their_rows(monkeypatch):
    """The report stays in the archive and the mailboxes stay: its delivery rows are the
    list of whose names to remove, so they go only after the names."""
    order = []
    monkeypatch.setattr(linking, "remove_report",
                        lambda *a: order.append("names") or 2)
    monkeypatch.setattr(linking, "report_file", lambda *a: (None, "r1"))
    # the message, its domain, its reports, the receivers
    cursor = Cursor([(50, "w50", "withheld", 1), ("alpha",), [(51, "r1")], []])
    real = cursor.execute
    cursor.execute = lambda sql, params=None: (
        order.append("rows") if sql.startswith("DELETE FROM delivery") else None,
        real(sql, params))
    linking.release(cursor, request_of(kind="release", payload={"message_id": 50}),
                    handling.Context())
    assert order == ["names", "rows"], "the report's rows went before its names"


RELEASE = [(50, "w50", "withheld", 1), ("alpha",)]   # then its reports, then receivers


def test_a_release_whose_report_cannot_be_read_fails_with_nothing_changed(monkeypatch):
    """A report whose file cannot be read is not "the report is gone": read so, the release
    deleted the report's rows and the report stayed in every mailbox for good."""
    def refuse(*a, **k):
        raise PermissionError("the archive could not be read")

    monkeypatch.setattr(linking.store, "resolve", refuse)
    cursor = Cursor([*RELEASE, [(51, "r1")], []])
    with pytest.raises(handling.RequestFailed, match="could not be read, so nothing was released: the "
                                                     "archive could not be read"):
        linking.release(cursor, request_of(kind="release", payload={"message_id": 50}),
                        handling.Context())
    statements = [statement for statement, _ in cursor.statements]
    assert not any(s.startswith(("DELETE", "UPDATE message", "INSERT")) for s in statements)


@pytest.mark.parametrize("there", [False, True])
def test_a_report_is_found_by_its_base_name_whether_or_not_its_file_is_there(tmp_path, there):
    """A report's file gone from the archive still names the base name the names in
    people's mailboxes are found by, and Dovecot is not asked."""
    context = context_of(tmp_path)
    if there:
        archived(context.store_root, linking.INBOX, [4])
    box = maildir(context.store_root, "alpha", "ivan")
    (box / "cur" / "1700000004.M4P1.host:2,S").write_text("report")
    # the reports, nobody receiving the original, then the report's holders
    cursor = Cursor([*RELEASE, [(51, "1700000004.M4P1.host")], [], [(5, "ivan")]])
    said = linking.release(cursor, request_of(kind="release", payload={"message_id": 50}),
                           context)
    assert said.endswith("1 report name(s) removed")
    assert not (box / "cur" / "1700000004.M4P1.host:2,S").exists()
    assert ("DELETE FROM delivery WHERE message_id = %s", (51,)) in cursor.statements


def test_a_report_with_no_archive_name_is_gone_and_its_rows_go(capsys):
    cursor = Cursor([*RELEASE, [(51, None)], []])
    said = linking.release(cursor, request_of(kind="release", payload={"message_id": 50}),
                           handling.Context())
    assert said.endswith("0 report name(s) removed")
    assert ("DELETE FROM delivery WHERE message_id = %s", (51,)) in cursor.statements
    assert "the report 51 of alpha has no archive name" in capsys.readouterr().err


def bounded(bound, namespace, key):
    """One blocking advisory lock waited for under its bound: the bound, the lock,
    then the session's own bound back."""
    return [("SET LOCAL lock_timeout = %s", (f"{bound}s",)),
            ("SELECT pg_advisory_xact_lock(%s, %s)", (namespace, key)),
            ("SET LOCAL lock_timeout TO DEFAULT", None)]


def test_a_deleted_mailbox_loses_its_rows_and_leaves_its_directories_to_after_the_commit(tmp_path):
    """The handler touches no file: a directory removed before the commit is made again by
    a client still logged in, and the row that keeps clients out is gone only at commit."""
    context = context_of(tmp_path)._replace(gone=[])
    box = maildir(context.store_root, "alpha", "ivan")
    cursor = Cursor([(4,)])
    names = deletions.unlink_mailbox(cursor, handling.Mailbox(1, "ivan", "alpha", None, 1), context)
    assert names == 4
    # the import of its domain waited for first, then its rows
    assert cursor.statements[:3] == bounded(handling.IMPORT_WAIT, locks.IMPORT, 1)
    assert [statement.split()[0] for statement, _ in cursor.statements[3:]] == \
        ["SELECT", "DELETE", "DELETE"]
    assert box.is_dir(), "the handler removed a directory before its rows committed"
    assert context.gone == [["alpha", "ivan"]]


DELETE_MAILBOX = (7, "delete_mailbox", "ivan@alpha", {"mailbox_id": 1}, "olga", False)


def with_trees(context, label, account):
    """A mailbox's three directories, as a session leaves them."""
    maildir(context.store_root, label, account)
    for tree in store.index_paths(label, account, context.index_root):
        tree.mkdir(parents=True)
        (tree / "dovecot.index.log").write_text("x")
    return [store.home(label, account, context.store_root),
            *store.index_paths(label, account, context.index_root)]


def sessions_of(monkeypatch, conn, trees, open_for=0):
    """Dovecot's side: every kick and every `who`, with what was committed and on disk then.
    A session lasts `open_for` readings after its kick."""
    seen = []

    def kick(mask):
        seen.append(("kick", mask, conn.calls.count("commit"), all(t.exists() for t in trees)))
        return [{"count": "1"}]

    def who(mask):
        seen.append(("who", mask))
        return [{"username": mask}] if sum(1 for e in seen if e[0] == "who") <= open_for else []

    monkeypatch.setattr(deletions.doveadm, "kick", kick)
    monkeypatch.setattr(deletions.doveadm, "sessions", who)
    monkeypatch.setattr(deletions.time, "sleep", lambda seconds: None)
    return seen


def test_a_deletions_directories_go_after_its_commit_once_its_sessions_have_ended(
        tmp_path, monkeypatch):
    conn = Connection()
    queued(conn, DELETE_MAILBOX, (1, "ivan", "alpha", None, 1), (4,))
    context = context_of(tmp_path)
    trees = with_trees(context, "alpha", "ivan")
    seen = sessions_of(monkeypatch, conn, trees, open_for=2)

    assert requests.drain(conn, context) == (1, 0)
    statements = [statement for statement, _ in conn.cursor_.statements]
    leave = statements.index(" ".join(deletions.LEAVE.split()))
    assert statements.index("DELETE FROM mailbox WHERE id = %s") < leave
    assert conn.cursor_.statements[leave][1] == ('[["alpha", "ivan"]]', 7)
    # the lock's and the claim's commits, then the handler's: only then the kick
    kick = seen[0]
    assert kick == ("kick", "ivan@alpha", 3, True), "the sessions were ended before the rows committed"
    assert [e for e in seen if e[0] == "who"] == [("who", "ivan@alpha")] * 3, \
        "the directories went while a session was still open"
    assert not any(tree.exists() for tree in trees)
    assert outcome(conn)[0] == "done"
    assert statements[-2] == " ".join(deletions.CLEAR.split()), "the list outlived the directories"


def test_a_session_that_does_not_end_keeps_its_directories_and_the_list_for_the_next_run(
        tmp_path, monkeypatch):
    conn = Connection()
    queued(conn, DELETE_MAILBOX, (1, "ivan", "alpha", None, 1), (4,))
    context = context_of(tmp_path)
    trees = with_trees(context, "alpha", "ivan")
    sessions_of(monkeypatch, conn, trees, open_for=10**6)
    monkeypatch.setattr(deletions, "SESSIONS_END", 0)

    assert requests.drain(conn, context) == (0, 1)
    state, reason, _ = outcome(conn)
    assert state == "failed"
    assert "its rows are deleted" in reason and "did not end" in reason
    assert "the next run tries again" in reason
    assert all(tree.exists() for tree in trees), "removed under a session still open"
    statements = [statement for statement, _ in conn.cursor_.statements]
    assert " ".join(deletions.CLEAR.split()) not in statements, "the list went with nothing removed"
    assert "commit" in conn.calls and "rollback" not in conn.calls, "the rows were not kept deleted"


def test_what_an_earlier_deletion_left_is_removed_by_the_next_run_and_a_held_slot_is_a_fault(
        tmp_path, monkeypatch, capsys):
    """A slot a row holds again is the same path, holding the deleted mail: it is not
    removed, and not dropped as if a new mailbox had directories of its own there. Its
    entry stays on the request, which stays failed, saying so."""
    conn = Connection()
    context = context_of(tmp_path)
    gone = with_trees(context, "alpha", "ivan")
    taken = with_trees(context, "alpha", "olga")
    sessions_of(monkeypatch, conn, gone)
    queued(conn, left=[(9, [["alpha", "ivan"], ["alpha", "olga"]], "its rows are deleted, but")])
    conn.cursor_.answers[3:3] = [(False,), (True,)]   # olga has a mailbox there again

    assert requests.drain(conn, context) == (0, 0)
    assert not any(tree.exists() for tree in gone)
    assert all(tree.exists() for tree in taken), "a held slot's directories were removed"
    statements = [statement for statement, _ in conn.cursor_.statements]
    assert " ".join(deletions.RETRIED.split()) not in statements, "a held slot was a success"
    (params,) = [p for statement, p in conn.cursor_.statements
                 if statement == " ".join(deletions.KEPT.split())]
    assert params[1:] == ('[["alpha", "olga"]]', 9)
    assert "olga@alpha's directories were not removed before a row held that slot" in params[0]
    assert "request 9: its rows are deleted, but olga@alpha's" in capsys.readouterr().err

    # nothing free left: the held entry alone, told again, and nothing ended or removed
    conn = Connection()
    queued(conn, left=[(9, [["alpha", "olga"]], params[0])])
    conn.cursor_.answers[3:3] = [(True,)]
    monkeypatch.setattr(deletions.doveadm, "kick", lambda mask: pytest.fail(mask))
    assert requests.drain(conn, context) == (0, 0)
    assert all(tree.exists() for tree in taken)


def test_a_slot_a_deletion_has_not_cleared_is_refused_to_a_new_mailbox_and_a_new_domain(
        database):
    """On the real queue: the list a deletion left on its failed request names the slot, and
    every handler that would make a mailbox or an archive there refuses, naming it."""
    domain, mailbox = scene(database)
    # The list is written as the pipeline writes it, by UPDATE on the row: no request is
    # inserted carrying one.
    left = database.value(
        "INSERT INTO request (kind, target, payload, asked_by, state) VALUES ('delete_domain', "
        "'alpha', %s, 'olga', 'failed') RETURNING id", (json.dumps({"domain_id": 99}),))
    database.sql("UPDATE request SET payload = payload || %s WHERE id = %s",
                 (json.dumps({"gone": [["alpha", "ivan"], ["alpha", store.ARCHIVE],
                                       ["alpha", None]]}), left))
    done = database.value(
        "INSERT INTO request (kind, target, payload, asked_by, state) VALUES "
        "('delete_mailbox', 'olga@beta', %s, 'olga', 'done') RETURNING id",
        (json.dumps({"mailbox_id": 98}),))
    database.sql("UPDATE request SET payload = payload || %s WHERE id = %s",
                 (json.dumps({"gone": [["beta", "olga"]]}), done))
    conn = database.connect("pipeline")
    try:
        with conn.cursor() as cur:
            for handler, payload in ((linking.create_mailbox, {"mailbox_id": mailbox}),
                                     (linking.connect, {"mailbox_id": mailbox}),
                                     (linking.create_domain, {"domain_id": domain})):
                with pytest.raises(handling.RequestFailed) as refused:
                    handler(cur, request_of(payload=payload), handling.Context())
                assert f"request {left}, a deletion, has not finished removing" in \
                    str(refused.value), handler
            for label, account, found in (("alpha", "olga", None), ("beta", "olga", None),
                                          ("beta", None, None), ("alpha", None, left)):
                cur.execute(deletions.STILL_LISTED, {"label": label, "account": account})
                assert (cur.fetchone() or (None,))[0] == found, (label, account)
    finally:
        conn.close()


def test_a_retry_that_raises_never_holds_the_queue(monkeypatch, capsys):
    """The retry runs before every claim: a fault in it that stopped the drain would hold
    every request behind it, on every run, for good."""
    conn = Connection()
    queued(conn, ROW, left=[(9, [["alpha", "ivan"]], "x")])
    monkeypatch.setattr(deletions, "retry", lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setitem(requests.HANDLERS, "connect", lambda cur, request, context: "done it")
    assert requests.drain(conn) == (1, 0)
    assert "rollback" in conn.calls
    assert "request 9's directories could not be tried again: RuntimeError: boom" in \
        capsys.readouterr().err


def test_a_domain_loses_every_row_before_any_file_and_its_archive_goes_last(tmp_path):
    """The domain's row is locked first; then its mailboxes', its messages' and its own
    rows; no file is touched in the transaction, and the archive's directories and then
    the domain's own are the last entries of what goes after the commit."""
    context = context_of(tmp_path)._replace(gone=[])
    archive = maildir(context.store_root, "alpha", store.ARCHIVE)
    cursor = Cursor([("alpha", None), [(1,)], (1, "ivan", "alpha", None, 1), (4,)])
    deletions.delete_domain(cursor, request_of(kind="delete_domain", payload={"domain_id": 1}),
                            context)
    statements = [statement for statement, _ in cursor.statements]
    # the import of the domain is waited for before its row is locked
    assert cursor.statements[:3] == bounded(handling.IMPORT_WAIT, locks.IMPORT, 1)
    assert statements[3].endswith("FOR UPDATE")
    assert statements.index("DELETE FROM domain WHERE id = %s") < len(statements) - 1
    assert statements[-1].startswith("INSERT INTO audit")
    assert archive.is_dir(), "a file went before the rows committed"
    assert context.gone == [["alpha", "ivan"], ["alpha", store.ARCHIVE], ["alpha", None]]


def test_the_second_step_removes_a_domains_own_directories_only_by_rmdir(tmp_path, monkeypatch):
    context = context_of(tmp_path)
    with_trees(context, "alpha", store.ARCHIVE)
    stranger = maildir(context.store_root, "alpha", "unknown")
    monkeypatch.setattr(deletions.doveadm, "kick", lambda mask: [])
    monkeypatch.setattr(deletions.doveadm, "sessions", lambda mask: [])
    state, words = deletions.after_commit([["alpha", store.ARCHIVE], ["alpha", None]], context)
    assert state == "done" and "NOT empty" in words
    assert stranger.is_dir()
    assert not store.home("alpha", store.ARCHIVE, context.store_root).exists()
    assert not (context.index_root / "idx" / "alpha").exists()


def test_removing_a_mailbox_takes_its_store_directory_and_both_index_trees(tmp_path):
    context = context_of(tmp_path)
    maildir(context.store_root, "alpha", "ivan")
    trees = store.index_paths("alpha", "ivan", context.index_root)
    for tree in trees:
        (tree / "dovecot.index").parent.mkdir(parents=True)
        (tree / "dovecot.index").write_text("x")
    other = maildir(context.store_root, "alpha", "olga")

    assert deletions.remove_mailbox_files("alpha", "ivan", context) == 3
    assert not store.home("alpha", "ivan", context.store_root).exists()
    assert not any(tree.exists() for tree in trees)
    assert other.exists(), "the mailbox beside it was touched"
    # a second run is a success: there is nothing left to remove
    assert deletions.remove_mailbox_files("alpha", "ivan", context) == 0


def test_a_domains_directories_go_together_and_a_surviving_index_is_never_left_alone(tmp_path):
    context = context_of(tmp_path)
    for account in ("archive", "ivan"):
        maildir(context.store_root, "alpha", account)
        for tree in store.index_paths("alpha", account, context.index_root):
            tree.mkdir(parents=True)
    for account in ("archive", "ivan"):
        deletions.remove_mailbox_files("alpha", account, context)
    assert deletions.rmdir_left(context.store_root / "alpha") is None
    assert deletions.rmdir_left(context.index_root / "idx" / "alpha") is None
    assert not (context.index_root / "idx" / "alpha").exists()


def test_a_directory_that_still_holds_something_is_left_in_place_and_reported(tmp_path):
    context = context_of(tmp_path)
    maildir(context.store_root, "alpha", "unknown")
    left = deletions.rmdir_left(context.store_root / "alpha")
    assert left and "NOT empty" in left
    assert (context.store_root / "alpha").is_dir(), "a directory nobody accounts for was emptied"
    assert deletions.rmdir_left(context.store_root / "never-there") is None


# --- the report's names, the one path that scans -----------------------------------


def test_the_reports_names_go_from_every_folder_of_a_mailbox_whatever_their_flags(tmp_path):
    """Dovecot names a message it moves to another folder anew: that one is found by its
    inode, and the others by either."""
    context = context_of(tmp_path)
    archive = maildir(context.store_root, "alpha", store.ARCHIVE)
    report = archive / "new" / "1757.M1.host"
    report.write_bytes(b"the report")
    home = store.home("alpha", "ivan", context.store_root)
    inbox = maildir(context.store_root, "alpha", "ivan")
    filed = maildir(context.store_root, "alpha", "ivan", "Keep")
    os.link(report, inbox / "cur" / "1757.M1.host:2,S")   # read, and moved to cur/
    os.link(report, filed / "cur" / "1758.M2.host:2,SF")  # and filed away, flagged
    own = inbox / "new" / "1757.M1.host2"   # a name that begins as the report's does
    own.write_bytes(b"a draft of their own")

    assert linking.set_aside(home, report.stat().st_ino, store.base_name(report), 7, context) == 2
    assert [path.name for path in store.mailbox_files(home)] == [own.name]
    assert own.exists(), "the person's own file was removed"
    assert report.exists(), "the archive's own copy was removed"


def test_a_name_whose_file_the_archive_no_longer_holds_still_goes_by_its_base_name(tmp_path):
    context = context_of(tmp_path)
    home = store.home("alpha", "ivan", context.store_root)
    inbox = maildir(context.store_root, "alpha", "ivan")
    (inbox / "cur" / "1757.M1.host:2,S").write_bytes(b"the report")
    assert linking.set_aside(home, None, "1757.M1.host", 7, context) == 1
    assert linking.set_aside(home, None, "1757.M1.host", 7, context) == 0


def test_a_mailbox_with_no_maildir_at_all_is_not_an_error(tmp_path):
    context = context_of(tmp_path)
    assert list(store.mailbox_files(store.home("alpha", "nobody", context.store_root))) == []
    assert linking.set_aside(store.home("alpha", "nobody", context.store_root), 1, "x", 7,
                             context) == 0


class Release:
    """A withheld message of `alpha` and its report on the unit tier's database: ivan has read
    the report and petro has not; olga came after it and does not hold it."""

    def __init__(self, world):
        self.world, database = world, world.database
        root = world.context.store_root
        self.report, self.original = world.ids[1], "1700000900.M9P1.host"
        self.boxes = {who: maildir(root, "alpha", who) for who in ("ivan", "olga", "petro")}
        quarantine = maildir(root, "alpha", store.ARCHIVE, store.QUARANTINE)
        (quarantine / "new" / self.original).write_text("infected")
        self.message = database.value(
            "INSERT INTO message (domain_id, archive_base, state, withheld_id) VALUES "
            "(%s, %s, 'withheld', 'w1') RETURNING id", (world.domain, self.original))
        self.report_id = database.value(
            "UPDATE message SET report_of = %s WHERE archive_base = %s RETURNING id",
            (self.message, self.report))
        for who in ("olga", "petro"):
            database.sql("INSERT INTO account (login, password_hash) VALUES (%s, %s)", (who, HASH))
            database.sql("INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM account "
                         "WHERE login = %s", (world.domain, who))
        archived_report = next(store.message_files(maildir(root, "alpha", store.ARCHIVE)))
        for who, name in (("ivan", f"cur/{self.report}:2,S"), ("petro", f"new/{self.report}")):
            os.link(archived_report, self.boxes[who] / name)
            database.sql("INSERT INTO delivery (message_id, mailbox_id, state) SELECT %s, m.id, "
                         "'linked' FROM mailbox m JOIN account a ON a.id = account_id "
                         "WHERE login = %s", (self.report_id, who))

    def ask(self):
        return self.world.database.value(
            "INSERT INTO request (kind, target, payload, asked_by) VALUES ('release', 'alpha', "
            "%s, 'olga') RETURNING id", (json.dumps({"message_id": self.message}),))

    def names(self, kind=None):
        """`{person: every name in their INBOX}`, `tmp/` included."""
        return {who: sorted(f"{part}/{path.name}" for part in ("cur", "new", "tmp")
                            for path in (box / part).iterdir()) for who, box in self.boxes.items()}

    def rows(self):
        return self.world.database.value("SELECT count(*) FROM delivery WHERE message_id = %s",
                                         (self.report_id,))

    def before(self):
        return {"ivan": [f"cur/{self.report}:2,S"], "olga": [], "petro": [f"new/{self.report}"]}

    def after(self):
        return {who: [f"new/{self.original}"] for who in self.boxes}


@pytest.fixture
def release(bulk):
    return Release(bulk(1))


@pytest.mark.parametrize("landed", [True, False])
def test_a_releases_commit_that_raised_leaves_the_report_with_its_rows_or_with_neither(
        release, landed):
    """The report's names were removed before the commit: one that failed left everybody the
    rows of a report nobody had, and the message still withheld."""
    asked = release.ask()
    # the commits of one run: the drainer's lock, the claim, the release's own
    release.world.drain(lost=(3, landed))
    assert release.names() == (release.after() if landed else release.before())
    assert release.rows() == (0 if landed else 2)
    assert release.world.request(asked)[0] == ("done" if landed else "failed")
    if not landed:   # and asking again releases it
        release.ask()
        assert release.world.drain() == (1, 0)
        assert release.names() == release.after() and release.rows() == 0


@pytest.mark.parametrize("change", ["flagged", "deleted"])
def test_a_report_flagged_or_deleted_while_it_is_being_removed_does_not_fail_the_release(
        release, monkeypatch, change):
    """A name goes between the listing and the act on it: the mailbox is read again."""
    box, real, done = release.boxes["ivan"], os.rename, []

    def raced(source, destination):
        if not done:
            done.append(source)
            if change == "flagged":
                real(source, box / "cur" / f"{release.report}:2,FS")
            else:
                Path(source).unlink()
        return real(source, destination)

    monkeypatch.setattr(handling.os, "rename", raced)
    asked = release.ask()
    assert release.world.drain() == (1, 0)
    assert release.names() == release.after() and release.rows() == 0
    assert release.world.request(asked)[1].endswith(
        f"{2 if change == 'flagged' else 1} report name(s) removed")


def test_a_report_a_client_opens_while_the_release_lists_its_mailbox_is_removed_too(
        release, monkeypatch):
    """Dovecot moves a new message from `new/` to `cur/` when a client opens the mailbox:
    between the two listings it was in neither, and the person kept the report beside the
    message it stood for."""
    box, real, listed = release.boxes["petro"], os.scandir, []

    def raced(directory):
        entries = real(directory)
        if Path(directory).parent == box:
            listed.append(Path(directory).name)
            if len(listed) == 1:
                seen = list(entries)
                os.rename(box / "new" / release.report, box / "cur" / f"{release.report}:2,")
                return contextlib.nullcontext(seen)
        return entries

    monkeypatch.setattr(linking.os, "scandir", raced)
    asked = release.ask()
    assert release.world.drain() == (1, 0)
    assert len(listed) > 1 and release.names() == release.after() and release.rows() == 0
    assert release.world.request(asked)[1].endswith("2 report name(s) removed")


def test_only_the_mailboxes_that_hold_the_report_are_read_and_no_file_in_them(
        release, monkeypatch):
    """Every file of every receiver was `stat`-ed: 0.54 s for 60,000 names on a warm cache,
    in the pass that fans mail out."""
    for number in range(20):
        (release.boxes["ivan"] / "cur" / f"17000001{number:02d}.M1P1.host:2,S").write_text("own")
    dirs, stats, real, stat = [], [], store.message_dirs, Path.stat
    monkeypatch.setattr(store, "message_dirs", lambda home: dirs.append(Path(home).name)
                        or real(home))
    monkeypatch.setattr(Path, "stat", lambda path, **how: stats.append(path) or stat(path, **how))
    release.ask()
    assert release.world.drain() == (1, 0)
    assert sorted(dirs) == ["ivan", "petro"]
    assert not [path for path in stats if ".M1P1.host" in path.name
                and release.report not in path.name]


# --- the journal row names the administrator who asked --------------------------------


def request_of(**fields):
    values = {"id": 7, "kind": "connect", "target": "ivan@alpha", "payload": {},
              "asked_by": "olga", "break_glass": False}
    values.update(fields)
    return handling.Request(**values)


def test_a_check_whose_credential_changed_while_it_ran_switches_nothing_on(monkeypatch):
    """The check runs in a separate process, so it and the activation are
    separate transactions. What it logged in with is read before it runs; after it, the
    row is locked and read again, and a change refuses the request - the verdict is about
    a credential no longer there. The row is never locked BEFORE the check, whose runner
    writes its verdict to that same row and would wait on the lock for ever."""
    stamp = datetime.datetime(2026, 9, 1, 12)
    monkeypatch.setattr(provider, "run_runner", lambda *a, **k: FakeProcess(returncode=0))
    changed = ("a-new-password",) + TESTED[1:]
    cursor = Cursor([("ivan.p@example.org", stamp), TESTED, ("ok", None, stamp + ONE_MINUTE),
                     changed])
    with pytest.raises(handling.RequestFailed) as refused:
        provider.check_credential(cursor, 1, handling.Context())
    assert "changed while it was being checked" in str(refused.value)
    statements = [statement for statement, _ in cursor.statements]
    assert "FOR UPDATE" not in statements[0] and "FOR UPDATE" not in statements[1]
    assert "last_test_status" in statements[2] and statements[2].endswith("FOR UPDATE OF e")
    # the control: the same credential after the check is the verdict, whole
    cursor = Cursor([("ivan.p@example.org", stamp), TESTED, ("ok", None, stamp + ONE_MINUTE),
                     TESTED])
    assert provider.check_credential(cursor, 1, handling.Context()) == ("ivan.p@example.org", "ok", None)


def test_the_pipeline_refuses_to_delete_the_last_active_administrator():
    # The row is an active administrator, and the locked active-admin set is
    # just them, so performing the deletion would leave nobody; it is refused here too
    cursor = Cursor([("solo", True, "active"), (0,)])
    with pytest.raises(handling.RequestFailed, match="last one"):
        deletions.delete_account(cursor, request_of(kind="delete_account",
                                                    payload={"account_id": 5}), handling.Context())
    statements = [statement for statement, _ in cursor.statements]
    # the last-administrator lock the interface takes too, BEFORE the row is read
    assert cursor.statements[:3] == bounded(handling.ADMIN_WAIT, adminlock.NAMESPACE,
                                            adminlock.KEY), "it did not take the 0007 lock first"
    assert statements[3].startswith("SELECT login, is_admin, state FROM account")
    assert "is_admin AND state = 'active' AND id <> %s" in statements[4]


def test_a_journal_row_names_the_asking_administrator_and_its_own_request():
    cursor = Cursor()
    handling.journal(cursor, request_of(break_glass=True), "top_up", "ivan@alpha",
                     {"messages": 3, "since": datetime.date(2026, 9, 1)})
    statement, params = cursor.statements[0]
    assert statement.startswith("INSERT INTO audit (actor, action, target, detail, "
                                "break_glass, request_id)")
    assert params[0] == "olga" and params[1] == "top_up" and params[2] == "ivan@alpha"
    assert '"since": "2026-09-01"' in params[3] and '"messages": 3' in params[3]
    assert params[4] is True, "the break-glass flag was dropped from the journal row"
    assert params[5] == 7


def test_a_request_naming_no_administrator_fails_rather_than_naming_the_daemon():
    for nobody in ("", "   ", None):
        with pytest.raises(handling.RequestFailed) as refused:
            handling.journal(Cursor(), request_of(asked_by=nobody), "top_up", "x", {})
        assert "administrator" in str(refused.value)


def test_enabling_writes_the_check_and_the_enable_and_a_refusal_writes_only_the_check(
        monkeypatch, tmp_path):
    rows = []
    context = handling.Context(backup_status=backed_up(tmp_path))  # the backup gate passed
    monkeypatch.setattr(provider, "check_credential",
                        lambda cur, rid, context, **_: ("ivan.p@example.org", "auth_failed", "refused"))
    monkeypatch.setattr(provider, "journal",
                        lambda cur, request, action, target, detail: rows.append(action))
    with pytest.raises(handling.RequestFailed) as refused:
        provider.activate_external_mailbox(Cursor([None]), request_of(
            kind="activate_external_mailbox", payload={"external_mailbox_id": 1}),
            context)
    # ⚠️ none at all on a refusal: this handler's transaction is rolled back, so a row
    # written before the refusal would go with it. The request's outcome and the row's
    # own last_test_* columns are what record it.
    assert rows == [], "an enable that never happened was journaled"
    assert "still deactivated" in str(refused.value)

    rows.clear()
    monkeypatch.setattr(provider, "check_credential",
                        lambda cur, rid, context, **_: ("ivan.p@example.org", "ok", None))
    cursor = Cursor([None, None])   # nobody disabled it meanwhile, asked before the check and after
    provider.activate_external_mailbox(cursor, request_of(
        kind="activate_external_mailbox", payload={"external_mailbox_id": 1}), context)
    assert rows == ["test_credential", "activate_external_mailbox"]
    assert "SET state = 'active'" in cursor.statements[-1][0]


def test_a_password_checks_verdict_comes_from_the_row_and_only_when_its_stamp_moved(monkeypatch):
    stamp = datetime.datetime(2026, 9, 1, 12)
    monkeypatch.setattr(provider, "run_runner",
                        lambda *a, **k: FakeProcess(returncode=1, stderr="refused"))
    # the runner exited non-zero and the row says `auth_failed`: a real measurement
    cursor = Cursor([("ivan.p@example.org", stamp), TESTED,
                     ("auth_failed", "refused", stamp + ONE_MINUTE), TESTED])
    assert provider.check_credential(cursor, 1, handling.Context())[1] == "auth_failed"
    # the same answer with a stamp that did not move is last week's verdict, not this run's
    cursor = Cursor([("ivan.p@example.org", stamp), TESTED, ("ok", None, stamp), TESTED])
    with pytest.raises(handling.RequestFailed) as refused:
        provider.check_credential(cursor, 1, handling.Context())
    assert "measured nothing" in str(refused.value)
    # and so is a row that has never been tested at all
    cursor = Cursor([("ivan.p@example.org", None), TESTED, (None, None, None), TESTED])
    with pytest.raises(handling.RequestFailed):
        provider.check_credential(cursor, 1, handling.Context())


ONE_MINUTE = datetime.timedelta(minutes=1)
# what a check logs in with: credential, login, host, port, pinned certificate and protocol
TESTED = ("the-password", "recent:box", "pop.example.org", 995, None, "pop3")


class FakeProcess:
    def __init__(self, returncode=0, stderr=""):
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = ""


def test_a_check_whose_pinned_certificate_changed_while_it_ran_switches_nothing_on(monkeypatch):
    """The check trusts the server by the pin it read, so a pin changed meanwhile makes the
    verdict one about a server the row no longer trusts."""
    assert "pop3_cert_fingerprint" in runner.TESTED_AGAINST
    stamp = datetime.datetime(2026, 9, 1, 12)
    monkeypatch.setattr(provider, "run_runner", lambda *a, **k: FakeProcess(returncode=0))
    pinned = TESTED[:4] + (":".join(["AB", "01"] * 16),)
    cursor = Cursor([("ivan.p@example.org", stamp), TESTED, ("ok", None, stamp + ONE_MINUTE),
                     pinned])
    with pytest.raises(handling.RequestFailed) as refused:
        provider.check_credential(cursor, 1, handling.Context())
    assert "changed while it was being checked" in str(refused.value)


def test_a_check_whose_protocol_changed_while_it_ran_switches_nothing_on(monkeypatch, database):
    """The same host and login checked over the other protocol are another server's answer:
    an IMAP mailbox set back to POP3 while its check ran is not switched on by
    a verdict about IMAP. On the real row, as the pipeline's role reads it: the row before
    the check and after it differ by their protocol alone."""
    rid = database.value(
        "INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host, "
        "credential, protocol, keep_at_provider) VALUES ('ivan.p@example.org', "
        "'ivan.p@example.org', 'imap.example.org', 'smtp.example.org', 'secret', 'imap', true) "
        "RETURNING id")

    def meanwhile(*args, **kwargs):
        # a person sets it back to POP3, and the runner writes its verdict about IMAP
        database.sql("UPDATE external_mailbox SET protocol = 'pop3' WHERE id = %s", (rid,))
        database.left(rid, "last_test_at = now(), last_test_status = 'ok'")
        return FakeProcess(returncode=0)

    monkeypatch.setattr(provider, "run_runner", meanwhile)
    conn = database.connect("pipeline")
    try:
        with conn.cursor() as cur:
            with pytest.raises(handling.RequestFailed) as refused:
                provider.check_credential(cur, rid, handling.Context(), start_mark=True)
            conn.rollback()
            # the control: unchanged meanwhile, the same verdict is this row's
            monkeypatch.setattr(provider, "run_runner", lambda *a, **k: database.left(
                rid, "last_test_at = now()") or FakeProcess(returncode=0))
            assert provider.check_credential(cur, rid, handling.Context())[1] == "ok"
    finally:
        conn.rollback()
        conn.close()
    assert "changed while it was being checked" in str(refused.value)
    assert "nothing was switched on" in str(refused.value)


def test_a_check_whose_password_a_new_server_cleared_says_it_changed_and_not_that_it_measured_nothing(
        monkeypatch, database):
    rid = database.value(
        "INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host, credential) "
        "VALUES ('ivan.p@example.org', 'ivan.p@example.org', 'pop.example.org', 'smtp.example.org', "
        "'secret') RETURNING id")

    def meanwhile(*args, **kwargs):
        database.left(rid, "last_test_at = now(), last_test_status = 'ok'")
        database.sql("UPDATE external_mailbox SET smtp_host = 'smtp2.example.org' WHERE id = %s", (rid,))
        return FakeProcess(returncode=0)

    monkeypatch.setattr(provider, "run_runner", meanwhile)
    conn = database.connect("pipeline")
    try:
        with conn.cursor() as cur, pytest.raises(handling.RequestFailed) as refused:
            provider.check_credential(cur, rid, handling.Context())
    finally:
        conn.rollback()
        conn.close()
    assert "changed while it was being checked" in str(refused.value)


def test_only_the_activations_check_asks_the_runner_for_the_mark(monkeypatch, tmp_path):
    """A plain check never writes the mark; the activation's check is the one
    that sets it, by passing `--start-mark` to the runner."""
    stamp = datetime.datetime(2026, 9, 1, 12)
    asked = []
    monkeypatch.setattr(provider, "run_runner",
                        lambda context, argv, *a: asked.append(argv) or FakeProcess(returncode=0))

    def checked(*first):
        return Cursor([*first, ("ivan.p@example.org", stamp), TESTED,
                       ("ok", None, stamp + ONE_MINUTE), TESTED, None])

    provider.test_credential(checked(), request_of(
        kind="test_credential", payload={"external_mailbox_id": 3}), handling.Context())
    provider.activate_external_mailbox(checked(None), ACTIVATE,
                                       handling.Context(backup_status=backed_up(tmp_path)))
    check = ["--auth-only", "--only", "3", "--timeout", "300"]
    assert asked == [check, [*check, "--start-mark"]]
    # the runner ends the check of a silent server and writes its verdict before this handler
    # gives the runner up, with minutes to spare for what it does around the check
    assert float(check[-1]) + runner.CHECK_GRACE <= provider.AUTH_TIMEOUT - 120


def test_a_refused_password_is_a_finished_check_and_only_enabling_turns_it_into_a_failure(monkeypatch):
    monkeypatch.setattr(provider, "check_credential",
                        lambda cur, rid, context: ("ivan.p@example.org", "auth_failed", "refused"))
    answer = provider.test_credential(Cursor(), request_of(
        kind="test_credential", payload={"external_mailbox_id": 1}), handling.Context())
    assert "auth_failed" in answer  # done, with the provider's answer as its result


# --- the fetcher's own lock, taken blocking -----------------------------------------


def snapshot_of(tmp_path, mailbox_id):
    """A snapshot's directory as a slice leaves it, under a snapshot root of the test's own."""
    home = tmp_path / "snapshots" / str(mailbox_id)
    (home / "Maildir" / "cur").mkdir(parents=True)
    (home / "Maildir" / "cur" / "7.1.snapshot,S=3:2,S").write_text("one")
    (home / "manifest.json").write_text("{}")
    return home


def test_deleting_a_provider_mailbox_waits_for_the_fetcher_and_unmaps_before_it_deletes(tmp_path):
    context = handling.Context(fetch_state_root=tmp_path / "fetch", moved=[], aside=[],
                               snapshot_root=tmp_path / "snapshots")
    state = (tmp_path / "fetch" / "3")
    state.mkdir(parents=True)
    (state / "uidls").write_text("# mpop uidl list\n")
    taken = snapshot_of(tmp_path, 3)
    for root in (context.fetch_state_root, context.snapshot_root):
        fetchpaths.begin(root, 3)
    cursor = Cursor([("ivan.p@example.org",)])  # the row; the xact locks and unmap answer nothing

    answer = provider.delete_external_mailbox(cursor, request_of(
        kind="delete_external_mailbox", payload={"external_mailbox_id": 3}), context)
    statements = [statement for statement, _ in cursor.statements]
    # ⛔ A transaction-level lock, held until drain commits, and never released
    # by hand before the commit that removes the row; the snapshot's after the fetcher's,
    # so a slice in progress is waited for too
    assert cursor.statements[1:4] == bounded(handling.FETCH_WAIT, locks.NAMESPACE, 3), \
        "the fetcher's lock was not taken first"
    assert cursor.statements[4:7] == bounded(handling.SNAPSHOT_WAIT, locks.SNAPSHOT, 3), \
        "the snapshot's lock was not taken before the row went"
    assert statements[7].startswith("UPDATE domain SET external_mailbox_id = NULL")
    assert statements[8].startswith("DELETE FROM external_mailbox")
    assert not any("pg_advisory_unlock" in s for s in statements), \
        "the lock must be held to commit, not released by a hand that runs before it"
    assert not state.exists(), "the fetcher's state outlived the row"
    assert not taken.exists() and (tmp_path / "snapshots").is_dir(), "the snapshot outlived the row"
    assert not any(fetchpaths.began_at(root, 3) for root in (context.fetch_state_root, context.snapshot_root))
    assert "and snapshot" in answer
    assert '"snapshot_removed": true' in cursor.statements[-1][1][3]


class External:
    """An external mailbox in front of `alpha` on the unit tier's database, with its fetch
    state and its snapshot on disk, and a pass that would record a message there."""

    def __init__(self, database, tmp_path):
        self.database = database
        self.domain, _ = scene(database)
        self.id = database.value(
            "INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host) "
            "VALUES ('box@example.org', 'box@example.org', 'pop.example.org', "
            "'smtp.example.org') RETURNING id")
        database.sql("UPDATE domain SET external_mailbox_id = %s WHERE id = %s",
                     (self.id, self.domain))
        self.context = handling.Context(fetch_state_root=tmp_path / "fetch",
                                        snapshot_root=tmp_path / "snapshots")
        self.state = tmp_path / "fetch" / str(self.id)
        self.state.mkdir(parents=True)
        (self.state / "uidls").write_text("collected\n")
        self.snapshot = snapshot_of(tmp_path, self.id)

    def drain(self, lost=None):
        self.database.sql("INSERT INTO request (kind, target, payload, asked_by) VALUES "
                          "('delete_external_mailbox', 'box@example.org', %s, 'olga')",
                          (json.dumps({"external_mailbox_id": self.id}),))
        return self.drain_again(lost)

    def drain_again(self, lost=None):
        conn = self.database.connect("pipeline")
        if lost is not None:
            conn = Lossy(conn, 3, lost, self.database.psycopg2.OperationalError)
        try:
            return requests.drain(conn, self.context, provider=True,
                                  reconnect=lambda: self.database.connect("pipeline"))
        finally:
            conn.close()

    def there(self):
        return self.database.value("SELECT count(*) FROM external_mailbox")


@pytest.fixture
def external(database, tmp_path):
    return External(database, tmp_path)


def test_the_pass_records_mail_of_a_domain_while_its_external_mailboxs_snapshot_is_removed(
        external, monkeypatch):
    """A snapshot is gigabytes, and the domain's row was held through its removal: every
    insert that refers to the domain waited for it, and the pass with every domain after."""
    discard, recorded = provider.snapshot.discard, []

    def slow(*args):
        conn = external.database.connect("pipeline")   # the pass, while the files go
        try:
            with conn.cursor() as cur:
                cur.execute("SET LOCAL lock_timeout = '2s'")
                cur.execute("INSERT INTO message (domain_id, archive_base) VALUES (%s, 'meanwhile')",
                            (external.domain,))
            conn.commit()
            recorded.append(True)
        finally:
            conn.close()
        return discard(*args)

    monkeypatch.setattr(provider.snapshot, "discard", slow)
    assert external.drain() == (1, 0)
    assert recorded and external.there() == 0
    assert not external.snapshot.exists() and list(external.state.parent.iterdir()) == []


@pytest.mark.parametrize("landed", [True, False])
def test_an_external_mailbox_that_stays_keeps_its_list_of_what_was_collected(external, landed):
    """Its deletion's commit raised. Without the list the next fetch takes everything the
    provider still holds once more, and everybody in the domain gets it again."""
    external.drain(lost=landed)
    assert external.there() == (0 if landed else 1)
    assert [path.name for path in external.state.parent.iterdir()] == (
        [] if landed else [str(external.id)])
    assert landed or (external.state / "uidls").read_text() == "collected\n"


class Killed(BaseException):
    """A run ended where it stands: no handler of an error sees it, as none sees a SIGKILL."""


def killed(*args):
    raise Killed


@pytest.mark.parametrize("committed", [True, False])
def test_what_a_killed_deletion_set_aside_goes_with_its_commit_and_comes_back_without(
        external, monkeypatch, committed):
    """The fetch state renamed out of the way stayed under a name nothing looks for: beside a
    mailbox that is gone, or in place of the list of a mailbox that is not, whose next fetch
    would take everything again."""
    with monkeypatch.context() as run:
        run.setattr(*((requests, "remove_aside") if committed else (requests.Performing, "end")),
                    killed)
        with pytest.raises(Killed):
            external.drain()
    [asked] = external.database.sql("SELECT id, state FROM request")
    assert asked[1] == "running" and external.there() == (0 if committed else 1)
    assert [path.name for path in external.state.parent.iterdir()] == [f"{external.id}.{asked[0]}"]

    assert external.drain_again() == (0, 0)
    state, result = external.database.one("SELECT state, result FROM request")
    if committed:
        assert state == "done" and result.startswith("deleted the external mailbox box@example.org")
        assert list(external.state.parent.iterdir()) == []
    else:
        assert (state, result) == ("failed", requests.STOPPED)
        assert [path.name for path in external.state.parent.iterdir()] == [str(external.id)]
        assert (external.state / "uidls").read_text() == "collected\n"


def kill(world, monkeypatch):
    """One run of the drain whose process is killed before its request's COMMIT."""
    with monkeypatch.context() as run:
        run.setattr(requests.Performing, "end", killed)
        with pytest.raises(Killed):
            world.drain()


def test_the_report_a_killed_release_set_aside_is_back_where_each_person_had_it(release, monkeypatch):
    """It stayed in `tmp/`, which nobody is shown, beside a row that says it is there."""
    asked = release.ask()
    kill(release.world, monkeypatch)
    aside = release.names()
    assert f"tmp/{release.report}:2,S.{asked}" in aside["ivan"] and release.rows() == 2   # the control
    somebodys = release.boxes["petro"] / "tmp" / f"1700000999.M1P1.host.{asked}"
    somebodys.write_text("a client is writing it")
    (release.boxes["ivan"] / ".Notes" / "cur").mkdir(parents=True)   # a folder with no tmp/

    assert release.world.drain() == (0, 0)
    names = release.names()
    assert [name for who in names for name in names[who] if release.report in name] == [
        f"cur/{release.report}:2,S", f"new/{release.report}"]
    assert somebodys.exists() and release.rows() == 2
    assert release.world.request(asked)[:2] == (
        "failed", f"{requests.STOPPED}; what it had moved is put back")
    somebodys.unlink()
    release.ask()       # asked again, it is performed as if the first had never begun
    assert release.world.drain() == (1, 0)
    assert release.names() == release.after() and release.rows() == 0


@pytest.mark.parametrize("renamed", [1, 2, 3])
def test_what_a_killed_transfer_moved_is_back_with_whom_the_row_names(transfer, monkeypatch, renamed):
    """The files stayed olga's and the row ivan's, who signed in to an empty mailbox."""
    asked, real, calls = transfer.ask(), os.rename, []

    def dies(source, destination):
        real(source, destination)
        calls.append(source)
        if len(calls) == renamed:
            raise Killed

    with monkeypatch.context() as run:
        run.setattr(linking.os, "rename", dies)
        with pytest.raises(Killed):
            transfer.world.drain()
    assert transfer.holders() == (["olga"] * renamed + ["ivan"] * (3 - renamed), "ivan")

    assert transfer.world.drain() == (0, 0)
    assert transfer.holders() == (["ivan"] * 3, "ivan")
    assert transfer.world.request(asked)[:2] == (
        "failed", f"{requests.STOPPED}; what it had moved is put back")


def test_a_transfer_killed_before_it_moved_anything_moves_nobodys_directory(transfer, monkeypatch):
    """The one it was refused for has a mailbox there, whose index trees are where a transfer
    would have put these; ivan's own were never made."""
    world, asked = transfer.world, transfer.ask()
    world.database.sql("INSERT INTO mailbox (account_id, domain_id) VALUES (%s, %s)",
                       (transfer.to, world.domain))
    theirs = store.index_paths("alpha", "olga", world.context.index_root)
    for mine, hers in zip(store.index_paths("alpha", "ivan", world.context.index_root), theirs):
        mine.rename(hers)
    with monkeypatch.context() as run:
        run.setattr(linking, "wait_for_import", killed)
        with pytest.raises(Killed):
            world.drain()
    assert world.drain() == (0, 0)
    assert all(tree.exists() for tree in theirs)
    assert world.request(asked)[:2] == ("failed", requests.STOPPED)


def test_what_a_killed_transfer_moved_is_back_before_the_next_pass_fans_out(transfer, monkeypatch):
    """The fan-out makes a maildir that is not there: a message of that minute made ivan a new
    one, and what was his could not be put back beside it."""
    world, asked = transfer.world, transfer.ask()
    kill(world, monkeypatch)
    seen = []
    monkeypatch.setattr(pass_, "fan_out", lambda conn, domain, args: seen.append(transfer.holders()))
    monkeypatch.setattr(pass_.handling, "Context",
                        partial(handling.Context, index_root=world.context.index_root))
    assert pass_.main(["--store-root", str(world.context.store_root),
                       "--etc", str(world.database.etc)]) == 0
    assert seen == [(["ivan"] * 3, "ivan")]
    assert world.request(asked)[0] == "failed"


def test_the_fetch_state_is_back_before_a_fetch_can_take_the_lock(external, monkeypatch):
    def refused(*args):
        raise RuntimeError("no room")

    real, free = handling.move_back, []

    def watched(moved):
        if moved:
            conn = external.database.connect("pipeline")
            try:
                with conn.cursor() as cur:
                    free.append(locks.try_lock(cur, external.id))
            finally:
                conn.close()
        return real(moved)

    monkeypatch.setattr(provider, "journal", refused)
    monkeypatch.setattr(handling, "move_back", watched)
    assert external.drain() == (0, 1)
    assert free == [False] and (external.state / "uidls").read_text() == "collected\n"


def one_session(pid, login="ivan@alpha"):
    """One record of `doveadm -f json who -1`."""
    return {"username": login, "service": "imap", "pid": str(pid), "ip": "192.0.2.7",
            "dest_ip": "192.0.2.1"}


@pytest.mark.parametrize("who, readings, answer", [
    # a blocked person cannot be back: nothing of theirs may be left
    ("blocked", [[one_session(1), one_session(2, "ivan@beta")], [one_session(2, "ivan@beta")], []],
     ("done", "ended 2 open session(s) of ivan@*")),
    ("blocked", [[one_session(1)], [one_session(3)]], ("failed", None)),
    # one with a new password may be, at once: only what was open before must be gone
    ("active", [[one_session(1)], [one_session(1), one_session(3)], [one_session(3)]],
     ("done", "ended 1 open session(s) of ivan@*")),
    ("active", [[one_session(1)], [one_session(1), one_session(3)]], ("failed", None)),
    ("archive", [[one_session(1, "archive@alpha")], [one_session(3, "archive@alpha")]],
     ("done", "ended 1 open session(s) of archive@alpha")),
    ("active", [[]], ("done", "ended 0 open session(s) of ivan@*")),
])
def test_a_block_or_a_new_password_ends_the_sessions_open_before_it(
        database, monkeypatch, who, readings, answer):
    """The last reading stands for good: a session in it never ends."""
    domain, _ = scene(database)
    if who == "archive":
        target, payload, mask = "alpha", {"domain_id": domain}, "archive@alpha"
    else:
        person = database.value("UPDATE account SET state = %s WHERE login = 'ivan' RETURNING id",
                                (who,))
        target, payload, mask = "ivan", {"account_id": person}, "ivan@*"
    asked = database.value(
        "INSERT INTO request (kind, target, payload, asked_by) VALUES ('close_sessions', %s, "
        "%s, 'olga') RETURNING id", (target, json.dumps(payload)))
    seen, left = [], list(readings)

    def sessions(asked_for):
        seen.append(("who", asked_for))
        return left.pop(0) if len(left) > 1 else left[0]

    monkeypatch.setattr(deletions.doveadm, "sessions", sessions)
    monkeypatch.setattr(deletions.doveadm, "kick", lambda login: seen.append(("kick", login)))
    monkeypatch.setattr(deletions.time, "sleep", lambda seconds: None)
    if answer[0] == "failed":
        monkeypatch.setattr(deletions, "SESSIONS_END", 0)
    conn = database.connect("pipeline")
    try:
        assert requests.drain(conn) == ((1, 0) if answer[0] == "done" else (0, 1))
    finally:
        conn.close()
    assert seen[:3] == [("who", mask), ("kick", mask), ("who", mask)] and len(seen) >= 3
    state, result = database.one("SELECT state, result FROM request WHERE id = %s", (asked,))
    assert state == answer[0]
    journaled = database.sql("SELECT actor, action, target, detail->>'sessions' FROM audit "
                             "WHERE request_id = %s", (asked,))
    if state == "done":
        assert result == answer[1]
        assert journaled == [("olga", "close_sessions", target, str(len(readings[0])))]
    else:
        assert f"the sessions of {mask} did not end within 0 s" in result
        assert journaled == []


def test_a_carry_waits_for_the_fetch_then_moves_the_list_to_the_new_host_and_login(
        tmp_path, database):
    """The person said the new server is the same mailbox: the list of the old host and
    login goes under the new pair's header, under the fetch's own lock taken blocking, so
    no run reads the file half moved. On the real queue, row and lock, as the pipeline's
    role; the file is mpop's format."""
    rid = database.value(
        "INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host) "
        "VALUES ('ivan.p@example.org', 'ivan.p@example.org', 'pop2.example.org', "
        "'smtp.example.org') RETURNING id")
    move = {"external_mailbox_id": rid,
            "before": {"host": "pop.example.org", "login": "ivan.p@example.org"},
            "after": {"host": "pop2.example.org", "login": "ivan.p@example.org"}}
    asked = database.value(
        "INSERT INTO request (kind, target, payload, asked_by) VALUES ('carry_uid_list', "
        "'ivan.p@example.org', %s, 'olga') RETURNING id", (json.dumps(move),))
    folder = tmp_path / str(rid)
    folder.mkdir()
    uidls = folder / "uidls"
    uidls.write_text("# mpop\n 2 pop.example.org ivan.p@example.org\nabc 1\ndef 2\n")
    context = handling.Context(fetch_state_root=tmp_path)
    waiting = ("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
               "AND classid = %s AND objid = %s")
    a_fetch, drainer = database.connect("pipeline"), database.connect("pipeline")
    try:
        with a_fetch.cursor() as cur:
            assert locks.try_lock(cur, rid)                   # a collection is running
        a_fetch.commit()
        assert requests.drain(drainer, context) == (0, 0)   # the pass leaves it
        drained = []
        worker = threading.Thread(
            target=lambda: drained.append(requests.drain(drainer, context, provider=True)))
        worker.start()
        for _ in range(100):
            if database.value(waiting, (locks.NAMESPACE, rid)):
                break
            time.sleep(0.1)
        assert database.value(waiting, (locks.NAMESPACE, rid)) == 1, "the carry did not wait"
        assert drained == [] and "pop.example.org" in uidls.read_text()
        with a_fetch.cursor() as cur:
            assert locks.unlock(cur, rid)                     # the collection ends
        a_fetch.commit()
        worker.join(30)
        assert drained == [(1, 0)]
    finally:
        a_fetch.close()
        drainer.close()
    assert uidls.read_text().splitlines() == ["# mpop", " 2 pop2.example.org ivan.p@example.org",
                                              "abc 1", "def 2"]
    assert database.one("SELECT state, result FROM request WHERE id = %s", (asked,)) == \
        ("done", "carried 2 identifier(s) of ivan.p@example.org from pop.example.org to "
                 "pop2.example.org; the next fetch collects only what is new")
    assert database.one("SELECT actor, action, detail->>'carried' FROM audit WHERE "
                        "request_id = %s", (asked,)) == ("olga", "carry_uid_list", "2")

    # asked again, there is nothing left under the old pair: done, and nothing written
    again = database.value("INSERT INTO request (kind, target, payload, asked_by) VALUES "
                           "('carry_uid_list', 'ivan.p@example.org', %s, 'olga') RETURNING id",
                           (json.dumps(move),))
    drainer = database.connect("pipeline")
    try:
        assert requests.drain(drainer, context, provider=True) == (1, 0)
    finally:
        drainer.close()
    assert "had no list of collected messages" in database.value(
        "SELECT result FROM request WHERE id = %s", (again,))


def test_a_mailbox_collected_anew_at_a_server_it_had_before_starts_from_an_empty_list(tmp_path, database):
    """From A to B "anew" leaves A's list in the file, where mpop finds it when the mailbox
    comes back to A, and skips all it names: "anew" drops the list of the pair it goes to."""
    rid = database.value(
        "INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host) "
        "VALUES ('ivan.p@example.org', 'ivan.p@example.org', 'pop.example.org', "
        "'smtp.example.org') RETURNING id")
    folder = tmp_path / str(rid)
    folder.mkdir()
    uidls = folder / "uidls"
    uidls.write_text("# mpop\n 2 pop.example.org ivan\nabc 1\ndef 2\n 1 pop2.example.org ivan\nabc 9\n")

    def ask(payload):
        asked = database.value("INSERT INTO request (kind, target, payload, asked_by) VALUES ('carry_uid_list', "
                               "'ivan.p@example.org', %s, 'olga') RETURNING id",
                               (json.dumps({"external_mailbox_id": rid, **payload}),))
        drainer = database.connect("pipeline")
        try:
            requests.drain(drainer, handling.Context(fetch_state_root=tmp_path), provider=True)
        finally:
            drainer.close()
        return database.one("SELECT r.state, r.result, a.detail FROM request r LEFT JOIN audit a "
                            "ON a.request_id = r.id WHERE r.id = %s", (asked,))

    here = {"host": "pop.example.org", "login": "ivan"}
    assert ask({"drop": here}) == (
        "done", "dropped the 2 identifier(s) collected from pop.example.org as ivan before; the next fetch "
                "collects everything the provider offers", {"after": here, "dropped": 2})
    assert uidls.read_text().splitlines() == ["# mpop", " 1 pop2.example.org ivan", "abc 9"]
    state, said, detail = ask({"drop": here})      # the ordinary case: never collected there
    assert state == "done" and "had no list of collected messages" in said and detail["dropped"] == 0
    assert ask({"drop": {"host": "pop.example.org"}})[0] == "failed"
    uidls.write_text(" not a header\n")
    state, said, _ = ask({"drop": here})
    assert state == "failed" and "could not be dropped" in said


def test_a_discard_waits_beside_the_pass_for_the_slice_that_holds_the_snapshots_lock(
        tmp_path, database):
    """Slices run back to back, so a discard that took the lock only while it was free would
    be refused almost every time: it waits for the slice in progress, and so it is drained
    beside the pass, never by it. On the real queue, row and lock, as the pipeline's role."""
    rid = database.value(
        "INSERT INTO external_mailbox (address, address_canonical, protocol, pop3_host, "
        "smtp_host, keep_at_provider) VALUES ('ivan.p@example.org', 'ivan.p@example.org', "
        "'imap', 'imap.example.org', 'smtp.example.org', true) RETURNING id")
    database.snapshot(rid, "status = 'running', started_at = now(), refused = 1, left_out = 2")
    asked = database.value(
        "INSERT INTO request (kind, target, payload, asked_by) VALUES ('discard_snapshot', "
        "'ivan.p@example.org', %s, 'olga') RETURNING id",
        (json.dumps({"external_mailbox_id": rid}),))
    taken = snapshot_of(tmp_path, rid)
    context = handling.Context(snapshot_root=tmp_path / "snapshots")
    waiting = ("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
               "AND classid = %s AND objid = %s")
    a_slice, drainer = database.connect("pipeline"), database.connect("pipeline")
    try:
        with a_slice.cursor() as cur:
            assert locks.try_lock(cur, rid, locks.SNAPSHOT)   # a slice is copying
        a_slice.commit()
        assert requests.drain(drainer, context) == (0, 0)   # the pass leaves it
        drained = []
        worker = threading.Thread(
            target=lambda: drained.append(requests.drain(drainer, context, provider=True)))
        worker.start()
        for _ in range(100):
            if database.value(waiting, (locks.SNAPSHOT, rid)):
                break
            time.sleep(0.1)
        assert database.value(waiting, (locks.SNAPSHOT, rid)) == 1, "the discard did not wait"
        assert taken.exists() and drained == [], "a discard went on beside a slice"
        with a_slice.cursor() as cur:
            assert locks.unlock(cur, rid, locks.SNAPSHOT)     # the slice ends
        a_slice.commit()
        worker.join(30)
        assert drained == [(1, 0)]
    finally:
        a_slice.close()
        drainer.close()
    assert database.one("SELECT state, result FROM request WHERE id = %s", (asked,)) == \
        ("done", "discarded the snapshot of ivan.p@example.org")
    assert not taken.exists() and (tmp_path / "snapshots").is_dir()
    assert database.sql("SELECT 1 FROM external_mailbox_snapshot") == []
    assert database.one("SELECT actor, action, detail->>'status' FROM audit WHERE request_id = "
                        "%s", (asked,)) == ("olga", "discard_snapshot", "running")

    # nothing on disk and no row, as a snapshot discarded twice: said, and no failure
    again = database.value("INSERT INTO request (kind, target, payload, asked_by) VALUES "
                           "('discard_snapshot', 'ivan.p@example.org', %s, 'olga') RETURNING id",
                           (json.dumps({"external_mailbox_id": rid}),))
    drainer = database.connect("pipeline")
    try:
        assert requests.drain(drainer, context, provider=True) == (1, 0)
    finally:
        drainer.close()
    assert database.value("SELECT result FROM request WHERE id = %s", (again,)) == \
        "ivan.p@example.org had no snapshot on disk; none is asked for any more"


def test_an_import_that_holds_its_lock_fails_a_deletion_within_the_bound_and_the_queue_goes_on(
        tmp_path, database, monkeypatch):
    """An import suspended in a terminal never sees the deletion asked for: the deletion
    fails within IMPORT_WAIT, naming the import, with nothing deleted, and the request
    after it is performed in the same drain. On the real queue, row and lock."""
    domain, mailbox = scene(database)
    asked = database.value(
        "INSERT INTO request (kind, target, payload, asked_by) VALUES ('delete_mailbox', "
        "'ivan@alpha', %s, 'olga') RETURNING id", (json.dumps({"mailbox_id": mailbox}),))
    after = database.value(
        "INSERT INTO request (kind, target, payload, asked_by) VALUES ('create_mailbox', "
        "'ivan@alpha', %s, 'olga') RETURNING id", (json.dumps({"mailbox_id": mailbox}),))
    monkeypatch.setattr(handling, "IMPORT_WAIT", 1)
    context = context_of(tmp_path)
    monkeypatch.setitem(requests.HANDLERS, "create_mailbox", lambda cur, request, c: "made")
    an_import, drainer = database.connect("pipeline"), database.connect("pipeline")
    try:
        with an_import.cursor() as cur:
            assert locks.try_lock(cur, domain, locks.IMPORT)   # and then suspended
        an_import.commit()
        began = time.monotonic()
        assert requests.drain(drainer, context) == (1, 1)
        assert time.monotonic() - began < 10
    finally:
        an_import.close()
        drainer.close()
    state, result = database.one("SELECT state, result FROM request WHERE id = %s", (asked,))
    assert state == "failed"
    assert result.startswith("an import of this domain holds its lock: stop it")
    assert "not let go within 1 s" in result
    assert database.value("SELECT count(*) FROM mailbox WHERE id = %s", (mailbox,)) == 1
    assert database.value("SELECT state FROM request WHERE id = %s", (after,)) == "done"


def test_the_lock_is_the_fetchers_own_namespace_read_from_its_module():
    source = the_source()
    assert hex(locks.NAMESPACE) not in source and str(locks.NAMESPACE) not in source
    assert hex(locks.SNAPSHOT) not in source and str(locks.SNAPSHOT) not in source
    assert hex(locks.IMPORT) not in source and str(locks.IMPORT) not in source
    # The deletion holds the fetcher's lock until it commits, so it takes the
    # transaction-level lock from the shared module and never unlocks by hand
    assert "locks.xact_lock," in source and "locks.unlock(" not in source


# --- refusals before anything moves -------------------------------------------------------------


def test_delivering_by_id_refuses_a_message_of_another_domain():
    # the mailbox's row, then the message's: domain 2 where the mailbox is in domain 1
    cursor = Cursor([(1, "ivan", "alpha", None, 1), (50, 7, "delivered", 2)])
    with pytest.raises(handling.RequestFailed) as refused:
        linking.deliver_one(cursor, request_of(
            kind="deliver_one", payload={"mailbox_id": 1, "message_id": 50}), handling.Context())
    assert "not a message of alpha" in str(refused.value)


def test_releasing_a_message_that_is_not_withheld_is_refused():
    cursor = Cursor([(50, "m50", "delivered", 1)])
    with pytest.raises(handling.RequestFailed) as refused:
        linking.release(cursor, request_of(kind="release", payload={"message_id": 50}),
                        handling.Context())
    assert "not withheld" in str(refused.value)


# --- no UID read, no numbering checked: a row's file is its base name ------------------


@pytest.mark.parametrize("row, said", [
    ((50, None, "sent", 1), "message 50 was sent from alpha, not received"),
    ((50, None, "delivered", 1), "message 50 has no archive name: nothing of it is in the archive"),
])
def test_a_message_with_no_file_of_its_own_in_the_archive_is_delivered_to_nobody(row, said):
    cursor = Cursor([(1, "ivan", "alpha", None, 1), row])
    with pytest.raises(handling.RequestFailed, match=said):
        linking.deliver_one(cursor, request_of(kind="deliver_one", payload={
            "mailbox_id": 1, "message_id": 50}), handling.Context())
    assert not [sql for sql, _ in cursor.statements if sql.startswith(("INSERT", "UPDATE", "DELETE"))]


def test_deleting_a_mapped_domain_is_refused_and_the_refusal_names_the_mailbox():
    cursor = Cursor([("alpha", 3), ("ivan.p@example.org",)])
    with pytest.raises(handling.RequestFailed) as refused:
        deletions.delete_domain(cursor, request_of(kind="delete_domain",
                                                   payload={"domain_id": 1}), handling.Context())
    assert "ivan.p@example.org" in str(refused.value)
    assert not any("DELETE" in statement for statement, _ in cursor.statements)


def test_a_transfer_refuses_an_occupied_slot_before_anything_moves(tmp_path, monkeypatch):
    monkeypatch.setattr(linking.doveadm, "sessions", lambda login: pytest.fail("asked too late"))
    cursor = Cursor([(1, "ivan", "alpha", None, 1), ("olga",), (1,)])
    with pytest.raises(handling.RequestFailed) as refused:
        linking.transfer(cursor, request_of(kind="transfer",
                                            payload={"mailbox_id": 1, "to_account_id": 2}),
                         context_of(tmp_path))
    assert "occupied slot" in str(refused.value)


def test_a_transfer_refuses_while_a_session_is_open(tmp_path, monkeypatch):
    monkeypatch.setattr(linking.doveadm, "sessions", lambda login: [{"username": login}])
    cursor = Cursor([(1, "ivan", "alpha", None, 1), ("olga",), None, None])
    context = context_of(tmp_path)
    maildir(context.store_root, "alpha", "ivan")
    with pytest.raises(handling.RequestFailed) as refused:
        linking.transfer(cursor, request_of(kind="transfer",
                                            payload={"mailbox_id": 1, "to_account_id": 2}),
                         context)
    assert "session(s) open" in str(refused.value)
    assert store.home("alpha", "ivan", context.store_root).exists(), "it moved anyway"


def test_a_transfer_renames_all_three_directories(tmp_path, monkeypatch):
    monkeypatch.setattr(linking.doveadm, "sessions", lambda login: [])
    context = context_of(tmp_path)
    maildir(context.store_root, "alpha", "ivan")
    trees = store.index_paths("alpha", "ivan", context.index_root)
    for tree in trees:
        tree.mkdir(parents=True)

    cursor = Cursor([(1, "ivan", "alpha", None, 1), ("olga",), None, None])
    linking.transfer(cursor, request_of(kind="transfer",
                                        payload={"mailbox_id": 1, "to_account_id": 2}), context)
    assert store.home("alpha", "olga", context.store_root).exists()
    assert not store.home("alpha", "ivan", context.store_root).exists()
    assert all(tree.exists() for tree in store.index_paths("alpha", "olga", context.index_root))
    assert "UPDATE mailbox SET account_id" in cursor.statements[-2][0]


def test_a_transfer_fsyncs_both_parents_of_its_renames_before_the_row_moves(tmp_path,
                                                                             monkeypatch):
    """A rename is durable only once its directory is; the row must not name the new
    holder of files a crash could put back under the old one."""
    monkeypatch.setattr(linking.doveadm, "sessions", lambda login: [])
    context = context_of(tmp_path)
    maildir(context.store_root, "alpha", "ivan")
    for tree in store.index_paths("alpha", "ivan", context.index_root):
        tree.mkdir(parents=True)
    cursor = Cursor([(1, "ivan", "alpha", None, 1), ("olga",), None, None])
    synced = []
    monkeypatch.setattr(store, "fsync_dirs", lambda dirs: synced.append(
        ({str(d) for d in dirs}, len(cursor.statements))))

    linking.transfer(cursor, request_of(kind="transfer",
                                        payload={"mailbox_id": 1, "to_account_id": 2}), context)
    moved = [store.home("alpha", "olga", context.store_root),
             *store.index_paths("alpha", "olga", context.index_root)]
    (dirs, statements_before), = synced
    assert dirs == {str(path.parent) for path in moved}
    assert not any("UPDATE mailbox" in sql for sql, _ in cursor.statements[:statements_before])


class Transfer:
    """ivan's mailbox on the unit tier's database, with its three directories and olga to
    give it to: what a request that fails leaves of both is read off the disk and the row."""

    def __init__(self, world, monkeypatch):
        self.world, self.sessions = world, []
        world.database.sql("INSERT INTO account (login, password_hash) VALUES ('olga', %s)",
                           (HASH,))
        self.to = world.database.value("SELECT id FROM account WHERE login = 'olga'")
        monkeypatch.setattr(linking.doveadm, "sessions", lambda login: self.sessions)
        for tree in store.index_paths("alpha", "ivan", world.context.index_root):
            tree.mkdir(parents=True)

    def ask(self):
        return self.world.database.value(
            "INSERT INTO request (kind, target, payload, asked_by) VALUES ('transfer', "
            "'ivan@alpha', %s, 'olga') RETURNING id",
            (json.dumps({"mailbox_id": self.world.mailbox, "to_account_id": self.to}),))

    def holders(self):
        """Who holds each of the three directories, and who the row says does."""
        context = self.world.context
        held = [{who for who in ("ivan", "olga") if path(who).exists()} for path in (
            lambda who: store.home("alpha", who, context.store_root),
            *(lambda who, at=at: store.index_paths("alpha", who, context.index_root)[at]
              for at in range(2)))]
        assert all(len(each) == 1 for each in held), held
        row = self.world.database.value(
            "SELECT login FROM account JOIN mailbox ON account_id = account.id "
            "WHERE mailbox.id = %s", (self.world.mailbox,))
        return [each.pop() for each in held], row


@pytest.fixture
def transfer(bulk, monkeypatch):
    return Transfer(bulk(1), monkeypatch)


@pytest.mark.parametrize("fault", ["rename", "journal"])
def test_a_transfer_that_fails_puts_back_what_it_moved(transfer, monkeypatch, fault):
    """Whatever fails after a rename: the next rename, or the journal row after the last."""
    if fault == "rename":
        real, calls = os.rename, []

        def second_fails(source, destination):
            calls.append(source)
            if len(calls) == 2:
                raise OSError("no room")
            return real(source, destination)

        monkeypatch.setattr(linking.os, "rename", second_fails)
    else:
        def refused(*args):
            raise RuntimeError("no room")

        monkeypatch.setattr(linking, "journal", refused)
    asked = transfer.ask()
    assert transfer.world.drain() == (0, 1)
    assert transfer.holders() == (["ivan"] * 3, "ivan")
    state, result, _ = transfer.world.request(asked)
    assert state == "failed" and "no room" in result and result.endswith("put back")


@pytest.mark.parametrize("landed, holder, state", [(True, "olga", "done"),
                                                    (False, "ivan", "failed")])
def test_a_transfers_commit_that_raised_leaves_the_files_with_whom_the_row_names(
        transfer, landed, holder, state):
    """The renames were undone in the handler alone, so a commit that failed after it left the
    row naming ivan and the directories olga's."""
    asked = transfer.ask()
    # the commits of one run: the drainer's lock, the claim, the transfer's own
    transfer.world.drain(lost=(3, landed))
    assert transfer.holders() == ([holder] * 3, holder)
    assert transfer.world.request(asked)[0] == state


def test_a_transfers_commit_nobody_can_read_back_moves_nothing(transfer, capsys):
    asked = transfer.ask()
    assert transfer.world.drain(lost=(3, True), reconnect=False) == (0, 0)
    assert transfer.holders() == (["olga"] * 3, "olga")
    assert "could not be read" in capsys.readouterr().err
    assert transfer.world.request(asked)[0] == "running"


def test_a_directory_that_cannot_be_put_back_is_named(transfer, monkeypatch):
    """Something took the old name in between: it is somebody's, and is not replaced."""
    home = store.home("alpha", "ivan", transfer.world.context.store_root)

    def refused(*args):
        (home / "Maildir").mkdir(parents=True)
        raise RuntimeError("no room")

    monkeypatch.setattr(linking, "journal", refused)
    asked = transfer.ask()
    assert transfer.world.drain() == (0, 1)
    result = transfer.world.request(asked)[1]
    assert "1 of what it moved could not be put back" in result and str(home) in result
    assert store.home("alpha", "olga", transfer.world.context.store_root).exists()


def test_a_transfer_waits_for_the_import_of_its_domain(transfer, monkeypatch):
    """A sent import writes into the mailbox by its holder's path, which the transfer moves."""
    monkeypatch.setattr(handling, "IMPORT_WAIT", 1)
    asked, an_import = transfer.ask(), transfer.world.connect()
    with an_import.cursor() as cur:
        assert locks.try_lock(cur, transfer.world.domain, locks.IMPORT)
    an_import.commit()
    assert transfer.world.drain() == (0, 1)
    assert transfer.holders() == (["ivan"] * 3, "ivan")
    assert transfer.world.request(asked)[1].startswith("an import of this domain holds its lock")
    an_import.close()
    again = transfer.ask()   # the control: with the import gone
    assert transfer.world.drain() == (1, 0)
    assert transfer.holders() == (["olga"] * 3, "olga")
    assert transfer.world.request(again)[0] == "done"


# --- what a payload must carry -------------------------------------------------------------------


def test_a_payload_that_names_no_row_is_refused_rather_than_guessed_at():
    for payload in ({}, {"mailbox_id": None}, {"mailbox_id": ""}, {"mailbox_id": "seven"}):
        with pytest.raises(handling.RequestFailed):
            handling.need_int(payload, "mailbox_id")
    assert handling.need_int({"mailbox_id": "7"}, "mailbox_id") == 7
    assert handling.need_int({"mailbox_id": 7}, "mailbox_id") == 7


def test_no_handler_asks_dovecot_to_create_an_inbox():
    text = the_source()
    assert 'create_folder(login, INBOX' not in text
    assert '"mailbox", "create"' not in text, "a folder is made through the wrapper, which "\
                                              "refuses INBOX and tolerates one that exists"


# --- enabling a provider mailbox turns on provider-side deletion ---------------------


ACTIVATE = handling.Request(11, "activate_external_mailbox", "ivan.p@example.org",
                            {"external_mailbox_id": 3}, "olga", False)


def backed_up(tmp_path):
    written = tmp_path / "status.json"
    written.write_text('{"stamp": "20260923T000000Z", "taken_at": "2026-09-23T00:00:00+00:00"}')
    return written


def test_enabling_is_refused_until_a_backup_of_the_database_and_state_exists(tmp_path, monkeypatch):
    """The window deletes at the provider from the first run, so the machine becomes the
    only holder of that address's mail: no backup, no enable - and the provider is not
    even asked about the password, since nothing would come of its answer."""
    asked = []
    monkeypatch.setattr(provider, "check_credential", lambda *a: asked.append(a))
    context = handling.Context(backup_status=tmp_path / "status.json")
    cursor = Cursor([None, ("ivan.p@example.org",)])
    with pytest.raises(handling.RequestFailed, match="no backup") as refused:
        provider.activate_external_mailbox(cursor, ACTIVATE, context)
    assert "ivan.p@example.org" in str(refused.value) and "still deactivated" in str(refused.value)
    assert asked == []
    assert not any("UPDATE external_mailbox" in s for s, _ in cursor.statements)


def test_with_a_backup_taken_the_enable_goes_on_to_the_provider(tmp_path, monkeypatch):
    monkeypatch.setattr(provider, "check_credential",
                        lambda cur, rid, context, **_: ("ivan.p@example.org", "ok", None))
    context = handling.Context(backup_status=backed_up(tmp_path))
    cursor = Cursor([None, None])
    answer = provider.activate_external_mailbox(cursor, ACTIVATE, context)
    assert "it is active" in answer
    assert any("SET state = 'active'" in s for s, _ in cursor.statements)


# --- a slow request never holds the fan-out --------------------------------------------


REFETCH = request_of(kind="refetch", payload={"external_mailbox_id": 1})


def test_a_refetch_that_found_a_collection_already_running_fails_and_never_says_collected(
        monkeypatch):
    monkeypatch.setattr(provider, "run_runner",
                        lambda *a, **k: FakeProcess(returncode=runner.EX_TEMPFAIL))
    cursor = Cursor([("ivan.p@example.org", "active")])
    with pytest.raises(handling.RequestFailed) as refused:
        provider.refetch(cursor, REFETCH, handling.Context())
    assert "already running" in str(refused.value) and "ask again" in str(refused.value)
    assert not any("INSERT INTO audit" in s for s, _ in cursor.statements)
    # the control: the same handler with a collection that ran is a success
    monkeypatch.setattr(provider, "run_runner", lambda *a, **k: FakeProcess(returncode=0))
    cursor = Cursor([("ivan.p@example.org", "active")])
    assert provider.refetch(cursor, REFETCH, handling.Context()) == "collected ivan.p@example.org"


def test_the_requests_that_wait_on_a_provider_are_drained_beside_the_pass_and_never_by_it():
    assert requests.PROVIDER == {"refetch", "test_credential", "activate_external_mailbox",
                                 "delete_external_mailbox", "discard_snapshot",
                                 "carry_uid_list"}
    assert requests.PROVIDER <= set(requests.HANDLERS)
    # the kinds that select message rows stay behind the fan-out
    assert not requests.PROVIDER & {"connect", "top_up", "deliver_one", "release"}
    claim = " ".join(requests.CLAIM.split())
    for half in (False, True):
        conn = Connection()
        queued(conn)
        assert requests.drain(conn, provider=half) == (0, 0)
        (statement, params) = conn.cursor_.statements[-1]
        assert statement == claim and params == (sorted(requests.PROVIDER), half, False)
    # ⛔ the pass takes every kind but these, so an unknown kind still reaches a drainer
    # and fails rather than waiting for ever
    assert "(kind = ANY(%s)) = %s" in claim


@pytest.mark.parametrize("argv, expected", [
    ([], ["fan out alpha", "drain False"]),
    (["--provider-requests"], ["drain True"]),
])
def test_the_provider_drainer_fans_nothing_out_and_the_pass_drains_after_its_fan_out(
        monkeypatch, argv, expected):
    order = []
    monkeypatch.setattr(pass_, "connect", lambda args: Connection([[(1, "alpha", True)]]))
    monkeypatch.setattr(pass_, "fan_out",
                        lambda conn, domain, args: order.append(f"fan out {domain.label}"))
    monkeypatch.setattr(requests, "drain", lambda conn, context, provider, budget=None,
                        reconnect=None: order.append(f"drain {provider}") or (0, 0))
    assert pass_.main(argv) == 0
    assert order == expected


def archived(root, folder, uids):
    """Archive files of `alpha` in one folder, by UID; returns {uid: storage id}."""
    box = store.maildir(store.archive_home("alpha", root), folder)
    for part in ("cur", "new", "tmp"):
        (box / part).mkdir(parents=True, exist_ok=True)
    ids = {}
    for uid in uids:
        ids[uid] = f"17000000{uid:02d}.M{uid}P1.host"
        (box / "cur" / f"{ids[uid]}:2,").write_text(f"message {uid}")
    return ids


def test_a_connect_finds_each_file_by_its_base_name_in_its_own_folder_and_never_asks_dovecot(
        tmp_path, monkeypatch):
    """A year of one domain is tens of thousands of messages: a lookup each was two
    doveadm processes a message, and a lookup a batch one reading of the folder's whole
    uidlist. The base name on the row names the file in the folder its state says."""
    context = context_of(tmp_path)
    inbox = archived(context.store_root, linking.INBOX, [3, 4, 9])
    held = archived(context.store_root, store.QUARANTINE, [2])
    for name in ("fetch", "run", "storage_id", "message_file"):
        monkeypatch.setattr(linking.doveadm, name, lambda *a, **k: pytest.fail("Dovecot asked"))
    maildir(context.store_root, "alpha", "ivan")
    rows = [(11, inbox[3], "delivered"), (12, inbox[4], "delivered"), (13, held[2], "released"),
            (14, inbox[9], "delivered")]
    as_of = datetime.datetime(2026, 9, 1)
    cursor = Cursor([(5, "ivan", "alpha", as_of, 1), None, rows])
    answer = linking.connect(cursor, request_of(payload={"mailbox_id": 5}), context)
    assert answer == "connected 4 message(s) to ivan@alpha"
    names = sorted(p.name for p in (store.maildir(store.home("alpha", "ivan", context.store_root))
                                    / "new").iterdir())
    assert names == sorted([*inbox.values(), held[2]])
    links = [params for statement, params in cursor.statements
             if statement == " ".join(ledger.LINK.split())]
    assert links == [(11, 5), (12, 5), (13, 5), (14, 5)]
    # a released message's base name is not looked for in INBOX
    cursor = Cursor([(6, "olga", "alpha", as_of, 1), None, [(15, held[2], "delivered")]])
    maildir(context.store_root, "alpha", "olga")
    assert linking.connect(cursor, request_of(payload={"mailbox_id": 6}), context) == (
        "connected 0 message(s) to olga@alpha; 1 skipped, whose file is not in the archive any more: message 15")


def test_a_file_renamed_after_the_batch_found_it_is_looked_for_again(tmp_path, monkeypatch):
    context = context_of(tmp_path)
    inbox = archived(context.store_root, linking.INBOX, [3])
    folder = store.maildir(store.archive_home("alpha", context.store_root))
    # a flag set in between: the name the batch found is gone
    os.rename(folder / "cur" / f"{inbox[3]}:2,", folder / "cur" / f"{inbox[3]}:2,S")
    monkeypatch.setattr(linking, "archive_files",
                        lambda *a: {inbox[3]: folder / "cur" / f"{inbox[3]}:2,"})
    maildir(context.store_root, "alpha", "ivan")
    cursor = Cursor([(5, "ivan", "alpha", datetime.datetime(2026, 9, 1), 1),
                     None, [(11, inbox[3], "delivered")]])
    linking.connect(cursor, request_of(payload={"mailbox_id": 5}), context)
    assert (store.maildir(store.home("alpha", "ivan", context.store_root)) / "new"
            / inbox[3]).exists()


def test_a_base_name_with_no_file_is_left_out_of_a_batch_and_never_breaks_the_folder(tmp_path):
    context = context_of(tmp_path)
    inbox = archived(context.store_root, linking.INBOX, [3])
    assert linking.archive_files("alpha", linking.INBOX, [inbox[3], "1700000099.M99P1.host"],
                                 context.store_root) == {
        inbox[3]: store.maildir(store.archive_home("alpha", context.store_root)) / "cur" / f"{inbox[3]}:2,"}


def test_a_batch_of_consecutive_numbers_is_one_asking_of_dovecot_however_many_they_are():
    """What is left of asking Dovecot by UID, the pass's renumbering: a run of
    numbers is one set."""
    assert linking.doveadm.uid_sets(range(20_001, 30_001)) == ["20001:30000"]
    # numbers already given leave holes: still one set, its runs joined
    assert linking.doveadm.uid_sets([7, 3, 4, 5, 9, 10, 4]) == ["3:5,7,9:10"]
    assert linking.doveadm.uid_sets([]) == []


def test_scattered_numbers_are_split_at_the_bound_and_every_one_is_named_once(monkeypatch):
    monkeypatch.setattr(linking.doveadm, "UID_SET_BYTES", 64)
    uids = [*range(1, 400, 2), *range(1_000_000, 1_000_050), 2_000_000]
    sets = linking.doveadm.uid_sets(uids)
    assert len(sets) > 1 and all(len(each) <= 64 for each in sets)
    assert [uid for each in sets for uid in named(each)] == sorted(uids)
    # one number longer than the bound is still asked for, alone
    monkeypatch.setattr(linking.doveadm, "UID_SET_BYTES", 3)
    assert linking.doveadm.uid_sets([10_000, 10_001, 20_000]) == ["10000:10001", "20000"]


# --- a top-up names imported mail as old mail -------------------------------------------

HASH = "{SHA512-CRYPT}$6$x$" + "x" * 86


def imported_files(root, seen):
    """Imported archive files of `alpha`'s INBOX, by UID: {uid: storage id}; `seen` names
    the UIDs whose archive name is seen."""
    box = store.maildir(store.archive_home("alpha", root))
    for part in ("cur", "new", "tmp"):
        (box / part).mkdir(parents=True, exist_ok=True)
    ids = {}
    for uid in seen:
        digest = f"{uid:064x}"
        ids[uid] = store.import_base(1458000000 + uid, digest, 100 + uid, 100 + uid)
        (box / "cur" / f"{ids[uid]}:2,{'S' if seen[uid] else ''}").write_text(f"imported {uid}")
    return ids


def subscribing(monkeypatch, root, refused=False):
    """`doveadm mailbox create -s` for a person: the folder's maildir, and each call
    recorded; `refused` answers as Dovecot does for a login its userdb does not hold."""
    asked = []

    def subscribed_folder(login, folder):
        asked.append((login, folder))
        if refused:
            raise linking.doveadm.DoveadmError("doveadm mailbox create -u ivan@alpha exited 67: "
                                               "User doesn't exist", 67)
        account, _, label = login.partition("@")
        box = store.maildir(store.home(label, account, root), folder)
        for part in ("cur", "new", "tmp"):
            (box / part).mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(linking.doveadm, "subscribed_folder", subscribed_folder)
    return asked


def test_a_top_up_names_imported_mail_seen_or_unseen_in_its_year_folder_and_collected_mail_in_new(
        tmp_path, monkeypatch):
    context = context_of(tmp_path)._replace(folders=set())
    live = archived(context.store_root, linking.INBOX, [3])
    old = imported_files(context.store_root, {1: True, 2: False})
    ids = {**live, **old}
    asked = subscribing(monkeypatch, context.store_root)
    maildir(context.store_root, "alpha", "ivan")
    rows = [(11, ids[1], "delivered"), (12, ids[2], "delivered"), (13, ids[3], "delivered")]
    cursor = Cursor([(5, "ivan", "alpha", datetime.datetime(2026, 9, 1), 1), rows])
    answer = linking.top_up(cursor, request_of(kind="top_up", payload={
        "mailbox_id": 5, "since": "2016-01-01", "until": "9999-12-31"}), context)
    assert answer.startswith("topped up 3 message(s) to ivan@alpha")
    home = store.home("alpha", "ivan", context.store_root)
    year = store.maildir(home, "Archives/2016")
    assert sorted(p.name for p in (year / "cur").iterdir()) == sorted([f"{old[1]}:2,S", f"{old[2]}:2,"])
    box = store.maildir(home)
    assert list((box / "cur").iterdir()) == []   # nothing of the history in INBOX
    assert [p.name for p in (box / "new").iterdir()] == [live[3]]
    # the parent and the year, made and subscribed through Dovecot once for both messages
    assert asked == [("ivan@alpha", "Archives"), ("ivan@alpha", "Archives/2016")]
    # one file each, a second name for it: never a copy
    archive = store.maildir(store.archive_home("alpha", context.store_root))
    assert (archive / "cur" / f"{old[1]}:2,S").stat().st_nlink == 2
    links = [params for statement, params in cursor.statements
             if statement == " ".join(ledger.LINK.split())]
    assert links == [(11, 5), (12, 5), (13, 5)]


def test_imported_mail_of_two_years_goes_into_two_folders_by_the_utc_year_of_its_name(
        tmp_path, monkeypatch):
    context = context_of(tmp_path)._replace(folders=set())
    asked = subscribing(monkeypatch, context.store_root)
    mailbox = handling.Mailbox(5, "ivan", "alpha", None, 1)
    for epoch in (1577836799, 1577836800):   # the last second of 2019 and the first of 2020
        source = tmp_path / f"{store.import_base(epoch, f'{epoch:064x}', 4, 4)}:2,S"
        source.write_text("old!")
        for _ in range(2):   # named again, as a second top-up or a deliver-one would: the same name
            linking.name_in(source, mailbox, context)
    home = store.home("alpha", "ivan", context.store_root)
    for year, epoch in (("2019", 1577836799), ("2020", 1577836800)):
        names = [p.name for p in (store.maildir(home, f"Archives/{year}") / "cur").iterdir()]
        assert [store.imported(store.base_name(n)) for n in names] == [epoch]
    assert asked == [("ivan@alpha", "Archives"), ("ivan@alpha", "Archives/2019"),
                     ("ivan@alpha", "Archives/2020")]


def test_a_top_up_dovecot_cannot_make_the_folders_for_fails_saying_so_and_names_no_history(
        tmp_path, monkeypatch):
    """A blocked person: Dovecot's userdb holds active accounts alone."""
    context = context_of(tmp_path)._replace(folders=set(), made=[])
    live = archived(context.store_root, linking.INBOX, [3])
    old = imported_files(context.store_root, {1: True})
    ids = {**live, **old}
    subscribing(monkeypatch, context.store_root, refused=True)
    maildir(context.store_root, "alpha", "ivan")
    cursor = Cursor([(5, "ivan", "alpha", datetime.datetime(2026, 9, 1), 1),
                     [(13, ids[3], "delivered"), (11, ids[1], "delivered")]])
    with pytest.raises(handling.RequestFailed, match="Archives could not be made and subscribed.*"
                                                     "unblock them and ask again"):
        linking.top_up(cursor, request_of(kind="top_up", payload={
            "mailbox_id": 5, "since": "2016-01-01", "until": "9999-12-31"}), context)
    # the live name before it is the drain's to take back, as any failure's; no history named
    assert [p.name for p in context.made] == [live[3]]
    assert not store.maildir(store.home("alpha", "ivan", context.store_root), "Archives/2016").exists()
    assert not [s for s, _ in cursor.statements if s == " ".join(ledger.LINK.split())]


def test_a_deliver_one_puts_an_imported_message_back_into_its_year_folder(tmp_path, monkeypatch):
    context = context_of(tmp_path)
    old = imported_files(context.store_root, {1: True})
    subscribing(monkeypatch, context.store_root)
    cursor = Cursor([(5, "ivan", "alpha", datetime.datetime(2026, 9, 1), 1),
                     (11, old[1], "delivered", 1, 1)])
    linking.deliver_one(cursor, request_of(kind="deliver_one", payload={
        "mailbox_id": 5, "message_id": 11}), context)
    year = store.maildir(store.home("alpha", "ivan", context.store_root), "Archives/2016")
    assert [p.name for p in (year / "cur").iterdir()] == [f"{old[1]}:2,S"]


def test_only_an_imported_messages_own_name_is_named_as_old_mail(tmp_path):
    source = tmp_path / "1458000000.M1P2.host.import,S=12,W=13:2,S"   # `.import` in a live name
    source.write_text("live")
    with pytest.raises(store.StoreError):
        store.link_imported(source, [tmp_path / "box"], tmp_path)
    imported = tmp_path / f"{store.import_base(1458000000, 'a' * 64, 4, 4)}:2,S"
    imported.write_text("old!")
    made = []
    for part in ("cur", "new", "tmp"):
        (tmp_path / "box" / "Maildir" / part).mkdir(parents=True)
    for _ in range(2):   # EEXIST is success, and only the first made it
        store.link_imported(imported, [tmp_path / "box" / "Maildir"], tmp_path, made=made)
    assert [p.name for p in made] == [imported.name]


def test_a_live_name_that_holds_import_is_new_mail_in_inbox(tmp_path, monkeypatch):
    context = context_of(tmp_path)
    asked = subscribing(monkeypatch, context.store_root)
    source = tmp_path / "1458000000.M1P2.host.import,S=12,W=13:2,S"
    source.write_text("live")
    maildir(context.store_root, "alpha", "ivan")
    linking.name_in(source, handling.Mailbox(5, "ivan", "alpha", None, 1), context)
    box = store.maildir(store.home("alpha", "ivan", context.store_root))
    assert [p.name for p in (box / "new").iterdir()] == [source.name.partition(":")[0]]
    assert asked == []


def test_a_failed_top_up_takes_back_an_imported_name_the_person_flagged_meanwhile(
        tmp_path, monkeypatch):
    archive = tmp_path / "archive"
    archive.mkdir()
    source = archive / f"{store.import_base(1458000000, 'b' * 64, 9, 9)}:2,S"
    source.write_text("old mail")
    box = store.maildir(tmp_path / "ivan")
    for part in ("cur", "new", "tmp"):
        (box / part).mkdir(parents=True)
    conn = Connection()
    queued(conn, (7, "top_up", "ivan@alpha", {"mailbox_id": 1}, "olga", False))

    def half_way(cur, request, context):
        store.link_imported(source, [box], tmp_path, made=context.made)
        # ivan flags it in between: his name is the same base with other flags
        base = store.base_name(source)
        os.rename(box / "cur" / f"{base}:2,S", box / "cur" / f"{base}:2,FS")
        raise handling.RequestFailed("the next message could not be linked")

    monkeypatch.setitem(requests.HANDLERS, "top_up", half_way)
    assert requests.drain(conn) == (0, 1)
    assert list((box / "cur").iterdir()) == [] and source.stat().st_nlink == 1
    assert outcome(conn) == ("failed", "the next message could not be linked", 7)


def scene(database):
    """`alpha` with ivan's mailbox, made now: its rows as the pass and the import wrote them."""
    domain = database.value("INSERT INTO domain (label, archive_password_hash) VALUES "
                            "('alpha', %s) RETURNING id", (HASH,))
    database.sql("INSERT INTO account (login, password_hash) VALUES ('ivan', %s)", (HASH,))
    mailbox = database.value("INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM "
                             "account WHERE login = 'ivan' RETURNING id", (domain,))
    for uid, received in ((1, "2016-03-15 00:00Z"), (2, "2019-07-01 00:00Z"),
                          (3, "2024-01-05 00:00Z")):
        database.sql("INSERT INTO message (domain_id, archive_base, received_at, "
                     "imported_at) VALUES (%s, %s, %s, clock_timestamp())",
                     (domain, f"base{uid}", received))
    database.sql("INSERT INTO message (domain_id, archive_base) VALUES (%s, 'base4')",
                 (domain,))
    return domain, mailbox


@pytest.mark.parametrize("consumer", ["admin", "pipeline"])
def test_a_top_ups_days_are_utc_for_the_screen_that_counts_and_the_pipeline_that_links(
        database, consumer):
    domain, mailbox = scene(database)
    database.sql("UPDATE message SET received_at = '2026-12-10 22:30Z' WHERE archive_base = 'base1'")
    database.sql("UPDATE message SET received_at = '2026-12-10 00:10Z' WHERE archive_base = 'base2'")
    conn = database.connect(consumer)
    try:
        with conn.cursor() as cur:
            for day, held in (("2026-12-09", 0), ("2026-12-10", 2), ("2026-12-11", 0)):
                assert linking.count_for(cur, mailbox, domain, day, day) == held, day
    finally:
        conn.close()


def test_a_top_ups_count_is_what_it_links_and_takes_imported_history_by_its_old_date(database):
    domain, mailbox = scene(database)
    conn = database.connect("pipeline")
    try:
        with conn.cursor() as cur:
            for since, until, uids in (("2016-01-01", "2019-12-31", [1, 2]),
                                       ("2016-03-15", "2016-03-15", [1]),
                                       ("2000-01-01", linking.WIDE_UNTIL, [1, 2, 3, 4])):
                selected = linking.select_for(cur, mailbox, domain, since, until)
                assert [row[1] for row in selected] == [f"base{uid}" for uid in uids], (since, until)
                assert linking.count_for(cur, mailbox, domain, since, until) == len(uids)
    finally:
        conn.close()


def test_a_connect_reaches_no_imported_row_older_than_the_mailbox(database):
    domain, mailbox = scene(database)
    as_of = database.value("SELECT as_of FROM mailbox WHERE id = %s", (mailbox,))
    conn = database.connect("pipeline")
    try:
        with conn.cursor() as cur:
            rows = linking.select_for(cur, mailbox, domain, as_of, linking.WIDE_UNTIL)
    finally:
        conn.close()
    assert [row[1] for row in rows] == ["base4"]   # collected after the mailbox: the control



# --- a top-up and a connect link in batches ---------------------------------------------


def test_a_batch_is_its_names_then_their_directories_fsync_then_its_rows(tmp_path, monkeypatch):
    context = context_of(tmp_path)
    ids = archived(context.store_root, linking.INBOX, [3, 4, 9])
    box = maildir(context.store_root, "alpha", "ivan")
    cursor = Cursor()
    order = []
    monkeypatch.setattr(linking.store, "fsync_dirs", lambda directories: order.append(
        (sorted(str(d) for d in directories), len(list((box / "new").iterdir())),
         [s for s, _ in cursor.statements if s.startswith("INSERT")])))
    linking.link_messages(cursor, [(11, ids[3], "delivered"), (12, ids[4], "delivered"),
                                   (13, ids[9], "delivered")],
                          handling.Mailbox(5, "ivan", "alpha", None, 1), context)
    # one fsync of the one directory, with every name made and no row written yet
    assert order == [([str(box / "new")], 3, [])]
    assert [params for statement, params in cursor.statements
            if statement == " ".join(ledger.LINK.split())] == [(11, 5), (12, 5), (13, 5)]


def test_a_top_up_commits_each_batch_as_it_goes_with_its_count_on_the_request(bulk, monkeypatch):
    world = bulk(5)
    asked = world.ask()
    link, seen, pages = linking.link_messages, [], []

    def watched(cur, rows, mailbox, context):
        # what another connection reads when a batch starts: only what is committed
        seen.append((world.rows(), *world.request(asked)[:2]))
        pages.append(len(rows))
        return link(cur, rows, mailbox, context)

    monkeypatch.setattr(linking, "link_messages", watched)
    assert world.drain() == (1, 0)
    assert seen == [(0, "running", None), (2, "running", "2 message(s) linked so far"),
                    (4, "running", "4 message(s) linked so far")]
    # never more than a batch selected, and Dovecot never asked
    assert pages == [2, 2, 1] and world.fetched == []
    state, result, payload = world.request(asked)
    assert (state, result) == ("done", "topped up 5 message(s) to ivan@alpha, 2000-01-01 "
                                       "to 2030-12-31")
    assert payload["linked"] == 4 and payload["committed"] is True
    assert world.rows() == 5 and world.names() == world.given(range(1, 6))
    # one journal row, the pipeline's, naming the whole count
    assert world.database.sql("SELECT detail ->> 'messages' FROM audit WHERE request_id = %s",
                              (asked,)) == [("5",)]


def test_a_connect_links_in_batches_too_and_still_starts_where_the_mailbox_does(bulk):
    world = bulk(5, received=None)   # archived after the mailbox was made
    world.database.sql("INSERT INTO message (domain_id, archive_base, received_at) "
                       "VALUES (%s, 'older', '2020-01-01')", (world.domain,))
    asked = world.ask("connect")
    assert world.drain() == (1, 0)
    assert world.request(asked)[:2] == ("done", "connected 5 message(s) to ivan@alpha")
    assert world.request(asked)[2]["linked"] == 4   # two batches committed before the last
    assert world.rows() == 5 and world.names() == world.given(range(1, 6))


def test_a_budget_spent_between_two_batches_puts_the_request_back_in_its_place(
        bulk, monkeypatch, capsys):
    """A top-up of hundreds of thousands of messages held every domain's fan-out for its
    whole length (measured). It now holds it for the budget and one batch: it goes back in
    the queue, and the next run fans out before taking it up again, first."""
    world = bulk(7)
    first, second = world.ask(), world.ask()
    asked_at = world.database.value("SELECT created_at FROM request WHERE id = %s", (first,))
    now = [0.0]
    world.each_name(monkeypatch, lambda made: now.__setitem__(0, now[0] + 30))

    assert world.drain(budget=100, clock=lambda: now[0]) == (0, 0)
    assert f"request {first} (top_up) goes on in the next run" in capsys.readouterr().err
    state, result, payload = world.request(first)
    assert (state, result, payload["linked"]) == ("queued", "4 message(s) linked so far", 4)
    assert world.rows() == 4 and world.names() == world.given([1, 2, 3, 4])
    assert world.database.value("SELECT created_at FROM request WHERE id = %s",
                                (first,)) == asked_at
    assert world.request(second)[:2] == ("queued", None), "the drain went on past its budget"

    # the next run does not take it for a stopped run's, and takes it up before the other
    assert world.drain() == (2, 0)
    assert world.request(first)[:2] == ("done", "topped up 7 message(s) to ivan@alpha, "
                                                "2000-01-01 to 2030-12-31")
    assert world.request(second)[1].startswith("topped up 0 message(s)")
    assert world.database.value("SELECT (SELECT finished_at FROM request WHERE id = %s) <= "
                                "(SELECT finished_at FROM request WHERE id = %s)",
                                (first, second))
    # nothing linked twice: a row and a name each, and the archive's file has two names
    assert world.rows() == 7 and world.names() == world.given(range(1, 8))
    archive = store.maildir(store.archive_home("alpha", world.context.store_root)) / "cur"
    assert {path.stat().st_nlink for path in archive.iterdir()} == {2}


class Small:
    """Requests that take `seconds` each of the drain's clock, asked for in `world`."""

    def __init__(self, world, monkeypatch, seconds):
        self.world, self.now, self.did = world, 0.0, []

        def perform(cur, request, context):
            self.now += seconds
            self.did.append(request.id)
            return "made"

        monkeypatch.setitem(requests.HANDLERS, "create_mailbox", perform)
        world.each_name(monkeypatch, lambda made: setattr(self, "now", self.now + 30))

    def ask(self):
        return self.world.database.value(
            "INSERT INTO request (kind, target, payload, asked_by) VALUES ('create_mailbox', "
            "'olga@alpha', '{}', 'olga') RETURNING id")

    def run(self, **how):
        """One run of the pass's drain, its budget 100 s from now."""
        return self.world.drain(budget=100, clock=lambda: self.now, **how)


def test_what_is_asked_for_after_a_top_up_waits_for_one_run_and_not_for_the_top_up(
        bulk, monkeypatch):
    """A deletion, a release or a new mailbox waited for every top-up asked for before it:
    behind a campaign of 160 of them, about four hours."""
    world = bulk(7)
    small = Small(world, monkeypatch, seconds=1)
    first, second = world.ask(), world.ask()
    assert small.run() == (0, 0)
    assert world.request(first)[0] == "queued"   # put back, with four of its seven
    asked = small.ask()
    assert small.run()[0] >= 1
    assert small.did == [asked] and world.request(asked)[0] == "done"
    # and of two top-ups the one begun goes on first
    assert world.request(first)[0] == "done"
    assert world.database.value("SELECT array_agg(id ORDER BY finished_at) FROM request "
                                "WHERE state = 'done'")[:2] == [asked, first]
    assert world.request(second)[1] in (None, "topped up 0 message(s) to ivan@alpha, 2000-01-01 "
                                              "to 2030-12-31")


@pytest.mark.parametrize("how, seconds, each_run", [
    ({}, 150, 2),            # each run's budget is spent by the first small request
    ({"limit": 3}, 1, 5),    # and here its limit is
])
def test_a_stream_of_small_requests_cannot_starve_a_top_up(bulk, monkeypatch, how, seconds,
                                                           each_run):
    """There is always one waiting, asked for before and after the top-up, and more of them
    than a run performs. Each run links the oldest top-up at least a batch all the same."""
    world = bulk(7, batch=2)
    small = Small(world, monkeypatch, seconds)
    small.ask()
    asked, linked = world.ask(), []
    while world.request(asked)[0] == "queued":
        for _ in range(each_run):
            small.ask()
        small.run(**how)
        linked.append(world.rows())
        assert len(linked) <= 4, "it was starved"
    assert world.request(asked)[0] == "done" and linked[-1] == 7
    assert all(after - before >= 1 for before, after in zip([0, *linked], linked))
    assert world.database.value("SELECT count(*) FROM request WHERE state = 'queued'") > 0


def test_the_count_a_screen_states_is_what_the_batches_link_in_all(bulk, monkeypatch):
    world = bulk(9, batch=3)
    # what the selector leaves out: outside the range, withheld, and spam the domain keeps back
    world.database.sql("UPDATE message SET received_at = '2019-06-01' WHERE archive_base = %s", (world.ids[1],))
    world.database.sql("UPDATE message SET state = 'withheld' WHERE archive_base = %s", (world.ids[5],))
    world.database.sql("UPDATE message SET is_spam = true WHERE archive_base = %s", (world.ids[9],))
    world.database.sql("UPDATE domain SET spam_reaches_people = false")
    with postgres.Closing(world.database.connect("admin")) as screen, screen.cursor() as cur:
        stated = linking.count_for(cur, world.mailbox, world.domain, "2020-01-01",
                                   "2020-01-01")
    assert stated == 6
    asked = world.ask(since="2020-01-01", until="2020-01-01")
    now = [0.0]
    world.each_name(monkeypatch, lambda made: now.__setitem__(0, now[0] + 40))
    runs = 0
    while world.request(asked)[0] == "queued":
        world.drain(budget=100, clock=lambda: now[0])
        now[0], runs = 0.0, runs + 1
    assert runs == 2   # a batch and the budget, then the batch that is left
    assert world.request(asked)[1].startswith(f"topped up {stated} message(s)")
    assert world.rows() == stated and world.names() == world.given([2, 3, 4, 6, 7, 8])


def test_a_failure_takes_back_the_batch_under_way_and_nothing_a_commit_accounts_for(
        bulk, monkeypatch):
    world = bulk(7)
    asked = world.ask()

    def fail(made):
        if made == 6:
            raise OSError("No space left on device")

    world.each_name(monkeypatch, fail)
    assert world.drain() == (0, 1)
    # batches one and two stay, a row and a name each; the fifth name went with its batch
    assert world.rows() == 4 and world.names() == world.given([1, 2, 3, 4])
    state, result, payload = world.request(asked)
    assert state == "failed" and payload["linked"] == 4
    assert result == ("OSError: No space left on device; 4 message(s) were linked before it "
                      "and stay: asking again goes on from there")
    # asked again, it goes on from there
    monkeypatch.setattr(linking, "link_name", linking.link_name.__closure__[0].cell_contents)
    again = world.ask()
    assert world.drain() == (1, 0)
    assert world.request(again)[1].startswith("topped up 3 message(s)")
    assert world.rows() == 7 and world.names() == world.given(range(1, 8))


def test_a_top_up_whose_mailbox_went_between_two_batches_does_not_say_to_ask_again(bulk, monkeypatch):
    """Its names went with the mailbox, and there is nothing to ask again for."""
    world = bulk(5)
    asked = world.ask()
    assert world.drain(budget=1, clock=iter([0, 0, 1]).__next__) == (0, 0)
    assert world.request(asked)[2]["linked"] == 2
    world.database.sql("DELETE FROM mailbox WHERE id = %s", (world.mailbox,))
    assert world.drain() == (0, 1)
    state, result, _ = world.request(asked)
    assert state == "failed" and "asking again" not in result and "stay" not in result
    assert result == (f"no mailbox {world.mailbox}; the 2 message(s) linked before it went with "
                      "the mailbox")


def test_a_request_waiting_between_two_runs_still_refuses_a_second_asking_and_shows_its_count(
        bulk, monkeypatch):
    world = bulk(5)
    asked = world.ask()
    world.database.sql("INSERT INTO audit (actor, action, target, request_id) VALUES "
                       "('olga', 'top_up', 'ivan@alpha', %s)", (asked,))
    assert world.drain(budget=1, clock=iter([0, 0, 1]).__next__) == (0, 0)
    assert world.request(asked)[:2] == ("queued", "2 message(s) linked so far")
    olga = types.SimpleNamespace(login="olga", break_glass=False)
    with postgres.Closing(world.database.connect("admin")) as screen:
        # the guard every once-only act goes through reads it as one still owed
        assert common.ask_once(screen, "top_up", "ivan@alpha", {}, olga) is None
        # the mailbox's row still says it waits, which hides its buttons
        assert common.queue_reading("top_up", *world.request(asked)[:1], None,
                                    world.request(asked)[1])["waiting"] == "asked to top up"
        # and the journal shows the count beside the request's state
        (row,) = common.rows(screen, journal.SELECT, {
            "who": None, "action": None, "target": "ivan@alpha", "since": None, "until": None,
            "before": None, "limit": 10})
    assert (row["request_state"], row["request_result"]) == ("queued",
                                                             "2 message(s) linked so far")


@pytest.mark.parametrize("batch, kept", [(10_000, 0), (2, 2)])
def test_a_connection_that_dies_under_the_handler_still_takes_the_names_back(
        bulk, monkeypatch, batch, kept):
    """PostgreSQL restarted in the middle of a top-up: the rollback raised on the dead
    connection, the names the request had made were never reached and had no row for good
    (measured: 14,310 of them), and the request stayed running."""
    world = bulk(5, batch=batch)
    asked, other = world.ask(), world.ask()
    world.dies_after(monkeypatch, names=3)
    assert world.drain() == (0, 1)
    assert world.rows() == kept and world.names() == world.given(range(1, kept + 1))
    state, result, _ = world.request(asked)
    assert state == "failed" and "OperationalError" in result
    assert ("2 message(s) were linked before it and stay" in result) == bool(kept)
    # the outcome was written on a second connection, and the drain ended there
    assert world.request(other)[0] == "queued"


@pytest.mark.parametrize("lost, state, rows, said", [
    # a batch's commit: there, so its names stay and it counts; not there, so they go
    ((4, True), "failed", 4, "4 message(s) were linked before it and stay"),
    ((4, False), "failed", 2, "2 message(s) were linked before it and stay"),
    # the last commit, with the journal row: there, and the request is simply done
    ((5, True), "done", 5, "topped up 5 message(s)"),
    ((5, False), "failed", 4, "4 message(s) were linked before it and stay"),
])
def test_a_commit_that_raised_is_read_off_the_row_before_any_name_is_touched(
        bulk, lost, state, rows, said):
    """A connection that dies inside COMMIT may have committed. Taking the names back then
    leaves linked rows with no name, which no top-up restores and nothing reports."""
    world = bulk(5)
    asked = world.ask()
    # the commits of one run: the drainer's lock, the claim, batch one, batch two, the last
    done = world.drain(lost=lost)
    assert done == ((1, 0) if state == "done" else (0, 1))
    assert world.rows() == rows and world.names() == world.given(range(1, rows + 1))
    assert world.request(asked)[0] == state and said in world.request(asked)[1]


@pytest.mark.parametrize("landed, rows", [(True, 4), (False, 2)])
def test_a_commit_nobody_can_read_back_takes_no_name_and_the_next_run_fails_the_request(
        bulk, capsys, landed, rows):
    """The database is not back yet: what is not known is not acted on. A name with no row
    is reported by health and healed by asking again; a row with no name is neither."""
    world = bulk(5)
    asked = world.ask()
    assert world.drain(lost=(4, landed), reconnect=False) == (0, 0)
    assert "no name was taken back" in capsys.readouterr().err
    assert world.rows() == rows and world.names() == world.given([1, 2, 3, 4])
    assert world.request(asked)[0] == "running"
    # the next run fails it as a stopped run's, keeping what its row said; asking again heals
    again = world.ask()
    assert world.drain() == (1, 0)
    assert world.request(asked)[:2] == ("failed", f"{requests.STOPPED}; it had said: "
                                                  f"{rows} message(s) linked so far")
    assert world.request(again)[1].startswith(f"topped up {5 - rows} message(s)")
    assert world.rows() == 5 and world.names() == world.given(range(1, 6))


@pytest.mark.parametrize("stop", ["killed", "not answered"])
def test_a_request_whose_commit_is_there_is_done_though_its_run_could_not_say_so(
        bulk, monkeypatch, capsys, stop):
    """Killed between the commit and the outcome, or the commit not answered and not readable:
    the next run said "the pass was stopped while performing it" of an act done and journaled."""
    world = bulk(5)
    asked = world.ask()
    if stop == "killed":
        with monkeypatch.context() as run:
            run.setattr(requests, "remove_aside", killed)
            with pytest.raises(Killed):
                world.drain()
    else:
        assert world.drain(lost=(5, True), reconnect=False) == (0, 0)
    assert world.request(asked)[0] == "running" and world.request(asked)[2]["committed"] is True
    capsys.readouterr()
    assert world.drain() == (0, 0)
    assert world.request(asked)[:2] == ("done", "topped up 5 message(s) to ivan@alpha, 2000-01-01 "
                                                "to 2030-12-31")
    assert f"request {asked} (top_up), left running" in capsys.readouterr().err
    assert world.rows() == 5 and world.names() == world.given(range(1, 6))


def test_the_reading_of_a_commit_in_doubt_waits_for_its_transaction_to_end(bulk):
    """The transaction in doubt wrote the request's row, so it holds it: read `FOR UPDATE`,
    the row answers only once that transaction is there or gone, never in between."""
    world = bulk(1)
    asked = world.ask()
    doubt, reader = world.connect(), world.connect()
    with doubt.cursor() as cur:
        cur.execute(requests.PROGRESS, (linking.progress(4), 4, asked))
    ended = []
    late = threading.Timer(0.5, lambda: (ended.append(True), doubt.commit()))
    late.start()
    try:
        assert requests.said(reader, asked, "linked") == 4 and ended == [True]
    finally:
        late.join()
    assert requests.said(reader, asked, "committed") is None
    assert "FOR UPDATE" in requests.SAID


# --- a file removed from the archive by hand -----------------------------------------------------


def remove_archived(world, *uids):
    archive = store.maildir(store.archive_home("alpha", world.context.store_root)) / "cur"
    for uid in uids:
        (archive / f"{world.ids[uid]}:2,").unlink()
    return [world.database.value("SELECT id FROM message WHERE archive_base = %s", (world.ids[uid],))
            for uid in uids]


@pytest.mark.parametrize("kind, words, received", [
    ("top_up", "topped up {} message(s) to ivan@alpha, 2000-01-01 to 2030-12-31", "2020-01-01"),
    ("connect", "connected {} message(s) to ivan@alpha", None)])
def test_a_range_links_the_rest_of_it_and_names_the_messages_whose_file_is_gone(
        bulk, kind, words, received):
    """One archive file removed by hand failed every top-up and every new mailbox over its
    date, for good: asked again, the range ended at the same batch."""
    world = bulk(7, received=received)
    gone = remove_archived(world, 2, 5)
    asked = world.ask(kind)
    assert world.drain() == (1, 0)
    said = f"; 2 skipped, whose file is not in the archive any more: message {gone[0]}, {gone[1]}"
    assert world.request(asked)[:2] == ("done", words.format(5) + said)
    rows = world.database.sql("SELECT message_id, linked_at FROM delivery ORDER BY 1")
    assert not {message_id for message_id, _ in rows} & set(gone)
    assert len(rows) == 5 and world.names() == world.given([1, 3, 4, 6, 7])
    # asked again, it changes nothing and says the same of them
    again = world.ask(kind)
    assert world.drain() == (1, 0)
    assert world.request(again)[:2] == ("done", words.format(0) + said)
    assert world.database.sql("SELECT message_id, linked_at FROM delivery ORDER BY 1") == rows


def test_a_range_put_back_between_two_batches_still_names_what_its_first_run_skipped(
        bulk, monkeypatch):
    world = bulk(7)
    gone = remove_archived(world, 1)
    asked = world.ask()
    now = [0.0]
    world.each_name(monkeypatch, lambda made: now.__setitem__(0, now[0] + 60))
    assert world.drain(budget=100, clock=lambda: now[0]) == (0, 0)   # the first id, skipped, is behind it
    assert world.request(asked)[0] == "queued"
    assert world.drain() == (1, 0)
    assert world.request(asked)[1] == ("topped up 6 message(s) to ivan@alpha, 2000-01-01 to 2030-12-31; 1 "
                                       f"skipped, whose file is not in the archive any more: message {gone[0]}")


def test_a_range_names_the_first_few_of_many_and_fails_when_the_archives_folder_is_not_there(bulk):
    world = bulk(12)
    gone = remove_archived(world, *range(1, 13))
    asked = world.ask()
    assert world.drain() == (1, 0)
    assert world.request(asked)[1].endswith(
        "12 skipped, whose file is not in the archive any more: message "
        + ", ".join(str(message_id) for message_id in gone[:linking.GONE_NAMED]) + ", ...")
    # the store's own fault is no file removed by hand
    archive = store.maildir(store.archive_home("alpha", world.context.store_root))
    archive.rename(archive.with_name("elsewhere"))
    asked = world.ask()
    assert world.drain() == (0, 1)
    assert "archive@alpha's INBOX is not in the store" in world.request(asked)[1]


def test_a_request_about_one_message_fails_when_its_file_is_gone(bulk):
    world = bulk(2)
    [gone] = remove_archived(world, 1)
    asked = world.database.value(
        "INSERT INTO request (kind, target, payload, asked_by) VALUES ('deliver_one', 'ivan@alpha', "
        "jsonb_build_object('mailbox_id', %s, 'message_id', %s), 'admin') RETURNING id", (world.mailbox, gone))
    assert world.drain() == (0, 1)
    assert world.request(asked)[:2] == ("failed", f"{world.ids[1]} is not in archive@alpha's INBOX any more")
