"""What the pass decides from a message's fields, and what it does on the filesystem.

The parts that need a real archive, a real Dovecot and real rows are driven on the test
VM. What is tested here is what is true of the
text: which header of which name is read, what a sender or a score turns into, which
messages get names at all, and that a link that already exists is success.

Nothing here spells a verdict header: every one of them comes from the delivery
filter's own modules, so the two programs cannot come to disagree about a name.
"""

import datetime
import hashlib
import os
import re
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest

from bulk_world import Lossy
from maildivvy.deliver import marks, report
from maildivvy.fanout import ledger as ledger_module
from maildivvy.fanout import pass_
from maildivvy.lib import headers, messageid, store


def record(**fields):
    """A doveadm answer for one message, with the keys the pass asks for; its storage id a
    delivery agent's name of its own UID unless one is given."""
    answer = {"uid": "1", "size.virtual": "10"}
    answer.update(fields)
    answer.setdefault("storageid", f"1795000000.M{answer['uid']}P1.example,S=10,W=10")
    return answer


def number_in(base):
    """The UID a base name `record` made was made of; None for any other."""
    found = re.match(r"\d+\.M(\d+)P", base or "")
    return int(found.group(1)) if found else None


MARK = f"hdr.{marks.SPAM_MARK_HEADER.lower()}"
SCORE = f"hdr.{marks.SPAM_SCORE_HEADER.lower()}"
WITHHELD = f"hdr.{report.WITHHELD_HEADER.lower()}"
REASON = f"hdr.{report.REASON_HEADER.lower()}"


# --- the header names come from the filter, never from a second spelling ------------------------


def test_the_block_the_filter_writes_is_the_block_the_pass_reads():
    # The filter's own block, as doveadm hands each of its fields back to the pass.
    def read_back(block):
        return pass_.read(record(**{headers.field(name): value for name, value in block
                                    if headers.field(name) in pass_.FIELDS}))

    spam = read_back(marks.verdict_headers("clean", None, 9.5, "add header", True,
                                           None, None, "c" * 32))
    assert spam.spam is True and spam.score == Decimal("9.50")
    assert spam.withheld_id == "c" * 32 and spam.reason is None and not spam.is_report
    clean = read_back(marks.verdict_headers("clean", None, None, None, False, None, None, None))
    assert clean.spam is False and clean.score is None
    assert clean.withheld_id is None and clean.reason is None
    # every field the pass asks Dovecot for, but the message's own, is one the block holds
    written = {headers.field(name) for name, _ in marks.verdict_headers(
        "clean", None, 1.0, "no action", False, None, None, "c" * 32)}
    assert set(pass_.FIELDS) - written == {"uid", "storageid", "hdr.from", "hdr.subject",
                                           "hdr.date", "hdr.message-id"}


def test_every_field_is_asked_for_as_one_lowercase_word():
    for field in pass_.FIELDS:
        assert field == field.lower()
        assert " " not in field


# --- of our own headers, only the first occurrence ----------------------------------


def test_a_senders_own_mark_below_ours_is_never_the_one_read():
    # doveadm hands both occurrences back in one field, ours first.
    assert pass_.read(record(**{MARK: "no\nyes"})).spam is False
    assert pass_.read(record(**{MARK: "yes\nno"})).spam is True


def test_a_senders_own_score_below_ours_is_never_the_one_read():
    assert pass_.read(record(**{SCORE: "1.00\n99.00"})).score == Decimal("1.00")


def test_a_folded_header_of_the_senders_keeps_its_continuation_lines():
    # a continuation line begins with whitespace; a second occurrence does not
    assert headers.first_occurrence("a long\n subject") == "a long subject"
    assert headers.first_occurrence("first\nsecond") == "first"
    assert headers.first_occurrence("") == ""


# --- the spam verdict is the mark and nothing else ----------------------------------


def test_an_absent_mark_is_not_spam_whatever_the_score_says():
    assert pass_.read(record()).spam is False
    assert pass_.read(record(**{SCORE: "150.00"})).spam is False
    assert pass_.read(record(**{MARK: ""})).spam is False


def test_only_the_marks_own_word_reads_as_spam():
    assert pass_.read(record(**{MARK: "yes"})).spam is True
    assert pass_.read(record(**{MARK: " YES "})).spam is True
    for value in ("no", "true", "1", "spam", "yes please"):
        assert pass_.read(record(**{MARK: value})).spam is False, value


# --- the score is stored, and no value of it raises ---------------------------------


def test_a_score_is_stored_as_the_scanner_gave_it():
    assert pass_.read(record(**{SCORE: "8.00"})).score == Decimal("8.00")
    assert pass_.read(record(**{SCORE: "-1.20"})).score == Decimal("-1.20")


def test_no_value_of_the_score_header_raises_and_an_unreadable_one_is_null():
    for value in ("", marks.NO_SCORE, "seven", "8.00 9.00", "NaN", "Infinity",
                  "99999999.00", "1e400", "0x10", " "):
        assert pass_.read(record(**{SCORE: value})).score is None, value


def test_a_score_too_wide_for_the_column_is_stored_as_null_rather_than_refused():
    # numeric(6,2): four digits before the point
    assert pass_.read(record(**{SCORE: "9999.99"})).score == Decimal("9999.99")
    assert pass_.read(record(**{SCORE: "10000.00"})).score is None


# --- the sender is the parsed address, never the first address-shaped token ---------------------


def test_the_sender_is_the_parsed_address_and_not_the_display_name():
    assert pass_.read(record(**{"hdr.from": "acme@gmail.com <impostor@example.net>"})) \
        .sender == "impostor@example.net"


def test_a_quoted_display_name_holding_an_angle_bracket_is_still_not_the_address():
    assert pass_.read(record(**{"hdr.from": '"weird <name" <real@example.org>'})) \
        .sender == "real@example.org"


def test_the_sender_is_lower_cased_and_never_folded():
    assert pass_.read(record(**{"hdr.from": "John.Smith+tag@Corp.Example"})) \
        .sender == "john.smith+tag@corp.example"


def test_a_from_that_parses_to_no_address_stores_no_sender():
    for value in ("", "(nobody)", "Someone"):
        assert pass_.read(record(**{"hdr.from": value})).sender is None, value


def test_nothing_in_the_pass_compares_the_sender_with_the_domains_own_address():
    # the sender rules are gone: a From proves nothing about who wrote a message, so
    # no query of this program reads the domain's own external address at all
    for sql in (pass_.DOMAINS, pass_.RECEIVERS, pass_.RECORD, ledger_module.LINK, pass_.REPORTED):
        assert "external_mailbox" not in sql and "address" not in sql, sql
    assert "sender" not in pass_.RECEIVERS


# --- the rest of the row ------------------------------------------------------------------------


def test_the_message_id_subject_and_date_are_read_from_their_own_headers():
    read = pass_.read(record(**{"hdr.message-id": "<m1@example.org>",
                                "hdr.subject": "hello",
                                "hdr.date": "Tue, 15 Sep 2026 10:00:00 +0000"}))
    assert read.message_id == "<m1@example.org>"
    assert read.subject == "hello"
    assert read.date is not None and read.date.year == 2026


def test_a_date_that_will_not_parse_is_no_date_and_does_not_raise():
    assert pass_.read(record(**{"hdr.date": "not a date"})).date is None
    assert pass_.read(record()).date is None


def test_the_withheld_id_and_the_report_reason_tell_the_two_copies_apart():
    withheld = pass_.read(record(**{WITHHELD: "abc123"}))
    assert withheld.withheld_id == "abc123" and withheld.reason is None
    report_row = pass_.read(record(**{WITHHELD: "abc123", REASON: "infected"}))
    assert report_row.is_report and report_row.reason == "infected"
    assert not withheld.is_report


def test_our_own_none_is_no_withheld_id_and_no_report_whatever_the_sender_added():
    """The filter's block always carries both fields, `none`
    where there is nothing to say, and the sender's copy below it is never read."""
    clean = pass_.read(record(**{WITHHELD: f"{report.NONE}\n{'a' * 32}",
                                 REASON: f"{report.NONE}\ninfected"}))
    assert clean.withheld_id is None and clean.reason is None and not clean.is_report
    held = pass_.read(record(**{WITHHELD: "b" * 32, REASON: f"{report.NONE}\ninfected"}))
    assert held.withheld_id == "b" * 32 and not held.is_report


class Ledger:
    """Just enough of the pipeline's database for one domain's tick: message rows.

    It refuses what PostgreSQL refuses of a message row: an index entry over the btree's
    2704 bytes (`message_domain_message_id_idx`), and any UID's in `refused`, standing for a
    value the database will not take. A savepoint takes back the rows written after it.
    """

    BTREE_LIMIT = 2704

    def __init__(self, receivers=(), refused=(), refused_links=()):
        # (id, withheld_id, state, report_of, the UID in its base name, message_id_header, archive_base)
        self.messages = []
        self.cursors = {}
        self.numbering = {}  # folder -> the UIDVALIDITY its cursor row keeps (None: none)
        self.bases = {}      # folder -> the base name its cursor row keeps
        self.answer = None
        self.receivers = list(receivers)
        self.refused = set(refused)
        self.refused_links = set(refused_links)
        self.links = []
        self.savepoint = None
        self.calls = []
        self.next_id = 0

    def commit(self):
        self.calls.append("commit")

    def rollback(self):
        self.calls.append("rollback")

    def close(self):
        self.calls.append("close")

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        sql = " ".join(sql.split())
        if sql.startswith("SELECT last_uid"):
            self.answer = (self.cursors.get(params[1], 0),)
        elif sql.startswith("SELECT uidvalidity, last_uid, last_base FROM pass_cursor"):
            self.answer = (self.numbering.get(params[1]), self.cursors.get(params[1], 0),
                           self.bases.get(params[1]))
        elif sql.startswith("UPDATE pass_cursor SET uidvalidity"):
            if self.numbering.get(params[2]) is None:
                self.numbering[params[2]] = params[0]
        elif sql.startswith("UPDATE pass_cursor SET last_base"):
            if self.bases.get(params[2]) is None:
                self.bases[params[2]] = params[0]
        elif sql.startswith("UPDATE pass_cursor SET last_uid = %s, last_base = %s, uidvalidity"):
            self.cursors[params[4]], self.bases[params[4]] = params[0], params[1]
            self.numbering[params[4]] = params[2]
        elif sql.startswith("UPDATE pass_cursor SET last_uid = %s, last_base = %s"):
            self.cursors[params[3]], self.bases[params[3]] = params[0], params[1]
        elif sql.startswith("SELECT id FROM message"):
            found = [m[0] for m in self.messages
                     if m[1] == params[1] and m[2] != "delivered"]
            self.answer = (found[0],) if found else None
        elif sql.startswith("SELECT 1 FROM message r JOIN message o"):
            states = {m[0]: m[2] for m in self.messages}
            self.answer = next(((1,) for m in self.messages
                                if m[0] == params[0] and states.get(m[3], "withheld") != "withheld"), None)
        elif sql.startswith("SELECT 1 FROM message"):
            self.answer = (1,) if any(m[6] == params[1] for m in self.messages) else None
        elif sql.startswith("SELECT k.uid FROM unnest"):
            held = {m[6] for m in self.messages}
            self.answer = [(uid,) for uid, base in zip(*params[:2]) if base not in held]
        elif sql.startswith("INSERT INTO message"):
            if len((params[1] or "").encode()) > self.BTREE_LIMIT:
                raise RuntimeError("index row size exceeds btree version 4 maximum 2704")
            uid = number_in(params[10])
            if uid in self.refused:
                raise RuntimeError(f"invalid value in UID {uid}\nDETAIL: a second line")
            self.next_id += 1  # a sequence: a rolled-back row's id is never given again
            row = (self.next_id, params[3], params[2], params[4], uid, params[1], params[10])
            self.messages.append(row)
            self.answer = (row[0],)
        elif sql.startswith("SELECT r.mailbox_id"):
            self.answer = list(self.receivers)
        elif sql.startswith("INSERT INTO delivery"):
            if params[0] in self.refused_links:
                raise RuntimeError(f"delivery row of message {params[0]} refused")
            self.links.append(params)
        elif sql.startswith("SELECT id, label"):
            self.answer = [(1, "example", True)]
        elif sql.startswith("SAVEPOINT"):
            self.savepoint = (len(self.messages), len(self.links))
        elif sql.startswith("ROLLBACK TO SAVEPOINT"):
            del self.messages[self.savepoint[0]:]
            del self.links[self.savepoint[1]:]

    def fetchone(self):
        return self.answer

    def fetchall(self):
        return self.answer


def test_a_report_the_filter_stores_while_the_pass_reads_is_still_linked(monkeypatch):
    """The filter stores the withheld message, then its report.
    Read quarantine-first, a filter landing between the two readings left the report in
    INBOX and its message unread, so the report's row pointed at nothing, for ever.
    INBOX is listed first now: a report seen there has its message stored already."""
    withheld = record(uid="1", storageid="1795000000.M1P2.example", **{WITHHELD: "c" * 32,
                                                                       REASON: report.NONE})
    told = record(uid="1", **{WITHHELD: "c" * 32, REASON: "infected"})
    landed = []

    def fetch(login, folder, fields, *search, root=None, exists=False):
        above = int(search[1].split(":")[0])
        return [r for r in {store.QUARANTINE: [withheld], pass_.INBOX: [told]}[folder]
                if landed and int(r["uid"]) >= above]

    def status(login, folder, *fields):
        # the filter lands after the pass's first reading, whichever folder that was
        uidnext = "2" if landed else "1"
        landed.append(folder)
        return {"uidvalidity": "111", "uidnext": uidnext}

    monkeypatch.setattr(pass_.doveadm, "fetch", fetch)
    monkeypatch.setattr(pass_.doveadm, "mailbox_status", status)
    ledger = Ledger()
    args = pass_.parse_args([])
    pass_.fan_out(ledger, pass_.Domain(1, "example", True), args)
    pass_.fan_out(ledger, pass_.Domain(1, "example", True), args)  # the next tick
    reports = [m for m in ledger.messages if m[2] == "delivered"]
    assert len(reports) == 1 and len(ledger.messages) == 2, ledger.messages
    assert reports[0][3] == [m[0] for m in ledger.messages if m[2] == "withheld"][0]


# --- one message never holds a domain's cursor --------------------------------------

# The standard library's parser raises OverflowError for both, which is neither of the two
# errors it documents; once, either one stopped its domain's fan-out for good.
OVERFLOWING_DATES = ("Mon, 1 Jan 2024 00:00:00 +99999999999999999999",
                     "Mon, 1 Jan 99999999999 00:00:00 +0000")
DOMAIN = pass_.Domain(1, "example", True)


def ordinary(uid, **fields):
    return record(uid=str(uid), **{"hdr.message-id": f"<m{uid}@example.org>", **fields})


def archive(monkeypatch, inbox, quarantine=()):
    """doveadm's answers for one domain's archive: a range above a cursor, or one UID."""
    def fetch(login, folder, fields, *search, root=None, exists=False):
        held = {pass_.INBOX: list(inbox), store.QUARANTINE: list(quarantine)}[folder]
        if ":" not in search[1]:
            return [r for r in held if r["uid"] == search[1]]
        above = int(search[1].split(":")[0])
        return [r for r in held if int(r["uid"]) >= above]

    def status(login, folder, *fields):
        held = {pass_.INBOX: inbox, store.QUARANTINE: quarantine}[folder]
        return {"uidvalidity": "111",
                "uidnext": str(max((int(r["uid"]) for r in held), default=0) + 1)}

    monkeypatch.setattr(pass_.doveadm, "fetch", fetch)
    monkeypatch.setattr(pass_.doveadm, "mailbox_status", status)
    monkeypatch.setattr(pass_.doveadm, "run", lambda verb, login, fields, _, folder, *search:
                        fetch(login, folder, fields.split(), *search))


def linking(monkeypatch, tmp_path):
    """Names made by the tick: (source, maildirs) of every link_into call."""
    calls = []
    monkeypatch.setattr(pass_.doveadm, "message_file", lambda *a, **k: tmp_path / "archived")
    monkeypatch.setattr(store, "link_into", lambda source, boxes, root=None, made=None:
                        calls.append((source, boxes)) or [])
    return calls


def test_a_message_dovecot_cuts_on_its_own_is_recorded_from_its_file_with_those_around_it(
        monkeypatch, tmp_path, capsys):
    """Dovecot 2.4.2 ends a fetch's JSON where a character it escapes falls on its 8192-byte
    buffer's edge, and one message of 8 KB of headers does that alone, however it is asked
    for: its domain's fan-out stopped for good, with everything behind it."""
    lone, subject = 2, "x" * 8070 + '"'

    def run(verb, login, *args, **kwargs):
        if verb == ("mailbox", "status"):
            if args[1] != pass_.INBOX:
                raise pass_.doveadm.DoveadmError("no such mailbox", pass_.doveadm.EX_NOUSER)
            return [{"messages": "3", "uidnext": "4", "uidvalidity": "111"}]
        fields, uid_set = args[0].split(), args[4]
        first, _, last = uid_set.partition(":")
        wanted = [u for u in (1, 2, 3) if int(first) <= u <= (3 if last == "*" else int(last or first))]
        if lone in wanted and any(f.startswith("hdr.") for f in fields):
            raise pass_.doveadm.Cut("doveadm fetch printed no JSON (8191 bytes)")
        return [ordinary(u) for u in wanted]

    monkeypatch.setattr(pass_.doveadm, "run", run)
    base = ordinary(lone)["storageid"]
    new = store.maildir(store.home("example", store.ARCHIVE, tmp_path)) / "new"
    new.mkdir(parents=True)
    (new / base).write_bytes(
        b"X-Maildivvy-Spam-Mark: yes\nX-Maildivvy-Spam-Score: 9.50\n"
        b"X-Maildivvy-Withheld-Id: none\nX-Maildivvy-Report-Reason: none\n"
        b"From: A <a@example.org>\nSubject: " + subject.encode() + b"\n"
        b"Message-ID: <lone@example.org>\nX-Maildivvy-Spam-Mark: no\n\nbody\n")
    ledger = Ledger()
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args(["--store-root", str(tmp_path)]))
    assert [(m[4], m[5]) for m in ledger.messages] == [
        (1, "<m1@example.org>"), (2, "<lone@example.org>"), (3, "<m3@example.org>")]
    assert ledger.cursors[pass_.INBOX] == 3 and pass_.SKIPPED not in capsys.readouterr().err
    # the record is what a whole answer would have given, the filter's verdict included
    lone_record = next(pass_.above("archive@example", pass_.INBOX, 1, 4, tmp_path))[0]
    assert (lone_record.subject, lone_record.sender, lone_record.spam, lone_record.score) == (
        subject[:headers.SUBJECT_MAX], "a@example.org", True, Decimal("9.50"))


def test_no_value_of_the_date_header_raises_and_an_unreadable_one_is_no_date():
    for value in (*OVERFLOWING_DATES, "not a date", "", None):
        assert headers.date_of(value) is None, value
        assert pass_.read(record(**{"hdr.date": value})).date is None, value


def test_a_date_with_no_zone_or_an_unknown_one_is_utc_and_a_zoned_one_is_the_moment_it_names():
    utc = datetime.timezone.utc
    for value in ("Mon, 16 Nov 2026 10:00:00", "Mon, 16 Nov 2026 10:00:00 -0000"):
        assert headers.date_of(value) == datetime.datetime(2026, 11, 16, 10, tzinfo=utc), value
        assert pass_.read(record(**{"hdr.date": value})).date.tzinfo is utc, value
    zoned = headers.date_of("Mon, 16 Nov 2026 10:00:00 +0200")
    assert zoned == datetime.datetime(2026, 11, 16, 8, tzinfo=utc)


def test_a_date_the_parser_cannot_hold_is_recorded_and_the_cursor_moves_past_it(monkeypatch):
    archive(monkeypatch, [ordinary(1), ordinary(2, **{"hdr.date": OVERFLOWING_DATES[0]}),
                          ordinary(3, **{"hdr.date": OVERFLOWING_DATES[1]}), ordinary(4)])
    ledger = Ledger()
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert [m[4] for m in ledger.messages] == [1, 2, 3, 4]
    assert ledger.cursors[pass_.INBOX] == 4


def test_a_message_id_over_the_index_limit_is_recorded_in_its_bounded_form(monkeypatch):
    huge = "<" + "x" * 4096 + "@example.org>"
    archive(monkeypatch, [ordinary(1), ordinary(2, **{"hdr.message-id": huge}), ordinary(3)])
    ledger = Ledger()
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert [m[4] for m in ledger.messages] == [1, 2, 3]
    assert ledger.messages[1][5] == messageid.stored(huge) != huge
    assert ledger.messages[0][5] == "<m1@example.org>"  # an ordinary one is kept as it is
    assert ledger.cursors[pass_.INBOX] == 3


def test_a_message_id_is_kept_as_it_is_up_to_its_bound_and_is_a_digest_beyond_it():
    assert messageid.stored("<m1@example.org>") == "<m1@example.org>"
    assert messageid.stored(None) is None and messageid.stored("") is None
    at_bound = "<" + "a" * (messageid.BOUND - 2) + ">"
    assert messageid.stored(at_bound) == at_bound
    over = at_bound + "b"
    assert messageid.stored(over) == "sha256:" + hashlib.sha256(over.encode()).hexdigest()
    assert messageid.stored(over + "c") != messageid.stored(over)
    # at four bytes a character the bound, with the domain's id beside it, fits the btree
    assert messageid.BOUND * 4 + 64 < Ledger.BTREE_LIMIT
    # a lone surrogate, which no encoder takes as it is, still gets a digest
    assert messageid.stored("\udcff" * (messageid.BOUND + 1)).startswith("sha256:")


def test_a_message_the_database_refuses_is_skipped_named_in_one_line_and_passed(
        monkeypatch, tmp_path, capsys):
    archive(monkeypatch, [ordinary(1), ordinary(2), ordinary(3)])
    made = linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")], refused={2})
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))

    assert [m[4] for m in ledger.messages] == [1, 3]
    assert ledger.links == [(1, 7), (2, 7)] and len(made) == 2  # its neighbours, linked
    assert ledger.cursors[pass_.INBOX] == 3                     # and the cursor past it
    err = capsys.readouterr().err
    assert "example INBOX: 2 recorded" in err  # the skipped one is not counted
    skipped = [line for line in err.splitlines() if pass_.SKIPPED in line]
    assert len(skipped) == 1, skipped
    assert "example INBOX UID 2" in skipped[0] and "DETAIL" in skipped[0]
    assert ("runuser -u vmail -- /opt/maildivvy/bin/maildivvy-pass --only example "
            "--folder INBOX --uid 2`") in skipped[0]


def test_a_message_refused_after_its_row_was_written_leaves_neither_row_nor_name(
        monkeypatch, tmp_path):
    """Every statement that can refuse a message runs before its first name is made, so a
    skip has no name to take back: a name with no row is a file the ledger never sees."""
    archive(monkeypatch, [ordinary(1), ordinary(2)])
    made = linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")], refused_links={1})
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert [m[4] for m in ledger.messages] == [2] and ledger.links == [(2, 7)]
    assert len(made) == 1 and ledger.cursors[pass_.INBOX] == 2


class DatabaseError(Exception):
    """psycopg2's shape: every error the server raised carries its SQLSTATE."""

    def __init__(self, pgcode):
        super().__init__(f"SQLSTATE {pgcode}")
        self.pgcode = pgcode


def test_only_a_messages_own_values_are_its_fault_and_anything_else_fails_the_domain():
    for own in ("22021", "23505", "54000"):  # bad encoding, a duplicate, the index's limit
        assert pass_.its_own_fault(DatabaseError(own)), own
    for systemic in ("23503", "42501", "40P01", "57014", "53100", None):   # 23503: another row went
        assert not pass_.its_own_fault(DatabaseError(systemic)), systemic
    assert pass_.its_own_fault(OverflowError("a header we read"))


@pytest.mark.parametrize("fault", [pass_.doveadm.DoveadmError("UID 1 has no file"),
                                   PermissionError("new/ refused"),
                                   DatabaseError("42501")])  # a revoked grant refuses them all
def test_dovecot_or_the_store_refusing_still_fails_the_domain_and_keeps_its_cursor(
        monkeypatch, tmp_path, fault):
    """That is not this message's fault, and the next minute repeats the work."""
    archive(monkeypatch, [ordinary(1)])
    linking(monkeypatch, tmp_path)

    def refuse(*a, **k):
        raise fault

    monkeypatch.setattr(store, "link_into", refuse)
    ledger = Ledger(receivers=[(7, "ivan")])
    with pytest.raises(type(fault)):
        pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert pass_.INBOX not in ledger.cursors


# --- the way back for a skipped message: one UID, by hand ---------------------------------------


def by_hand(*argv):
    return pass_.parse_args(["--only", "example", *argv])


def test_a_skipped_uid_is_recorded_and_linked_by_hand_and_the_cursor_stays(monkeypatch, tmp_path):
    archive(monkeypatch, [ordinary(2, **{"hdr.date": OVERFLOWING_DATES[0]}), ordinary(5)])
    made = linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")])
    ledger.cursors[pass_.INBOX] = 5
    pass_.record_one(ledger, DOMAIN, pass_.INBOX, 2, by_hand("--uid", "2"))
    assert [m[4] for m in ledger.messages] == [2] and ledger.links == [(1, 7)] and len(made) == 1
    assert ledger.cursors[pass_.INBOX] == 5 and ledger.calls == ["commit"]


def test_by_hand_the_longest_headers_are_read_as_the_pass_reads_them(monkeypatch, tmp_path):
    """A skip line names the message the pass had trouble with, and Dovecot's answer with
    50 MiB of its headers took 2.4 GB, in a person's shell where no unit's limit holds."""
    monkeypatch.setattr(pass_, "HEADERS_AT_ONCE", 1100)
    monkeypatch.setattr(pass_, "SMALL", 100)
    text = (f"{marks.SPAM_MARK_HEADER}: yes\nSubject: ".encode() + b"x" * 3000
            + b"\nDate: Mon, 1 Jan 2024 00:00:00 +0000\n\nbody")
    huge = ordinary(2, **{"size.virtual": str(len(text))})
    cur = store.maildir(store.home("example", store.ARCHIVE, tmp_path)) / "cur"
    cur.mkdir(parents=True)
    file = cur / f"{huge['storageid']}:2,"
    file.write_bytes(text)
    archive(monkeypatch, [huge, ordinary(5)])
    monkeypatch.setattr(pass_.doveadm, "message_file", lambda *a, **k: file)
    whole, asked, rows = pass_.doveadm.fetch, [], []
    monkeypatch.setattr(pass_.doveadm, "fetch", lambda login, folder, fields, *search, **options:
                        asked.extend(fields) or whole(login, folder, fields, *search, **options))
    monkeypatch.setattr(pass_, "fan_one", lambda cur, domain, folder, message, args, made:
                        rows.append(message) or [])
    ledger = Ledger()
    ledger.cursors[pass_.INBOX] = 5
    pass_.record_one(ledger, DOMAIN, pass_.INBOX, 2, by_hand("--store-root", str(tmp_path)))
    assert not [field for field in asked if field.startswith("hdr.")]
    (row,) = rows
    assert row.spam and row.subject == "x" * headers.SUBJECT_MAX and row.date is None
    assert (row.uid, row.storageid) == (2, huge["storageid"])


def test_a_uid_whose_file_a_row_names_is_refused_by_hand(monkeypatch, tmp_path):
    archive(monkeypatch, [ordinary(2), ordinary(5)],
            quarantine=[ordinary(2, storageid="1795000009.M2P9.example,S=10,W=10"), ordinary(5)])
    linking(monkeypatch, tmp_path)
    ledger = Ledger()
    ledger.cursors = {pass_.INBOX: 5, store.QUARANTINE: 5}
    pass_.record_one(ledger, DOMAIN, pass_.INBOX, 2, by_hand())
    with pytest.raises(pass_.Refused, match="holds"):
        pass_.record_one(ledger, DOMAIN, pass_.INBOX, 2, by_hand())
    # UIDs are per folder: the quarantine's UID 2 is another message
    pass_.record_one(ledger, DOMAIN, store.QUARANTINE, 2, by_hand())
    assert [(m[4], m[2]) for m in ledger.messages] == [(2, "delivered"), (2, "withheld")]


def test_a_uid_above_the_cursor_or_not_in_the_archive_is_refused_by_hand(monkeypatch, tmp_path):
    archive(monkeypatch, [ordinary(2), ordinary(5), ordinary(6)])
    linking(monkeypatch, tmp_path)
    ledger = Ledger()
    ledger.cursors[pass_.INBOX] = 5
    with pytest.raises(pass_.Refused, match="next pass"):
        pass_.record_one(ledger, DOMAIN, pass_.INBOX, 6, by_hand())
    with pytest.raises(pass_.Refused, match="no UID 3"):
        pass_.record_one(ledger, DOMAIN, pass_.INBOX, 3, by_hand())
    assert ledger.messages == []


def test_by_hand_the_command_names_one_domain_and_a_refusal_is_one_line_and_exit_1(
        monkeypatch, capsys):
    with pytest.raises(SystemExit):
        pass_.parse_args(["--uid", "2"])  # a UID is a UID of one domain's folder
    archive(monkeypatch, [])
    ledger = Ledger()
    monkeypatch.setattr(pass_, "connect", lambda args: ledger)
    monkeypatch.setattr(pass_, "drain", lambda *a: pytest.fail("by hand drains nothing"))
    assert pass_.main(["--only", "example", "--uid", "2"]) == 1
    assert "maildivvy-pass: example INBOX UID 2: " in capsys.readouterr().err
    assert ledger.calls == ["rollback", "close"]
    assert pass_.main(["--only", "nowhere", "--uid", "2"]) == 1


# --- a renumbered folder is set right by base name ---------------------------


def numbered(monkeypatch, now, uids=None):
    """Dovecot's UIDVALIDITY for every folder of the archive, and the UIDs it answers
    (None: any)."""
    monkeypatch.setattr(ledger_module.doveadm, "mailbox_status",
                        lambda login, folder, *fields: {"uidvalidity": str(now), "uidnext": "2"})

    def run(verb, login, fields, _, folder, __, uid):
        assert verb == ("fetch",) and fields == "uid storageid"
        return [{"uid": uid, "storageid": record(uid=uid)["storageid"]}] if uids is None or int(uid) in uids else []

    monkeypatch.setattr(ledger_module.doveadm, "run", run)


def test_a_tick_takes_the_folders_uidvalidity_and_cursor_base_when_its_row_keeps_none(
        monkeypatch, tmp_path):
    archive(monkeypatch, [ordinary(1)])
    linking(monkeypatch, tmp_path)
    numbered(monkeypatch, 111)
    ledger = Ledger(receivers=[(7, "ivan")])
    ledger.numbering = {pass_.INBOX: None, store.QUARANTINE: None}
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert ledger.numbering == {pass_.INBOX: 111, store.QUARANTINE: 111}
    assert ledger.cursors[pass_.INBOX] == 1 and ledger.links == [(1, 7)]
    # the row and the cursor both carry the file's base name
    assert ledger.messages[0][6] == ordinary(1)["storageid"] == ledger.bases[pass_.INBOX]


def test_a_record_with_no_storage_id_fails_the_tick_and_is_no_messages_fault(monkeypatch, tmp_path):
    archive(monkeypatch, [ordinary(1, storageid=None)])
    linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")])
    with pytest.raises(pass_.doveadm.DoveadmError, match="no storage id"):
        pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert ledger.messages == [] and pass_.INBOX not in ledger.bases


def test_the_cursors_uid_is_asked_by_its_files_name_and_a_first_failure_once_more(monkeypatch):
    """A folder that lost its uidlist and has not changed since its last sync answers its
    old UIDs from the index; the first lookup of a file's name numbers it again and fails.
    """
    answers = [pass_.doveadm.DoveadmError("doveadm fetch exited 134: Panic", 134), []]
    asked = []

    def run(verb, login, fields, *search):
        asked.append(fields)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(ledger_module.doveadm, "run", run)
    assert ledger_module.storage_at("example", pass_.INBOX, 4) is None
    assert asked == ["uid storageid", "uid storageid"]
    answers[:] = [pass_.doveadm.DoveadmError("one", 75), pass_.doveadm.DoveadmError("two", 75)]
    with pytest.raises(pass_.doveadm.DoveadmError, match="two"):
        ledger_module.storage_at("example", pass_.INBOX, 4)
    answers[:] = [[{"uid": "4", "storageid": "base"}]]
    assert ledger_module.storage_at("example", pass_.INBOX, 4) == "base"


class Archive:
    """Dovecot's view of one domain archive, for the pass on the unit tier's real database:
    each folder's UIDVALIDITY and its records by UID. Renumbering it is giving the same
    records other UIDs, as Dovecot does when an index tree is lost."""

    def __init__(self, monkeypatch, uidvalidity=111):
        self.folders = {pass_.INBOX: {}, store.QUARANTINE: {}}
        self.uidvalidity = {pass_.INBOX: uidvalidity, store.QUARANTINE: uidvalidity}
        self.calls = []
        self.asked = []   # each doveadm the pass would have started: (folder, what)
        monkeypatch.setattr(pass_.doveadm, "fetch", self.fetch)
        monkeypatch.setattr(pass_.doveadm, "run", self.run)
        monkeypatch.setattr(pass_.doveadm, "mailbox_status", self.status)

    def add(self, folder, message):
        uid = max(self.folders[folder], default=0) + 1
        self.folders[folder][uid] = {**message, "uid": str(uid)}
        return uid

    def renumber(self, folder, order, uidvalidity=None, start=1):
        """The folder's records numbered again from `start`, in `order` (old UIDs)."""
        old = self.folders[folder]
        self.folders[folder] = {start + i: {**old[uid], "uid": str(start + i)}
                                for i, uid in enumerate(order)}
        if uidvalidity is not None:
            self.uidvalidity[folder] = uidvalidity

    def status(self, login, folder, *fields):
        if not self.folders[folder]:
            raise pass_.doveadm.DoveadmError("no such mailbox", pass_.doveadm.EX_NOUSER)
        self.asked.append((folder, "status"))
        return {"uidvalidity": str(self.uidvalidity[folder]),
                "uidnext": str(max(self.folders[folder]) + 1)}

    def matching(self, folder, uid_set):
        held = self.folders[folder]
        found = set()
        for part in uid_set.split(","):
            first, _, last = part.partition(":")
            top = max(held, default=0) if last == "*" else int(last or first)
            found.update(uid for uid in held if int(first) <= uid <= top)
        return [held[uid] for uid in sorted(found)]

    def fetch(self, login, folder, fields, *search, root=None, exists=False):
        self.calls.append((folder, search))
        self.asked += [] if exists else [(folder, "status")]
        self.asked.append((folder, f"headers of {search[-1]}" if "hdr.from" in fields else search[-1]))
        if not self.folders[folder]:
            raise pass_.doveadm.DoveadmError("no such mailbox", pass_.doveadm.EX_NOUSER)
        if search == ("all",):
            return [self.folders[folder][uid] for uid in sorted(self.folders[folder])]
        return self.matching(folder, search[1])

    def run(self, verb, login, fields, _, folder, __, uid):
        assert verb == ("fetch",) and fields == "uid storageid"
        self.asked.append((folder, f"the file at {uid}"))
        return self.matching(folder, uid)


def archive_world(database):
    """One domain with one receiver, on the unit tier's real database: `(domain id, the
    mailbox id)`."""
    domain = database.value("INSERT INTO domain (label, archive_password_hash) VALUES "
                            "('example', %s) RETURNING id", ("{SHA512-CRYPT}$6$x$" + "x" * 86,))
    database.sql("INSERT INTO account (login, password_hash) VALUES ('ivan', %s)",
                 ("{SHA512-CRYPT}$6$x$" + "x" * 86,))
    mailbox = database.value("INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM "
                             "account WHERE login = 'ivan' RETURNING id", (domain,))
    return domain, mailbox


def tick_as_the_pipeline(database, domain, argv=()):
    conn = database.connect("pipeline")
    try:
        pass_.fan_out(conn, pass_.Domain(domain, "example", True), pass_.parse_args(list(argv)))
        conn.commit()
    finally:
        conn.close()


def ledger_rows(database):
    """`{base name: (row id, state, how many delivery rows it has)}`."""
    return {base: (row_id, state, links) for base, row_id, state, links in database.sql(
        "SELECT archive_base, id, state, "
        "(SELECT count(*) FROM delivery d WHERE d.message_id = m.id) FROM message m")}


def states(database):
    """`ledger_rows` without the row ids."""
    return {base: row[1:] for base, row in ledger_rows(database).items()}


def cursor_row(database, folder=pass_.INBOX):
    return database.sql("SELECT last_uid, uidvalidity, last_base FROM pass_cursor "
                        "WHERE mailbox = %s", (folder,))[0]


def test_a_folder_numbered_again_from_one_is_set_right_by_base_name_in_the_same_tick(
        database, monkeypatch, tmp_path, capsys):
    """Both index trees lost: a new UIDVALIDITY, the files numbered from 1 by name,
    closing the gap a message expunged by hand left. No row changes, the one whose file is
    gone included; a message delivered meanwhile (numbered first) is recorded and linked
    once, and nothing linked before is linked again."""
    domain, mailbox = archive_world(database)
    world = Archive(monkeypatch)
    made = linking(monkeypatch, tmp_path)
    for uid in (1, 2, 3, 4):
        world.add(pass_.INBOX, ordinary(uid))
    tick_as_the_pipeline(database, domain)
    before = ledger_rows(database)
    assert len(made) == 4 and {links for _, _, links in before.values()} == {1}
    # UID 2 expunged by hand; both trees lost; a message delivered into the rebuilt folder
    world.folders[pass_.INBOX].pop(2)
    world.add(pass_.INBOX, ordinary(5))
    world.renumber(pass_.INBOX, [5, 1, 3, 4], uidvalidity=222)
    tick_as_the_pipeline(database, domain)
    after = ledger_rows(database)
    base = {uid: ordinary(uid)["storageid"] for uid in (1, 2, 3, 4, 5)}
    assert after.pop(base[5])[1:] == ("delivered", 1)
    assert after == before and set(before) == {base[uid] for uid in (1, 2, 3, 4)}
    assert len(made) == 5, "a message linked before was linked again"
    assert cursor_row(database) == (4, 222, base[4])
    err = capsys.readouterr().err
    assert (f"{pass_.RENUMBERED} example INBOX: its numbering changed (UIDVALIDITY 222); 4 file(s) "
            "read, 1 with no row recorded, the cursor moved to UID 4\n") in err, err
    # the next tick is a tick like any other
    world.add(pass_.INBOX, ordinary(6))
    tick_as_the_pipeline(database, domain)
    assert states(database)[ordinary(6)["storageid"]] == ("delivered", 1)
    assert cursor_row(database) == (5, 222, ordinary(6)["storageid"])


def test_an_idle_tick_asks_dovecot_twice_a_folder(database, monkeypatch, tmp_path):
    """Its status, and one listing that begins with the cursor's own message: what holds the
    cursor to its file is in the same answer. It was four a folder, every minute, for every
    domain."""
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    linking(monkeypatch, tmp_path)
    for uid in (1, 2, 3):
        world.add(pass_.INBOX, ordinary(uid))
    world.add(store.QUARANTINE, ordinary(9, **{WITHHELD: "b" * 32}))
    tick_as_the_pipeline(database, domain)
    before = ledger_rows(database)
    world.asked.clear()
    tick_as_the_pipeline(database, domain)
    assert world.asked == [(pass_.INBOX, "status"), (pass_.INBOX, "3:*"),
                           (store.QUARANTINE, "status"), (store.QUARANTINE, "1:*")]
    assert ledger_rows(database) == before


def test_records_are_asked_for_a_bounded_number_at_a_time(database, monkeypatch, tmp_path):
    """One answer of a whole archive's records did not fit the machine: neither what is
    above a cursor far behind, nor a renumbered folder's files with no row, is asked for whole."""
    monkeypatch.setattr(pass_, "AT_ONCE", 3)
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    linking(monkeypatch, tmp_path)
    for uid in range(1, 8):
        world.add(pass_.INBOX, ordinary(uid))
    tick_as_the_pipeline(database, domain)
    assert [what for folder, what in world.asked if folder == pass_.INBOX] == [
        "status", "1:3", "headers of 1:3", "4:6", "headers of 4:6", "7:7", "headers of 7"]
    # beyond that many above it, the cursor is asked alone first
    for uid in range(8, 13):
        world.add(pass_.INBOX, ordinary(uid))
    world.asked.clear()
    tick_as_the_pipeline(database, domain)
    assert [what for folder, what in world.asked if folder == pass_.INBOX] == [
        "status", "the file at 7", "8:10", "headers of 8:10", "11:12", "headers of 11:12"]
    assert cursor_row(database) == (12, 111, ordinary(12)["storageid"])
    # numbered again with no row left: every file recorded, a list at a time
    database.sql("DELETE FROM delivery")
    database.sql("DELETE FROM message")
    world.renumber(pass_.INBOX, list(range(1, 13)), uidvalidity=222)
    world.asked.clear()
    tick_as_the_pipeline(database, domain)
    listed = [what for folder, what in world.asked if folder == pass_.INBOX and "headers" in str(what)]
    assert listed == ["headers of 1:3", "headers of 4:6", "headers of 7:9", "headers of 10:12"]
    assert len(ledger_rows(database)) == 12 and cursor_row(database)[:2] == (12, 222)


def test_headers_are_asked_for_a_bounded_size_at_a_time_and_a_body_counts_for_nothing(
        monkeypatch, tmp_path):
    """Four messages of 20 MB of headers were one answer of 307 MB, and a sender decides how
    many come between two ticks. A message with a large attachment is not one of them,
    and one whose headers alone are over the bound is read from its file."""
    monkeypatch.setattr(pass_, "HEADERS_AT_ONCE", 1100)
    monkeypatch.setattr(pass_, "SMALL", 100)
    cur = store.maildir(store.home("example", store.ARCHIVE, tmp_path)) / "cur"
    cur.mkdir(parents=True)
    held, asked = [], []
    for uid, (header, body) in enumerate([(600, 0), (600, 0), (3000, 0), (20, 50), (90, 90_000),
                                          (90, 90_000), (500, 9), (400, 9)], start=1):
        text = b"Subject: " + b"x" * (header - 11) + b"\r\n\r\n" + b"y" * body
        if uid == 3:   # the filter's verdict, which it writes first, and a field past the bound
            text = (f"{marks.SPAM_MARK_HEADER}: yes\n".encode() + text[:-2]
                    + b"Date: Mon, 1 Jan 2024 00:00:00 +0000\n\n")
        one = ordinary(uid, **{"size.virtual": str(len(text))})
        held.append(one)
        if uid != 8:   # the last one's file has moved: its size stands for its header's
            (cur / f"{one['storageid']}:2,").write_bytes(text)

    def fetch(login, folder, fields, *search, root=None, exists=False):
        if "hdr.from" in fields:
            asked.append(search[1])
        return Archive.matching(SimpleNamespace(folders={folder: {int(r["uid"]): r for r in held}}),
                                folder, search[1])
    monkeypatch.setattr(pass_.doveadm, "fetch", fetch)
    read = list(pass_.above("archive@example", pass_.INBOX, 0, 9, tmp_path))
    assert asked == ["1", "2", "4:7", "8"]
    assert [[m.uid for m in batch] for batch in read] == [[1], [2], [3], [4, 5, 6, 7], [8]]
    huge = read[2][0]
    assert huge.spam and huge.subject == "x" * headers.SUBJECT_MAX and huge.date is None
    assert huge.storageid == held[2]["storageid"]


def test_a_listing_that_failed_asks_for_the_cursors_file_alone_and_never_the_folder_again(
        database, monkeypatch, tmp_path):
    """The first lookup of a name in a folder whose uidlist is gone numbers every file again
    above the cursor, and fails: the same listing again would be the whole folder's."""
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    made = linking(monkeypatch, tmp_path)
    for uid in (1, 2, 3):
        world.add(pass_.INBOX, ordinary(uid))
    tick_as_the_pipeline(database, domain)
    before, whole = ledger_rows(database), world.fetch

    def panics_once(login, folder, *args, **kwargs):
        monkeypatch.setattr(pass_.doveadm, "fetch", whole)
        world.renumber(pass_.INBOX, [1, 2, 3], start=4)
        raise pass_.doveadm.DoveadmError("doveadm fetch exited 134: Panic", 134)

    monkeypatch.setattr(pass_.doveadm, "fetch", panics_once)
    world.asked.clear()
    tick_as_the_pipeline(database, domain)
    assert [what for folder, what in world.asked if folder == pass_.INBOX][:2] == [
        "status", "the file at 3"]
    assert ledger_rows(database) == before and len(made) == 3
    assert cursor_row(database) == (6, 111, ordinary(3)["storageid"])


def test_a_file_that_left_its_folder_and_came_back_is_passed_and_not_named_as_skipped(
        database, monkeypatch, tmp_path, capsys):
    """Dovecot numbers it again, above the cursor, whose own file did not move: the folder is
    not renumbered. Its row stands under its base name, so there is nothing to record, and the
    skipped line's command, which refuses such a file, would send the operator nowhere."""
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    made = linking(monkeypatch, tmp_path)
    for uid in (1, 2, 3):
        world.add(pass_.INBOX, ordinary(uid))
    tick_as_the_pipeline(database, domain)
    before = ledger_rows(database)
    capsys.readouterr()
    world.folders[pass_.INBOX][4] = {**world.folders[pass_.INBOX].pop(2), "uid": "4"}
    tick_as_the_pipeline(database, domain)
    assert capsys.readouterr().err == ""
    assert ledger_rows(database) == before and len(made) == 3
    assert cursor_row(database) == (4, 111, ordinary(2)["storageid"])
    # new mail beside another such file is recorded, and counted alone
    world.folders[pass_.INBOX][5] = {**world.folders[pass_.INBOX].pop(1), "uid": "5"}
    world.add(pass_.INBOX, ordinary(6))
    tick_as_the_pipeline(database, domain)
    assert capsys.readouterr().err == "maildivvy-pass: example INBOX: 1 recorded\n"
    assert set(ledger_rows(database)) == {*before, ordinary(6)["storageid"]}
    assert len(made) == 4


def test_a_folder_that_lost_its_uidlist_alone_is_set_right_under_the_same_uidvalidity(
        database, monkeypatch, tmp_path):
    """With `ctl/` gone and the index kept, every file is numbered again above the old
    numbers under the same UIDVALIDITY: read as new mail, the whole folder would be
    recorded and linked a second time."""
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    made = linking(monkeypatch, tmp_path)
    for uid in (1, 2):
        world.add(pass_.INBOX, ordinary(uid))
    tick_as_the_pipeline(database, domain)
    world.renumber(pass_.INBOX, [1, 2], start=3)
    tick_as_the_pipeline(database, domain)
    assert states(database) == {ordinary(uid)["storageid"]: ("delivered", 1) for uid in (1, 2)}
    assert len(made) == 2 and cursor_row(database) == (4, 111, ordinary(2)["storageid"])


def test_an_older_uidlist_put_back_is_told_by_the_base_name_at_the_cursor(
        database, monkeypatch, tmp_path):
    """The case left uncovered: the same UIDVALIDITY and the cursor's UID still
    there, naming another file. A file numbered below the cursor would never be read."""
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    made = linking(monkeypatch, tmp_path)
    for uid in (1, 2):
        world.add(pass_.INBOX, ordinary(uid))
    tick_as_the_pipeline(database, domain)
    world.add(pass_.INBOX, ordinary(3))
    world.renumber(pass_.INBOX, [3, 1, 2])   # the new file numbered first
    tick_as_the_pipeline(database, domain)
    assert states(database) == {ordinary(uid)["storageid"]: ("delivered", 1) for uid in (1, 2, 3)}
    assert len(made) == 3 and cursor_row(database) == (3, 111, ordinary(2)["storageid"])


def test_a_renumbered_folder_records_an_imported_file_with_no_row_and_links_it_to_nobody(
        database, monkeypatch, tmp_path):
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    made = linking(monkeypatch, tmp_path)
    world.add(pass_.INBOX, ordinary(1))
    tick_as_the_pipeline(database, domain)
    world.add(pass_.INBOX, imported(2))   # its epoch is years old: it sorts first by name
    world.renumber(pass_.INBOX, [2, 1], uidvalidity=222)
    tick_as_the_pipeline(database, domain)
    assert states(database) == {imported(2)["storageid"]: ("delivered", 0),
                                ordinary(1)["storageid"]: ("delivered", 1)} and len(made) == 1


def test_a_renumbered_quarantine_keeps_its_withheld_rows_and_its_reports_pointing_at_them(
        database, monkeypatch, tmp_path):
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    made = linking(monkeypatch, tmp_path)
    world.add(store.QUARANTINE, ordinary(7, **{WITHHELD: "c" * 32, REASON: report.NONE}))
    world.add(pass_.INBOX, ordinary(8, **{WITHHELD: "c" * 32, REASON: "infected"}))
    tick_as_the_pipeline(database, domain)
    world.add(store.QUARANTINE, ordinary(9, **{WITHHELD: "d" * 32, REASON: report.NONE}))
    world.renumber(store.QUARANTINE, [2, 1], uidvalidity=333)
    tick_as_the_pipeline(database, domain)
    assert states(database) == {ordinary(7)["storageid"]: ("withheld", 0),
                                ordinary(9)["storageid"]: ("withheld", 0),
                                ordinary(8)["storageid"]: ("delivered", 1)} and len(made) == 1
    assert database.value("SELECT count(*) FROM message WHERE report_of IS NOT NULL") == 1
    assert cursor_row(database, store.QUARANTINE)[:2] == (2, 333)


def test_two_folders_renumbered_at_once_are_said_in_the_order_they_are_listed(
        database, monkeypatch, tmp_path, capsys):
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    linking(monkeypatch, tmp_path)
    for folder in (pass_.INBOX, store.QUARANTINE):
        world.add(folder, ordinary(1, storageid=f"1795000000.M1P1.{folder.lower()}"))
    tick_as_the_pipeline(database, domain)
    for folder in (pass_.INBOX, store.QUARANTINE):
        world.renumber(folder, [1], uidvalidity=222)
    capsys.readouterr()
    tick_as_the_pipeline(database, domain)
    said = [line for line in capsys.readouterr().err.splitlines() if pass_.RENUMBERED in line]
    assert [pass_.INBOX in said[0], store.QUARANTINE in said[1], len(said)] == [True, True, 2], said


def test_a_uid_is_not_recorded_by_hand_while_its_folders_cursor_means_something_else(
        database, monkeypatch, tmp_path):
    domain, _ = archive_world(database)
    world = Archive(monkeypatch)
    linking(monkeypatch, tmp_path)
    world.add(pass_.INBOX, ordinary(1))
    tick_as_the_pipeline(database, domain)
    world.renumber(pass_.INBOX, [1], uidvalidity=222)
    conn = database.connect("pipeline")
    try:
        with pytest.raises(pass_.Refused, match="numbering changed"):
            pass_.record_one(conn, pass_.Domain(domain, "example", True), pass_.INBOX, 1,
                             by_hand("--uid", "1"))
    finally:
        conn.close()


def test_the_way_back_by_hand_is_gone():
    with pytest.raises(SystemExit):
        pass_.parse_args(["--only", "example", "--renumber"])


# --- a tick that fails after it made names ----------------------------------------------


class Shared:
    """`example` with two receivers on the unit tier's real database, and a store whose archive
    files, mailboxes and links are real: what a failed tick leaves on disk is what is read."""

    def __init__(self, database, monkeypatch, tmp_path):
        self.database, self.root = database, tmp_path / "store"
        self.domain, _ = archive_world(database)
        hashed = "{SHA512-CRYPT}$6$x$" + "x" * 86
        database.sql("INSERT INTO account (login, password_hash) VALUES ('olga', %s)", (hashed,))
        database.sql("INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM account "
                     "WHERE login = 'olga'", (self.domain,))
        self.archive = Archive(monkeypatch)
        for account in ("ivan", "olga", store.ARCHIVE):
            for part in ("cur", "new", "tmp"):
                (self.box(account) / part).mkdir(parents=True)

    def box(self, account):
        return store.maildir(store.home("example", account, self.root))

    def deliver(self, uid):
        self.archive.add(pass_.INBOX, ordinary(uid))
        (self.box(store.ARCHIVE) / "new" / self.base(uid)).write_text(f"message {uid}")

    @staticmethod
    def base(uid):
        return ordinary(uid)["storageid"]

    def args(self, *more):
        return pass_.parse_args(["--store-root", str(self.root), "--etc", str(self.database.etc),
                                 *more])

    def tick(self, lost=None):
        """One domain's tick as `main` runs it; `lost`: its COMMIT is lost with the connection,
        and says whether the database had committed it by then."""
        conn = self.database.connect("pipeline")
        if lost is not None:
            conn = Lossy(conn, 1, lost, self.database.psycopg2.OperationalError)
        try:
            pass_.fan_out(conn, pass_.Domain(self.domain, "example", True), self.args())
        finally:
            conn.close()

    def held(self, account):
        """The message numbers of every name in one mailbox."""
        return sorted(number_in(store.base_name(path))
                      for path in store.mailbox_files(store.home("example", account, self.root)))

    def rows(self):
        """`{message number: how many delivery rows}`."""
        return {number_in(base): links for base, (_, links) in states(self.database).items()}

    def cursor(self):
        return self.database.value("SELECT coalesce(max(last_uid), 0) FROM pass_cursor "
                                   "WHERE mailbox = 'INBOX'")


@pytest.fixture
def shared(database, monkeypatch, tmp_path):
    return Shared(database, monkeypatch, tmp_path)


def unlinkable(monkeypatch, uid, after=0):
    """The disk refuses a name for one message, once it has given it `after` names."""
    real, given = os.link, []

    def link(source, target):
        if number_in(store.base_name(source)) == uid:
            if len(given) >= after:
                raise OSError(5, "Input/output error")
            given.append(target)
        return real(source, target)

    monkeypatch.setattr(store.os, "link", link)


def test_what_a_person_did_with_a_message_stands_while_a_later_one_fails_every_tick(
        shared, monkeypatch):
    """The first message of the tick is committed before the fault is raised. It was rolled back
    with its name left, and the next tick gave it to the person again, every minute."""
    for uid in (1, 2):
        shared.deliver(uid)
    with monkeypatch.context() as broken:
        unlinkable(broken, 2)
        with pytest.raises(OSError, match="Input/output"):
            shared.tick()
        assert shared.rows() == {1: 2} and shared.cursor() == 1
        assert shared.held("ivan") == shared.held("olga") == [1]
        (shared.box("ivan") / "new" / shared.base(1)).unlink()   # ivan deletes it
        with pytest.raises(OSError, match="Input/output"):
            shared.tick()
        assert shared.held("ivan") == [] and shared.held("olga") == [1]
    shared.tick()
    assert shared.held("ivan") == [2] and shared.held("olga") == [1, 2]
    assert shared.rows() == {1: 2, 2: 2} and shared.cursor() == 2


@pytest.mark.parametrize("fields", [
    {"hdr.from": "who@private.example", "hdr.subject": "a-private-subject"},
    {},   # with no header to drop it was skipped, and nobody was given it
], ids=["whole", "bare"])
def test_a_mailbox_deleted_inside_a_tick_costs_the_message_nothing(shared, monkeypatch, fields):
    """The deletion of a receiver commits on another connection once the tick has read its
    receivers: the delivery row's foreign key refuses the message, for no value of it."""
    shared.archive.add(pass_.INBOX, ordinary(1, **fields))
    (shared.box(store.ARCHIVE) / "new" / shared.base(1)).write_text("message 1")
    shared.deliver(2)
    real, gone = store.resolve, []

    def resolve(maildir, name):
        if not gone:
            gone.append(shared.database.value(
                "DELETE FROM mailbox USING account a WHERE a.id = account_id AND a.login = 'olga' "
                "RETURNING mailbox.id"))
        return real(maildir, name)

    monkeypatch.setattr(pass_.store, "resolve", resolve)
    with pytest.raises(shared.database.psycopg2.errors.ForeignKeyViolation):
        shared.tick()
    assert gone[0] and shared.rows() == {} and shared.held("ivan") == [] and shared.cursor() == 0
    shared.tick()
    assert shared.held("ivan") == [1, 2] and shared.cursor() == 2
    assert shared.database.value("SELECT subject FROM message WHERE archive_base = %s",
                                 (shared.base(1),)) == fields.get("hdr.subject")


def test_a_message_one_receiver_cannot_be_given_leaves_no_name_with_the_others(
        shared, monkeypatch):
    shared.deliver(1)
    with monkeypatch.context() as broken:
        unlinkable(broken, 1, after=1)   # ivan's is made, olga's is refused
        with pytest.raises(OSError, match="Input/output"):
            shared.tick()
        assert shared.held("ivan") == shared.held("olga") == []
        assert shared.rows() == {} and shared.cursor() == 0
    shared.tick()
    assert shared.held("ivan") == shared.held("olga") == [1] and shared.rows() == {1: 2}


def test_a_directory_that_cannot_be_fsynced_takes_the_ticks_names_back(shared, monkeypatch, capsys):
    """Which of the names would outlive a crash is not known, so none has a row."""
    for uid in (1, 2):
        shared.deliver(uid)
    with monkeypatch.context() as broken:
        def refuse(fd):
            raise OSError(5, "Input/output error")

        broken.setattr(store.os, "fsync", refuse)
        with pytest.raises(OSError, match="Input/output"):
            shared.tick()
    assert shared.held("ivan") == shared.held("olga") == []
    assert shared.rows() == {} and shared.cursor() == 0
    assert "example: 1 name(s) it made could not be taken back: fsync" in capsys.readouterr().err
    shared.tick()
    assert shared.held("ivan") == [1, 2] and shared.rows() == {1: 2, 2: 2}


@pytest.mark.parametrize("landed", [True, False])
def test_a_ticks_commit_that_raised_is_read_off_the_ledger_before_any_name_is_touched(
        shared, landed):
    shared.deliver(1)
    with pytest.raises(shared.database.psycopg2.OperationalError, match="closed the connection"):
        shared.tick(lost=landed)
    assert shared.rows() == ({1: 2} if landed else {})
    assert shared.held("ivan") == shared.held("olga") == ([1] if landed else [])
    shared.tick()
    assert shared.held("ivan") == shared.held("olga") == [1] and shared.rows() == {1: 2}


def private(uid):
    return ordinary(uid, **{"hdr.from": "who@private.example", "hdr.subject": "a-private-subject"})


@pytest.mark.parametrize("fault, why, logged, kept", [
    ("a value refused", "message_state_check", "message_state_check", [1, 3]),
    ("out of time", "statement timeout", "statement timeout", [1]),
    ("the database stopped", "maildivvy-pass: example: ", "terminating connection", [])])
def test_a_message_that_fails_is_named_by_its_uid_and_never_by_what_it_says(
        shared, monkeypatch, capsys, fault, why, logged, kept):
    """The pass's own lines and PostgreSQL's log both held the sender and the subject: in the
    statement, and in the DETAIL that quotes the row."""
    for uid in (1, 2, 3):
        shared.deliver(uid)
    shared.archive.folders[pass_.INBOX][2] = {**private(2), "uid": "2"}
    real = pass_.fan_one

    def fails(cur, domain, folder, message, args, made):
        with monkeypatch.context() as broken:
            if message.uid == 2 and fault == "a value refused":
                broken.setattr(pass_, "state_of", lambda folder: "nonsense")
            elif message.uid == 2 and fault == "out of time":
                cur.execute("SET LOCAL statement_timeout = '300ms'")
                broken.setattr(pass_, "RECORD", pass_.RECORD.replace(
                    "VALUES (%s,", "VALUES ((SELECT %s FROM pg_sleep(5)),", 1))
            elif message.uid == 2:
                shared.database.sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE "
                                    "usename = 'maildivvy_pipeline' AND datname = current_database()")
            return real(cur, domain, folder, message, args, made)

    monkeypatch.setattr(pass_, "fan_one", fails)
    code, log = shared.database.logged(lambda: pass_.main(
        ["--store-root", str(shared.root), "--etc", str(shared.database.etc)]))
    said = capsys.readouterr().err
    assert sorted(shared.rows()) == kept and shared.held("ivan") == kept
    assert code == (0 if fault == "a value refused" else 1)
    named = [line for line in said.splitlines() if "example INBOX UID 2: " in line]
    assert len(named) == 1 and why in said and logged in log   # why it failed stays in both
    for text in (said, log):
        assert "a-private-subject" not in text and "private.example" not in text, text


def test_a_ticks_commit_nobody_can_read_back_takes_no_name(shared, monkeypatch, capsys):
    """The rows may be there, and a row whose name was taken back is a message nobody gets."""
    shared.deliver(1)

    def down(args):
        raise shared.database.psycopg2.OperationalError("the database system is starting up")

    with monkeypatch.context() as patched:
        patched.setattr(pass_, "connect", down)
        with pytest.raises(shared.database.psycopg2.OperationalError, match="closed the connection"):
            shared.tick(lost=True)
    assert shared.held("ivan") == [1] and shared.rows() == {1: 2}
    assert "no name was taken back" in capsys.readouterr().err


def test_a_renumbered_folder_that_fails_half_way_goes_on_from_there(shared, monkeypatch, capsys):
    shared.deliver(1)
    shared.tick()
    for uid in (2, 3):
        shared.deliver(uid)
    shared.archive.renumber(pass_.INBOX, [2, 3, 1], uidvalidity=222)
    with monkeypatch.context() as broken:
        unlinkable(broken, 3)
        with pytest.raises(OSError, match="Input/output"):
            shared.tick()
    assert shared.rows() == {1: 2, 2: 2} and shared.held("ivan") == [1, 2]
    assert cursor_row(shared.database)[:2] == (1, 111)   # still the old numbering's
    # health counts the lines: a tick that failed has set nothing right yet
    assert pass_.RENUMBERED not in capsys.readouterr().err
    shared.tick()
    assert shared.rows() == {1: 2, 2: 2, 3: 2} and shared.held("ivan") == [1, 2, 3]
    assert cursor_row(shared.database)[:2] == (3, 222)
    assert capsys.readouterr().err.count(pass_.RENUMBERED) == 1


def unreadable(broken, shared, uids):
    """Dovecot answers every question but the one for the headers of `uids`."""
    real = shared.archive.fetch

    def fetch(login, folder, fields, *search, **kwargs):
        if "hdr.from" in fields and search[-1] == uids:
            raise pass_.doveadm.DoveadmError("doveadm fetch exited 75: Internal error")
        return real(login, folder, fields, *search, **kwargs)

    broken.setattr(pass_.doveadm, "fetch", fetch)


def test_a_list_of_a_backlog_that_cannot_be_read_undoes_nothing_of_the_lists_before_it(
        shared, monkeypatch, capsys):
    """The lists of a backlog are read one after another, and Dovecot failing at a later one took
    back what was linked from the first, every minute: a message moved in between came again."""
    monkeypatch.setattr(pass_, "AT_ONCE", 2)
    for uid in (1, 2, 3, 4):
        shared.deliver(uid)
    with monkeypatch.context() as broken:
        unreadable(broken, shared, "3:4")
        with pytest.raises(pass_.doveadm.DoveadmError, match="Internal error"):
            shared.tick()
        assert shared.rows() == {1: 2, 2: 2} and shared.held("ivan") == shared.held("olga") == [1, 2]
        assert cursor_row(shared.database) == (2, 111, shared.base(2))
        said = capsys.readouterr().err
        assert "example INBOX: the run stopped at messages it could not read" in said and "UID" not in said
        (shared.box("ivan") / "new" / shared.base(1)).unlink()   # ivan deletes it
        with pytest.raises(pass_.doveadm.DoveadmError, match="Internal error"):
            shared.tick()
        assert shared.held("ivan") == [2] and shared.held("olga") == [1, 2]
    shared.archive.asked.clear()
    shared.tick()
    assert (pass_.INBOX, "headers of 3:4") in shared.archive.asked
    assert (pass_.INBOX, "headers of 1:2") not in shared.archive.asked
    assert shared.rows() == dict.fromkeys((1, 2, 3, 4), 2) and shared.cursor() == 4
    assert shared.held("ivan") == [2, 3, 4] and shared.held("olga") == [1, 2, 3, 4]


def test_a_database_error_while_a_list_is_read_gives_every_name_back(shared, monkeypatch):
    """The transaction is aborted by it: committed, it would be rolled back without a word, and
    the names of the lists before would have no row."""
    monkeypatch.setattr(pass_, "AT_ONCE", 2)
    for uid in (1, 2, 3, 4):
        shared.deliver(uid)
    real = pass_.ledger.rowless

    def rowless(cur, domain_id, listed):
        if listed[0][0] == 3:
            assert shared.held("ivan") == [1, 2]   # the control: the first list is linked by then
            cur.execute("SELECT 1 / 0")
        return real(cur, domain_id, listed)

    with monkeypatch.context() as broken:
        broken.setattr(pass_.ledger, "rowless", rowless)
        with pytest.raises(shared.database.psycopg2.errors.DivisionByZero):
            shared.tick()
    assert shared.held("ivan") == shared.held("olga") == [] and shared.rows() == {}
    assert shared.cursor() == 0
    shared.tick()
    assert shared.held("ivan") == [1, 2, 3, 4] and shared.rows() == dict.fromkeys((1, 2, 3, 4), 2)


def test_a_renumbered_folder_whose_later_list_cannot_be_read_is_still_one_to_mend(
        shared, monkeypatch, capsys):
    """As after a message's fault: what was recorded stays, the cursor keeps the old numbering,
    and the next tick reads again which files no row names, the rest."""
    monkeypatch.setattr(pass_, "AT_ONCE", 2)
    shared.deliver(1)
    shared.tick()
    for uid in (2, 3, 4):
        shared.deliver(uid)
    shared.archive.renumber(pass_.INBOX, [2, 3, 4, 1], uidvalidity=222)
    with monkeypatch.context() as broken:
        unreadable(broken, shared, "3")
        with pytest.raises(pass_.doveadm.DoveadmError, match="Internal error"):
            shared.tick()
    assert shared.rows() == {1: 2, 2: 2, 3: 2} and shared.held("ivan") == [1, 2, 3]
    assert cursor_row(shared.database)[:2] == (1, 111)
    assert pass_.RENUMBERED not in capsys.readouterr().err
    shared.tick()
    assert shared.rows() == dict.fromkeys((1, 2, 3, 4), 2) and shared.held("ivan") == [1, 2, 3, 4]
    assert cursor_row(shared.database)[:2] == (4, 222)


def test_a_renumbering_whose_commit_raised_is_not_said(shared, capsys):
    shared.deliver(1)
    shared.tick()
    shared.archive.renumber(pass_.INBOX, [1], uidvalidity=222)
    with pytest.raises(shared.database.psycopg2.OperationalError):
        shared.tick(lost=True)
    assert pass_.RENUMBERED not in capsys.readouterr().err


@pytest.mark.parametrize("fault", ["fsync", "commit"])
def test_a_uid_by_hand_that_fails_takes_its_names_back(shared, monkeypatch, fault):
    shared.deliver(1)
    shared.database.sql("INSERT INTO pass_cursor (domain_id, mailbox, last_uid, uidvalidity, "
                        "last_base) VALUES (%s, 'INBOX', 1, 111, %s)", (shared.domain, shared.base(1)))
    argv = ("--only", "example", "--uid", "1")

    def by_hand(conn):
        try:
            pass_.record_one(conn, pass_.Domain(shared.domain, "example", True), pass_.INBOX, 1,
                             shared.args(*argv))
        finally:
            conn.close()

    conn = shared.database.connect("pipeline")
    with monkeypatch.context() as broken:
        if fault == "fsync":
            real, calls = os.fsync, []
            broken.setattr(store.os, "fsync", lambda fd: calls.append(fd) or (
                real(fd) if len(calls) > 1 else (_ for _ in ()).throw(OSError(5, "I/O error"))))
        else:
            conn = Lossy(conn, 1, False, shared.database.psycopg2.OperationalError)
        with pytest.raises((OSError, shared.database.psycopg2.OperationalError)):
            by_hand(conn)
    assert shared.held("ivan") == shared.held("olga") == [] and shared.rows() == {}
    by_hand(shared.database.connect("pipeline"))
    assert shared.held("ivan") == shared.held("olga") == [1] and shared.rows() == {1: 2}


# --- which messages get names --------------------------------------------------


def test_a_message_in_the_quarantine_folder_gets_no_names():
    assert pass_.receives(pass_.read(record()), store.QUARANTINE, True) is False
    assert pass_.state_of(store.QUARANTINE) == "withheld"
    assert pass_.state_of(pass_.INBOX) == "delivered"


def test_spam_gets_no_names_where_the_domain_keeps_spam_back_and_names_where_it_does_not():
    spam = pass_.read(record(**{MARK: "yes"}))
    assert pass_.receives(spam, pass_.INBOX, False) is False
    assert pass_.receives(spam, pass_.INBOX, True) is True


def test_everything_else_reaches_every_mailbox_whatever_its_from():
    for sender in ("someone@example.org", "archive@alpha", ""):
        read = pass_.read(record(**{"hdr.from": sender}))
        assert pass_.receives(read, pass_.INBOX, False) is True


# --- the names themselves -----------------------------------------------


def test_a_receivers_name_is_the_archives_base_name_without_its_flags():
    assert store.base_name(Path("/s/d/archive/Maildir/new/1757.M1P2.host")) == "1757.M1P2.host"
    assert store.base_name(Path("/s/d/archive/Maildir/cur/1757.M1P2.host:2,S")) == "1757.M1P2.host"


def maildir(root, account):
    path = Path(root) / account / "Maildir" / "new"
    path.mkdir(parents=True)
    return path.parent


def test_a_link_is_a_second_name_for_one_file_and_never_a_copy(tmp_path):
    archive = maildir(tmp_path, "archive")
    source = archive / "new" / "1757.M1.host"
    source.write_bytes(b"the message")
    ivan = maildir(tmp_path, "ivan")

    touched = store.link_into(source, [ivan])
    assert touched == [ivan / "new"]
    copy = ivan / "new" / "1757.M1.host"
    assert copy.stat().st_ino == source.stat().st_ino
    assert source.stat().st_nlink == 2


def test_a_name_that_already_exists_is_success_and_the_tick_is_idempotent(tmp_path):
    archive = maildir(tmp_path, "archive")
    source = archive / "new" / "1757.M1.host"
    source.write_bytes(b"the message")
    ivan = maildir(tmp_path, "ivan")

    store.link_into(source, [ivan])
    store.link_into(source, [ivan])  # the retry: EEXIST, not an error
    assert len(list((ivan / "new").iterdir())) == 1
    assert source.stat().st_nlink == 2


def test_a_receivers_maildir_is_made_when_the_person_has_never_logged_in(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "mail_owner", lambda: (os.getuid(), os.getgid()))
    archive = maildir(tmp_path, "archive")
    source = archive / "new" / "1757.M1.host"
    source.write_bytes(b"the message")
    fresh = Path(tmp_path) / "newcomer" / "Maildir"

    store.link_into(source, [fresh], root=tmp_path)
    assert (fresh / "new" / "1757.M1.host").exists()
    assert (fresh / "cur").is_dir() and (fresh / "tmp").is_dir()
    assert oct(fresh.stat().st_mode)[-3:] == "700"


def test_every_directory_that_gained_a_name_is_fsynced_after_the_last_link(tmp_path, monkeypatch):
    order = []
    archive = maildir(tmp_path, "archive")
    source = archive / "new" / "1757.M1.host"
    source.write_bytes(b"the message")
    boxes = [maildir(tmp_path, name) for name in ("ivan", "olga")]

    real_link = os.link
    monkeypatch.setattr(store.os, "link", lambda src, dst: (order.append(("link", str(dst))),
                                                            real_link(src, dst))[1])
    monkeypatch.setattr(store.os, "fsync", lambda fd: order.append(("fsync", fd)))

    touched = store.link_into(source, boxes)
    store.fsync_dirs(touched)
    kinds = [kind for kind, _ in order]
    assert kinds == ["link", "link", "fsync", "fsync"]


# --- the queries ----------------------------------------------------------


def test_the_receivers_paths_are_derived_from_the_root_and_not_from_the_userdbs_home():
    assert "home" not in pass_.RECEIVERS
    assert "mailbox_receives" in pass_.RECEIVERS
    text = Path(pass_.__file__).read_text()
    assert "store.home(" in text     # the store library's one derivation
    assert "--store-root" in text    # from a root this run was given


def test_a_blocked_persons_mailbox_still_receives():
    # `mailbox_receives` is the view with no state predicate; the pass
    # adds none of its own.
    assert "state" not in pass_.RECEIVERS
    assert "as_of" not in pass_.RECEIVERS


def test_every_domain_is_read_including_one_with_no_external_mailbox():
    assert "external_mailbox" not in pass_.DOMAINS
    assert "spam_reaches_people" in pass_.DOMAINS


# --- the unit and the timer the programs role installs ------------------------------------------

ROLE = Path(__file__).resolve().parents[2] / "ansible" / "roles" / "programs"


def role_vars():
    import yaml

    return yaml.safe_load((ROLE / "vars" / "main.yml").read_text())


def unit_text(name):
    return (ROLE / "templates" / f"{name}.j2").read_text()


def test_the_timer_runs_the_pass_every_minute_for_every_domain():
    assert role_vars()["maildivvy_pass_interval"] == "1min"
    timer = unit_text("maildivvy-pass.timer")
    assert "OnCalendar={{ maildivvy_pass_calendar }}" in timer
    assert "Unit=maildivvy-pass.service" in timer


def test_the_service_runs_the_installed_pass_as_the_mail_owner():
    service = unit_text("maildivvy-pass.service")
    assert "ExecStart={{ maildivvy_opt }}/bin/maildivvy-pass" in service
    assert "User=vmail" in service and "Type=oneshot" in service


def test_the_role_installs_the_pass_service_and_enables_only_its_timer():
    # every program task adds its own units to the same list, so this names its own
    units = {u["src"]: u for u in role_vars()["maildivvy_program_units"]}
    assert {"maildivvy-pass.service.j2", "maildivvy-pass.timer.j2"} <= set(units)
    assert units["maildivvy-pass.timer.j2"]["enabled"] is True
    assert "enabled" not in units["maildivvy-pass.service.j2"]


def test_the_cursor_is_read_and_written_per_domain_and_mailbox():
    for sql in (pass_.CURSOR, pass_.MOVE_CURSOR):
        assert "domain_id" in sql and "mailbox" in sql


def test_the_quarantine_is_recorded_before_inbox_so_a_report_finds_its_message(monkeypatch):
    # Both are in the archive before the tick: the withheld message, and its report.
    withheld = record(uid="1", storageid="1795000000.M1P2.example", **{WITHHELD: "c" * 32,
                                                                       REASON: report.NONE})
    told = record(uid="1", **{WITHHELD: "c" * 32, REASON: "infected"})
    archive(monkeypatch, [told], [withheld])
    ledger = Ledger()
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert [m[2] for m in ledger.messages] == ["withheld", "delivered"]
    assert ledger.messages[1][3] == ledger.messages[0][0], "the report points at nothing"
    assert ledger.cursors == {store.QUARANTINE: 1, pass_.INBOX: 1}


def test_a_delivery_row_names_a_mailbox_and_no_folder():
    assert "folder" not in ledger_module.LINK
    assert "mailbox_id" in ledger_module.LINK and "message_id" in ledger_module.LINK
    assert "ON CONFLICT" in ledger_module.LINK  # a repeated tick adds nothing


def test_a_pair_that_already_has_a_delivery_row_in_any_state_is_never_linked_again():
    sql = pass_.RECEIVERS.upper()
    assert "NOT EXISTS" in sql and "DELIVERY" in sql
    assert "D.STATE" not in sql  # a row in ANY state stops it, never only a linked one


# --- the command line and the exit code ---------------------------------------------------------


def test_the_pass_exits_nonzero_when_any_domain_failed(monkeypatch):
    seen = []

    def tick(conn, domain, args):
        seen.append(domain.label)
        if domain.label == "beta":
            raise RuntimeError("no archive")

    monkeypatch.setattr(pass_, "connect", lambda args: Connection([
        [(1, "alpha", True), (2, "beta", True), (3, "gamma", True)]]))
    monkeypatch.setattr(pass_, "fan_out", tick)
    assert pass_.main([]) == 1
    assert seen == ["alpha", "beta", "gamma"]  # the others continue


def test_a_failed_domain_rolls_its_own_transaction_back(monkeypatch):
    conn = Connection([[(1, "alpha", True), (2, "beta", True)]])

    def tick(connection, domain, args):
        if domain.label == "alpha":
            raise RuntimeError("no archive")
        connection.commit()   # as `fan_out` ends

    monkeypatch.setattr(pass_, "connect", lambda args: conn)
    monkeypatch.setattr(pass_, "settle", lambda *a: None)
    monkeypatch.setattr(pass_, "fan_out", tick)
    assert pass_.main([]) == 1
    assert conn.calls[:2] == ["rollback", "commit"]


def test_a_run_with_nothing_to_do_is_a_success(monkeypatch):
    monkeypatch.setattr(pass_, "connect", lambda args: Connection([[]]))
    monkeypatch.setattr(pass_, "fan_out", lambda *a: pytest.fail("no domain to fan out"))
    # the queue is drained even when no domain had anything; its own
    # tests are in test_fanout_requests.py
    monkeypatch.setattr(pass_, "drain", lambda conn, args: (0, 0))
    assert pass_.main([]) == 0


def test_the_pass_connects_as_the_pipeline_and_as_nothing_else():
    assert pass_.CONSUMER == "pipeline"


class Cursor:
    def __init__(self, answers):
        self.answers = list(answers)
        self.statements = []

    def execute(self, sql, params=None):
        self.statements.append((" ".join(sql.split()), params))

    def fetchall(self):
        return self.answers.pop(0)

    def fetchone(self):
        return self.answers.pop(0)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Connection:
    def __init__(self, answers):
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


def test_the_requests_a_pass_drains_look_for_the_snapshots_in_the_store_it_was_given(
        monkeypatch, tmp_path):
    """A deletion or a discard removes a snapshot from the store this run was pointed at,
    never from the default one beside it."""
    seen = []
    monkeypatch.setattr(pass_.requests, "drain",
                        lambda conn, context, provider=False, budget=None, reconnect=None:
                        seen.append(context))
    pass_.drain(None, pass_.parse_args(["--store-root", str(tmp_path / "store")]))
    assert seen[0].store_root == tmp_path / "store"
    assert seen[0].snapshot_root == tmp_path / "store" / "_snapshots"
    assert pass_.handling.Context().snapshot_root == store.SNAPSHOT_ROOT   # the default's own


# --- an imported message: recorded, reaching nobody -------------------------------------

SHA = hashlib.sha256(b"an imported message").hexdigest()
RECEIVED = 1458000000  # 2016-03-15T00:00:00Z


def imported(uid, received=RECEIVED, **fields):
    """An INBOX record of a file the import wrote: its storage id is the whole base name."""
    return ordinary(uid, storageid=store.import_base(received, SHA, 1234, 1260), **fields)


def test_the_imported_name_is_matched_whole_and_carries_its_received_epoch():
    base = store.import_base(RECEIVED, SHA, 1234, 1260)
    assert base == f"{RECEIVED}.{SHA}.import,S=1234,W=1260"
    assert store.imported(base) == RECEIVED
    for other in (f"{RECEIVED}.M12P34.host,S=1234,W=1260",           # a delivery agent's
                  "7.42.snapshot,S=1234",                           # a snapshot's
                  f"{RECEIVED}.M1P2.host.import,S=12,W=13",          # `.import` inside a live name
                  f"{RECEIVED}.{SHA[:63]}.import,S=1234,W=1260",     # a short hash
                  f"{RECEIVED}.{SHA.upper()}.import,S=1234,W=1260",  # not ours: we write lower case
                  f"{RECEIVED}.{SHA}.import,S=1234",                 # no size over IMAP
                  f"{RECEIVED}.{SHA}.import,S=1234,W=1260,X=1",      # more after the sizes
                  f"x{RECEIVED}.{SHA}.import,S=1234,W=1260", "", None):
        assert store.imported(other) is None, other
    with pytest.raises(store.StoreError):
        store.import_base(RECEIVED, "not a hash", 1, 1)


def test_an_imported_message_is_recorded_and_fanned_out_to_nobody_beside_a_delivered_one(
        monkeypatch, tmp_path, capsys):
    archive(monkeypatch, [imported(1), ordinary(2)])
    made = linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")])
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert [(m[6], m[2]) for m in ledger.messages] == [
        (imported(1)["storageid"], "delivered"), (ordinary(2)["storageid"], "delivered")]
    assert ledger.links == [(2, 7)] and len(made) == 1   # the delivered one, as before
    assert ledger.cursors[pass_.INBOX] == 2
    assert "example INBOX: 2 recorded" in capsys.readouterr().err


def test_an_imported_messages_old_filter_block_is_not_this_machines_verdict(monkeypatch, tmp_path):
    old_block = {MARK: "yes", SCORE: "99.00", WITHHELD: "d" * 32, REASON: "infected"}
    read = pass_.read(imported(1, **old_block))
    assert (read.spam, read.score, read.withheld_id, read.reason, read.is_report) == \
        (False, None, None, None, False)
    assert read.received == RECEIVED
    # the same block on a delivered message is read as ever: the control
    assert pass_.read(ordinary(1, **old_block)).spam is True
    archive(monkeypatch, [imported(1, **old_block)])
    linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")])
    pass_.fan_out(ledger, pass_.Domain(1, "example", False), pass_.parse_args([]))
    assert [m[1:4] for m in ledger.messages] == [(None, "delivered", None)]
    assert ledger.links == []


def test_a_live_name_with_import_elsewhere_in_it_is_fanned_out_as_ever(monkeypatch, tmp_path):
    live = ordinary(1, storageid=f"{RECEIVED}.M1P2.host.import,S=12,W=13")
    assert pass_.read(live).received is None
    archive(monkeypatch, [live])
    made = linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")])
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert ledger.links == [(1, 7)] and len(made) == 1


def test_an_imported_name_in_the_quarantine_is_skipped_and_named_never_recorded(
        monkeypatch, tmp_path, capsys):
    archive(monkeypatch, [ordinary(1)], quarantine=[imported(1), ordinary(2, **{WITHHELD: "e" * 32})])
    linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")])
    pass_.fan_out(ledger, DOMAIN, pass_.parse_args([]))
    assert sorted((m[2], m[4]) for m in ledger.messages) == [("delivered", 1), ("withheld", 2)]
    assert ledger.cursors[store.QUARANTINE] == 2
    skipped = [line for line in capsys.readouterr().err.splitlines() if pass_.SKIPPED in line]
    assert len(skipped) == 1 and "example Quarantine UID 1: NotOurs" in skipped[0], skipped


def test_an_imported_uid_recorded_by_hand_links_nobody(monkeypatch, tmp_path):
    archive(monkeypatch, [imported(2), ordinary(5)])
    made = linking(monkeypatch, tmp_path)
    ledger = Ledger(receivers=[(7, "ivan")])
    ledger.cursors[pass_.INBOX] = 5
    pass_.record_one(ledger, DOMAIN, pass_.INBOX, 2, by_hand("--uid", "2"))
    assert [m[6] for m in ledger.messages] == [imported(2)["storageid"]] and ledger.links == [] and made == []


def test_an_imported_row_arrived_when_its_name_says_and_was_recorded_now(database, monkeypatch, tmp_path):
    """On the unit tier's real database, as the pipeline: the two moments, and no delivery."""
    domain = database.value("INSERT INTO domain (label, archive_password_hash) VALUES "
                            "('example', %s) RETURNING id", ("{SHA512-CRYPT}$6$x$" + "x" * 86,))
    database.sql("INSERT INTO account (login, password_hash) VALUES ('ivan', %s)",
                 ("{SHA512-CRYPT}$6$x$" + "x" * 86,))
    database.sql("INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM account "
                 "WHERE login = 'ivan'", (domain,))
    archive(monkeypatch, [imported(1, **{"hdr.date": "Tue, 15 Mar 2016 09:00:00 +0300",
                                         MARK: "yes", SCORE: "12.00"}),
                          ordinary(2)])
    made = linking(monkeypatch, tmp_path)
    numbered(monkeypatch, 111)
    conn = database.connect("pipeline")
    try:
        pass_.fan_out(conn, pass_.Domain(domain, "example", True), pass_.parse_args([]))
        conn.commit()
    finally:
        conn.close()
    rows = database.sql(
        "SELECT archive_base, state, is_spam, spam_score, withheld_id, report_of, "
        "extract(epoch FROM received_at)::bigint, imported_at IS NOT NULL, "
        "imported_at > received_at, message_date = '2016-03-15T06:00:00Z', "
        "(SELECT count(*) FROM delivery d WHERE d.message_id = m.id) "
        "FROM message m ORDER BY id")
    assert rows[0] == (imported(1)["storageid"], "delivered", False, None, None, None, RECEIVED, True, True, True, 0)
    assert rows[1][:6] == (ordinary(2)["storageid"], "delivered", False, None, None, None)
    assert rows[1][7:] == (False, None, None, 1)   # a delivered one, no Date: no import moment, linked
    assert len(made) == 1
    assert database.value("SELECT last_uid FROM pass_cursor WHERE mailbox = 'INBOX'") == 2


def test_a_top_up_put_back_between_two_batches_goes_on_after_the_next_runs_fan_out(
        bulk, monkeypatch):
    """The pass is a oneshot: while a top-up of any size was one transaction, no domain
    fanned out for its length. Put back once the drain's budget is spent, it costs the run
    nothing but that budget and one batch, and the run is not a failed one."""
    world = bulk(5)
    asked = world.ask()
    order = []
    monkeypatch.setattr(pass_, "fan_out",
                        lambda conn, domain, args: order.append((domain.label, world.rows())))
    drain, clock = pass_.requests.drain, iter([0, 0, pass_.requests.DRAIN_BUDGET])
    monkeypatch.setattr(pass_.requests, "drain", lambda conn, context, **how: drain(
        conn, context, clock=lambda: next(clock, 0), **how))
    argv = ["--store-root", str(world.context.store_root), "--etc", str(world.database.etc)]
    # the first run: the budget is spent when its first batch has committed
    assert pass_.main(argv) == 0
    assert world.request(asked)[:2] == ("queued", "2 message(s) linked so far")
    assert pass_.main(argv) == 0
    assert order == [("alpha", 0), ("alpha", 2)]
    assert world.request(asked)[0] == "done" and world.rows() == 5


def example(database):
    """`example` with ivan's mailbox, on the unit tier's real database; the domain's id."""
    domain = database.value("INSERT INTO domain (label, archive_password_hash) VALUES "
                            "('example', %s) RETURNING id", ("{SHA512-CRYPT}$6$x$" + "x" * 86,))
    database.sql("INSERT INTO account (login, password_hash) VALUES ('ivan', %s)",
                 ("{SHA512-CRYPT}$6$x$" + "x" * 86,))
    database.sql("INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM account "
                 "WHERE login = 'ivan'", (domain,))
    return domain


def tick_on(database, domain):
    conn = database.connect("pipeline")
    try:
        pass_.fan_out(conn, pass_.Domain(domain, "example", True), pass_.parse_args([]))
        conn.commit()
    finally:
        conn.close()


def test_a_sender_the_database_refuses_is_recorded_without_its_display_fields(
        database, monkeypatch, tmp_path, capsys):
    """A lone surrogate, which the driver will not encode, in an address: the message is
    recorded without its subject, sender and date, and linked, instead of being skipped
    for a field only a screen reads. Its neighbour is recorded whole."""
    domain = example(database)
    archive(monkeypatch, [ordinary(1, **{"hdr.subject": "Invoice", "hdr.from":
                                         "olga\udcff@example.org", "hdr.date":
                                         "Tue, 15 Mar 2016 09:00:00 +0300"}),
                          ordinary(2, **{"hdr.subject": "fine"})])
    made = linking(monkeypatch, tmp_path)
    numbered(monkeypatch, 111)
    tick_on(database, domain)
    rows = database.sql("SELECT message_id_header, subject, sender, message_date, "
                        "(SELECT count(*) FROM delivery d WHERE d.message_id = m.id) "
                        "FROM message m ORDER BY id")
    assert rows == [("<m1@example.org>", None, None, None, 1),
                    ("<m2@example.org>", "fine", None, None, 1)]
    assert len(made) == 2
    err = capsys.readouterr().err
    assert pass_.SKIPPED not in err
    assert "example INBOX UID 1: recorded without its subject, sender and date, which the " \
        "database refused: UnicodeEncodeError" in err


def test_a_message_id_the_driver_cannot_encode_is_recorded_with_that_character_replaced(
        database, monkeypatch, tmp_path, capsys):
    """Skipped before, and the command its line named failed the same way: the retry without
    the fields a screen reads keeps the Message-ID."""
    domain = example(database)
    archive(monkeypatch, [ordinary(1, **{"hdr.message-id": "<a\udcffb@example.org>", "hdr.subject": "Invoice"})])
    linking(monkeypatch, tmp_path)
    numbered(monkeypatch, 111)
    tick_on(database, domain)
    assert database.sql("SELECT message_id_header, subject FROM message") == [("<a\ufffdb@example.org>", "Invoice")]
    assert pass_.SKIPPED not in capsys.readouterr().err


def test_a_withheld_message_recorded_after_its_report_is_what_the_report_points_at(
        database, monkeypatch, tmp_path, capsys):
    """The report was recorded while its withheld message was not (skipped, then recorded
    later): the report's row points at nothing until the message's row is written, and
    then at it, so a release takes the report away."""
    domain = example(database)
    report_of = {"hdr.message-id": "<w1@example>", REASON: "Eicar-Signature", WITHHELD: "w1"}
    withheld = record(uid="1", storageid="1795000001.M9P1.example,S=10,W=10",
                      **{"hdr.message-id": "<virus@example.org>", WITHHELD: "w1", REASON: "none"})
    archive(monkeypatch, [ordinary(1, **report_of)])
    linking(monkeypatch, tmp_path)
    numbered(monkeypatch, 111)
    tick_on(database, domain)
    assert database.value("SELECT report_of FROM message") is None
    assert "the report of withheld w1 has no message to point at" in capsys.readouterr().err

    archive(monkeypatch, [ordinary(1, **report_of)], quarantine=[withheld])
    tick_on(database, domain)
    found = database.one("SELECT r.report_of = w.id, w.state, w.withheld_id FROM message r, "
                         "message w WHERE r.state = 'delivered' "
                         "AND w.state = 'withheld'")
    assert found == (True, "withheld", "w1")


def test_a_report_recorded_after_its_message_was_released_reaches_nobody(database, monkeypatch, tmp_path):
    """The withheld message was recorded in one tick and released; its report, filed between
    the readings of the two folders, came in a later one: everybody was told that a message
    they have is withheld."""
    domain = example(database)

    def filed(number):
        return (ordinary(number, **{"hdr.message-id": f"<w{number}@example>", REASON: "Eicar-Signature",
                                    WITHHELD: f"w{number}"}),
                record(uid=str(number), storageid=f"179500000{number}.M9P1.example,S=10,W=10",
                       **{"hdr.message-id": f"<virus{number}@example.org>", WITHHELD: f"w{number}",
                          REASON: "none"}))
    (first, released), (second, withheld) = filed(1), filed(2)
    made = linking(monkeypatch, tmp_path)
    numbered(monkeypatch, 111)
    archive(monkeypatch, [], quarantine=[released, withheld])
    tick_on(database, domain)
    database.sql("UPDATE message SET state = 'released' WHERE withheld_id = 'w1'")

    archive(monkeypatch, [first, second], quarantine=[released, withheld])
    tick_on(database, domain)
    assert database.sql(
        "SELECT o.withheld_id, o.state, (SELECT count(*) FROM delivery d WHERE d.message_id = r.id) "
        "FROM message r JOIN message o ON o.id = r.report_of ORDER BY r.id") == [
            ("w1", "released", 0), ("w2", "withheld", 1)]   # the second is the control
    assert len(made) == 1
