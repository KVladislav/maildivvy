"""The handlers that ask a provider, or wait for a program that does.

`refetch`, `test_credential` and `activate_external_mailbox` run the fetch runner;
`delete_external_mailbox`, `discard_snapshot` and `carry_uid_list` take its lock or a
snapshot's. They are the kinds of `requests.PROVIDER`, drained beside the pass in a
service of their own, and none of them reads a message row.

⛔ DELETING A PROVIDER MAILBOX TAKES THE FETCHER'S OWN LOCK, BLOCKING. The
runner renders every configuration from rows it read at the start of its run, so a
deletion that lands two seconds into a run has the state directory written back a
second later and the state outlives the row (measured on the predecessor). The
namespace is `fetch/locks.py`'s, imported, never spelt a second time. It
takes the snapshot's own lock after it, blocking too, and removes the mailbox's snapshot
with its fetch state; a discard of a snapshot takes that lock blocking as well,
so it waits for the slice in progress, and is a provider kind for it.
"""

import contextlib
import subprocess
import sys
from functools import partial
from pathlib import Path

from maildivvy.backup import status as backup_status
from maildivvy.fanout.handling import (FETCH_WAIT, SNAPSHOT_WAIT, RequestFailed, journal,
                                       move_back, need_int, one, put_aside, remove_aside,
                                       wait_for)
from maildivvy.fetch import locks, runner, snapshot
from maildivvy.fetch import state as state_file
from maildivvy.lib import fetchpaths

DETAIL_MAX = 300         # of another program's output, in a journal detail

AUTH_TIMEOUT = 600       # four commands with a provider that may answer slowly
# ⛔ The runner's own bound on that check, well under this process's bound on the runner: a
# server that says nothing is a verdict only the runner writes, and one ended first writes none.
CHECK_TIMEOUT = 300
REFETCH_TIMEOUT = 1800   # a whole mailbox may be retrieved

# --- what waits for a collection or a snapshot's slice --------------------------------------------


def delete_external_mailbox(cur, request, context):
    """The provider mailbox in front of a domain; the domain and its archive stay.

    The domain's mapping is cleared FIRST: the key is ON DELETE RESTRICT, so a delete
    that has not unmapped is refused rather than cascaded. The fetcher's state
    lives outside the store, so no cascade reaches it and it is removed here, under the
    fetcher's own lock taken blocking. So is an IMAP mailbox's
    snapshot, under the snapshot's own lock, taken blocking after the fetcher's: a slice
    in progress is waited for, and none starts until this drain commits.

    ⛔ THE SNAPSHOT GOES BEFORE THE DOMAIN'S ROW IS TOUCHED: gigabytes, and every insert that
    refers to the domain waits for that row, the pass's with every domain after it.
    The fetcher's state goes last and is set aside, not removed, until the commit: a mailbox
    that stays without its list of what was collected is fetched whole again, to everybody.
    """
    rid = need_int(request.payload, "external_mailbox_id")
    (canonical,) = one(cur, "SELECT address_canonical FROM external_mailbox WHERE id = %s",
                       (rid,), f"no external mailbox {rid}")
    # ⛔ HELD UNTIL THIS DRAIN COMMITS: a transaction-level advisory lock, so
    # the fetcher cannot take the lock back between the removal and the commit and rewrite
    # the state directory this handler is deleting. It is released by drain's commit or
    # rollback, never here.
    wait_for(cur, partial(locks.xact_lock, mailbox_id=rid), FETCH_WAIT,
             "a collection of this mailbox holds the fetch's lock for longer than one may run")
    wait_for(cur, partial(locks.xact_lock, mailbox_id=rid, namespace=locks.SNAPSHOT),
             SNAPSHOT_WAIT, "a slice of its snapshot holds the snapshot's lock for longer than "
             "one may run")
    snapshot_removed = snapshot.discard(rid, context.snapshot_root)
    cur.execute("UPDATE domain SET external_mailbox_id = NULL WHERE external_mailbox_id = %s",
                (rid,))
    unmapped = cur.rowcount
    cur.execute("DELETE FROM external_mailbox WHERE id = %s", (rid,))
    state, aside = state_and_aside(rid, request.id, context)
    removed = state.exists()
    if removed:
        put_aside(state, aside, context)
    for root in (context.fetch_state_root, context.snapshot_root):
        with contextlib.suppress(OSError):   # one run's order, whatever becomes of the deletion
            fetchpaths.began(root, rid).unlink()
    journal(cur, request, "delete_external_mailbox", canonical,
            {"domains_unmapped": unmapped, "fetch_state_removed": removed,
             "snapshot_removed": snapshot_removed})
    return (f"deleted the external mailbox {canonical} and its fetcher state"
            + (" and snapshot" if snapshot_removed else "")
            + f"; {unmapped} domain(s) unmapped, their archives kept")


def state_and_aside(mailbox_id, request_id, context):
    """A mailbox's fetch state, and its name from the deletion's rename until its commit."""
    state = Path(fetchpaths.state_dir(context.fetch_state_root, mailbox_id))
    return state, state.with_name(f"{state.name}.{request_id}")


def settle_state(request_id, payload, committed, context):
    """The fetch state a stopped run's deletion had set aside: removed when its commit is
    there, and put back when it is not, since the mailbox stays. A collection that
    began meanwhile has a list of its own by then: this one is left, and that is said."""
    state, aside = state_and_aside(payload.get("external_mailbox_id"), request_id, context)
    if not aside.exists():
        return
    if committed:
        remove_aside([aside])
    else:
        sys.stderr.write(f"maildivvy-pass: request {request_id}: {move_back([(state, aside)])}\n")


DISCARDED = "DELETE FROM external_mailbox_snapshot WHERE external_mailbox_id = %s"


def discard_snapshot(cur, request, context):
    """An IMAP mailbox's snapshot removed, its row with it.

    ⛔ THE SNAPSHOT'S LOCK, TAKEN BLOCKING AND HELD UNTIL THIS DRAIN COMMITS: a slice in
    progress is waited for, up to its own bound, and none starts until the commit, so no
    slice writes the tree back while it goes. Slices run back to back, so a lock taken only
    if free would refuse almost every discard of a snapshot under way; the wait is why this
    is a `PROVIDER` kind, drained beside the pass. The row is read under the lock, so the
    journal names the status the discard ended.
    """
    rid = need_int(request.payload, "external_mailbox_id")
    wait_for(cur, partial(locks.xact_lock, mailbox_id=rid, namespace=locks.SNAPSHOT),
             SNAPSHOT_WAIT, "a slice of the snapshot holds its lock for longer than one may run")
    canonical, status = one(cur, "SELECT e.address_canonical, s.status FROM external_mailbox e "
                                 "LEFT JOIN external_mailbox_snapshot s "
                                 "ON s.external_mailbox_id = e.id WHERE e.id = %s", (rid,),
                            f"no external mailbox {rid}")
    removed = snapshot.discard(rid, context.snapshot_root)
    cur.execute(DISCARDED, (rid,))
    journal(cur, request, "discard_snapshot", canonical, {"status": status, "removed": removed})
    return (f"discarded the snapshot of {canonical}" if removed else
            f"{canonical} had no snapshot on disk; none is asked for any more")


def pair(payload, key):
    """`(host, login)` of a list's payload, `{"host": ..., "login": ...}` under `key`."""
    value = payload.get(key)
    if not (isinstance(value, dict) and all(isinstance(value.get(name), str) and value[name]
                                            for name in ("host", "login"))):
        raise RequestFailed(f"the request names no {key} host and login")
    return value["host"], value["login"]


def carry_uid_list(cur, request, context):
    """What a POP3 mailbox's new host and login does to its lists of collected messages.

    mpop keeps one list per host and login. The same mailbox at a new server name has its
    list moved there (`before`, `after`): mpop starts an empty one for a pair it has not
    seen, so the next fetch would take everything the provider holds again. One to collect
    anew has the list it left at that pair before removed (`drop`), or mpop would skip
    every message it names. The fetch's own lock is taken blocking and held until this
    drain commits, as a deletion holds it: no run reads the file half written,
    and the runner collects nothing of the mailbox while this request waits. The file is
    mpop's, written by `fetch/state.py`'s rules.
    """
    rid = need_int(request.payload, "external_mailbox_id")
    anew = "drop" in request.payload
    before, after = (None, pair(request.payload, "drop")) if anew else (
        pair(request.payload, "before"), pair(request.payload, "after"))
    wait_for(cur, partial(locks.xact_lock, mailbox_id=rid), FETCH_WAIT,
             "a collection of this mailbox holds the fetch's lock for longer than one may run")
    (canonical,) = one(cur, "SELECT address_canonical FROM external_mailbox WHERE id = %s",
                       (rid,), f"no external mailbox {rid}")
    # The pairs are the ones the person named, whatever the row says now: a second new
    # server saved since has its own request, which goes on from `after` in turn.
    folder = fetchpaths.state_dir(context.fetch_state_root, rid)
    try:
        listed = state_file.drop(folder, after) if anew else state_file.carry(folder, before, after)
    except (OSError, state_file.StateError) as err:
        raise RequestFailed(f"the list of {canonical} could not be {'dropped' if anew else 'carried'}: "
                            f"{err}") from None
    named = {"after": {"host": after[0], "login": after[1]}}
    if anew:
        journal(cur, request, "carry_uid_list", canonical, {**named, "dropped": listed})
    else:
        journal(cur, request, "carry_uid_list", canonical,
                {"before": {"host": before[0], "login": before[1]}, **named, "carried": listed})
    host, login = after if anew else before
    if not listed:
        return (f"{canonical} had no list of collected messages for {host} as {login}; "
                "the next fetch collects everything the provider offers")
    if anew:
        return (f"dropped the {listed} identifier(s) collected from {host} as {login} before; "
                "the next fetch collects everything the provider offers")
    return (f"carried {listed} identifier(s) of {canonical} from {host} to {after[0]}; "
            "the next fetch collects only what is new")


# --- what runs the fetch runner -------------------------------------------------------------------


def run_runner(context, argv, timeout, what):
    """The fetch runner, run as this process's own user. Its stderr is what a failure says. A
    pause recorded meanwhile waits for this process, and so for that one."""
    try:
        return subprocess.run([str(context.fetch_runner), "--for-a-request", *argv], capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RequestFailed(f"{what} did not finish in {timeout} s") from None
    except OSError as err:
        raise RequestFailed(f"{what} could not be run: {err}") from None


def last_line(done):
    lines = (done.stderr or "").strip().splitlines() or ["no output"]
    return lines[-1][:DETAIL_MAX]


def refetch(cur, request, context):
    """Collect one external mailbox now, instead of waiting for the timer."""
    rid = need_int(request.payload, "external_mailbox_id")
    canonical, state = one(cur, "SELECT address_canonical, state FROM external_mailbox WHERE id = %s",
                           (rid,), f"no external mailbox {rid}")
    if state != "active":
        raise RequestFailed(f"{canonical} is {state}; a fetch of it would collect nothing")
    done = run_runner(context, ["--only", str(rid)], REFETCH_TIMEOUT, "the fetch")
    if done.returncode == runner.EX_TEMPFAIL:
        raise RequestFailed(f"a collection of {canonical} was already running, so this one "
                            "collected nothing; ask again")
    if done.returncode != 0:
        raise RequestFailed(f"the fetch of {canonical} failed: {last_line(done)}")
    journal(cur, request, "refetch", canonical, {"result": "ok"})
    return f"collected {canonical}"


def check_credential(cur, rid, context, start_mark=False):
    """Run the password check and read its verdict BACK OFF THE ROW.

    ⛔ Never from the exit code: a credential the provider refused and a runner that
    could not reach the row at all both exit non-zero, and the first is a perfectly good
    measurement. ⚠️ The stamp is COMPARED, not merely checked for NULL - a row tested
    last week would otherwise read that verdict as this run's, which is "reported
    success having measured nothing" arriving by the other door. The runner writes the
    columns on its own connection, so they survive this handler's rollback.
    """
    # ⛔ THE VERDICT MUST BE ABOUT THE CREDENTIAL STILL ON THE ROW. The check
    # runs in a separate process on its own connection, so the test and whatever this
    # handler does next (the activation) are separate transactions, and the credential or
    # the POP3 server could change in between. What the check was about is read BEFORE it
    # runs; afterwards the row is LOCKED and read again, and any difference refuses the
    # request, so a mailbox is never switched on against a credential the provider was
    # never asked about. The lock is held until this handler commits, so nothing changes
    # between that comparison and the switch. ⚠️ Never locked BEFORE the check: the runner
    # locks this same row before it sets a mark, and would wait on it for ever.
    # `start_mark` is the activation's: the runner's check then also sets an IMAP row's mark
    # where the INBOX stands, on the row it logged in to, before this compares.
    canonical, before = one(cur, "SELECT e.address_canonical, run.last_test_at "
                                 "FROM external_mailbox e JOIN external_mailbox_run run "
                                 "ON run.external_mailbox_id = e.id WHERE e.id = %s", (rid,),
                            f"no external mailbox {rid}")
    tested = one(cur, runner.TESTED_AGAINST, (rid,), f"no external mailbox {rid}")
    done = run_runner(context, ["--auth-only", "--only", str(rid), "--timeout", str(CHECK_TIMEOUT)]
                      + (["--start-mark"] if start_mark else []), AUTH_TIMEOUT,
                      "the credential check")
    status, detail, after = one(cur, "SELECT run.last_test_status, run.last_test_detail, "
                                     "run.last_test_at FROM external_mailbox e "
                                     "JOIN external_mailbox_run run ON run.external_mailbox_id = e.id "
                                     "WHERE e.id = %s FOR UPDATE OF e", (rid,),
                                f"no external mailbox {rid}")
    # asked first: a password cleared meanwhile takes the answer with it (the schema's
    # trigger), and that is no check that measured nothing
    if tuple(one(cur, runner.TESTED_AGAINST, (rid,),
                 f"no external mailbox {rid}")) != tuple(tested):
        raise RequestFailed(f"the password, the protocol or the server of {canonical} changed "
                            "while it was being checked, so the answer is about the old one; "
                            "nothing was switched on - check it again")
    if status is None or after == before:
        raise RequestFailed(f"the credential check of {canonical} measured nothing (the "
                            f"runner exited {done.returncode}): {last_line(done)}")
    return canonical, status, detail


def test_credential(cur, request, context):
    """What the provider says about a saved password - and a refusal IS an answer.

    This request ends `done` whatever the provider said, because the question was asked
    and answered; only a check that could not be performed fails.
    """
    rid = need_int(request.payload, "external_mailbox_id")
    canonical, status, detail = check_credential(cur, rid, context)
    journal(cur, request, "test_credential", canonical, {"status": status, "detail": detail})
    return f"the provider answered {status} for {canonical}"


# ⛔ A DISABLE AFTER THE ENABLE WAS ASKED WINS, whatever the row said then: a person who sees
# *Disabled.* has stopped the mailbox, and an enable that was still on its way began collecting
# from it, with the provider deleting mail past the window. The interface stamps the row for
# it though it was disabled already (`screens/external.py`).
OVERTAKEN = """
    SELECT e.address_canonical, e.state_changed_by FROM external_mailbox e, request r
     WHERE e.id = %s AND r.id = %s AND e.state = 'deactivated' AND e.state_changed_at > r.created_at
"""


def not_overtaken(cur, rid, request):
    """Fail the enable a person has disabled the mailbox after."""
    cur.execute(OVERTAKEN, (rid, request.id))
    found = cur.fetchone()
    if found:
        canonical, by = found
        raise RequestFailed(f"{canonical} is still deactivated: {by} disabled it after this was "
                            "asked")


def activate_external_mailbox(cur, request, context):
    """Enabling is ONE act, and the provider decides whether it happens.

    There is no test-then-switch-on pair: a switch that can be thrown without the
    provider agreeing is how a mailbox comes up active and collecting nothing. On
    anything but `ok` the row stays deactivated with the runner's reason on it, and this
    request finishes `failed`. ⚠️ Two journal rows on success, the check and the enable,
    so the journal can answer "was the password ever tried".

    ⚠️ AND NONE AT ALL ON A REFUSAL: this handler's transaction is rolled back, so a row
    written before the refusal would go with it. What records a refused enable is the
    request's own outcome and the three `last_test_*` columns, which the runner wrote on
    its own connection. A separate `test_credential` request ends `done`, and
    that one does journal what the provider said. An IMAP mailbox's mark is the runner's
    too: its check set it with a journal row of its own, so a refusal after it
    leaves the mark where the INBOX stood, and the next activation keeps it.
    """
    rid = need_int(request.payload, "external_mailbox_id")
    not_overtaken(cur, rid, request)   # before the provider is asked, or an IMAP mark set
    # ⛔ NO BACKUP, NO ENABLE. The window deletes at the provider from the
    # first run, so from here this machine is the only holder of the address's mail; the
    # source enabled deletion twice with no backup anywhere. Asked before the provider is,
    # since nothing would come of its answer.
    missing = backup_status.problem(context.backup_status)
    if missing:
        canonical, = one(cur, "SELECT address_canonical FROM external_mailbox WHERE id = %s",
                         (rid,), f"no external mailbox {rid}")
        raise RequestFailed(f"{canonical} is still deactivated: {missing}. Enabling it lets "
                            "the provider delete mail past its window, and nothing would "
                            "hold a copy")
    # the activation's check is the one that sets an IMAP mailbox's mark
    canonical, status, detail = check_credential(cur, rid, context, start_mark=True)
    if status != "ok":
        raise RequestFailed(f"the provider did not accept the credential for {canonical} "
                            f"({status}): {detail or 'no message'} - it is still deactivated")
    # ⛔ again, on the row the check has locked: the provider may take minutes to answer
    not_overtaken(cur, rid, request)
    journal(cur, request, "test_credential", canonical, {"status": status, "detail": detail})
    cur.execute("UPDATE external_mailbox SET state = 'active', state_changed_at = now(), "
                "state_changed_by = %s WHERE id = %s", (request.asked_by, rid))
    journal(cur, request, "activate_external_mailbox", canonical, {"state": "active"})
    return f"the provider accepted the credential for {canonical}; it is active"
