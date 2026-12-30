"""What every handler of a request works with, and the drain that calls it.

The request itself, where a handler works (`Context`), the readings of a payload, the
journal row, the waits for another program's lock, and what a request that fails takes
back. The queue is `requests.py`; the handlers are in `linking.py`, `deletions.py` and
`provider.py`, and none of them is imported here.

⛔ EVERY WAIT FOR A LOCK HAS A BOUND: the longest the holder may hold the lock, the
import's a minute. A holder past it is not running - an import suspended in a terminal, a
process stopped - and waiting on would hold the queue, and in the pass every domain's
fan-out, until the unit's timeout. The request fails saying who holds the lock, and the
queue goes on.

⛔ THE JOURNAL ROW NAMES THE ADMINISTRATOR WHO ASKED, NOT THE DAEMON, carries
the request's own break-glass flag, and carries `request_id`, so the journal screen's
join finds the outcome the drain wrote on the request row. A request naming nobody
fails rather than being journaled as the pipeline's own act.
"""

import datetime
import json
import os
import shutil
import sys
from functools import partial
from pathlib import Path
from typing import NamedTuple

from maildivvy.backup import status as backup_status
from maildivvy.fetch import locks, runner, snapshot
from maildivvy.lib import fetchpaths, store

REASON_MAX = 2000        # what `request.result` keeps of a failure
# ⛔ NO HANDLER WAITS FOR A LOCK WITHOUT A BOUND. Each lock another program holds is
# waited for no longer than that program may hold it; past that the holder is not running
# (an import suspended in a terminal, a process stopped) and the request fails saying so,
# and the queue goes on. The import stops within seconds of seeing a deletion or a transfer
# asked for, and the interface holds the last-administrator lock for one statement or two; a
# collection holds the fetch's lock for its timeout and the delivery in hand after it, a
# slice the snapshot's for its length and the message in hand.
IMPORT_WAIT = 60         # seconds
ADMIN_WAIT = 60
FETCH_WAIT = runner.DEFAULT_TIMEOUT + runner.STOP_GRACE + 60
SNAPSHOT_WAIT = snapshot.SLICE_SECONDS + snapshot.GRACE + 60
LOCK_NOT_AVAILABLE = "55P03"   # the SQLSTATE of a wait past `lock_timeout`

MAILBOX_ROW = """
    SELECT m.id, a.login, d.label, m.as_of, m.domain_id
      FROM mailbox m JOIN account a ON a.id = m.account_id JOIN domain d ON d.id = m.domain_id
     WHERE m.id = %s
"""


class RequestFailed(Exception):
    """Ends the request `failed`, with this text as the reason the interface shows."""


class Context(NamedTuple):
    """Where the handlers work. The product fixes its layout; none of this is a setting."""

    store_root: Path = store.STORE_ROOT
    index_root: Path = store.INDEX_ROOT
    fetch_state_root: Path = fetchpaths.STATE_DIR
    snapshot_root: Path = store.SNAPSHOT_ROOT   # the IMAP mailboxes' snapshots
    fetch_runner: Path = fetchpaths.BINDIR / "maildivvy-fetch"
    # What the newest backup run left for the rest of the machine.
    backup_status: Path = backup_status.STATUS
    # The names THIS request made, each one new. `drain` gives every request
    # a list of its own and takes them back when the request fails; None is no record.
    made: list | None = None
    # The renames THIS request made, `(from, to)` in their order: taken back with its names
    # when it fails.
    moved: list | None = None
    # Those among them that are to go, removed once the request has committed: a
    # name in its maildir's `tmp/`, which no client is shown, or a fetch state directory.
    aside: list | None = None
    # What THIS request's deletion leaves to after its commit: `[label, account]`
    # for a mailbox's three directories, `[label, None]` for the domain's own, in the
    # order they go. `drain` gives every request a list of its own.
    gone: list | None = None
    # Called between two batches of a top-up or a connect with the cursor and the count so
    # far: `drain`'s commits the batch and reads its budget. None links
    # everything in the caller's one transaction.
    batch: object | None = None
    # The year folders THIS run of a request made and subscribed, `(login, folder)` each:
    # once a run, not once a message. `drain` gives every request a set of its
    # own; None asks Dovecot for each message.
    folders: set | None = None


class Request(NamedTuple):
    """One claimed row. `asked_by` and `break_glass` are columns, never payload."""

    id: int
    kind: str
    target: str | None
    payload: dict
    asked_by: str
    break_glass: bool


class Mailbox(NamedTuple):
    id: int
    account: str
    label: str
    as_of: datetime.datetime
    domain_id: int

    @property
    def login(self):
        return f"{self.account}@{self.label}"


# --- small readings -------------------------------------------------------------------------------


def need(payload, key):
    value = (payload or {}).get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise RequestFailed(f"the request names no {key}")
    return value


def need_int(payload, key):
    try:
        return int(need(payload, key))
    except (TypeError, ValueError):
        raise RequestFailed(f"{key} {(payload or {}).get(key)!r} is not a row id") from None


def need_date(payload, key):
    """One end of a top-up's range: a calendar date, never an instant."""
    value = need(payload, key)
    if isinstance(value, datetime.datetime):
        raise RequestFailed(f"{key} {value.isoformat()} is an instant; both ends of a "
                            "range are calendar days")
    if isinstance(value, datetime.date):
        return value
    try:
        return datetime.date.fromisoformat(str(value))
    except ValueError:
        raise RequestFailed(f"{key} {value!r} is not a calendar date") from None


def one(cur, sql, params, complaint):
    cur.execute(sql, params)
    row = cur.fetchone()
    if row is None:
        raise RequestFailed(complaint)
    return row


def mailbox_row(cur, mailbox_id):
    return Mailbox(*one(cur, MAILBOX_ROW, (mailbox_id,), f"no mailbox {mailbox_id}"))


def text(value):
    """A journal detail is timestamps, counts and words; `json.dumps` refuses a date."""
    if isinstance(value, (datetime.date, datetime.datetime)):
        return value.isoformat()
    return value


def journal(cur, request, action, target, detail):
    """One journal row for what this request did.

    The actor is the administrator the request names, never this daemon, and the
    break-glass flag is the request's own: a flag dropped here records a break-glass act
    as an ordinary one. `request_id` is what the journal screen joins the outcome by.
    """
    actor = (request.asked_by or "").strip()
    if not actor:
        raise RequestFailed("the request names no administrator, and the journal row for "
                            "what it does must name the person who asked")
    cur.execute(
        "INSERT INTO audit (actor, action, target, detail, break_glass, request_id) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (actor, action, target, json.dumps({k: text(v) for k, v in detail.items()}),
         bool(request.break_glass), request.id))


# --- the waits for another program's lock ------------------------------------------------


def wait_for(cur, take, bound, held):
    """`take(cur)` - one blocking lock - waited for `bound` seconds at most.

    `held` says who holds it and what to do, as the refusal's first words. The bound is
    this statement's alone: it is set back to the session's before anything else runs.
    """
    cur.execute("SET LOCAL lock_timeout = %s", (f"{int(bound)}s",))
    try:
        take(cur)
    except Exception as err:
        if getattr(err, "pgcode", None) == LOCK_NOT_AVAILABLE:
            raise RequestFailed(f"{held}; it was not let go within {int(bound)} s, and "
                                "nothing was changed") from None
        raise
    cur.execute("SET LOCAL lock_timeout TO DEFAULT")


def wait_for_import(cur, domain_id):
    """The import of this domain, waited for under its bound."""
    wait_for(cur, partial(locks.xact_lock, mailbox_id=domain_id, namespace=locks.IMPORT),
             IMPORT_WAIT, "an import of this domain holds its lock: stop it (or let it end), "
             "then ask again")


# --- what a request that fails takes back ---------------------------------------------------------


def take_back(made):
    """Remove the names a failed request made; returns a complaint, or None.

    The request's rows are rolled back, so a name it made accounts for nothing: for a
    release it is a withheld message in a person's mailbox. Only names this request
    created are here - one that was already there is somebody's, and stays - and, of a
    request that links in batches, only those no commit accounts for yet. A person
    may have read the message in the seconds between, which moves the name to `cur/`
    with flags after it, or flagged an imported one named in `cur/` already; only
    when the name is gone is it looked for there, by its base name.
    """
    left, touched, gone = [], [], {}
    for path in map(Path, reversed(made)):
        try:
            path.unlink()
            touched.append(path.parent)
        except FileNotFoundError:
            gone.setdefault(path.parent.parent / "cur", set()).add(store.base_name(path))
        except OSError as err:
            left.append(f"{path}: {err}")
    # ⛔ Each `cur/` is listed once for all its names, and after every one was looked for in
    # its own place: a listing takes up to a second in a large folder and a batch is
    # thousands of names; and a name moved after a listing would not be in it.
    for read, names in gone.items():
        while names:                 # again only for a name renamed since the listing
            try:
                there = os.listdir(read) if read.is_dir() else []
            except OSError as err:
                left += [f"{read / base}: {err}" for base in sorted(names)]
                break
            renamed = set()
            for name in there:
                base, info = store.name_parts(name)
                if base not in names or info is None:
                    continue
                try:
                    (read / name).unlink()
                    touched.append(read)
                except FileNotFoundError:
                    renamed.add(base)
                except OSError as err:
                    left.append(f"{read / name}: {err}")
            names = renamed
    try:
        store.fsync_dirs(touched)
    except OSError as err:
        left.append(f"fsync: {err}")
    made.clear()
    return (f"{len(left)} name(s) it made could not be taken back: " + "; ".join(left)
            if left else None)


def move_back(moved):
    """Undo the renames of a failed request, the newest first; returns what to say of them,
    or None when there were none. A name that something else has taken in between
    is somebody's: what was moved from it stays where it is, and is named."""
    if not moved:
        return None
    left, touched = [], []
    for source, destination in reversed(moved):
        try:
            os.rename(destination, source)
            touched += [Path(source).parent, Path(destination).parent]
        except OSError as err:
            left.append(f"{destination}: {err}")
    try:
        store.fsync_dirs(touched)
    except OSError as err:
        left.append(f"fsync: {err}")
    moved.clear()
    return (f"{len(left)} of what it moved could not be put back: " + "; ".join(left)
            if left else "what it had moved is put back")


def undo(context):
    """Take back what a failed request made and moved; what to add to its reason."""
    return [said for said in (take_back(context.made), move_back(context.moved)) if said]


def put_aside(path, aside, context):
    """Rename what this request removes: put back when it fails, removed once it has
    committed (`remove_aside`)."""
    os.rename(path, aside)
    context.moved.append((path, aside))
    context.aside.append(aside)


def remove_aside(aside):
    """Remove what a request that has committed set aside. ⚠️ One that cannot be removed is
    said and left: nothing reads it, and Dovecot itself clears a `tmp/` file after 36 hours."""
    for path in aside:
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        except OSError as err:
            sys.stderr.write(f"maildivvy-pass: {path} could not be removed: {err}\n")
