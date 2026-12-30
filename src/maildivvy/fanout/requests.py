"""The queue the administration interface writes, performed here by the pass.

The interface changes rows; everything that touches a disk is a request row it queues
and this module performs. The pass drains the queue at the end of its own
run, after the fan-out and never before it.

This module is the queue: the claim, the transactions, the outcome and the drain. A
kind's handler (`HANDLERS`) is in one of three: `linking.py` makes mailboxes and gives
them mail, `deletions.py` takes a mailbox, a person or a domain away and holds the second
step after the commit, and `provider.py` asks a provider or waits for one. What they
all work with is `handling.py`.

⛔ A REQUEST THAT WAITS ON A PROVIDER NEVER HOLDS THE FAN-OUT. The kinds of
`PROVIDER` run the fetch runner or wait for its lock or a snapshot's, for up to half an
hour; the pass is a oneshot, so while it waited no domain was fanned out. They are drained
by `maildivvy-pass --provider-requests`, in a unit of its own beside the pass, and the pass
drains every other kind. None of them reads a message row, which is what
orders behind the fan-out.

⛔ ONE REQUEST PER TRANSACTION, IN THREE. The claim commits on its own, so a
handler that dies cannot un-claim a request and spin on it; the handler runs in a
transaction of its own; and the outcome is written in a further transaction, AFTER the
rollback, so the reason survives the failure that produced it. An unknown kind is a
failed request, never a silently skipped one.

⛔ A TOP-UP AND A CONNECT LINK IN BATCHES, EACH ITS OWN TRANSACTION. The selector
skips every message that already has a delivery row, so these two kinds go on from where
they stopped and gain nothing from being one transaction of any size: 500,000 names were
one of ten minutes, during which no domain fanned out (measured). A batch is its names,
their directories' fsync, its rows and its commit, with the count so far written on the
request in the same transaction. Between two batches the drain's budget is read: past
it the request goes back to `queued`, where its age keeps its place, and the next run
fans out before it goes on. A failure takes back the names of the batch under way and
nothing a commit accounts for. Every other kind stays one transaction.

⛔ THE NAMES GO WITH THE ROWS, WHATEVER THE CONNECTION DOES. When the
handler raised, nothing of its transaction is committed and the names it made go, though
the rollback itself raises on a connection that died. When the COMMIT raised, its
transaction may be there all the same: whether it is, is read off the request's row
(`landed`) before any name is touched, because a row whose name was taken back is the
defect nothing reports. The outcome is written on a second connection when the first
is lost, and the drain ends there.
"""

import itertools
import json
import sys
import time
from functools import partial

from maildivvy.fanout.deletions import (CLEAR, LEAVE, LEFT, after_commit, close_sessions,
                                        delete_account, delete_domain, delete_mailbox,
                                        remove_left)
from maildivvy.fanout.handling import (REASON_MAX, Context, Request, RequestFailed,
                                       remove_aside, undo)
from maildivvy.fanout.linking import (LEFT_BY, connect, create_domain, create_mailbox, deliver_one,
                                      progress, put_back_left, release, so_far, top_up, transfer)
from maildivvy.fanout.provider import (activate_external_mailbox, carry_uid_list,
                                       delete_external_mailbox, discard_snapshot, refetch,
                                       settle_state, test_credential)
from maildivvy.lib import db

# ⛔ The pass's drain claims no new request once it has drained this long: every
# domain's fan-out waits for the drain to end, since the next tick of the pass's timer
# starts only once this run is over. A top-up or a connect reads it between two batches
# and goes back in the queue past it; a request of any other kind runs to its end.
# Past it a run still links one batch of the oldest top-up, when none had its turn in it.
DRAIN_BUDGET = 120       # seconds

# The kinds that wait on a provider: they run the fetch runner, or take its lock or the
# snapshot's blocking. Drained beside the pass, never by it.
PROVIDER = frozenset({"refetch", "test_credential", "activate_external_mailbox",
                      "delete_external_mailbox", "discard_snapshot", "carry_uid_list"})

HANDLERS = {
    "create_domain": create_domain,
    "create_mailbox": create_mailbox,
    "connect": connect,
    "top_up": top_up,
    "deliver_one": deliver_one,
    "release": release,
    "delete_account": delete_account,
    "delete_mailbox": delete_mailbox,
    "delete_external_mailbox": delete_external_mailbox,
    "delete_domain": delete_domain,
    "transfer": transfer,
    "refetch": refetch,
    "test_credential": test_credential,
    "activate_external_mailbox": activate_external_mailbox,
    "discard_snapshot": discard_snapshot,
    "carry_uid_list": carry_uid_list,
    "close_sessions": close_sessions,
}

# --- the queue itself -------------------------------------------------------------------

# SKIP LOCKED: a second drainer takes the next row rather than waiting for this one.
# The second condition picks the drainer's half of the kinds: `PROVIDER`'s, or every
# other kind, an unknown one included, so that one is claimed and failed.
#
# ⛔ A TOP-UP, AND A CONNECT PUT BACK BETWEEN TWO BATCHES, COME AFTER EVERY OTHER REQUEST,
# each group oldest first: the others are what a person is waiting for, and take
# seconds. The third condition claims one of these alone: what each run of the drain ends
# with, so that a stream of the others cannot starve them.
LONG = "(kind = 'top_up' OR payload ? 'linked')"
CLAIM = f"""
    UPDATE request SET state = 'running'
     WHERE id = (SELECT id FROM request WHERE state = 'queued' AND (kind = ANY(%s)) = %s
                    AND ({LONG} OR NOT %s)
                  ORDER BY {LONG}, created_at, id FOR UPDATE SKIP LOCKED LIMIT 1)
 RETURNING id, kind, target, payload, asked_by, break_glass
"""
FINISH = "UPDATE request SET state = %s, result = %s, finished_at = now() WHERE id = %s"

# ⛔ A RUN STOPPED INSIDE A HANDLER LEAVES ITS REQUEST `running`, AND NOTHING ELSE FINISHES
# IT: the claim commits first. Each drainer holds a session advisory lock of its
# own half while it drains, key 0 the pass's and 1 the provider drainer's, let go
# only when its connection closes. Holding it, the drainer knows no other run of it is
# performing anything, so every row of its kinds still `running` is one a stopped run left,
# and it is finished before anything is claimed. Not taken, another run of the same drainer
# is draining - a pass run by hand beside the timer's - and this one leaves the queue to it.
DRAINING = 0x6D72  # 'mr'
STOPPED = "the pass was stopped while performing it"
# ⛔ `committed` on the row says the act is there: it is `done`, in the words its last
# transaction wrote. A deletion with directories left (`gone`) is failed like any other, which
# is what has `remove_left` finish it. Of the rest what the row said is kept after the
# reason: for a top-up, how many messages its committed batches linked.
LEFT_RUNNING = """
    UPDATE request SET finished_at = now(),
           state = CASE WHEN payload ? 'committed' AND NOT payload ? 'gone'
                        THEN 'done' ELSE 'failed' END,
           result = CASE WHEN payload ? 'committed' AND NOT payload ? 'gone' THEN result
                         ELSE %s || coalesce('; it had said: ' || nullif(result, ''), '') END
     WHERE state = 'running' AND (kind = ANY(%s)) = %s
 RETURNING id, kind, payload, state
"""
SAY_TOO = "UPDATE request SET result = left(result || '; ' || %s, %s) WHERE id = %s"

# ⛔ WHAT A TRANSACTION OF A HANDLER SAYS OF ITSELF IS WRITTEN IN IT, ON THE REQUEST'S OWN
# ROW: a batch its count so far, as the number the next run goes on from and as
# the words the journal screen shows while the request runs or waits; the last transaction
# that it committed, and what it did. Read back, either tells whether a COMMIT that raised is
# there (`landed`), and the second that a stopped run's request is done (`LEFT_RUNNING`). No
# column and no grant is new: the pipeline writes this table's rows.
PROGRESS = ("UPDATE request SET result = %s, "
            "payload = payload || jsonb_build_object('linked', %s::bigint) WHERE id = %s")
COMMITTED = ("UPDATE request SET result = %s, "
             "payload = payload || jsonb_build_object('committed', true) WHERE id = %s")
# ⛔ FOR UPDATE: the transaction in doubt wrote this row, so it holds the row until it has
# ended one way or the other, and this reading waits for that instead of racing it.
SAID = "SELECT payload -> %s FROM request WHERE id = %s FOR UPDATE"
SAID_WAIT = "30s"        # how long that reading waits before it answers "not known"
# ⛔ Back to `queued`, never left `running`: a `running` row with no drainer is one a
# stopped run left, to the next drain and to health alike. `created_at` is untouched, so
# the claim takes it up again before every younger top-up.
PUT_BACK = "UPDATE request SET state = 'queued' WHERE id = %s AND state = 'running'"

# --- draining -------------------------------------------------------------------------------------


def claim(conn, provider=False, long=False):
    """Take the next queued request of this drainer's kinds in `CLAIM`'s order, of `LONG`
    alone when `long`, or None. Its own transaction."""
    with conn.cursor() as cur:
        cur.execute(CLAIM, (sorted(PROVIDER), provider, long))
        row = cur.fetchone()
    conn.commit()
    if row is None:
        return None
    payload = row[3]
    if isinstance(payload, str):
        payload = json.loads(payload)
    return Request(row[0], row[1], row[2], payload or {}, row[4], bool(row[5]))


def finish(conn, request, state, reason, removed=False):
    """Write the outcome, AFTER the handler's transaction ended, in one of its own.
    `removed`: the directories its deletion left are gone, and so is their list."""
    with conn.cursor() as cur:
        cur.execute(FINISH, (state, (reason or "")[:REASON_MAX], request.id))
        if removed:
            cur.execute(CLEAR, (request.id,))
    conn.commit()


def put_back(conn, request):
    """A request whose batches so far are committed, back in the queue in its place."""
    with conn.cursor() as cur:
        cur.execute(PUT_BACK, (request.id,))
    conn.commit()


class PutBack(Exception):
    """Not a failure: the drain's budget was spent between two batches, and the
    request goes back in the queue with everything it linked committed."""


class Unsettled(Exception):
    """A COMMIT raised. `key` and `value` are what its transaction wrote on the request's
    row, by which `landed` reads whether it is there after all."""

    def __init__(self, err, key, value):
        super().__init__(db.said(err))
        self.key, self.value = key, value


class Performing:
    """One claimed request while `drain` performs it: its own lists, and its commits."""

    def __init__(self, conn, request, context, spent):
        self.conn, self.request, self.spent = conn, request, spent
        self.context = context._replace(made=[], moved=[], aside=[], gone=[], batch=self.batch,
                                        folders=set())
        self.linked = so_far(request)   # what its committed batches linked

    def commit(self, key, value):
        """End the handler's transaction, which wrote `key` on the request's row."""
        try:
            self.conn.commit()
        except Exception as err:  # noqa: BLE001 - whether it is there is read, never assumed
            raise Unsettled(err, key, value) from err

    def batch(self, cur, linked):
        """Between two batches: this one commits with its count, its names are
        accounted for from here, and the drain's budget is read."""
        cur.execute(PROGRESS, (progress(linked), linked, self.request.id))
        self.commit("linked", linked)
        self.linked = linked
        self.context.made.clear()
        if self.spent():
            raise PutBack

    def end(self, cur, reason):
        """The request's last transaction, or its only one, with what it did."""
        cur.execute(COMMITTED, ((reason or "")[:REASON_MAX], self.request.id))
        self.commit("committed", True)


def said(conn, request_id, key):
    """What the request's row holds under `key` once nothing else is writing it."""
    with conn.cursor() as cur:
        cur.execute("SET LOCAL lock_timeout = %s", (SAID_WAIT,))
        cur.execute(SAID, (key, request_id))
        row = cur.fetchone()
    conn.rollback()
    value = row[0] if row else None
    return json.loads(value) if isinstance(value, str) else value


def wrote(request_id, unsure, conn):
    """Whether the request's row holds what the transaction in doubt wrote on it."""
    return said(conn, request_id, unsure.key) == unsure.value


def landed(conn, reconnect, what, there):
    """Whether the transaction whose COMMIT raised is there after all, which
    `there(connection)` reads off `what` it wrote: `(True, False, or None when that could
    not be read; the connection to go on with)`. The pass asks it of a tick's too.

    The connection it was sent on is asked first: a COMMIT the database refused leaves it
    usable, and the transaction rolled back. A lost one is replaced, once.
    """
    try:
        conn.rollback()
        return there(conn), conn
    except Exception:  # noqa: BLE001 - the connection is lost: a second one is asked
        pass
    if reconnect is None:
        return None, conn
    fresh = None
    try:
        fresh = reconnect()
        return there(fresh), fresh
    except Exception as err:  # noqa: BLE001 - not known is an answer, and the safe one
        sys.stderr.write(f"maildivvy-pass: {what} could not be read again: "
                         f"{db.said(err)}\n")
        return None, fresh or conn


def mailbox_gone(conn, request):
    """Whether the mailbox the request names has no row any more. False when that cannot be
    read: asked again, the request then says so itself."""
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM mailbox WHERE id = %s", (request.payload["mailbox_id"],))
            gone = cur.fetchone() is None
        conn.rollback()
        return gone
    except Exception:  # noqa: BLE001 - not known, and the request has its own reason to give
        return False


def written(live, conn, reconnect, write):
    """`write(connection)` on `live`, or, when that raises on the drain's own connection,
    once on a new one; returns the connection that wrote.

    A request whose outcome is not written stays `running` until the next drain, which
    finishes it as a stopped run's; a database restarted under the pass is back by then.
    """
    try:
        write(live)
        return live
    except Exception:  # noqa: BLE001 - raised again unless a second connection may be tried
        if live is not conn or reconnect is None:
            raise
    try:
        conn.rollback()   # whatever it still holds of the row is let go
    except Exception:  # noqa: BLE001 - the connection is lost, and holds nothing
        pass
    fresh = reconnect()
    try:
        write(fresh)
    except Exception:
        fresh.close()
        raise
    return fresh


def perform(conn, request, context, spent, reconnect=None):
    """One claimed request, in transactions of its own; returns `(state, reason, removed,
    the connection its outcome is written on)`.

    `state` is `done`, `failed`, `queued` for a top-up or a connect put back between two
    batches, or None when a COMMIT raised and whether it is there could not be
    read: then no name is touched and nothing is written.
    """
    doing = Performing(conn, request, context, spent)
    mine, live, reason, undone = doing.context, conn, None, []
    try:
        handler = HANDLERS.get(request.kind)
        if handler is None:
            raise RequestFailed(f"no handler for kind {request.kind!r}")
        with conn.cursor() as cur:
            reason = handler(cur, request, mine)
            if mine.gone:
                # ⛔ with the rows: a run stopped after this commit leaves the
                # list on the row, and the next drain removes what it names
                cur.execute(LEAVE, (json.dumps(mine.gone), request.id))
            doing.end(cur, reason)
        state = "done"
    except PutBack:
        return "queued", None, False, live
    except Unsettled as unsure:
        # ⛔ NO NAME IS TOUCHED BEFORE THE ROW IS READ: the rows may be there.
        there, live = landed(conn, reconnect, f"request {request.id}'s row",
                             partial(wrote, request.id, unsure))
        if there is None:
            sys.stderr.write(
                f"maildivvy-pass: request {request.id} ({request.kind}): a COMMIT raised "
                f"({unsure}) and whether it is there could not be read; no name was taken "
                "back, and the request stays running until the next run finishes it\n")
            return None, None, False, live
        if there and unsure.key == "committed":
            state = "done"
        else:
            state, reason = "failed", str(unsure)
            if there:
                # a batch that is there: its names have their rows, and stay
                doing.linked = unsure.value
                mine.made.clear()
    except Exception as err:  # noqa: BLE001 - this request alone fails, with its reason
        # ⛔ Before the rollback, which lets go of the locks the handler took: a fetch that
        # began in between would find no list of what it collected, and take it all again.
        undone = undo(mine)
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001 - a lost connection committed nothing either
            pass
        reason = str(err) if isinstance(err, RequestFailed) else db.said(err)
        state = "failed"
    if state == "failed":
        # ⛔ The names go with the rows: a name made before the failure
        # accounts for nothing once its row is rolled back. Of a top-up or a connect
        # these are the names of the batch under way alone.
        reason = "; ".join([reason, *undone, *undo(mine)])
        if doing.linked and mailbox_gone(live, request):
            reason = (f"{reason}; the {doing.linked} message(s) linked before it went with "
                      "the mailbox")
        elif doing.linked:
            reason = (f"{reason}; {doing.linked} message(s) were linked before it and stay: "
                      "asking again goes on from there")
        sys.stderr.write(f"maildivvy-pass: request {request.id} ({request.kind}) "
                         f"failed: {reason}\n")
    elif state == "done":
        remove_aside(mine.aside)
    removed = False
    if state == "done" and mine.gone:
        # the second step: the rows are committed, so nobody logs in to these any more
        try:
            state, more = after_commit(mine.gone, mine)
        except Exception as err:  # noqa: BLE001 - the rows are committed; the list stays
            state, more = "failed", (f"its rows are deleted, but {db.said(err)}"
                                     "; the next run tries again")
        reason = "; ".join(part for part in (reason, more) if part)
        removed = state == "done"
        if state == "failed":
            sys.stderr.write(f"maildivvy-pass: request {request.id} ({request.kind}) "
                             f"failed: {reason}\n")
    return state, reason, removed, live


def settle_left(conn, context, provider):
    """Take this half's lock and finish what a stopped run left `running` (see `DRAINING`):
    what each one had moved is put back or, once it committed, removed. Returns what earlier
    deletions left (`LEFT`), or None when another run is draining, which this one leaves to it.
    """
    with conn.cursor() as cur:
        cur.execute("SELECT pg_try_advisory_lock(%s, %s)", (DRAINING, int(provider)))
        (draining,) = cur.fetchone()
        if draining:
            cur.execute(LEFT_RUNNING, (STOPPED, sorted(PROVIDER), provider))
            left = cur.fetchall()
            # before this commits: a run stopped here finds the row `running` again
            for request_id, kind, payload, state in left:
                if kind == "delete_external_mailbox":
                    settle_state(request_id, payload, state == "done", context)
                elif kind in LEFT_BY and state == "failed":
                    moved = put_back_left(cur, request_id, kind, payload, context)
                    if moved:
                        cur.execute(SAY_TOO, (moved, REASON_MAX, request_id))
            cur.execute(LEFT, (sorted(PROVIDER), provider))
            waiting = cur.fetchall()
    conn.commit()
    if not draining:
        return None
    for request_id, kind, _, state in left:
        sys.stderr.write(f"maildivvy-pass: request {request_id} ({kind}), left running by a "
                         f"stopped run, is marked {state}\n")
    return waiting


def settle(conn, context):
    """The same for the pass's half BEFORE ITS FAN-OUT. ⛔ The fan-out makes a maildir
    that is not there, so a message for a mailbox a killed transfer had moved made its holder a
    new one, and the old could not be put back in its place. The lock is let go again: the
    drain takes it once the fan-out is over."""
    if settle_left(conn, context, False) is not None:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_unlock(%s, %s)", (DRAINING, 0))
        conn.commit()


def drain(conn, context=Context(), limit=100, provider=False, budget=None,  # noqa: B008 - a Context is an immutable NamedTuple
          clock=time.monotonic, reconnect=None):
    """Perform the queued requests in `CLAIM`'s order, one transaction each, a
    top-up and a connect one for each batch.

    `budget`: seconds after which no further request is claimed, and after which a top-up
    or a connect goes back in the queue between two batches; the rest wait in the queue,
    in their order, for the next run (`DRAIN_BUDGET`, the pass's). `limit` requests end a
    run too. ⛔ One that ends so with no top-up performed claims one more, a top-up
    (`LONG`): it links its batch and is put back, so each run brings the oldest nearer
    its end whatever else is asked for.

    `reconnect` makes a second connection when the first is lost under a request: its
    outcome is written there, and the drain ends, since the drainer's lock went with the
    first.

    `provider` drains the kinds of `PROVIDER`, and nothing else; without it, every other
    kind. A handler that raises leaves the rows it had not reached untouched,
    because the failure rolls back before its reason is written in a transaction of its
    own. An unknown kind fails rather than being skipped in silence.

    It drains under the lock of its half, and first finishes what a stopped run left
    `running` (see `DRAINING`) and removes what earlier deletions left (`remove_left`);
    the lock goes with the connection, which the caller closes. A deletion's directories
    go after its own commit, and the request is done only once they are gone.
    """
    waiting = settle_left(conn, context, provider)
    if waiting is None:
        sys.stderr.write("maildivvy-pass: another run is draining the request queue; "
                         "this one leaves it\n")
        return 0, 0
    remove_left(conn, waiting, context)
    done = failed = 0
    started = clock()

    def spent():
        return budget is not None and clock() - started >= budget

    live, long = conn, False
    try:
        for served in itertools.count():
            late = spent()
            ending = late or served >= limit
            request = None if ending and long else claim(conn, provider, long=ending)
            if request is None:
                if late:
                    sys.stderr.write(f"maildivvy-pass: the drain ran {budget} s; what is "
                                     "queued waits for the next run\n")
                break
            long = long or request.kind == "top_up" or "linked" in request.payload
            state, reason, removed, live = perform(conn, request, context, spent, reconnect)
            done += state == "done"
            failed += state == "failed"
            if state == "queued":
                write = partial(put_back, request=request)
                sys.stderr.write(f"maildivvy-pass: the drain ran {budget} s; request "
                                 f"{request.id} ({request.kind}) goes on in the next run\n")
            else:
                write = partial(finish, request=request, state=state, reason=reason,
                                removed=removed)
            if state is not None:
                try:
                    live = written(live, conn, reconnect, write)
                except Exception as err:  # noqa: BLE001 - the next drain finishes it as a stopped run's
                    sys.stderr.write(
                        f"maildivvy-pass: request {request.id} ({request.kind}) is "
                        f"{state}, which could not be written ({db.said(err)}); "
                        "it stays running until the next run finishes it\n")
                    break
            if state in (None, "queued") or live is not conn:
                break
    finally:
        if live is not conn:
            live.close()
    return done, failed
