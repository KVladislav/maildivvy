"""The handlers that take a mailbox, a person or a domain away, and their second step.

The handlers delete the rows; what is under `after a deletion's commit` below ends the
sessions and removes the directories, called by the drain (`requests.py`) once they have
committed. `close_sessions` is here because it ends sessions the same way. The deletion of
an external mailbox is a provider's kind and is in `provider.py`.

⛔ A DELETED MAILBOX'S ROWS GO FIRST AND ITS DIRECTORIES AFTER THE COMMIT. A
client logged in while its mailbox is deleted carries on: its next command makes the
maildir and both index trees again, so a tree removed under it comes back belonging to
no row, and the next mailbox for that login would inherit it.
Dovecot lets nobody log in once the row is gone, but only once the deletion has
committed. So a deletion is one request in two steps: the handler deletes the rows and
lists in `Context.gone` what it leaves; that list is written on the request row in the
same transaction, and it commits. Then the drainer asks Dovecot to end every session of
those logins, waits until none is left, removes the directories and clears the list.
A list still on a failed request is what is left to remove, and every later drain
tries it again (`remove_left`).

⛔ A BLOCK AND A NEW PASSWORD END THE SESSIONS ALREADY OPEN (`close_sessions`). Dovecot reads
a person's state and password at the login alone: a client connected before the change went
on reading, writing and receiving for as long as it stayed. The interface queues the
request with the change, so by the time it is performed no new login passes on the old
terms. A login that is still open (a new password, an archive's) may be back at once
with a session of its own, so only the sessions listed before are waited for.

⛔ A MAILBOX'S OR A DOMAIN'S DIRECTORIES GO TOGETHER, FROM ONE PLACE: the store directory and both index trees, which are on another disk. A
second place that removes them is a second place to forget one, and fourteen index
trees belonging to no row were found on the predecessor's index disk.
"""

import json
import shutil
import sys
import time
from pathlib import Path

from maildivvy.fanout.handling import (ADMIN_WAIT, REASON_MAX, RequestFailed, journal,
                                       mailbox_row, need_int, one, wait_for, wait_for_import)
from maildivvy.lib import adminlock, db, doveadm, store

SESSIONS_END = 15        # seconds a request waits for the sessions it ended to go

# ⛔ NAMED, NOT WRITTEN INLINE, because the acceptance tests plan these exact texts at a
# year's volume: `delivery (mailbox_id)` serves both. A copy in a
# test would prove nothing about these.
MAILBOX_NAMES = "SELECT count(*) FROM delivery WHERE mailbox_id = %s"
MAILBOX_UNLINK = "DELETE FROM delivery WHERE mailbox_id = %s"

# --- directories on disk --------------------------------------------------------------------------


def remove_tree(path):
    """Remove a directory and everything under it; a path that is not there is done."""
    path = Path(path)
    if path.exists():
        shutil.rmtree(path)
        return True
    return False


def remove_mailbox_files(label, account, context):
    """A mailbox's store directory and BOTH its index trees, from one place.

    They are on two disks, and an index tree left behind belongs to nothing: it is a
    leftover, not a cache.
    """
    removed = [remove_tree(store.home(label, account, context.store_root))]
    for tree in store.index_paths(label, account, context.index_root):
        removed.append(remove_tree(tree))
    return sum(1 for each in removed if each)


def rmdir_left(path):
    """`rmdir` one directory; returns a complaint when it was not empty.

    A directory still holding something after every row of it is gone is a fault worth
    leaving where somebody can see it. A recursive delete would hide exactly the case
    that needs looking at.
    """
    try:
        Path(path).rmdir()
    except FileNotFoundError:
        pass
    except OSError:
        return f"{path} was NOT empty and was left"
    return None


# --- after a deletion's commit: the sessions end, then the directories go ----------------

# Written in the handler's own transaction, so the list is there exactly when the rows
# are gone; cleared once the directories are.
LEAVE = "UPDATE request SET payload = payload || jsonb_build_object('gone', %s::jsonb) WHERE id = %s"
CLEAR = "UPDATE request SET payload = payload - 'gone' WHERE id = %s"
# What earlier deletions left: their rows are gone and their directories were not.
LEFT = """
    SELECT id, payload -> 'gone', coalesce(result, '') FROM request
     WHERE state = 'failed' AND payload ? 'gone' AND (kind = ANY(%s)) = %s ORDER BY id
"""
RETRIED = ("UPDATE request SET state = 'done', result = %s, finished_at = now(), "
           "payload = payload - 'gone' WHERE id = %s")
# What a retry could not remove because a row holds the slot again: the list is that, and
# the request stays failed, saying so.
KEPT = ("UPDATE request SET result = %s, "
        "payload = payload || jsonb_build_object('gone', %s::jsonb) WHERE id = %s")
# ⛔ A SLOT AN EARLIER DELETION HAS NOT CLEARED YET: its rows are gone and its
# directories are not, so a mailbox made there, or a domain given that label, would hold
# the deleted one's mail. A mailbox's slot is `[label, account]`; a domain's is every entry
# of its label. Read by the handlers that make a mailbox or a domain, and by the
# interface before it gives the slot a row again.
STILL_LISTED = """
    SELECT id FROM request
     WHERE state IN ('running', 'failed') AND payload ? 'gone'
       AND EXISTS (SELECT 1 FROM jsonb_array_elements(payload -> 'gone') AS entry
                    WHERE entry ->> 0 = %(label)s
                      AND (%(account)s::text IS NULL OR entry ->> 1 = %(account)s::text))
     ORDER BY id LIMIT 1
"""
# Whether a row holds a slot again: a mailbox for `[label, account]`, the domain for its
# archive and its own directories.
HELD = """
    SELECT EXISTS (SELECT 1 FROM domain d WHERE d.label = %(label)s
                   AND (%(account)s::text IS NULL OR %(account)s::text = %(archive)s OR EXISTS (
                      SELECT 1 FROM mailbox m JOIN account a ON a.id = m.account_id
                       WHERE m.domain_id = d.id AND a.login = %(account)s::text)))
"""


def mask_of(label, account):
    """The logins one entry of `gone` ends: one mailbox's, or every one of a domain's."""
    return f"*@{label}" if account is None else f"{account}@{label}"


def end_sessions(masks, listed=None):
    """Ask Dovecot to end every session of these logins, and wait until none is left, or,
    given the sessions `listed` before, until none of those is.

    Returns a complaint, or None once none is. ⛔ Never removes anything itself: a
    directory removed while a session is still going is made again by its next command.
    """
    bound = SESSIONS_END
    try:
        for mask in masks:
            doveadm.kick(mask)
        deadline = time.monotonic() + bound
        while True:
            still = [mask for mask in masks
                     if any(listed is None or session in listed
                            for session in doveadm.sessions(mask))]
            if not still:
                return None
            if time.monotonic() >= deadline:
                return (f"the sessions of {', '.join(still)} did not end within {bound} s "
                        "of being asked to")
            time.sleep(0.2)
    except doveadm.DoveadmError as err:
        return f"the sessions could not be ended: {err}"


def remove_gone(gone, context):
    """The second step: end the sessions, then remove what `gone` lists, in its order.

    Returns `(left, complaint)`: `left` the domain directories `rmdir` left in place and
    reported, which is not a failure; `complaint` why nothing, or not all,
    was removed, which is.
    """
    complaint = end_sessions(sorted({mask_of(label, account) for label, account in gone}))
    if complaint:
        return [], complaint + "; nothing was removed"
    left = []
    try:
        for label, account in gone:
            if account is not None:
                remove_mailbox_files(label, account, context)
                continue
            left += [found for found in (rmdir_left(Path(context.store_root) / label),
                                         rmdir_left(Path(context.index_root) / "idx" / label),
                                         rmdir_left(Path(context.index_root) / "ctl" / label))
                     if found]
    except OSError as err:
        return left, f"a directory could not be removed: {err}"
    return left, None


def after_commit(gone, context):
    """The outcome of a deletion whose rows committed: `(state, text to add)`."""
    left, complaint = remove_gone(gone, context)
    words = "; ".join(left)
    if complaint:
        return "failed", (f"its rows are deleted, but {complaint}; the next run tries "
                          "again" + (f"; {words}" if words else ""))
    return "done", words


def remove_left(conn, waiting, context):
    """Every directory an earlier deletion left (`LEFT`'s rows): tried again.

    ⛔ A slot a row holds again is not touched, and is not dropped either: the
    new row's directories are the same path, holding the deleted one's mail, which is a
    fault for somebody to look at, not a success. Its entry stays on the request, which
    stays failed, saying so.
    ⛔ Nothing here stops the drain: it runs before every claim, so a fault that raised
    would hold the whole queue for good. Each request's retry fails on its own, to stderr.
    """
    for request_id, gone, before in waiting:
        try:
            retry(conn, request_id, gone, before, context)
        except Exception as err:  # noqa: BLE001 - the queue goes on; the list stays for the next run
            conn.rollback()
            sys.stderr.write(f"maildivvy-pass: request {request_id}'s directories could not be "
                             f"tried again: {db.said(err)}\n")


def retry(conn, request_id, gone, before, context):
    """One earlier deletion's list, tried again; the request is `done` once it is empty."""
    if isinstance(gone, str):
        gone = json.loads(gone)
    with conn.cursor() as cur:
        held = []
        for label, account in gone:
            cur.execute(HELD, {"label": label, "account": account, "archive": store.ARCHIVE})
            if cur.fetchone()[0]:
                held.append([label, account])
    conn.commit()
    free = [entry for entry in gone if entry not in held]
    left, complaint = remove_gone(free, context) if free else ([], None)
    if complaint:
        sys.stderr.write(f"maildivvy-pass: request {request_id} still leaves directories: "
                         f"{complaint}\n")
        return
    if held:
        masks = ", ".join(mask_of(*entry) for entry in held)
        said = (f"its rows are deleted, but {masks}'s directories were not removed before a "
                "row held that slot again: they hold the deleted mail and the new row's "
                "alike, and nothing removes them; delete what holds the slot, and the next "
                "run removes both")
        sys.stderr.write(f"maildivvy-pass: request {request_id}: {said}\n")
        with conn.cursor() as cur:
            cur.execute(KEPT, (said[:REASON_MAX], json.dumps(held), request_id))
        conn.commit()
        return
    words = ["the directories it left were removed by a later run",
             *left, f"it had said: {before}"]
    with conn.cursor() as cur:
        cur.execute(RETRIED, ("; ".join(words)[:REASON_MAX], request_id))
    conn.commit()


def not_listed(cur, label, account, what):
    """Fail the request when an earlier deletion has not cleared this slot."""
    cur.execute(STILL_LISTED, {"label": label, "account": account})
    found = cur.fetchone()
    if found is not None:
        raise RequestFailed(
            f"request {found[0]}, a deletion, has not finished removing the old directories "
            f"of {mask_of(label, account)}: {what} would hold the deleted mail. Delete it "
            "again; once the next run has removed both, make it again")


# --- the handlers ---------------------------------------------------------------------------------


def unlink_mailbox(cur, mailbox, context):
    """One mailbox out of the ledger, its directories left to after the commit. The directory goes whole, so no name needs its row to be found.

    ⛔ The import of its domain is waited for first: a sent import writes into this
    mailbox. The lock is held until the drain commits, and the import stops as soon as it
    sees this deletion asked for; one that does not, suspended or stopped, fails this
    deletion after IMPORT_WAIT.
    """
    wait_for_import(cur, mailbox.domain_id)
    cur.execute(MAILBOX_NAMES, (mailbox.id,))
    names = cur.fetchone()[0]
    cur.execute(MAILBOX_UNLINK, (mailbox.id,))
    cur.execute("DELETE FROM mailbox WHERE id = %s", (mailbox.id,))
    context.gone.append([mailbox.label, mailbox.account])
    return names


def delete_mailbox(cur, request, context):
    """A person's mailbox in one domain: its rows, then, after the commit, its directories."""
    mailbox = mailbox_row(cur, need_int(request.payload, "mailbox_id"))
    names = unlink_mailbox(cur, mailbox, context)
    journal(cur, request, "delete_mailbox", mailbox.login, {"delivery_rows": names})
    return f"deleted {mailbox.login}: {names} delivery row(s), its maildir and both index trees"


OTHER_ACTIVE_ADMINS = ("SELECT count(*) FROM account "
                       "WHERE is_admin AND state = 'active' AND id <> %s")


def would_leave_no_administrator(cur, account_id):
    """True when deleting `account_id` would leave no active administrator.

    ⛔ Counted under the last-administrator lock the interface takes too, so
    two deletions of each other, performed one after the other or by two drainers at
    once, cannot both pass: the second waits for the lock, counts what the first left,
    and finds itself the last one. The interface checks this as well, but its reading
    is minutes old by the time the queue is drained, so the pipeline is the backstop.
    """
    cur.execute(OTHER_ACTIVE_ADMINS, (account_id,))
    return cur.fetchone()[0] == 0


def delete_account(cur, request, context):
    """A person and every mailbox they hold: the rows, then, after the commit, every
    mailbox's directories."""
    account_id = need_int(request.payload, "account_id")
    # ⛔ the lock FIRST, then the row: what is read after it is what the last decision left
    wait_for(cur, adminlock.lock, ADMIN_WAIT,
             "another decision about the administrators holds their lock")
    login, is_admin, state = one(cur, "SELECT login, is_admin, state FROM account WHERE id = %s",
                                 (account_id,), f"no account {account_id}")
    # ⛔ Re-checked here, not only when the deletion was queued: if two
    # administrators each queued the other's deletion, the second must find itself the last.
    if is_admin and state == "active" and would_leave_no_administrator(cur, account_id):
        raise RequestFailed(
            f"deleting {login} would leave no active administrator; it is the last one, and "
            "the last administrator stays. Give the flag to somebody else first.")
    cur.execute("SELECT id FROM mailbox WHERE account_id = %s ORDER BY id", (account_id,))
    boxes = [mailbox_row(cur, row[0]) for row in cur.fetchall()]
    names = sum(unlink_mailbox(cur, mailbox, context) for mailbox in boxes)
    cur.execute("DELETE FROM account WHERE id = %s", (account_id,))
    journal(cur, request, "delete_account", login,
            {"mailboxes": len(boxes), "delivery_rows": names})
    return f"deleted {login} and {len(boxes)} mailbox(es), {names} delivery row(s)"


def delete_domain(cur, request, context):
    """A domain, its mailboxes, its ledger rows and its directories; the archive last.

    ⛔ REFUSED WHILE AN EXTERNAL MAILBOX IS IN FRONT OF IT, and the refusal names that
    mailbox. The interface refuses this too, but its reading is
    minutes old by the time the queue is drained, and a request row can be replayed or
    queued before the mapping existed. Unmapping to get past the check would destroy the
    archive under a live external mailbox.
    """
    domain_id = need_int(request.payload, "domain_id")
    # ⛔ The import of this domain first, before the row lock below: an import
    # writes the domain's files and rows, and it never waits on this row while holding its
    # lock. Held until the drain commits; the import stops when it sees this request, and
    # one that does not fails this deletion after IMPORT_WAIT.
    wait_for_import(cur, domain_id)
    # ⛔ FOR UPDATE: the row is LOCKED while the mapping is read, so a concurrent
    # add_external cannot put a provider mailbox in front of this domain between the check
    # and the delete and have its archive destroyed under a live external mailbox. The
    # mapping write takes the same row lock, so the two serialize.
    label, mapped = one(cur, "SELECT label, external_mailbox_id FROM domain WHERE id = %s "
                        "FOR UPDATE", (domain_id,), f"no domain {domain_id}")
    if mapped is not None:
        cur.execute("SELECT address_canonical FROM external_mailbox WHERE id = %s", (mapped,))
        named = cur.fetchone()
        raise RequestFailed(
            f"{label} still has the external mailbox {named[0] if named else mapped} in "
            "front of it - delete that first; deleting the domain under it would take "
            "away the archive its mail is in")

    cur.execute("SELECT id FROM mailbox WHERE domain_id = %s ORDER BY id", (domain_id,))
    boxes = [mailbox_row(cur, row[0]) for row in cur.fetchall()]
    names = sum(unlink_mailbox(cur, mailbox, context) for mailbox in boxes)
    # ⛔ EVERY ROW BEFORE ANY FILE. The domain's row is locked above, so a Sent
    # hook's insert for it waits for this commit and then fails on the foreign key; and a
    # statement here that fails rolls everything back with every file still in place.
    cur.execute("DELETE FROM delivery WHERE message_id IN "
                "(SELECT id FROM message WHERE domain_id = %s)", (domain_id,))
    cur.execute("DELETE FROM message WHERE domain_id = %s", (domain_id,))
    cur.execute("DELETE FROM pass_cursor WHERE domain_id = %s", (domain_id,))
    cur.execute("DELETE FROM domain WHERE id = %s", (domain_id,))
    # ⛔ The archive LAST: while it stands, a deletion taken in error can
    # still be re-linked from it. Then the domain's own directories, by `rmdir`.
    context.gone.append([label, store.ARCHIVE])
    context.gone.append([label, None])
    journal(cur, request, "delete_domain", label,
            {"mailboxes": len(boxes), "delivery_rows": names})
    return f"deleted {label}, {len(boxes)} mailbox(es) and its archive last"


def close_sessions(cur, request, context):
    """The IMAP sessions open on a person's mailboxes, after a block or a new password, or
    on a domain's archive, after a new password of its own."""
    if "domain_id" in request.payload:
        target, = one(cur, "SELECT label FROM domain WHERE id = %s",
                      (need_int(request.payload, "domain_id"),),
                      f"no domain {request.payload['domain_id']}")
        mask, opens = mask_of(target, store.ARCHIVE), True
    else:
        account_id = need_int(request.payload, "account_id")
        target, state = one(cur, "SELECT login, state FROM account WHERE id = %s",
                            (account_id,), f"no account {account_id}")
        mask, opens = mask_of("*", target), state == "active"
    before = doveadm.sessions(mask)
    complaint = end_sessions([mask], listed=before if opens else None)
    if complaint:
        raise RequestFailed(complaint)
    journal(cur, request, "close_sessions", target, {"sessions": len(before)})
    return f"ended {len(before)} open session(s) of {mask}"
