"""The ledger's consistency check: which names in a mailbox the ledger does not account for.

What a defect is was settled by the design. A message file in a person's mailbox is one
of two things:

- **a link**: its inode is one the domain archive holds too, so it came through the
  external mailbox, received or sent, and the ledger accounts for it;
- **the person's own file**: anything else, in any folder, whatever their client put
  there - a draft, a template, mail dragged in from a local store. The ledger does not
  track it and this check ignores it.

⛔ THE DEFECT IS A NAME POINTING AT AN ARCHIVE INODE WITH NO DELIVERY ROW for that
message and that mailbox: a fan-out that ran without recording, or a copy made where a
link was meant.

⛔ THE OPPOSITE IS NORMAL AND MUST NEVER BE REPORTED: a delivery row whose
file is gone is a message the person deleted, and that surviving row is exactly what
stops a later top-up posting it back. An assertion "no linked row without a file" was
committed once with six agreeing fixtures and a live PASS, because nobody had deleted
anything yet; it would have gone FAIL on the first ordinary deletion.

⛔ COUNT BY INODE, NEVER BY NAME. An IMAP COPY inside one mailbox makes a
second name for one inode and writes no row, and the specification says that is not an
unaccounted write.

⛔ KEY ON THE BASE NAME, NEVER ON THE UID. A UID names a message only inside its
folder, and only while Dovecot keeps the numbering it gave; the
file's base name is the same in every folder and under every numbering, and is the name
of each of its hardlinks. Which folder a row's file is in is the row's own state, never
something to guess.

⛔ SELECT ON WHAT THE PRODUCT WROTE, NEVER ON A STORED HEADER. A count of
this machine's own notices by a prefix match on the stored subject read 9 of 10 and
gave no sign it had missed one: the tenth's subject was stored as an encoded word, which
is what the product writes whenever the quoted subject is not ASCII. Subjects are decoded
now, all but the words that cannot be, and any sender can write our prefix.
"""

import os
import stat
from pathlib import Path
from typing import NamedTuple

from maildivvy.lib import doveadm, store

# The archive's two folders, each with a UID sequence of its own.
# ⚠️ In no order anything may rely on: the pass reads the quarantine first and says so
# where it does (`fanout/pass_.py`'s `fan_out`).
INBOX = "INBOX"
FOLDERS = (INBOX, store.QUARANTINE)

# One more name for one message: the delivery row every program that makes a name in a
# person's mailbox writes, the pass, a request and the Sent hook alike. A repeated tick
# adds nothing.
LINK = """
    INSERT INTO delivery (message_id, mailbox_id, state, linked_at)
    VALUES (%s, %s, 'linked', now()) ON CONFLICT (message_id, mailbox_id) DO NOTHING
"""

# The archive's own rows: the product wrote every column named here.
MESSAGES = """
    SELECT m.id, m.archive_base
      FROM message m JOIN domain d ON d.id = m.domain_id
     WHERE d.label = %s AND m.archive_base IS NOT NULL
"""
DELIVERIES = """
    SELECT dl.message_id, dl.mailbox_id
      FROM delivery dl JOIN message m ON m.id = dl.message_id
      JOIN domain d ON d.id = m.domain_id
     WHERE d.label = %s
"""
MAILBOXES = "SELECT mailbox_id, account FROM mailbox_receives WHERE domain = %s ORDER BY mailbox_id"
# Where the pass has read each archive folder to, the numbering that UID is of
# and the file it named.
CURSORS = """
    SELECT c.mailbox, c.last_uid, c.uidvalidity, c.last_base
      FROM pass_cursor c JOIN domain d ON d.id = c.domain_id
     WHERE d.label = %s
"""
# The window's lookups: only the messages its names point at, by base name, which is the
# ledger's unique index: one lookup per name, never every row of the domain.
MESSAGES_BY_BASE = """
    SELECT m.id, m.archive_base FROM message m
     WHERE m.domain_id = (SELECT id FROM domain WHERE label = %s) AND m.archive_base = ANY(%s)
"""
DELIVERIES_OF = "SELECT message_id, mailbox_id FROM delivery WHERE message_id = ANY(%s)"

# --- the numbering the cursor's UID belongs to ---------------------------------
#
# ⛔ A MESSAGE IS ITS FILE'S BASE NAME; A UID IS ONLY WHERE THE PASS HAS READ TO. The base name
# (Dovecot's storage id) never changes and is the name of every hardlink; a UID names
# one file only while the folder's uidlist is the one it was given by. So before a tick
# lists a folder above its cursor it asks whether the cursor still means what it did: the
# folder's UIDVALIDITY is the one its row keeps (both index trees lost: a new one, numbered
# from 1), and the UID at the cursor is still there and names the file the cursor was moved
# to (the uidlist alone lost: every file numbered again above the old numbers under the same
# UIDVALIDITY; an older uidlist put back: the same numbers on other files). A folder that
# fails is CHANGED, and the tick records whatever file of it has no row and moves the cursor
# to the newest file (`fanout/pass_.py`'s `reconcile`); no row changes, and nothing stops.

NUMBERING = ("SELECT uidvalidity, last_uid, last_base FROM pass_cursor "
             "WHERE domain_id = %s AND mailbox = %s")
ADOPT = ("UPDATE pass_cursor SET uidvalidity = %s "
         "WHERE domain_id = %s AND mailbox = %s AND uidvalidity IS NULL")
ADOPT_BASE = ("UPDATE pass_cursor SET last_base = %s "
              "WHERE domain_id = %s AND mailbox = %s AND last_base IS NULL")
ROWLESS = """
    SELECT k.uid FROM unnest(%s::bigint[], %s::text[]) AS k (uid, base)
     WHERE NOT EXISTS (SELECT 1 FROM message m WHERE m.domain_id = %s AND m.archive_base = k.base)
     ORDER BY k.uid
"""

KEPT, CHANGED = "kept", "changed"


class Numbering(NamedTuple):
    """What a folder's cursor means now: `state` KEPT or CHANGED, and Dovecot's UIDVALIDITY
    (None: no cursor yet, or no folder)."""

    state: str
    uidvalidity: int | None


def status(label, folder, *fields):
    """The archive folder's `fields` as Dovecot reads them now, each a number; None for a
    folder that is not there (a quarantine nothing was withheld into yet)."""
    try:
        answer = doveadm.mailbox_status(f"{store.ARCHIVE}@{label}", folder, *fields)
    except doveadm.DoveadmError as err:
        if err.returncode == doveadm.EX_NOUSER:
            return None
        raise
    try:
        return tuple(int(answer[field]) for field in fields)
    except (KeyError, TypeError, ValueError):
        raise doveadm.DoveadmError(f"{store.ARCHIVE}@{label} {folder}: no "
                                   f"{' or '.join(fields)} in {answer!r}") from None


def uidvalidity(label, folder):
    """The archive folder's UIDVALIDITY as Dovecot reads it now; None for no such folder."""
    found = status(label, folder, "uidvalidity")
    return found[0] if found else None


def storage_at(label, folder, uid):
    """The base name of the file the folder numbers `uid`, or None for no such UID. Asked
    of a folder known to exist.

    ⚠️ BY ITS STORAGE ID, NEVER BY THE UID ALONE. A folder whose uidlist is gone and
    whose maildir has not changed since its last sync answers its old UIDs from the index;
    only a lookup of a file's name makes Dovecot read the folder and number its files
    again. That first lookup fails, the numbering done (2.4.2 panics printing it, exit
    134), so a failure is asked once more, and a second failure is Dovecot's own.
    """
    argv = ("uid storageid", "mailbox", folder, "uid", str(int(uid)))
    login = f"{store.ARCHIVE}@{label}"
    try:
        records = doveadm.run(("fetch",), login, *argv)
    except doveadm.DoveadmError:
        records = doveadm.run(("fetch",), login, *argv)
    for record in records:
        if record.get("uid") == str(int(uid)) and record.get("storageid"):
            return record["storageid"]
    return None


def numbering(cur, domain_id, label, folder):
    """The folder's `Numbering`, its cursor row locked by the caller.

    A row keeping no UIDVALIDITY takes Dovecot's, and one keeping no base name the one at
    its UID. A row or a folder that is not there has nothing to protect.
    """
    cur.execute(NUMBERING, (domain_id, folder))
    row = cur.fetchone()
    if row is None:
        return Numbering(KEPT, None)
    now = uidvalidity(label, folder)
    if now is None:
        return Numbering(KEPT, None)
    at = storage_at(label, folder, row[1]) if row[1] else None
    return judged(cur, domain_id, folder, row, now, at)


def judged(cur, domain_id, folder, row, now, at):
    """The `Numbering` of a folder that is there, from its cursor's `NUMBERING` row,
    Dovecot's UIDVALIDITY `now` and the base name `at` the cursor's UID (None: no such UID)."""
    kept, last_uid, last_base = row
    if kept is None:
        cur.execute(ADOPT, (now, domain_id, folder))
        kept = now
    if int(kept) != now or (last_uid and at is None) or (last_base is not None and at != last_base):
        return Numbering(CHANGED, now)
    if last_base is None and at is not None:
        cur.execute(ADOPT_BASE, (at, domain_id, folder))
    return Numbering(KEPT, now)


def folder_records(label, folder):
    """Every file of the folder as Dovecot numbers it now: `[(uid, base name)]`, by UID."""
    records = doveadm.fetch(f"{store.ARCHIVE}@{label}", folder, ["uid", "storageid"], "all")
    return sorted((int(r["uid"]), r["storageid"]) for r in records if r.get("storageid"))


def rowless(cur, domain_id, listed):
    """The UIDs of `listed` (`folder_records`' answer) whose file no row names."""
    cur.execute(ROWLESS, ([uid for uid, _ in listed], [base for _, base in listed], domain_id))
    return [int(uid) for uid, in cur.fetchall()]


class Finding(NamedTuple):
    """One name the ledger does not account for."""

    mailbox_id: int
    account: str
    message_id: int
    path: str

    def __str__(self):
        return (f"{self.account}: {self.path} is the archive's message {self.message_id} "
                f"with no delivery row for mailbox {self.mailbox_id}")

    def public(self):
        """The finding without its path: health's report is
        world-readable, and a folder's name in the path is a person's own words."""
        return (f"{self.account}: a name for the archive's message {self.message_id} "
                f"with no delivery row for mailbox {self.mailbox_id}")


def folder_of(state):
    """The archive folder a received message's file is in: its row's own state.

    A RELEASED message is a withheld one whose state changed: its file never moved, so it is
    in the quarantine still. Only a `delivered` message's is in INBOX.
    """
    return INBOX if state == "delivered" else store.QUARANTINE


def by_base(rows):
    """`base name -> message id` from rows of (id, archive_base)."""
    return {base: message_id for message_id, base in rows}


def inode_of(path):
    """The file's inode, or None for a file that went away while this ran.

    A person deleting their copy is an ordinary act, and it happens while the check
    reads their mailbox as readily as at any other moment.
    """
    try:
        return path.stat().st_ino
    except OSError:
        return None


def unaccounted(archive_by_inode, mailboxes, deliveries, domain, root=store.STORE_ROOT):
    """The findings: one per (mailbox, archive message) held with no delivery row.

    `archive_by_inode` maps an inode the archive holds to its ledger message id,
    `mailboxes` is (mailbox_id, account) and `deliveries` the (message id, mailbox id)
    pairs the ledger holds. Counted by inode, so a second name for one message inside
    one mailbox is one holding.
    """
    findings = []
    for mailbox_id, account in mailboxes:
        findings += unaccounted_in(archive_by_inode, mailbox_id, account,
                                   lambda message_id, b=mailbox_id: (message_id, b) in deliveries,
                                   domain, root)
    return findings


def unaccounted_in(archive_by_inode, mailbox_id, account, has_row, domain, root=store.STORE_ROOT,
                   archived=frozenset(), copied=None):
    """`unaccounted` over one mailbox, `has_row(message id)` saying whether the ledger
    holds that message's row for it: the daily pass reads one mailbox's rows at a time.

    `copied`, a set, is given the base names of `archived` this mailbox holds as a file of
    its own: a name the fan-out makes is the archive's file, so one that is not
    was put back without its hard link."""
    findings, seen = [], set()
    for path in store.mailbox_files(store.home(domain, account, root)):
        inode = inode_of(path)
        message_id = archive_by_inode.get(inode)
        if message_id is None and inode is not None and store.base_name(path) in archived:
            copied.add(store.base_name(path))
        if message_id is None or message_id in seen:
            continue  # the person's own file, or a second name for one inode
        seen.add(message_id)
        if not has_row(message_id):
            findings.append(Finding(mailbox_id, account, message_id, str(path)))
    return findings


def archive_listing(domain, root=store.STORE_ROOT):
    """`{folder: {base name: inode}}` of the archive's folders, from their directories; a
    folder that does not exist holds nothing and is left out.

    ⛔ A LISTING, AND NO `doveadm`, SINCE THE ROWS CARRY THE BASE NAME. Only the
    directories' entries are read, for their names and inode numbers: no file is opened,
    nothing is picked to link, and a file still being written is in `tmp/`,
    which is not read. A name renamed from `new/` to `cur/` while this reads may be read
    twice (`store.PARTS`), which one base holds once. Taken once and read twice by the
    daily pass: for the inodes the ledger has a row for, and for the files it has none for
    (`under_cursor`).
    """
    listing = {}
    for folder in FOLDERS:
        folder_maildir = store.maildir(store.archive_home(domain, root), folder)
        found, there = {}, False
        for part in store.PARTS:
            try:
                with os.scandir(folder_maildir / part) as entries:
                    there = True
                    for entry in entries:
                        found[store.base_name(entry.name)] = entry.inode()
            except FileNotFoundError:
                continue
        if there:
            listing[folder] = found
    return listing


def archive_inodes(domain, bases, root=store.STORE_ROOT, listing=None):
    """`inode -> message id` for every archive file the ledger has a row for.

    `bases` is `by_base`'s, and `listing` `archive_listing`'s answer when the caller took
    it already. A file the archive no longer holds is simply absent: a row outliving its
    file is normal.
    """
    listing = archive_listing(domain, root) if listing is None else listing
    found = {}
    for files in listing.values():
        for base, inode in files.items():
            message_id = bases.get(base)
            if message_id is not None:
                found[inode] = message_id
    return found


# --- the archive's messages no row holds --------------------------------------------
#
# ⛔ A MESSAGE THE PASS SKIPPED IS A FILE AT OR BELOW ITS FOLDER'S CURSOR WITH NO ROW. The pass
# moves its cursor past a message the database refused, naming it in one journal line; from
# then on no reading that starts from a row or from a person's mailbox can see it, since it
# has neither a row nor a name anywhere but the archive. The archive's own listing held to
# the rows is the one reading that lasts as long as the state does.
#
# ⛔ THE ROWS, THEN THE DIRECTORIES, THEN DOVECOT FOR WHAT IS ABOVE THE CURSOR. The rows and
# the cursors are read at one moment (a tick commits its rows and its cursor together), the
# folder's names after them, and Dovecot is asked last for the UIDs above the cursor read
# with the rows: a file that arrived after the rows is above that cursor whether or not a
# tick recorded it since, and so is never a finding. Rows read later than the names would
# name a whole archive whose domain was deleted in between, its rows first and its files
# after.
#
# ⛔ NEVER WHILE THE CURSOR MEANS SOMETHING ELSE. A folder whose numbering
# changed has its cursor set right by the pass's next tick; until then "above the cursor"
# is not what it was, and the folder is named apart and not counted. So is a folder whose
# cursor has no base name yet.

# How many UIDs one folder's finding names; the count says how many there are.
NAMED = 10


class Unrecorded(NamedTuple):
    """One archive folder's messages at or below its cursor that no row holds."""

    folder: str
    count: int
    uids: list   # the first NAMED, oldest first


class UnderCursor(NamedTuple):
    """One domain's archive held to its rows: how many messages at or below the cursors
    were read, the folders holding some with no row, and the folders not read because
    their cursor does not mean what it did, or does not say yet."""

    read: int
    unrecorded: list
    renumbered: list


def under_cursor(domain, listing, bases, cursors):
    """The archive's files at or below each folder's cursor that no row holds.

    `listing` is `archive_listing`'s, `bases` is `by_base`'s and `cursors` is `{folder:
    (last_uid, uidvalidity, last_base)}` from `CURSORS`, the last two read at one moment
    before the listing was taken. A folder with no cursor row, or one nothing was read of
    yet, has nothing at or below it. Dovecot is asked once a folder, for its UIDs from the
    cursor's up; and, only for a folder holding files with no row, once more for the UIDs
    of those, which the finding names.
    """
    login = f"{store.ARCHIVE}@{domain}"
    read, unrecorded, renumbered = 0, [], []
    for folder in FOLDERS:
        last_uid, kept, last_base = cursors.get(folder, (0, None, None))
        if folder not in listing or not last_uid:
            continue
        records = doveadm.fetch(login, folder, ["uid", "storageid"], "uid", f"{int(last_uid)}:*")
        at = {int(r["uid"]): r.get("storageid") for r in records}
        now = uidvalidity(domain, folder) if kept is not None else None
        if last_base is None or at.get(int(last_uid)) != last_base or (
                kept is not None and now != int(kept)):
            renumbered.append(folder)
            continue
        above = {base for uid, base in at.items() if uid > last_uid}
        below = [base for base in listing[folder] if base not in above]
        read += len(below)
        rowless = {base for base in below if base not in bases}
        if rowless:
            numbered = doveadm.fetch(login, folder, ["uid", "storageid"], "uid", f"1:{int(last_uid)}")
            uids = sorted(int(r["uid"]) for r in numbered if r.get("storageid") in rowless)
            unrecorded.append(Unrecorded(folder, len(rowless), uids[:NAMED]))
    return UnderCursor(read, unrecorded, renumbered)


def check(conn, domain, root=store.STORE_ROOT):
    """Every name in this domain's mailboxes that the ledger does not account for."""
    with conn.cursor() as cur:
        cur.execute(MESSAGES, (domain,))
        bases = by_base(cur.fetchall())
        cur.execute(DELIVERIES, (domain,))
        deliveries = {(message_id, mailbox_id) for message_id, mailbox_id in cur.fetchall()}
        cur.execute(MAILBOXES, (domain,))
        mailboxes = list(cur.fetchall())
    return unaccounted(archive_inodes(domain, bases, root), mailboxes, deliveries, domain, root)


# --- the window: what changed since the last scan -------------------------------------
#
# ⛔ A NEW NAME FOR AN ARCHIVE INODE SETS TWO TIMES THE CHECK CAN READ: its directory's
# mtime (a name added, or renamed in or out of it) and the inode's ctime (a link counts
# up, and a rename sets it too). So a defect made since the last scan is a name whose
# inode's ctime is at or after it, in a directory whose mtime is at or after it, and
# nothing else needs reading. What was there before the window is the daily pass's.
#
# The window opens a minute before the last scan began: a file's times are the kernel's
# coarse clock, and a name made while the last scan was reading its directory is read again.
SLACK = 60
# Findings carried from one scan to the next, so a defect stays FAIL while its name is
# there and its row is not, though its ctime falls out of the window; the daily pass
# reads any beyond these.
CARRIED = 100


def changed_names(box_home, since):
    """(path, inode) of each name in one mailbox whose inode changed at or after `since`
    (seconds since the epoch) and has another name: an archive inode always does."""
    for directory in store.message_dirs(box_home):
        try:
            if directory.stat().st_mtime < since:
                continue
            with os.scandir(directory) as entries:
                listed = list(entries)
        except FileNotFoundError:
            continue   # a folder the person removed while this ran
        for entry in listed:
            try:
                found = entry.stat(follow_symlinks=False)
            except OSError:
                continue   # a name that went away while this ran
            if stat.S_ISREG(found.st_mode) and found.st_nlink > 1 and found.st_ctime >= since:
                yield Path(entry.path), found.st_ino


def names_of(box_home, inodes):
    """(path, inode) of each name in one mailbox whose inode is one of `inodes`: the
    listing's own inode numbers, so no file is opened or stat-ed."""
    for directory in store.message_dirs(box_home):
        try:
            with os.scandir(directory) as entries:
                listed = [(Path(e.path), e.inode()) for e in entries if e.inode() in inodes]
        except FileNotFoundError:
            continue
        yield from listed


def archive_bases(domain, inodes, root=store.STORE_ROOT):
    """`inode -> base name` for each of `inodes` the archive holds a file for.

    The archive's directories are listed for their names and inode numbers alone; which
    message a name is comes from its base name, which the row carries, never
    from Dovecot's numbering.
    """
    found = {}
    for folder in FOLDERS:
        folder_maildir = store.maildir(store.archive_home(domain, root), folder)
        for part in store.PARTS:
            try:
                with os.scandir(folder_maildir / part) as entries:
                    for entry in entries:
                        if entry.inode() in inodes:
                            found[entry.inode()] = store.base_name(entry.name)
            except FileNotFoundError:
                continue
    return found


class Window(NamedTuple):
    """One domain's scan of what changed: its findings, how many names it read, and what
    the next scan carries, as [mailbox id, message id, inode]."""

    findings: list
    checked: int
    carry: list


def window(cur, domain, since, carried=(), root=store.STORE_ROOT):
    """The findings among the names changed at or after `since`, and those of `carried`
    (mailbox id, message id, inode) still held with no row.

    The same defect `unaccounted` finds, read from the names that changed alone: the
    archive and the ledger are asked only about the inodes those names hold.
    """
    cur.execute(MAILBOXES, (domain,))
    mailboxes = list(cur.fetchall())
    changed = {}
    for mailbox_id, account in mailboxes:
        changed[mailbox_id] = list(changed_names(store.home(domain, account, root), since))
    checked = sum(len(names) for names in changed.values())
    held = {}   # mailbox id -> {inode: message id}, the carried ones of this domain
    for mailbox_id, message_id, inode in carried:
        if mailbox_id in changed:
            held.setdefault(mailbox_id, {})[inode] = message_id
    for mailbox_id, account in mailboxes:
        if mailbox_id in held:
            names = names_of(store.home(domain, account, root), set(held[mailbox_id]))
            changed[mailbox_id].extend(names)
    inodes = {inode for names in changed.values() for _, inode in names}
    by_inode = {}
    if inodes:
        names = archive_bases(domain, inodes, root)
        if names:
            cur.execute(MESSAGES_BY_BASE, (domain, sorted(set(names.values()))))
            rows = by_base(cur.fetchall())
            for inode, base in names.items():
                if base in rows:
                    by_inode[inode] = rows[base]
    for inodes_held in held.values():
        for inode, message_id in inodes_held.items():
            by_inode.setdefault(inode, message_id)
    deliveries = set()
    if by_inode:
        cur.execute(DELIVERIES_OF, (sorted(set(by_inode.values())),))
        deliveries = {(m, b) for m, b in cur.fetchall()}
    findings, carry = [], []
    for mailbox_id, account in mailboxes:
        seen = set()
        for path, inode in changed[mailbox_id]:
            message_id = by_inode.get(inode)
            if message_id is None or message_id in seen:
                continue   # the person's own file, or a second name for one inode
            seen.add(message_id)
            if (message_id, mailbox_id) not in deliveries:
                findings.append(Finding(mailbox_id, account, message_id, str(path)))
                carry.append([mailbox_id, message_id, inode])
    return Window(findings, checked, carry)
