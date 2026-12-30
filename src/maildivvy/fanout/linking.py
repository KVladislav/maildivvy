"""The handlers that make a mailbox or an archive and give people their mail.

`create_domain` and `create_mailbox` make the directories, `connect`, `top_up`,
`deliver_one` and `release` give archived messages a name in people's mailboxes, and
`transfer` hands a whole mailbox over. The queue that calls them is `requests.py`; what
takes a mailbox or a domain away is `deletions.py`.

⛔ A NAME GOES FIRST AND ITS ROW SECOND, where the names are taken out of a
mailbox that stays: the rows are the list of what to unlink, and a row deleted first
leaves a name nothing accounts for. A mailbox deleted WHOLE is the other way round
(`deletions.py`): its directory goes whole, so it needs no list.

⛔ A MESSAGE'S FILE IS LOOKED UP IN THE FOLDER IT IS IN. A withheld message's
file is in the quarantine folder, and a released message's still is - only a `delivered`
message's is in INBOX. Measured on the predecessor: a release that asked INBOX for the
quarantine's number found another message, hit EEXIST (success) and reported "released
to 3 mailboxes" having linked nothing; had the receivers not held that other message
already, it would have linked somebody else's mail into all three.

⛔ A HANDLER LINKS BY THE ROW'S BASE NAME, NEVER BY ITS UID. A connect, a top-up, a
deliver-one and a release find a message's file from the base name its row carries,
which names that one file whatever Dovecot's numbering does: no `doveadm` is asked
and no numbering checked.

⛔ ONE FILE REMOVED FROM THE ARCHIVE BY HAND STOPS NO RANGE. A connect and a top-up link
every message whose file is there and say in their result how many files were not, and which
messages those are: a range that failed on one could never be given to anybody again. A
request about one message fails, and so does a range whose archive folder is not there.

⛔ THE RANGE'S END BOUND LIVES IN THE QUERY, SPELT ONCE. `SELECTOR` below is
shared word for word by the set a top-up delivers and by the number a screen states
beforehand (`count_for`). Measured on the predecessor:
with the bound left to the callers, the screen counted to the last second of the day
and the queued request to midnight, so *every* single-day range stated a number and
delivered nothing.

⛔ THE SPAM CONDITION IS THE BULK SELECTOR'S ALONE. A release and
a deliver-one are an administrator's per-message act, so neither reads the domain's
switch or the message's verdict: the one hands one named message to one named person,
the other overrules the antivirus for everybody and is the only way a withheld message
ever reaches anyone. `spam_reaches_people` is spelt in this file exactly once, inside
`SELECTOR`, and a unit test refuses a second spelling.
"""

import os
import sys
from pathlib import Path

from maildivvy.fanout import ledger
from maildivvy.fanout.deletions import not_listed
from maildivvy.fanout.handling import (Mailbox, RequestFailed, journal, mailbox_row, move_back,
                                       need_date, need_int, one, put_aside, wait_for_import)
from maildivvy.lib import doveadm, store

INBOX = ledger.INBOX

# A withheld message has no delivery row for anybody, which is indistinguishable from
# one the pass has not reached yet - so the STATE is what keeps a top-up off it.
DELIVERABLE = ("delivered", "released")
# "All of it" is a wide pair, never an absent one, and a plain calendar date,
# because the selector's end bound casts to one.
WIDE_UNTIL = "9999-12-31"
# The messages a top-up or a connect links and commits at a time: what a failure
# takes back at most, what a run holds in memory, and how long past its budget a drain
# can hold the fan-out.
BATCH = 10_000
# The rows one reading of the selector brings: ten batches, about what a run
# links within its budget. A reading costs all that is left of the selection, whatever
# its limit, since the lowest ids are taken of the whole; a page of one batch would read
# it once a batch.
PAGE = 100_000

RECEIVERS = "SELECT mailbox_id, account FROM mailbox_receives WHERE domain_id = %s ORDER BY mailbox_id"
# ⛔ Only a targeted deliver-one relinks over a row that is already `linked` - a
# targeted undelete, and the one act allowed to put back what somebody threw away.
RELINK = """
    INSERT INTO delivery (message_id, mailbox_id, state, linked_at)
    VALUES (%s, %s, 'linked', now()) ON CONFLICT (message_id, mailbox_id)
    DO UPDATE SET state = 'linked', linked_at = now()
"""

# ⛔ ONE SELECTOR, ONE BOUND. The start is an instant or a bare date, and
# a bare date is already the first moment of its day; the END is cast to a calendar day
# and the bound is `< (that day + 1)`, so a range of one day is that day entire. Both
# the set that is delivered and the number a screen states beforehand read this text.
SELECTOR = """
      FROM message m JOIN domain d ON d.id = m.domain_id
     WHERE m.domain_id = %s
       AND m.state = ANY(%s)
       AND m.archive_base IS NOT NULL
       AND m.received_at >= %s
       AND m.received_at < (%s::date + 1)
       AND (d.spam_reaches_people OR NOT m.is_spam)
       AND NOT EXISTS (SELECT 1 FROM delivery dl
                        WHERE dl.message_id = m.id AND dl.mailbox_id = %s)
       AND NOT EXISTS (SELECT 1 FROM message o
                        WHERE o.id = m.report_of AND o.state <> 'withheld')
"""
# ⛔ The last condition: a report is true only while the message it replaces
# is withheld. A release takes the report's names and rows away and leaves its own row
# `delivered` with its file in the archive, so without it every later top-up handed the
# report back out to anybody without a row.
# ⛔ A page at a time, after the last id of the page before: the selection of an
# archive of millions is never held whole. The conditions are still `SELECTOR`'s alone.
AFTER = " AND m.id > %s ORDER BY m.id LIMIT %s"
SELECT_FOR = "SELECT m.id, m.archive_base, m.state" + SELECTOR + AFTER
COUNT_FOR = "SELECT count(*)" + SELECTOR

# ⛔ NAMED, NOT WRITTEN INLINE, as `deletions.MAILBOX_NAMES` is and for its reason:
# `message (report_of)` serves it.
REPORTS_OF = "SELECT id, archive_base FROM message WHERE report_of = %s ORDER BY id"
HOLDERS = """
    SELECT r.mailbox_id, r.account FROM mailbox_receives r JOIN delivery d USING (mailbox_id)
     WHERE d.message_id = %s ORDER BY r.mailbox_id
"""


class FileGone(RequestFailed):
    """A message's file is not in the archive any more. A range skips it and says so."""


def selector_params(mailbox_id, domain_id, since, until):
    """The one parameter order both readings of `SELECTOR` use."""
    return (domain_id, list(DELIVERABLE), since, until, mailbox_id)


def select_for(cur, mailbox_id, domain_id, since, until, after=0):
    """The archived messages this mailbox has not been given yet, in range: one page of
    them, the `PAGE` with the lowest ids above `after`."""
    cur.execute(SELECT_FOR, (*selector_params(mailbox_id, domain_id, since, until), after,
                             PAGE))
    return cur.fetchall()


def count_for(cur, mailbox_id, domain_id, since, until):
    """How many `select_for` would deliver - the number a screen states beforehand.

    Written here, beside the selector, because the two must run the same bound: a
    condition in one that the other lacks is a screen stating a number it then does not
    deliver.
    """
    cur.execute(COUNT_FOR, selector_params(mailbox_id, domain_id, since, until))
    return cur.fetchone()[0]


# --- names on disk --------------------------------------------------------------------------------


def make_maildir(home, root):
    """A mailbox's maildir, made by the mail owner at 0700.

    Never `doveadm mailbox create INBOX`: to Dovecot the maildir IS the INBOX, so that
    create always answers "Mailbox already exists" and fails the request.
    """
    return store.make_maildir(store.maildir(home), root)


def archive_file(label, folder, base, context):
    """One archived message's file, from its base name: no `doveadm`, and the
    same file whatever Dovecot's numbering."""
    folder_maildir = store.maildir(store.archive_home(label, context.store_root), folder)
    path = store.resolve(folder_maildir, base)
    if path is None:
        raise FileGone(f"{base} is not in {store.ARCHIVE}@{label}'s {folder} any more")
    return path


def archive_files(label, folder, bases, root):
    """`{base name: file}` for many messages of one archive folder, each found by its
    name alone. One whose name is not there is left out, and `link_name` asks for
    it alone, which looks again. A folder that is not there is no file removed by hand, and
    fails the request."""
    folder_maildir = store.maildir(store.archive_home(label, root), folder)
    if not folder_maildir.is_dir():
        raise RequestFailed(f"{store.ARCHIVE}@{label}'s {folder} is not in the store: no "
                            f"{folder_maildir}")
    found = {}
    for base in bases:
        path = store.resolve(folder_maildir, base)
        if path is not None:
            found[base] = path
    return found


def year_folders(login, folder, context):
    """A person's `Archives` and its year `folder`, made through Dovecot and subscribed, each
    once a run of this request: a folder made by mkdir is never listed,
    and most clients show subscribed folders alone.

    ⛔ DOVECOT OPENS NO BLOCKED PERSON'S MAILBOX (`mailbox_opens` holds active accounts), so
    their top-up of imported mail fails here, saying so, and goes on once they are unblocked
    and it is asked again.
    """
    done = context.folders if context.folders is not None else set()
    for each in (store.ARCHIVES, folder):
        if (login, each) in done:
            continue
        try:
            doveadm.subscribed_folder(login, each)
        except doveadm.DoveadmError as err:
            raise RequestFailed(f"{login}'s {each} could not be made and subscribed: {err}; "
                                "Dovecot opens no blocked person's mailbox, so unblock them "
                                "and ask again") from None
        done.add((login, each))


def name_in(source, mailbox, context):
    """One archive file's name in one person's mailbox; returns the directories touched.

    An imported message is old mail: named in `cur/`, with the archive's `\\Seen`,
    in `Archives/<YYYY>` of the year its name carries, told by its file's name
    alone, so the selector needs no column of its own and nothing records the
    folder. Every other one is new mail in `new/` of INBOX.
    """
    base = store.base_name(source)
    home = store.home(mailbox.label, mailbox.account, context.store_root)
    if store.imported(base) is None:
        return store.link_into(source, [store.maildir(home)], context.store_root,
                               made=context.made)
    folder = store.year_folder(base, store.ARCHIVES)
    year_folders(mailbox.login, folder, context)
    return store.link_imported(source, [store.maildir(home, folder)], context.store_root,
                               made=context.made)


def link_name(row, mailbox, context, source=None):
    """One archived message's name in one mailbox; returns the directories touched.

    `source` is the file as a lookup of many found it; a name renamed since (a flag set
    on the archive copy) is asked for again, alone.
    """
    _, base, state = row
    touched = None
    if source is not None:
        try:
            touched = name_in(source, mailbox, context)
        except FileNotFoundError:
            touched = None
    if touched is None:
        source = archive_file(mailbox.label, ledger.folder_of(state), base, context)
        touched = name_in(source, mailbox, context)
    return touched


def link_message(cur, row, mailbox, context, relink=False, source=None):
    """One archived message into one mailbox: the name first, then the row."""
    store.fsync_dirs(link_name(row, mailbox, context, source))
    cur.execute(RELINK if relink else ledger.LINK, (row[0], mailbox.id))


def link_messages(cur, rows, mailbox, context):
    """One batch into one mailbox: every name, each folder's files looked up
    together by their base names, then their directories' fsync, then every row. The names
    are durable before a row says so. Returns the ids of the messages whose file is gone,
    which get neither."""
    bases = {}
    for _, base, state in rows:
        bases.setdefault(ledger.folder_of(state), []).append(base)
    files = {folder: archive_files(mailbox.label, folder, names, context.store_root)
             for folder, names in bases.items()}
    touched, gone = set(), set()
    for row in rows:
        try:
            touched.update(link_name(row, mailbox, context,
                                     source=files[ledger.folder_of(row[2])].get(row[1])))
        except FileGone:
            gone.add(row[0])
    store.fsync_dirs(sorted(touched))
    for row in rows:
        if row[0] not in gone:
            cur.execute(ledger.LINK, (row[0], mailbox.id))
    return sorted(gone)


def so_far(request):
    """How many messages this request's committed batches linked, in every run of it."""
    try:
        return int(request.payload.get("linked") or 0)
    except (TypeError, ValueError):
        return 0


def progress(linked):
    """What a request says while it runs or waits between two runs."""
    return f"{linked} message(s) linked so far"


GONE_NAMED = 10   # how many messages whose file is gone a range's result names


def not_there(gone):
    """What a range's result says of the messages whose file is gone, or nothing."""
    if not gone:
        return ""
    named = ", ".join(str(message_id) for message_id in gone[:GONE_NAMED])
    more = ", ..." if len(gone) > GONE_NAMED else ""
    return f"; {len(gone)} skipped, whose file is not in the archive any more: message {named}{more}"


def link_range(cur, request, mailbox, since, until, context):
    """Every selected message into one mailbox, a batch at a time; returns how many this
    request linked, in every run of it, and the ids of those whose file is gone.

    ⛔ Each run reads from the first id again: what is linked has a delivery row, and the
    selector skips it, which is all that makes a request taken up again, or asked again
    after a failure, go on from where it stopped. So the last run meets every message whose
    file is gone, whatever the runs before it met. The last batch is left to the caller's
    commit, with the journal row, so a top-up of no more than a batch is one transaction
    as it always was.
    """
    linked, gone, after = so_far(request), [], 0
    while True:
        page = select_for(cur, mailbox.id, mailbox.domain_id, since, until, after)
        more = len(page) == PAGE
        for start in range(0, len(page), BATCH):
            rows = page[start:start + BATCH]
            skipped = link_messages(cur, rows, mailbox, context)
            gone += skipped
            linked += len(rows) - len(skipped)
            if (more or start + BATCH < len(page)) and context.batch is not None:
                context.batch(cur, linked)
        if not more:
            return linked, gone
        after = page[-1][0]


def set_aside(home, inode, base, request_id, context):
    """Take one message's names out of every folder of one mailbox, into the `tmp/` beside
    each; returns how many. The rename is undone when the request fails and the name
    removed once it has committed (`remove_aside`), so the names go with their rows.

    ⚠️ The one path that lists a mailbox for a name; every other finds one by
    that base name with whatever flags the client set (`store.resolve_own`). A report
    that a person has read, flagged or filed away has a name and a folder of the
    person's own choosing, and no resolution from a storage id covers that. The inode is
    what identifies the file, and the listing carries it, so no file is
    opened or stat-ed; the base name catches a name whose file the archive no longer holds.

    A name that is gone when its turn comes was flagged, moved or deleted since the listing:
    the mailbox is listed again, twice at most, and after that the release fails. One that
    Dovecot moves from `new/` to `cur/` meanwhile is seen (`store.PARTS`). One added behind the
    listing is not, nor one a client moves then into a folder already listed.
    """
    before = len(context.moved)
    for again in (True, True, False):
        try:
            for directory in store.message_dirs(home):
                with os.scandir(directory) as entries:
                    names = [e.name for e in entries if e.inode() == inode
                             or (e.name.startswith(base) and store.base_name(e.name) == base)]
                for name in names:
                    put_aside(directory / name, directory.parent / "tmp" / f"{name}.{request_id}",
                              context)
            break
        except FileNotFoundError:
            if not again:
                raise
    return len(context.moved) - before


def still_aside(home, inode, base, request_id):
    """What `set_aside` renamed in one mailbox and nothing put back, as it was on
    `context.moved`: the folder's `cur/` for a name with flags, its `new/` for one without."""
    suffix, found = f".{request_id}", []
    for folder in dict.fromkeys(directory.parent for directory in store.message_dirs(home)):
        if not (folder / "tmp").is_dir():
            continue        # nothing was renamed there, and the others are still looked at
        with os.scandir(folder / "tmp") as entries:
            for entry in entries:
                name = entry.name.removesuffix(suffix)
                if name != entry.name and (entry.inode() == inode or store.base_name(name) == base):
                    part = "new" if store.name_parts(name)[1] is None else "cur"
                    found.append((folder / part / name, Path(entry.path)))
    return found


# --- the handlers ---------------------------------------------------------------------------------


def create_domain(cur, request, context):
    """The archive's maildir, its quarantine folder, and its own read-only ACL.

    The ACL is on the archive's OWN INBOX, per mailbox, never a global or group rule
    matching `INBOX` by name - such a rule would open every person's INBOX to the
    administrators.
    """
    domain_id = need_int(request.payload, "domain_id")
    (label,) = one(cur, "SELECT label FROM domain WHERE id = %s", (domain_id,),
                   f"no domain {domain_id}")
    not_listed(cur, label, None, "this domain's archive")
    login = f"{store.ARCHIVE}@{label}"
    make_maildir(store.archive_home(label, context.store_root), context.store_root)
    try:
        doveadm.create_folder(login, store.QUARANTINE)
        doveadm.run(("acl", "set"), login, INBOX, *doveadm.ARCHIVE_ACL)
    except doveadm.DoveadmError as err:
        raise RequestFailed(str(err)) from None
    journal(cur, request, "create_domain", label, {"archive": login})
    return (f"made the archive for {label}, its {store.QUARANTINE} folder and the "
            "archive's own ACL on its INBOX")


def create_mailbox(cur, request, context):
    """The person's maildir. Giving them the mail that is already there is `connect`.

    ⛔ The two are separate units of work, and so two request rows: a mailbox
    is not complete until its connect has been QUEUED, and a connect that
    happened inside another kind would do disk work no row on the queue accounts for.
    """
    mailbox = mailbox_row(cur, need_int(request.payload, "mailbox_id"))
    not_listed(cur, mailbox.label, mailbox.account, "this mailbox")
    make_maildir(store.home(mailbox.label, mailbox.account, context.store_root),
                 context.store_root)
    journal(cur, request, "create_mailbox", mailbox.login, {"as_of": mailbox.as_of})
    return f"made the maildir for {mailbox.login}"


def connect(cur, request, context):
    """Everything archived since the mailbox was created.

    The wide end is the same plain far-future date a top-up's "all of it" spells;
    the start is the mailbox's own `as_of`, an instant, because mail that
    arrived earlier that day arrived before the mailbox existed. Linked in batches, as a
    top-up is.
    """
    mailbox = mailbox_row(cur, need_int(request.payload, "mailbox_id"))
    not_listed(cur, mailbox.label, mailbox.account, "this mailbox")
    linked, gone = link_range(cur, request, mailbox, mailbox.as_of, WIDE_UNTIL, context)
    journal(cur, request, "connect", mailbox.login,
            {"messages": linked, "since": mailbox.as_of, "until": WIDE_UNTIL})
    return f"connected {linked} message(s) to {mailbox.login}{not_there(gone)}"


def top_up(cur, request, context):
    """The messages that never reached a mailbox, over a stated range of calendar days.

    Both ends are required: "all of it" is a wide pair, never an absent one, so the size
    of what it will deliver is knowable before it runs. Linked in
    batches, each committed as it goes: the count it reports is every run's.
    """
    mailbox = mailbox_row(cur, need_int(request.payload, "mailbox_id"))
    since = need_date(request.payload, "since")
    until = need_date(request.payload, "until")
    linked, gone = link_range(cur, request, mailbox, since, until, context)
    journal(cur, request, "top_up", mailbox.login,
            {"messages": linked, "since": since, "until": until})
    return f"topped up {linked} message(s) to {mailbox.login}, {since} to {until}{not_there(gone)}"


def deliver_one(cur, request, context):
    """One named message to one named person. It may relink over a `linked` row.

    That is a targeted undelete, the only one, and it carries none of the bulk
    selector's spam condition: an administrator naming one message is not a bulk
    selector.
    """
    mailbox = mailbox_row(cur, need_int(request.payload, "mailbox_id"))
    message_id = need_int(request.payload, "message_id")
    row = one(cur, "SELECT id, archive_base, state, domain_id FROM message WHERE id = %s",
              (message_id,), f"no message {message_id}")
    if row[3] != mailbox.domain_id:
        raise RequestFailed(f"message {message_id} is not a message of {mailbox.label}, "
                            f"which is the domain {mailbox.login}'s mailbox is in")
    if row[2] == "sent":
        raise RequestFailed(f"message {message_id} was sent from {mailbox.label}, not received: "
                            "it is in its sender's Sent folder")
    if row[1] is None:
        raise RequestFailed(f"message {message_id} has no archive name: nothing of it "
                            "is in the archive to give a name to")
    if row[2] not in DELIVERABLE:
        # ⛔ The spam switch is not this act's to read, the STATE is. A
        # release is the only act that gives a withheld message to anybody.
        raise RequestFailed(f"message {message_id} is {row[2]}; only a release gives a "
                            "withheld message to anybody")
    link_message(cur, row[:3], mailbox, context, relink=True)
    journal(cur, request, "deliver_one", mailbox.login, {"message": message_id})
    return f"delivered message {message_id} to {mailbox.login}"


def release(cur, request, context):
    """The original to everyone who receives, its report away from every holder, in one go.

    Landing two of the three leaves a report contradicting a delivered message, or a
    message nobody can see beside a report saying it was blocked. The
    asymmetry is deliberate: the original goes to everyone who RECEIVES, the report goes
    from EVERYBODY WHO HOLDS IT whatever their state, because the report is false the
    moment the original is out. It carries no spam condition.
    """
    message_id = need_int(request.payload, "message_id")
    _, base, state, domain_id = one(
        cur, "SELECT id, archive_base, state, domain_id FROM message WHERE id = %s",
        (message_id,), f"no message {message_id}")
    if state != "withheld":
        raise RequestFailed(f"message {message_id} is {state}, not withheld; only a "
                            "withheld message is released")
    (label,) = one(cur, "SELECT label FROM domain WHERE id = %s", (domain_id,),
                   f"no domain {domain_id}")
    if base is None:
        raise RequestFailed(f"message {message_id} has no archive name: nothing of it "
                            "is in the archive to release")
    cur.execute(REPORTS_OF, (message_id,))
    reports = cur.fetchall()
    # ⛔ Every report's file found before anything is linked or removed: a fault
    # finding one fails the release with nothing changed, never a report left standing.
    reports = [(report_id, report_file(report_id, report_base, label, context))
               for report_id, report_base in reports]

    cur.execute(RECEIVERS, (domain_id,))
    receivers = cur.fetchall()
    source = archive_file(label, ledger.folder_of(state), base, context) if receivers else None
    for mailbox_id, account in receivers:
        link_message(cur, (message_id, base, state),
                     Mailbox(mailbox_id, account, label, None, domain_id), context,
                     source=source)

    removed = 0
    for report_id, found in reports:
        removed += remove_report(cur, report_id, found, label, request.id, context)
        cur.execute("DELETE FROM delivery WHERE message_id = %s", (report_id,))
    # A rename is durable once its directories are, before the rows that named it go.
    store.fsync_dirs(Path(path).parent for move in context.moved or () for path in move)

    cur.execute("UPDATE message SET state = 'released' WHERE id = %s", (message_id,))
    journal(cur, request, "release", label,
            {"message": message_id, "mailboxes": len(receivers), "names_removed": removed})
    return (f"released message {message_id} to {len(receivers)} mailbox(es); "
            f"{removed} report name(s) removed")


def report_file(report_id, base, label, context):
    """`(inode or None, base name)` of a report in the archive's INBOX, or None when its
    row has no base name: its file was removed by hand before it was named.

    ⛔ A FILE THAT IS NOT THERE STILL NAMES ITS BASE NAME, which is enough to find
    the names in people's mailboxes by; any failure reading it fails the release: read as
    gone, the release deleted the report's rows and the report stayed in every mailbox for
    good, saying the message is withheld beside the released message.
    """
    if base is None:
        sys.stderr.write(f"maildivvy-pass: the report {report_id} of {label} has no archive "
                         "name; its names could not be found\n")
        return None
    try:
        path = store.resolve(store.maildir(store.archive_home(label, context.store_root)), base)
        return (path.stat().st_ino if path is not None else None), base
    except (OSError, store.StoreError) as err:
        raise RequestFailed(f"the report {report_id} of {label} could not be read, so "
                            f"nothing was released: {err}") from None


def remove_report(cur, report_id, found, label, request_id, context):
    """The report's names, from every mailbox that has a delivery row of it, before those
    rows go. `found` is `report_file`'s answer; None removes nothing."""
    if found is None:
        return 0
    inode, base = found
    cur.execute(HOLDERS, (report_id,))
    return sum(set_aside(store.home(label, account, context.store_root), inode, base, request_id,
                         context) for _, account in cur.fetchall())


def left_by_release(cur, request_id, payload, context):
    """The report's names a killed release left in `tmp/`; its rows are all there."""
    message_id = need_int(payload, "message_id")
    (label,) = one(cur, "SELECT label FROM domain d JOIN message m ON m.domain_id = d.id "
                        "WHERE m.id = %s", (message_id,), f"no message {message_id}")
    cur.execute(REPORTS_OF, (message_id,))
    left = []
    for report_id, report_base in cur.fetchall():
        found = report_file(report_id, report_base, label, context)
        if found is None:
            continue
        cur.execute(HOLDERS, (report_id,))
        for _, account in cur.fetchall():
            left += still_aside(store.home(label, account, context.store_root), *found, request_id)
    return left


def occupied(cur, account_id, domain_id):
    """Whether this person has a mailbox in this domain."""
    cur.execute("SELECT 1 FROM mailbox WHERE account_id = %s AND domain_id = %s",
                (account_id, domain_id))
    return cur.fetchone() is not None


def trees(mailbox, to_account, context):
    """A mailbox's three directories, each with its place once `to_account` holds it."""
    return [(store.home(mailbox.label, mailbox.account, context.store_root),
             store.home(mailbox.label, to_account, context.store_root)),
            *zip(store.index_paths(mailbox.label, mailbox.account, context.index_root),
                 store.index_paths(mailbox.label, to_account, context.index_root))]


def transfer(cur, request, context):
    """A mailbox to another person in the same domain: three directories renamed, nothing copied.

    Refused before anything moves, because a half-done transfer is worse than none: an
    occupied slot would give one person two mailboxes in a domain, and renaming an index
    tree under a live session was measured to break things. A sent
    import of the domain writes into this mailbox by its holder's path, so it is waited for
    first, as a deletion waits for it.

    ⛔ EACH RENAME IS ON `context.moved`, and whatever fails after it, the commit included,
    puts it back, so the files and the row never disagree about who holds the
    mailbox. What a process killed in between leaves, the next pass puts back
    (`put_back_left`).
    """
    mailbox = mailbox_row(cur, need_int(request.payload, "mailbox_id"))
    wait_for_import(cur, mailbox.domain_id)
    to_account_id = need_int(request.payload, "to_account_id")
    (to_account,) = one(cur, "SELECT login FROM account WHERE id = %s", (to_account_id,),
                        f"no account {to_account_id}")
    if occupied(cur, to_account_id, mailbox.domain_id):
        raise RequestFailed(f"{to_account} already has a mailbox in {mailbox.label}; a "
                            "transfer into an occupied slot would make two")
    not_listed(cur, mailbox.label, to_account, "the transferred mailbox")
    try:
        open_sessions = doveadm.sessions(mailbox.login)
    except doveadm.DoveadmError as err:
        raise RequestFailed(str(err)) from None
    if open_sessions:
        raise RequestFailed(f"{len(open_sessions)} session(s) open on {mailbox.login} - "
                            "refusing to rename its index trees underneath them")

    for source, destination in trees(mailbox, to_account, context):
        if not Path(source).exists():
            continue
        if Path(destination).exists():
            raise RequestFailed(f"{destination} is already there")
        os.rename(source, destination)
        context.moved.append((source, destination))
    for _, destination in context.moved:
        if not Path(destination).exists():
            raise RequestFailed(f"{destination} is not there after the rename")
    # A rename is durable once both its directories are, before the row names the new
    # holder, as the pass does after linking.
    store.fsync_dirs(Path(path).parent for move in context.moved for path in move)
    cur.execute("UPDATE mailbox SET account_id = %s WHERE id = %s", (to_account_id, mailbox.id))
    journal(cur, request, "transfer", mailbox.login,
            {"to": f"{to_account}@{mailbox.label}", "directories": len(context.moved)})
    return (f"transferred {mailbox.login} to {to_account}@{mailbox.label}, "
            f"{len(context.moved)} directory(ies) moved")


def left_by_transfer(cur, request_id, payload, context):
    """The directories a killed transfer left with the person who was to have the mailbox.

    ⛔ None when that person has a mailbox there: the transfer was refused for it before it
    moved anything, and the directories in that place are that mailbox's own.
    """
    mailbox = mailbox_row(cur, need_int(payload, "mailbox_id"))
    to_account_id = need_int(payload, "to_account_id")
    if occupied(cur, to_account_id, mailbox.domain_id):
        return []
    (to_account,) = one(cur, "SELECT login FROM account WHERE id = %s", (to_account_id,),
                        f"no account {to_account_id}")
    return [(source, destination) for source, destination in trees(mailbox, to_account, context)
            if Path(destination).exists() and not Path(source).exists()]


# ⛔ WHAT A KILLED REQUEST HAD MOVED IS READ OFF THE DISK, by the names it would have
# given it: a list on the request's row would have to be committed before the first rename, and
# a commit there lets go of the locks the handler holds for all of it.
LEFT_BY = {"release": left_by_release, "transfer": left_by_transfer}


def put_back_left(cur, request_id, kind, payload, context):
    """Undo the renames of a request whose process was killed before its commit; returns what
    to add to its reason, or None when it had moved nothing. Never raises for what it finds:
    it runs before every claim, and before the fan-out."""
    try:
        return move_back(LEFT_BY[kind](cur, request_id, payload, context))
    except (RequestFailed, OSError) as err:
        return f"whether it had moved anything could not be read: {err}"
