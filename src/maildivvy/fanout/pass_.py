"""The pass: record what the archive holds, and give every receiver a name for it.

    maildivvy-pass [--only <domain>] [--store-root <the store's root>]
    maildivvy-pass --only <domain> [--folder <folder>] --uid <n>    a skipped message, by hand

A timer runs this every minute for every domain, including a domain with no external
mailbox in front of it: a free domain is ordinary, mail can still be put into its
archive, and a pass that selected its domains by joining onto the external mailbox
would drop those domains in silence.

⛔ THIS IS THE ONLY MAKER OF NAMES FOR INCOMING MAIL. One file
per message, one more name per receiver, never a copy. Anything else that writes into a
person's mailbox is that person's own file, which the ledger does not track.

⛔ ONE CURSOR PER (DOMAIN, MAILBOX), EACH MOVED ONLY BY ITS OWN LOOP. INBOX
and the quarantine folder have independent UID sequences: a single cursor asked the
quarantine for `22:*` after 21 INBOX messages and never saw the one infected message
there - no row, no report link, nothing to release, and nothing logged.

⛔ THE CURSOR MOVES LAST, AND NEVER PAST A MESSAGE THE TICK FAILED ON. The next
tick begins at that message again, which is safe only while nobody has a name for it: a
person who filed or deleted a message whose row was rolled back got it again, every minute
the fault lasted. So a tick that fails takes back the names no commit accounts for,
and what it recorded before that message is committed, with the cursor there; so does one that
could not read the next list of a backlog. A process
killed outright takes nothing back: the names of its tick are given their rows by the next,
and one a person moved or deleted in between comes to them once more. A failed domain fails
on its own and the other domains carry on.

⛔ NO ONE MESSAGE MAY HOLD A DOMAIN'S CURSOR. Reading a message is total: a
header that will not parse is None, never an exception. Each message is then recorded
and linked inside its own savepoint, and one the database refuses is rolled back to it,
named in one `maildivvy-pass: skipped:` line with the command that records it by hand,
and passed: the cursor moves past it. Once, a Date the standard library could not hold
and a Message-ID longer than the index takes each stopped a domain's fan-out for good,
repeated every minute. Before it is skipped, a message the database refuses is tried
once more without its subject, sender and date, which only a screen reads.
Dovecot or the store refusing, or a database error no value of a
message can cause, is no message's fault, and still fails the domain with its cursor
where it was. Every statement that can refuse one
message runs before its first name is made, so a skipped message leaves no name behind.

⛔ EVERY DIRECTORY THAT GAINED A NAME IS FSYNCED AFTER THE LAST LINK AND BEFORE THE
LEDGER COMMITS. A crash that loses a name while its `linked` row
survives is silent: a top-up does not bring back a row that already exists, so that
person never gets the message and nothing says so. The file itself is the delivery
agent's to make durable; this program fsyncs only the directories it links into.

⛔ THE VERDICT IS THE MARK THE FILTER WROTE, AND NOTHING ELSE. It is not
recomputed from the score, from an action word or from the domain's threshold as it now
stands: those are how a file's mark and the ledger's verdict come to disagree about one
message. An absent mark is not spam, which is what carries this machine's own reports
through - the filter gives them no header block at all.

⛔ NO VALUE OF THE SCORE HEADER MAY RAISE. A conversion error here escapes
the whole domain's tick and leaves every cursor where it was for the sake of one
header. An unreadable or oversized score is stored as null, and nothing is decided from
the number: everything that filters on spam filters on the stored verdict.

⛔ A ROW IS ITS FILE'S BASE NAME, AND A FOLDER DOVECOT NUMBERED AGAIN IS REPAIRED HERE.
Before either folder is listed, each cursor is held to the UIDVALIDITY its
row keeps and to the UID at it still naming the file it was moved to. A folder that fails
is listed whole: every file no row names is recorded and linked as new mail is; the cursor
goes to the newest UID; and one `maildivvy-pass: renumbered:` line says so, which health
reads. No row changes. Nothing is linked twice (a name that is there is not made again, a
row that is there is not written again), and nothing a person deleted comes back: their row
is still there, by base name.

⛔ AN IMPORTED MESSAGE IS RECORDED AND REACHES NOBODY. The import files a
message into the archive's INBOX under a storage id of its own (`store.imported`); the
pass records it delivered, not spam, with no score, no withheld id and no report, whatever
filter headers an old store left in it, its `received_at` the moment its name carries and
`imported_at` the insert, and links it to nobody, on a tick, a renumbering and a `--uid`
alike: people get history only by a top-up. One such name in the quarantine is no import
of ours, and is skipped and named, never recorded.

⛔ THE NAMES OF OUR OWN HEADERS, AND HOW A HEADER IS READ, ARE `lib/headers.py`'s, the
module the filter writes its block through, never spelled here a second time, and only
their FIRST occurrence is read: the filter prepends its block and strips
nothing, so the sender's own copy of any of those names is still in the message, below
ours.
"""

import argparse
import datetime
import re
import sys
from decimal import Decimal, InvalidOperation
from functools import partial
from pathlib import Path
from typing import NamedTuple

from maildivvy.backup import pause
from maildivvy.fanout import handling, ledger, requests
from maildivvy.lib import config, db, doveadm, headers, messageid, store
from maildivvy.lib.headers import first_line, first_occurrence

CONSUMER = "pipeline"
INBOX = ledger.INBOX

EX_CONFIG = 78
EX_TEMPFAIL = 75
SKIPPED = "maildivvy-pass: skipped:"  # ⛔ the marker health counts; nothing else carries it
RENUMBERED = "maildivvy-pass: renumbered:"  # ⛔ a folder repaired, which health warns of
BY_HAND = "/opt/maildivvy/bin/maildivvy-pass"  # the installed command a skipped line names

SCORE_LIMIT = Decimal(10) ** 4  # `message.spam_score` is numeric(6,2)

# Read through doveadm's JSON formatter, each field as one lowercase word.
FIELDS = ("uid", "storageid", "hdr.from", "hdr.subject", "hdr.date", "hdr.message-id",
          headers.MARK_FIELD, headers.SCORE_FIELD, headers.WITHHELD_FIELD, headers.REASON_FIELD)

# ⛔ How many messages' records one answer of Dovecot's may hold. Each is a few hundred bytes of
# JSON and some 2 KB read: an archive whose rows were all missing was one answer, and one of a
# million would not have fitted the machine's memory, at every tick for good.
AT_ONCE = 10_000
# ⛔ And how many bytes of header sections: a sender writes as many as they like, Dovecot hands
# back whole fields, and each byte is up to 47 while its answer is read, since the JSON spells a
# control character in six. Of a message with more than this, this much is read, from
# its own file: the filter writes its verdict above the sender's headers.
HEADERS_AT_ONCE = headers.READ_AT_MOST
# A message no larger than this counts whole, without a look at its file.
SMALL = 64 * 1024
# ⛔ `size.virtual`, never `size.physical`: under `maildir_broken_filename_sizes` Dovecot keeps
# the file's size in the message's line of `dovecot-uidlist`, and changes a line only by writing
# the file whole, 55 MB at every tick with new mail over an archive of 500,000. The
# virtual size is in the name (`W=`), and is never under the file's.
LISTING = ("uid", "storageid", "size.virtual")
HEADERS_END = re.compile(rb"\n\r?\n")

# Every domain, whether or not anything collects mail for it.
DOMAINS = "SELECT id, label, spam_reaches_people FROM domain ORDER BY label"

CURSOR = """
    INSERT INTO pass_cursor (domain_id, mailbox, last_uid) VALUES (%s, %s, 0)
        ON CONFLICT (domain_id, mailbox) DO NOTHING
"""
# FOR UPDATE: two passes at once then queue per (domain, mailbox) instead of reading one
# range twice.
READ_CURSOR = "SELECT last_uid FROM pass_cursor WHERE domain_id = %s AND mailbox = %s FOR UPDATE"
# The cursor and the file at it; after a renumbering, the numbering's UIDVALIDITY too.
MOVE_CURSOR = ("UPDATE pass_cursor SET last_uid = %s, last_base = %s "
               "WHERE domain_id = %s AND mailbox = %s")
NEW_NUMBERING = ("UPDATE pass_cursor SET last_uid = %s, last_base = %s, uidvalidity = %s "
                 "WHERE domain_id = %s AND mailbox = %s")

# Who receives in this domain, whatever the person's state,
# minus the pairs the ledger already accounts for in ANY state: a delivery row that
# outlived its file is what stops a deleted message coming back. The account
# is what the store path is derived from, never the view's absolute `home`.
RECEIVERS = """
    SELECT r.mailbox_id, r.account
      FROM mailbox_receives r
     WHERE r.domain_id = %s
       AND NOT EXISTS (SELECT 1 FROM delivery d
                        WHERE d.message_id = %s AND d.mailbox_id = r.mailbox_id)
     ORDER BY r.mailbox_id
"""

RECORD = """
    INSERT INTO message (domain_id, message_id_header, state, withheld_id, report_of,
                         message_date, sender, subject, is_spam, spam_score, archive_base)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
"""
# An imported message: the same columns in the same order, then the moment it
# arrived in the old store, and the insert's own moment beside it.
RECORD_IMPORTED = """
    INSERT INTO message (domain_id, message_id_header, state, withheld_id, report_of,
                         message_date, sender, subject, is_spam, spam_score, archive_base,
                         received_at, imported_at)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, clock_timestamp()) RETURNING id
"""
REPORTED = """
    SELECT id FROM message
     WHERE domain_id = %s AND withheld_id = %s AND state <> 'delivered' ORDER BY id LIMIT 1
"""
# ⛔ A report is true only while its message is withheld, as a top-up asks too (the end of
# `linking.SELECTOR`). One recorded after the release, which took no report away because no row
# named it yet, would tell everybody that a message they have is withheld.
OVERRULED = """
    SELECT 1 FROM message r JOIN message o ON o.id = r.report_of
     WHERE r.id = %s AND o.state <> 'withheld'
"""
# ⛔ A withheld message recorded after its report: skipped once and recorded by
# hand, or by a renumbering. The report's row points at nothing, and a release would leave
# the report standing; it is found by the Message-ID the filter gives every report,
# `<withheld id@domain>` (`deliver/report.py`), and pointed at the message now.
ORPHAN_REPORTS = """
    UPDATE message SET report_of = %s
     WHERE domain_id = %s AND report_of IS NULL AND state = 'delivered'
       AND withheld_id IS NULL AND message_id_header = %s
"""
# A UID by hand is refused when a row names its file already, in a sentence rather than the
# unique index's error.
HELD = "SELECT 1 FROM message WHERE domain_id = %s AND archive_base = %s"

# Not this message's fault: Dovecot or the store refused, and the next minute repeats it.
NOT_THE_MESSAGE = (doveadm.DoveadmError, store.StoreError, OSError)
# The SQLSTATE classes a message's own values can raise: a data exception, an integrity
# violation, a limit (the index's 2704 bytes is 54000). Any other database error - a
# privilege, a deadlock, a cancelled query - would refuse every message alike, and a skip
# would move the cursor past mail nobody then has. ⛔ So would a broken foreign key, the one
# of its class no value of a message raises: a mailbox was deleted since the tick read its
# receivers, and the next tick reads them again.
ITS_OWN_SQLSTATES = ("22", "23", "54")
FOREIGN_KEY = "23503"


def its_own_fault(err):
    """Is this failure the one message's own, so the pass may skip it and move on?"""
    if isinstance(err, NOT_THE_MESSAGE):
        return False
    if hasattr(err, "pgcode"):  # a database error; no code means the connection's
        return (err.pgcode or "")[:2] in ITS_OWN_SQLSTATES and err.pgcode != FOREIGN_KEY
    return True


class Refused(Exception):
    """A UID by hand this program will not record."""


class NotOurs(ValueError):
    """An imported message's name where the import never files one: the message's own
    fault, skipped and named, never recorded."""


class Domain(NamedTuple):
    id: int
    label: str
    spam_reaches_people: bool


class Message(NamedTuple):
    """One message of the archive, as the ledger will record it."""

    uid: int
    storageid: str | None
    sender: str | None
    subject: str | None
    message_id: str | None
    date: datetime.datetime | None
    spam: bool
    score: Decimal | None
    withheld_id: str | None
    reason: str | None

    @property
    def is_report(self):
        """The report the filter wrote in place of a withheld message."""
        return self.reason is not None

    @property
    def received(self):
        """An imported message's received epoch; None for every other."""
        return store.imported(self.storageid)


# --- reading one message's fields ---------------------------------------------------------------


def score_of(field):
    """The scanner's score for the ledger, or None. Nothing here may raise."""
    try:
        score = Decimal(first_line(field))
    except (InvalidOperation, ValueError, ArithmeticError):
        return None
    if not score.is_finite() or abs(score) >= SCORE_LIMIT:
        return None
    return score


def read(record):
    """One doveadm record as the row the ledger will hold.

    ⛔ An imported message's filter headers are an old store's, never this machine's
    verdict: it is not spam, has no score, and is neither withheld nor a report.
    """
    storageid = record.get("storageid") or None
    message = Message(
        uid=int(record["uid"]),
        storageid=storageid,
        sender=headers.sender_of(record.get("hdr.from")),
        subject=headers.subject_of(record.get("hdr.subject")),
        message_id=first_occurrence(record.get("hdr.message-id")) or None,
        date=headers.date_of(record.get("hdr.date")),
        # ⛔ The mark, and only the mark.
        spam=first_line(record.get(headers.MARK_FIELD)).lower() == "yes",
        score=score_of(record.get(headers.SCORE_FIELD)),
        withheld_id=headers.ours_or_none(record.get(headers.WITHHELD_FIELD)),
        reason=headers.ours_or_none(record.get(headers.REASON_FIELD)),
    )
    if message.received is not None:
        message = message._replace(spam=False, score=None, withheld_id=None, reason=None)
    return message


def state_of(folder):
    """A message's ledger state is the folder it was filed into."""
    return "withheld" if folder == store.QUARANTINE else "delivered"


def receives(message, folder, spam_reaches_people):
    """Do people get a name for this message?

    Nothing is linked out of the quarantine until a release says so, and a
    message marked spam reaches nobody in a domain that keeps spam back - its row is
    written all the same, so the ledger still accounts for the archive's file.
    """
    if folder != INBOX:
        return False
    if message.received is not None:
        return False  # imported: history reaches people only by a top-up
    if message.spam and not spam_reaches_people:
        return False
    return True


# --- the names on disk ---------------------------------------------------------------------------


# --- one domain -----------------------------------------------------------------------------------


def above(login, folder, last_uid, uidnext, root=store.STORE_ROOT):
    """The records above the cursor of a folder known to be there, oldest first, in lists of
    `AT_ONCE` UIDs and `HEADERS_AT_ONCE` bytes of headers at most. A nonzero exit of
    doveadm's fails the tick, with the cursor unchanged.

    ⛔ THE LISTS ARE READ LATER, AND NAME NOTHING THAT CAME LATER. Each is of a range below
    `uidnext`, read before, so a report in INBOX is still one whose withheld message was
    stored before the quarantine is read (`fan_out`).
    """
    for at in range(int(last_uid) + 1, uidnext, AT_ONCE):
        yield from records_of(login, folder, listing(
            login, folder, f"{at}:{min(at + AT_ONCE, uidnext) - 1}", root), root)


class Listed(NamedTuple):
    """A message as Dovecot lists it: what costs a few bytes of its answer."""

    uid: int
    storageid: str | None
    size: int


def listing(login, folder, uid_set, root):
    """The messages of one UID set of a folder known to be there, by UID, unread."""
    records = doveadm.fetch(login, folder, LISTING, "uid", uid_set, root=root, exists=True)
    return sorted(Listed(int(r["uid"]), r.get("storageid") or None, int(r["size.virtual"]))
                  for r in records)


def header_bytes(maildir, listed):
    """How long the header section of a listed message is, at most: its file is read that far
    and no further, its size taken for it when the file moved meanwhile."""
    path = None if listed.size <= SMALL or not listed.storageid else store.resolve(maildir, listed.storageid)
    if path is None:
        return listed.size
    try:
        with open(path, "rb") as file:
            before, tail = 0, b"\n"   # a file that begins with an empty line has no header
            while piece := file.read(SMALL):
                text = tail + piece
                if end := HEADERS_END.search(text):
                    return before + end.end() - len(tail)
                before, tail = before + len(piece), text[-2:]
            return before
    except OSError:
        return listed.size


def records_of(login, folder, listed, root):
    """The listed messages read, oldest first, in lists whose headers fit one answer. ⛔ One
    whose own do not is never asked of Dovecot, nor read whole: 50 MiB of control characters or
    of folded lines took 2.4 GB, over the unit's limit, so the same message would have ended
    every run after it."""
    domain = login.partition("@")[2]
    maildir = store.maildir(store.home(domain, store.ARCHIVE, root), folder)
    batch, held = [], 0
    for one in listed:
        size = header_bytes(maildir, one)
        if batch and held + size > HEADERS_AT_ONCE:
            yield from read_all(login, folder, batch, root)
            batch, held = [], 0
        if size > HEADERS_AT_ONCE:
            yield [read(doveadm.from_file(login, folder, FIELDS, one.uid, root, most=HEADERS_AT_ONCE))]
            continue
        batch.append(one.uid)
        held += size
    yield from read_all(login, folder, batch, root)


def read_all(login, folder, uids, root):
    for uid_set in doveadm.uid_sets(uids):
        records = doveadm.fetch(login, folder, FIELDS, "uid", uid_set, root=root, exists=True)
        yield sorted((read(record) for record in records), key=lambda m: m.uid)


def named(message):
    """The message's base name, the key its row is written under. Dovecot gives
    every maildir message one: a record without it is Dovecot's fault, not the message's,
    and fails the tick."""
    if not message.storageid:
        raise doveadm.DoveadmError(f"UID {message.uid} came with no storage id")
    return message.storageid


def record_message(cursor, domain, folder, message):
    """Write the ledger's message row, and the report's link to what it replaces."""
    base = named(message)
    if message.received is not None:
        return record_imported(cursor, domain, folder, message)
    report_of = None
    if message.is_report and message.withheld_id:
        cursor.execute(REPORTED, (domain.id, message.withheld_id))
        found = cursor.fetchone()
        report_of = found[0] if found else None
        if report_of is None:
            sys.stderr.write(f"maildivvy-pass: {domain.label}: the report of withheld "
                             f"{message.withheld_id} has no message to point at\n")
    cursor.execute(RECORD, (
        domain.id, messageid.stored(message.message_id), state_of(folder),
        # ⛔ The withheld id is the WITHHELD message's, so a release finds one row by it;
        # the report carries the link in `report_of` instead.
        None if message.is_report else message.withheld_id,
        report_of, message.date, message.sender, message.subject, message.spam, message.score,
        base))
    message_id = cursor.fetchone()[0]
    if folder == store.QUARANTINE and message.withheld_id and not message.is_report:
        cursor.execute(ORPHAN_REPORTS, (message_id, domain.id, messageid.stored(
            f"<{message.withheld_id}@{domain.label}>")))
    return message_id


def record_imported(cursor, domain, folder, message):
    """An imported message's row: delivered, not spam, no score, no withheld id
    and no report; arrived when its name says, recorded now."""
    if folder != INBOX:
        raise NotOurs(f"{message.storageid} is an imported message's name in {folder}, "
                      "where the import files nothing")
    cursor.execute(RECORD_IMPORTED, (
        domain.id, messageid.stored(message.message_id), "delivered", None, None,
        message.date, message.sender, message.subject, False, None, message.storageid,
        datetime.datetime.fromtimestamp(message.received, datetime.UTC)))
    return cursor.fetchone()[0]


class Cursor(NamedTuple):
    """Where a tick moves a folder's cursor to when it was not where the listing starts:
    after a renumbering, the newest file and the new numbering, and the line that
    says so once it is committed."""

    uid: int
    base: str | None
    uidvalidity: int
    said: str


def lock_cursors(conn, domain):
    """Both folders' cursor rows, made if they are not there, and locked."""
    with conn.cursor() as cur:
        for folder in ledger.FOLDERS:
            cur.execute(CURSOR, (domain.id, folder))
            cur.execute(READ_CURSOR, (domain.id, folder))


def take(conn, domain, folder, root):
    """What `tick` is given of one folder, its cursor locked: `(lists of messages, None)`
    above the cursor, or `reconcile`'s answer for a renumbered folder. A folder
    that is not there gives nothing: a domain's quarantine exists only once something has
    been withheld.

    ⛔ ONE ANSWER HOLDS THE CURSOR TO ITS FILE AND LISTS WHAT IS ABOVE IT: `<cursor>:*`
    begins with the cursor's own message. Asked apart, they and a status of each doubled what
    an idle tick costs a domain. It lists and reads no header: those of what is new are
    asked for by `records_of`, as many as fit.

    ⛔ THE CURSOR IS ASKED ALONE where that answer could be the whole folder. With its uidlist
    lost, the first lookup of a file's name numbers every file again above the cursor and
    fails: the same question again would bring them all, in one answer. And with more
    than `AT_ONCE` above it, the folder may have been numbered again already.
    """
    login = f"{store.ARCHIVE}@{domain.label}"
    with conn.cursor() as cur:
        cur.execute(ledger.NUMBERING, (domain.id, folder))
        row = cur.fetchone()
        last_uid = row[1]
        status = ledger.status(domain.label, folder, "uidvalidity", "uidnext")
        if status is None:
            return [], None
        uidvalidity, uidnext = status
        listed = None
        if last_uid and uidnext - last_uid <= AT_ONCE:
            try:
                listed = listing(login, folder, f"{last_uid}:*", root)
            except doveadm.DoveadmError:
                pass   # asked again below, the cursor first; a failure that lasts raises there
        if listed is not None:
            at = next((m.storageid for m in listed if m.uid == last_uid), None)
        else:
            at = ledger.storage_at(domain.label, folder, last_uid) if last_uid else None
        found = ledger.judged(cur, domain.id, folder, row, uidvalidity, at)
    if found.state == ledger.CHANGED:
        return reconcile(conn, domain, folder, found, root)
    if listed is not None:
        return records_of(login, folder, [m for m in listed if m.uid > last_uid], root), None
    return above(login, folder, last_uid, uidnext, root), None


def reconcile(conn, domain, folder, found, root):
    """A renumbered folder: `(the files no row names, in `tick`'s lists, the
    cursor to move to)`. The files are recorded by `tick` as new mail is. ⛔ The line saying
    so is `fan_out`'s to write, after its commit: health counts the lines, and a tick that
    failed said at every try what had not happened."""
    listed = ledger.folder_records(domain.label, folder)
    with conn.cursor() as cur:
        rowless = ledger.rowless(cur, domain.id, listed)
    login = f"{store.ARCHIVE}@{domain.label}"
    batches = (batch for at in range(0, len(rowless), AT_ONCE)
               for uid_set in doveadm.uid_sets(rowless[at:at + AT_ONCE])
               for batch in records_of(login, folder, listing(login, folder, uid_set, root), root))
    newest = listed[-1] if listed else (0, None)
    said = (f"{RENUMBERED} {domain.label} {folder}: its numbering changed (UIDVALIDITY "
            f"{found.uidvalidity}); {len(listed)} file(s) read, {len(rowless)} with no "
            f"row recorded, the cursor moved to UID {newest[0]}\n")
    return batches, Cursor(newest[0], newest[1], found.uidvalidity, said)


def give_back(domain, made):
    """Take back the names a failed tick made, whose rows are not there. ⛔ Before
    the cursor's row is let go: another run would find a name there already, and write the
    row of a name that then goes."""
    left = handling.take_back(made)
    if left:
        sys.stderr.write(f"maildivvy-pass: {domain.label}: {left}\n")


def recorded_there(domain, folder, base, conn):
    """Whether the ledger holds this file's row, once no transaction holds the cursor's."""
    with conn.cursor() as cur:
        cur.execute("SET LOCAL lock_timeout = %s", (requests.SAID_WAIT,))
        cur.execute(READ_CURSOR, (domain.id, folder))
        cur.execute(HELD, (domain.id, base))
        return cur.fetchone() is not None


def commit(conn, domain, folder, made, args):
    """The COMMIT that accounts for the names of `made`. ⛔ One that raised may be there all
    the same, and a row whose name was taken back is a message nobody gets: no name is
    touched before the ledger is read, as for a request."""
    try:
        conn.commit()
    except Exception:
        if made:
            there, live = requests.landed(
                conn, partial(connect, args), f"{domain.label}'s ledger",
                partial(recorded_there, domain, folder, store.base_name(made[-1])))
            if there is None:
                sys.stderr.write(f"maildivvy-pass: {domain.label}: a COMMIT raised and whether it "
                                 "is there could not be read; no name was taken back\n")
            elif not there:
                give_back(domain, made)
            made.clear()
            if live is not conn:
                live.close()
        raise


def fan_one(cur, domain, folder, message, args, made):
    """Record one message and link it; returns the directories that gained a name, each
    name it made in `made`.

    ⛔ The rows first and the names last: everything that can refuse this one message is
    a statement, and it has refused before any name exists.
    """
    message_id = record_message(cur, domain, folder, message)
    if not receives(message, folder, domain.spam_reaches_people):
        return []
    if message.is_report:
        cur.execute(OVERRULED, (message_id,))
        if cur.fetchone():
            return []
    cur.execute(RECEIVERS, (domain.id, message_id))
    receivers = cur.fetchall()
    if not receivers:
        return []
    # ⛔ By the base name Dovecot gave with the record, never by listing the directory;
    # asked of Dovecot by UID, twice, when the name moved in between. An
    # unresolved name raises and the tick fails with the cursor where it was.
    folder_maildir = store.maildir(store.home(domain.label, store.ARCHIVE, args.store_root), folder)
    source = (store.resolve(folder_maildir, named(message))
              or doveadm.message_file(domain.label, store.ARCHIVE, folder, message.uid,
                                      root=args.store_root))
    for mailbox_id, _ in receivers:
        cur.execute(ledger.LINK, (message_id, mailbox_id))
    return store.link_into(source, [store.maildir(store.home(domain.label, account, args.store_root))
                                    for _, account in receivers], args.store_root, made=made)


def fan_one_or_bare(cur, domain, folder, message, args, made):
    """`fan_one`, and, when the database refuses the message for its own fault, once more
    without its subject, sender and date; returns the directories that gained a name.

    ⛔ NO MESSAGE IS UNRECORDABLE FOR A FIELD ONLY A SCREEN SHOWS. Those three are
    for reading; only the Message-ID feeds deduplication, and it is bounded already. A
    message the database refuses for one of them is recorded without all three, and says
    so; the by-hand `--uid` goes the same way, so the command a skip line names records
    what the pass could not. The caller holds the savepoint `message`.
    """
    try:
        return fan_one(cur, domain, folder, message, args, made)
    except Exception as err:
        bare = message._replace(sender=None, subject=None, date=None)
        if not its_own_fault(err) or bare == message:
            raise
        refused = err
    cur.execute("ROLLBACK TO SAVEPOINT message")
    touched = fan_one(cur, domain, folder, bare, args, made)
    sys.stderr.write(f"maildivvy-pass: {domain.label} {folder} UID {message.uid}: recorded "
                     "without its subject, sender and date, which the database refused: "
                     f"{db.said(refused)}\n")
    return touched


def each(cur, domain, batches, renumbered):
    """Each message of the lists, and whether a row names its file already: a file that left
    its folder and came back under its name is numbered again, above the cursor, and nothing
    else of the folder is. Its row stands: there is nothing to record, or to name as
    skipped. A renumbered folder's lists are of files no row names."""
    for batch in batches:
        listed = [(m.uid, m.storageid) for m in batch]
        rowless = None if renumbered or not batch else set(ledger.rowless(cur, domain.id, listed))
        for message in batch:
            yield message, rowless is not None and message.uid not in rowless


def skipped(domain, folder, uid, err):
    """The one line a counter can find for a message the pass could not record."""
    sys.stderr.write(f"{SKIPPED} {domain.label} {folder} UID {uid}: {db.said(err)}; record it with "
                     f"`runuser -u {store.MAIL_USER} -- {BY_HAND} --only {domain.label} "
                     f"--folder {folder} --uid {uid}`\n")


def tick(conn, domain, folder, args, made, batches, cursor=None):
    """One (domain, mailbox): record what is above the cursor, link it, move the cursor;
    returns how many it recorded, and the failure it stopped at or None.

    `batches` is `above`'s or `reconcile`'s lists of messages, by UID; `cursor` is where to
    move the cursor when it is not the newest of them (`reconcile`). `made` gains every
    name made whose row this transaction holds.

    ⛔ A FAILURE THAT IS NOT THE MESSAGE'S OWN STOPS THE TICK AT THAT MESSAGE: its
    rows and its names go, and the cursor is moved to the one before it, for the caller to
    commit before it raises. So a fault that lasts holds back that message and what is
    behind it, and nothing before it is done twice. The lists are read as they are reached,
    and one that cannot be read stops it the same way, before its first message. ⛔ A database
    error among them is raised instead: the transaction is aborted, its COMMIT would be a
    rollback that says nothing, and the names would stay without rows.
    """
    with conn.cursor() as cur:
        touched, recorded, newest, failure = [], 0, None, None
        messages = each(cur, domain, batches, renumbered=cursor is not None)
        while True:
            try:
                message, held = next(messages, (None, False))
            except NOT_THE_MESSAGE as err:
                sys.stderr.write(f"maildivvy-pass: {domain.label} {folder}: the run stopped at messages "
                                 "it could not read; the next begins with them\n")
                failure = err
                break
            if message is None:
                break
            if held:
                newest = message
                continue
            names = []
            cur.execute("SAVEPOINT message")
            try:
                touched += fan_one_or_bare(cur, domain, folder, message, args, names)
            except Exception as err:  # noqa: BLE001 - its own is skipped, any other is returned
                give_back(domain, names)
                if not its_own_fault(err):   # the domain's line, which follows, says why
                    sys.stderr.write(f"maildivvy-pass: {domain.label} {folder} UID {message.uid}: "
                                     "the run stopped at this message; the next begins with it\n")
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT message")
                except Exception:  # noqa: BLE001 - the connection is lost, and `err` says why
                    raise err from None
                if not its_own_fault(err):
                    failure = err
                    break
                skipped(domain, folder, message.uid, err)
            else:
                cur.execute("RELEASE SAVEPOINT message")
                made += names
                recorded += 1
            newest = message

        # ⛔ After the last link, before the commit, and the cursor last of
        # all.
        store.fsync_dirs(touched)
        if cursor is not None:
            # a renumbered folder that failed half way stays one: the next tick reads the
            # files no row names again, which are the rest of them
            if failure is None:
                cur.execute(NEW_NUMBERING, (cursor.uid, cursor.base, cursor.uidvalidity,
                                            domain.id, folder))
        elif newest is not None:
            cur.execute(MOVE_CURSOR, (newest.uid, newest.storageid, domain.id, folder))
    return recorded, failure


def fan_out(conn, domain, args):
    """Both of a domain's mailboxes, in one transaction, committed here.

    ⛔ INBOX IS LISTED BEFORE THE QUARANTINE IS READ, and recorded after it.
    The filter stores a withheld message first and its report second, so a report in
    this INBOX listing has its message in the quarantine already when the quarantine is
    read. Read the other way round, a filter landing between the two readings left the
    report in the listing and its message out of it, and the report's row pointed at
    nothing for ever: the next tick reads above the cursor, and the report is below it.
    """
    lock_cursors(conn, domain)
    # ⛔ INBOX listed first
    taken = {folder: take(conn, domain, folder, args.store_root)
             for folder in (INBOX, store.QUARANTINE)}
    made, renumbered, failure = [], {}, None
    try:
        # ⛔ The quarantine first, whatever order `ledger.FOLDERS` names them in: a report's
        # row points at the message it replaces through the withheld id, and
        # the filter files the withheld message before the report, so recording the
        # quarantine first is what lets one run record both and link them.
        for folder in (store.QUARANTINE, INBOX):
            batches, cursor = taken[folder]
            count, failure = tick(conn, domain, folder, args, made, batches, cursor)
            if count:
                sys.stderr.write(f"maildivvy-pass: {domain.label} {folder}: {count} recorded\n")
            if failure is not None:
                break
            if cursor is not None:
                renumbered[folder] = cursor.said
        commit(conn, domain, INBOX, made, args)
    except Exception:
        give_back(domain, made)   # none left of a COMMIT that raised, which `commit` settled
        raise
    sys.stderr.write("".join(renumbered[folder] for folder in taken if folder in renumbered))
    if failure is not None:
        raise failure


def record_one(conn, domain, folder, uid, args):
    """Record and link one UID the pass skipped, by hand; the cursor stays where it is.

    Refused for a UID above the cursor, which the next pass records, for one the archive
    does not hold, and for one whose file a row names already. A failure here is the operator's
    to read: nothing is skipped.
    """
    with conn.cursor() as cur:
        cur.execute(CURSOR, (domain.id, folder))
        cur.execute(READ_CURSOR, (domain.id, folder))  # and a running pass waits for us
        last_uid = cur.fetchone()[0]
        if ledger.numbering(cur, domain.id, domain.label, folder).state != ledger.KEPT:
            raise Refused("the folder's numbering changed: the next pass records every file "
                          "no row names")
        if uid > last_uid:
            raise Refused(f"above the cursor ({last_uid}): the next pass records it")
        login = f"{store.ARCHIVE}@{domain.label}"
        # ⛔ as the pass reads it: a skip line may name the message with the longest headers, and
        # no unit's limit holds a command run from a shell
        message = next((one for batch in records_of(login, folder, listing(
            login, folder, str(uid), args.store_root), args.store_root) for one in batch), None)
        if message is None:
            raise Refused(f"no UID {uid} in {login}'s {folder}")
        cur.execute(HELD, (domain.id, named(message)))
        if cur.fetchone() is not None:
            raise Refused("the ledger holds it already")
        cur.execute("SAVEPOINT message")
        made = []
        try:
            store.fsync_dirs(fan_one_or_bare(cur, domain, folder, message, args, made))
        except Exception:
            give_back(domain, made)
            raise
    commit(conn, domain, folder, made, args)


# --- the command line -------------------------------------------------------------------------


def parse_args(argv):
    parser = argparse.ArgumentParser(description="record the archive's new mail and fan it out")
    parser.add_argument("--only", default=None, help="one domain's label")
    parser.add_argument("--store-root", default=str(store.STORE_ROOT),
                        help="the store's root; the paths are derived from it")
    parser.add_argument("--etc", default=str(config.ETC))
    parser.add_argument("--uid", type=int, default=None,
                        help="record and link this one UID the pass skipped; needs --only")
    parser.add_argument("--folder", choices=ledger.FOLDERS, default=INBOX, help="the UID's folder")
    # what maildivvy-requests.service runs, beside the pass
    parser.add_argument("--provider-requests", action="store_true",
                        help="fan nothing out; drain only the requests that wait on a "
                             "provider, which the pass leaves to this run")
    args = parser.parse_args(argv)
    if args.uid is not None and args.only is None:
        parser.error("--uid is a UID of one domain's folder: name the domain with --only")
    return args


def roll_back(conn):
    """After a failure, which is what the run says: a connection it lost refuses this too, and
    has rolled back by itself."""
    try:
        conn.rollback()
    except Exception:  # noqa: BLE001, S110 - lost: nothing to roll back, and the failure is said
        pass


def by_hand(conn, args):
    """`--uid`: one domain's folder, and nothing else of the run (no fan-out, no request
    queue)."""
    with conn.cursor() as cur:
        cur.execute(DOMAINS)
        domains = [Domain(*row) for row in cur.fetchall() if row[1] == args.only]
    where = f"{args.only} {args.folder} UID {args.uid}"
    if not domains:
        sys.stderr.write(f"maildivvy-pass: {where}: no such domain\n")
        return 1
    try:
        record_one(conn, domains[0], args.folder, args.uid, args)
    except Exception as err:  # noqa: BLE001 - one line for the operator, and exit 1
        roll_back(conn)
        sys.stderr.write(f"maildivvy-pass: {where}: {db.said(err)}\n")
        return 1
    sys.stderr.write(f"maildivvy-pass: {where}: recorded\n")
    return 0


def connect(args):
    return db.connect(CONSUMER, etc=args.etc)


def context_of(args):
    """What the requests act on; the snapshots move with the store they are kept in."""
    root = Path(args.store_root)
    return handling.Context(store_root=root, snapshot_root=root / store.SNAPSHOT_ROOT.name)


def settle(conn, args):
    """Finish the requests a killed pass left, before a domain fans out (`requests.settle`)."""
    requests.settle(conn, context_of(args))


def drain(conn, args):
    """Perform what the administration interface queued (`fanout/requests.py`).

    A failed request is the request row's own business and does not
    fail the run; a queue that cannot be drained at all does.
    """
    # ⛔ The pass's half is bounded in time: the next minute's fan-out of every domain waits
    # for this run to end. The provider drainer runs beside the pass and holds
    # no fan-out, so its half is not. A request under which the database went away has its
    # outcome written on a second connection.
    return requests.drain(conn, context_of(args), provider=args.provider_requests,
                          budget=None if args.provider_requests else requests.DRAIN_BUDGET,
                          reconnect=lambda: connect(args))


def main(argv=None):
    args = parse_args(argv)
    try:
        with pause.writing():
            return run(args)
    except pause.Paused as err:   # begun by hand, or as the pause was recorded
        sys.stderr.write(f"maildivvy-pass: {err}: nothing was done; run it again after it\n")
        return EX_TEMPFAIL if args.uid is not None else 0   # a unit's start is skipped too


def run(args):
    try:
        conn = connect(args)
    except config.ConfigError as err:
        sys.stderr.write(f"maildivvy-pass: {err}\n")
        return EX_CONFIG

    if args.uid is not None:
        try:
            return by_hand(conn, args)
        finally:
            conn.close()

    failed = False
    try:
        domains = []
        if not args.provider_requests:  # the pass beside it fans out
            with conn.cursor() as cur:
                cur.execute(DOMAINS)
                domains = [Domain(*row) for row in cur.fetchall()]
            try:
                settle(conn, args)
            except Exception as err:  # noqa: BLE001 - mail goes on; the drain below tries it again
                roll_back(conn)
                sys.stderr.write(f"maildivvy-pass: what a stopped run left: {db.said(err)}\n")
        for domain in domains:
            if args.only is not None and domain.label != args.only:
                continue
            try:
                fan_out(conn, domain, args)
            except Exception as err:  # noqa: BLE001 - this domain alone
                roll_back(conn)
                failed = True
                sys.stderr.write(f"maildivvy-pass: {domain.label}: {db.said(err)}\n")
        # ⛔ THE REQUEST QUEUE IS DRAINED HERE, AFTER THE FAN-OUT AND NEVER BEFORE IT.
        try:
            performed, refused = drain(conn, args)
            if performed or refused:
                sys.stderr.write(f"maildivvy-pass: requests: {performed} done, "
                                 f"{refused} failed\n")
        except Exception as err:  # noqa: BLE001 - the fan-out above already succeeded
            roll_back(conn)
            failed = True
            sys.stderr.write(f"maildivvy-pass: the request queue: {db.said(err)}\n")
    finally:
        conn.close()
    return 1 if failed else 0
