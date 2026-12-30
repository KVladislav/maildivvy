"""The IMAPSieve hook: the archive's name for an outgoing message, and nothing moved.

    maildivvy-sent-hook <mailbox>   < the message      USER=<login> in the environment

The client appends its copy to Sent once its SMTP transaction has succeeded, and that
append is the only way a sent message reaches this machine. Dovecot invokes
this program through `sent.sieve`, bound to that one folder, after the append has
committed.

⛔ IT ADDS A NAME AND MOVES NOTHING. The client's file stays exactly where
the client put it; the archive gains a hardlink to the same inode under
`Sent/<account>`, in `new/`, so it is unread for whoever opens the archive.
Moving the file would take it out of a live mailbox - Dovecot loses it and returns it
with a new UID - and would move the ctime every holder shares. Both routes end in the
same place and one of them costs nothing.

⛔ IT EXITS 0, ALWAYS. Nothing repairs a missed outgoing message: there is
no cursor over Sent and no repair pass, so a failure here is a message silently missing
from the archive. Every refusal and every failure writes ONE line beginning
`maildivvy-sent-hook: failed:`, which Dovecot puts in its log, and health counts those
lines for the `dovecot` subsystem. An exit of anything else would
fail the client's APPEND, which is what must never happen.

⛔ THE FILE IS FOUND THROUGH DOVECOT, NEVER BY LISTING THE MAILDIR. IMAPSieve
hands the program the bytes on stdin, the mailbox as its one argument and the login in
`USER` - no UID and no file name. The Message-ID is looked up in that person's Sent with
`doveadm fetch storageid`; a directory listing would race the client that is still
writing. Only the flags at the end of the file's name are not Dovecot's answer: a client
appends with any flags it likes, so the base name Dovecot gives is looked for with any
flags after it, in that one folder (`store.resolve_own`). A message with NO Message-ID is
found by the append itself: the candidates saved in the last
hour are asked for, and the one whose bytes are the bytes this program was handed is the
appended message. Nothing is guessed: a
lookup that finds no file records nothing.

⛔ THE "ALREADY RECORDED" CHECK MATCHES ONLY THIS PERSON'S ROWS WHOSE STATE IS `sent`. A row of the same Message-ID that another person sent is their copy: read as
this one, it left the message with no name in the archive and no row, and a line that is
no failure to count. The provider's feed serves relayed mail back, and the pass records
that copy under the same Message-ID as an incoming message. A
check by (domain, Message-ID) alone would read the feed's copy as this message and leave
the sender's own mail with no name under `Sent/`, in exactly the window where the feed's
copy arrives first. A message with no Message-ID has no such key at all: what keeps its
second run from writing a second row is the name this program itself made, which is
checked before anything else is done.

⛔ THE LEDGER'S RULES ARE THE PASS'S OWN FUNCTIONS. The sender, the date and the
unfolding of a header are `lib/headers.py`'s, the archive's name is made by
`lib/store.py`'s `link_into`, the delivery row is `fanout/ledger.py`'s `LINK`, and the
Message-ID is stored and looked up in `lib/messageid.py`'s bounded form - each the one
the pass uses - so the two programs that write `message` rows cannot come to disagree
about one message. The hook imports none of the pass itself, and so nothing of the
delivery filter or the scanners' client with it.
"""

import io
import os
import sys
from pathlib import Path
from typing import NamedTuple

from maildivvy.fanout import ledger
from maildivvy.lib import config, db, doveadm, headers, messageid, store

CONSUMER = "senthook"  # its own least-privileged database role
PREFIX = "maildivvy-sent-hook"
FAILURE = f"{PREFIX}: failed:"  # ⛔ the marker health counts; nothing else carries it

ONLY_MAILBOX = "Sent"
STORE_ROOT = store.STORE_ROOT

# The window and the bound of the lookup that finds a message with no Message-ID. The
# append has just committed, so an hour is wide beyond any need; the bound is what keeps
# a busy Sent from being read in full.
RECENT = "1h"
CANDIDATES = 50
# The longest Message-ID looked up, in bytes: Linux takes no argument over 128 KiB.
LOOKED_UP_MOST = 64 * 1024
FIELDS = ("uid", "storageid", "size.virtual")  # size.virtual is the CRLF size, stdin's own

DOMAIN_ID = "SELECT id FROM domain WHERE label = %s"
MAILBOX_ID = """
    SELECT m.id FROM mailbox m JOIN account a ON a.id = m.account_id
     WHERE a.login = %s AND m.domain_id = %s
"""
# ⛔ `state = 'sent'`: the feed's copy of this same sending is not this message.
# The delivery row: nor is what another person sent.
RECORDED = """
    SELECT m.id FROM message m JOIN delivery d ON d.message_id = m.id
     WHERE m.domain_id = %s AND m.message_id_header = %s AND m.state = 'sent'
       AND d.mailbox_id = %s
     ORDER BY m.id LIMIT 1
"""
# `sent`: an outgoing message has no name in the archive's INBOX, so the bulk selectors,
# which take a received message's states, never pick it up.
RECORD = """
    INSERT INTO message (domain_id, message_id_header, state, message_date, sender, subject,
                         is_spam)
    VALUES (%s, %s, 'sent', %s, %s, %s, false) RETURNING id
"""


class Refused(Exception):
    """Something this hook will not act on. Logged as a failure; the exit is still 0."""


class Outgoing(NamedTuple):
    """What the ledger records of a sent message, read from its header block."""

    message_id: str | None
    subject: str | None
    sender: str | None
    date: object


def log(text):
    sys.stderr.write(f"{PREFIX}: {text}\n")


def failed(reason):
    """The one line a counter can find, for health."""
    sys.stderr.write(f"{FAILURE} {reason}\n")


# --- what the program was handed ------------------------------------------------------------


def account_of(login):
    """(account, domain) of a `<login>@<domain>`, or Refused."""
    account, at, domain = login.partition("@")
    if not at or not account or not domain or "@" in domain:
        raise Refused(f"USER is {login!r}, which is not an <account>@<domain> login")
    if account == store.ARCHIVE:
        raise Refused(f"{login} is a domain's archive, which no person holds; refusing it")
    return account, domain


def archive_folder(account):
    """`Sent/<account>` in the archive: the person's own login, dots and all."""
    return store.mailbox_name(ONLY_MAILBOX, account)


def read_message(raw):
    """The header block's first occurrence of each name the ledger keeps.

    ⛔ READ AS DOVECOT READS IT, by `headers.values`, never by the `email` package, which
    ends a line at a bare CR and the whole block at a line with no colon: the Message-ID it
    then read was not the one Dovecot holds, and the message got no name in the archive. A
    header that is not UTF-8 is a message to record, not a message to lose, and
    the body is never decoded at all.

    ⛔ AND AS FAR AS THE PASS READS IT, counted in the bytes the file holds: a header one of the
    two reads and the other does not is one message with two Message-IDs.
    """
    head = normalise(raw[:2 * headers.READ_AT_MOST])[:headers.READ_AT_MOST]
    read = headers.values(headers.lines_of(io.BytesIO(head)), ("message-id", "subject", "from", "date"))
    return Outgoing(
        message_id=headers.first_occurrence(read["message-id"]) or None,
        subject=headers.subject_of(read["subject"]),
        sender=headers.sender_of(read["from"]),
        date=headers.date_of(read["date"]),
    )


# --- the file the client appended ---------------------------------------------------------------


def normalise(data):
    """One line ending, so what stdin holds and what the maildir holds compare equal.

    ⚠️ Measured on 2.4.2: the program is handed the message in its CRLF form (the
    virtual message, `size.virtual`), while the maildir file keeps LF (`size.physical`).
    """
    return data.replace(b"\r\n", b"\n")


def same_message(raw, path):
    """Is the file at `path` the message this program was handed?"""
    try:
        return normalise(Path(path).read_bytes()) == normalise(raw)
    except OSError:
        return False


def newest(records, raw):
    """The record of the appended message: the newest UID, among those of its size.

    doveadm's `size.virtual` is the size of the form this program is handed, so a
    candidate of another size is another message, and none of its size is none: the search
    matches any Message-ID that holds the text it is given. Where nothing carries a size,
    the newest answer is the append that has just happened.
    """
    pool = [r for r in records if str(r.get("size.virtual") or len(raw)) == str(len(raw))]
    return max(pool, key=lambda r: int(r["uid"])) if pool else None


def _resolve(domain, account, record_, root):
    """The file of one doveadm record in the person's own Sent, or None.

    The person's resolver, not the archive's: the client appends with whatever flags it
    likes, `(\\Seen \\Flagged)` or a keyword, and the file's name carries them.
    """
    box = store.maildir(store.home(domain, account, root), ONLY_MAILBOX)
    return store.resolve_own(box, record_["storageid"])


def source_of(login, domain, account, raw, message_id, root=None):
    """The file the client appended, found through Dovecot alone.

    With a Message-ID, that header is what is looked up. Without one, the messages saved
    in the last hour are the candidates and the appended message is the one whose bytes
    are the bytes on stdin.

    ⛔ So is one whose Message-ID Dovecot's search does not find: it compares the header
    decoded, and an encoded word, a NUL, a bare CR or a cut-off character in it matches no
    spelling of ours (measured on 2.4.2). The client sent the message all the same. And so
    is one over `LOOKED_UP_MOST`, which no argument of a command can hold.
    """
    root = STORE_ROOT if root is None else root
    chosen = None
    too_long = bool(message_id) and len(os.fsencode(message_id)) > LOOKED_UP_MOST
    if message_id and not too_long:
        records = doveadm.fetch(login, ONLY_MAILBOX, FIELDS, "header", "message-id", message_id)
        chosen = newest(records, raw)
    if chosen is not None:
        path = _resolve(domain, account, chosen, root)
        if path is None:
            raise Refused(f"storage id {chosen['storageid']!r} of {login}'s {ONLY_MAILBOX} "
                          f"has no file under new/ or cur/")
        return path

    records = doveadm.fetch(login, ONLY_MAILBOX, FIELDS, "savedsince", RECENT)
    sized = [r for r in records if str(r.get("size.virtual", "")) == str(len(raw))]
    for record_ in sorted(sized, key=lambda r: int(r["uid"]), reverse=True)[:CANDIDATES]:
        path = _resolve(domain, account, record_, root)
        if path is not None and same_message(raw, path):
            return path
    looked_up = ("a Message-ID too long to look up" if too_long
                 else f"Message-ID {message_id} finds none" if message_id else "no Message-ID to look up")
    raise Refused(f"no message saved in {login}'s {ONLY_MAILBOX} in the last {RECENT} holds "
                  f"the {len(raw)} bytes this hook was handed ({looked_up})")


def archive_folders(domain, account, root):
    """`Sent`, then `Sent/<account>`, in the domain's archive; returns the second's maildir.

    Through Dovecot, so each folder carries its marker and the archive's ACL; a folder that
    exists already is success. The import of a person's sent mail
    makes them the same way.

    ⛔ THE PARENT IS MADE BY NAME, not left to `Sent/<account>` to make on its way past: a
    folder Dovecot creates as a parent has no ACL file of its own, and a folder in an
    archive without one keeps every right - which is the archive login, shared by the
    administrators, free to write into `Sent`.
    """
    archive_login = f"{store.ARCHIVE}@{domain}"
    doveadm.create_folder(archive_login, ONLY_MAILBOX)
    doveadm.create_folder(archive_login, archive_folder(account))
    return store.maildir(store.archive_home(domain, root), archive_folder(account))


def already_named(source, archive_maildir):
    """Has this hook already given the archive a name for this very file?

    The archive's name is the source's base name, so a second run over one message
    computes the name it made the first time. It is the same file when it is the same
    inode: another message of the same name would be a different one.
    """
    existing = store.resolve(archive_maildir, store.base_name(source))
    if existing is None:
        return None
    return existing if Path(existing).stat().st_ino == Path(source).stat().st_ino else None


# --- the ledger and the name ----------------------------------------------------------------


def record(conn, domain, account, folder, outgoing, source, root):
    """One transaction: the message row, the archive's name, the sender's delivery row."""
    with conn.cursor() as cur:
        cur.execute(DOMAIN_ID, (domain,))
        found = cur.fetchone()
        if found is None:
            raise Refused(f"no domain {domain!r} in the ledger")
        domain_id = found[0]

        cur.execute(MAILBOX_ID, (account, domain_id))
        found = cur.fetchone()
        if found is None:
            raise Refused(f"{account}@{domain} has no mailbox row in the ledger")
        mailbox_id = found[0]

        stored = messageid.stored(outgoing.message_id)
        if stored:
            cur.execute(RECORDED, (domain_id, stored, mailbox_id))
            found = cur.fetchone()
            if found is not None:
                return None  # already recorded, as this person's; nothing to add

        cur.execute(RECORD, (domain_id, stored, outgoing.date, outgoing.sender, outgoing.subject))
        message_id = cur.fetchone()[0]

        archive_maildir = archive_folders(domain, account, root)
        store.fsync_dirs(store.link_into(source, [archive_maildir], root))

        # The sender's OWN copy, the one the client appended: every name in the store
        # must have a row. The archive's name gets none, as the pass gives
        # the archive none.
        cur.execute(ledger.LINK, (message_id, mailbox_id))
    conn.commit()
    return message_id


def perform(argv, raw, environ, root):
    """Everything the hook does, with every refusal raised rather than returned."""
    if len(argv) != 1:
        raise Refused(f"expected one argument, the mailbox; got {len(argv)}")
    mailbox = argv[0]
    # ⛔ The second lock: the binding names Sent alone, and this refusal is what makes a
    # mis-binding harmless instead of a hook that fans out somebody's Drafts.
    if mailbox != ONLY_MAILBOX:
        raise Refused(f"refusing mailbox {mailbox!r} - this hook is for {ONLY_MAILBOX} alone")

    account, domain = account_of(environ.get("USER", ""))
    login = f"{account}@{domain}"
    outgoing = read_message(raw)
    source = source_of(login, domain, account, raw, outgoing.message_id, root)

    folder = archive_folder(account)
    archive_maildir = store.maildir(store.archive_home(domain, root), folder)
    named = already_named(source, archive_maildir)
    if named is not None:
        log(f"{login}: {folder} holds this message already ({Path(named).name}); nothing to add")
        return

    try:
        enter(login, domain, account, folder, outgoing, source, root)
    except Refused:
        raise
    except Exception as err:
        # the message by its file: never by its sender and subject, which the database's text holds
        raise Refused(f"{login}: {ONLY_MAILBOX}'s {store.base_name(source)} is not recorded: "
                      f"{db.said(err)}") from err


def enter(login, domain, account, folder, outgoing, source, root):
    """Record the message on a connection of its own; what was not committed goes with it."""
    conn = db.connect(CONSUMER)
    try:
        message_id = record(conn, domain, account, folder, outgoing, source, root)
        if message_id is None:
            conn.rollback()
            log(f"{login}: {outgoing.message_id} is recorded already; nothing to add")
        else:
            log(f"{login}: named {outgoing.message_id or 'a message with no Message-ID'} "
                f"in {store.ARCHIVE}@{domain}'s {folder}")
    finally:
        conn.close()


def main(argv=None, raw=None, environ=None, root=None):
    """⛔ Returns 0 whatever happens. The stdin is read before anything else."""
    argv = list(sys.argv[1:] if argv is None else argv)
    environ = os.environ if environ is None else environ
    try:
        if raw is None:
            raw = sys.stdin.buffer.read()
        perform(argv, raw, environ, STORE_ROOT if root is None else root)
    except (Refused, config.ConfigError, doveadm.DoveadmError) as err:
        failed(str(err))
    except Exception as err:  # noqa: BLE001 - nothing whatever fails the client's APPEND
        failed(db.said(err))
    return 0
