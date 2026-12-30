"""The one way our programs ask Dovecot about the store: `doveadm`, run as the mail owner.

Every call asks for the JSON formatter, with the flag before the verb (after it doveadm
exits 64), and the answer must parse as a JSON list. The default line format prints a
header's second occurrence, and a folded header's continuation, on a line of their own,
where a line parser reads a sender's `uid: 999999` as a field; JSON keeps each field in
its own string with its newlines inside, and replaces invalid UTF-8. Header
fields are asked for as lowercase `hdr.<name>`, so the key read back is the key asked for.

A nonzero exit raises `DoveadmError` with the code and doveadm's own lines. So does a
fetch from a mailbox that does not exist, which doveadm answers `[]` with exit 0
(measured on 2.4.2): the mailbox's status is asked first, and an empty answer then
means an empty mailbox.

A message's file comes from Dovecot by UID (`storageid`), resolved among the names of
`store.MESSAGE_NAMES`, never by listing a directory, and looked up once more if the file
moved in between.

Folders are made through Dovecot, never by mkdir: a directory without Dovecot's
`maildirfolder` marker is never listed. `INBOX` is never created, since to
Dovecot the maildir is the INBOX and the create always fails. "Mailbox
already exists" is success.

The archive's ACL (`owner lookup read write-seen`) binds doveadm too: a create or a save
there is refused `Permission denied`. The product's own writes into an archive run with
the ACL plugin off (`-o mail_plugins/acl=no`), and every folder made there is given the
archive's ACL itself, since a folder with no ACL file of its own keeps every right
(measured on 2.4.2).
"""

import io
import json
import re
import subprocess

from maildivvy.lib import headers, store

DOVEADM = "/usr/bin/doveadm"
TIMEOUT = 300  # seconds
EX_DATAERR = 65
EX_NOUSER = 68  # its exit for a mailbox that does not exist (measured)
ALREADY_EXISTS = "Mailbox already exists"
ACL_OFF = ("-o", "mail_plugins/acl=no")
ARCHIVE_ACL = ("owner", "lookup", "read", "write-seen")
FIELD = re.compile(r"^[a-z0-9][a-z0-9.<>_-]*$")
HEADER_FIELD = re.compile(r"^hdr\.[a-z0-9_-]+$")  # a header as it came, nothing decoded


class DoveadmError(Exception):
    """doveadm failed, answered something that is not JSON, or did not name the message."""

    def __init__(self, message, returncode=None):
        super().__init__(message)
        self.returncode = returncode


class Cut(DoveadmError):
    """doveadm exited 0 with a JSON list that stops short: Dovecot 2.4.2's formatter ends
    its output where an escaped character falls on its output buffer's edge."""


def is_archive(login):
    """A domain archive's login, `archive@<domain>`; no person may have that login."""
    local, at, domain = login.partition("@")
    return local == store.ARCHIVE and bool(at) and bool(domain)


def run(verb, login, *args, input=None, acl=True, timeout=TIMEOUT):
    """Run `doveadm -f json <verb> -u <login> <args>`; returns the parsed JSON list."""
    argv = [DOVEADM, "-f", "json", *(() if acl else ACL_OFF), *verb, "-u", login, *args]
    return _json(argv, " ".join(verb) + f" -u {login}", input=input, timeout=timeout)


def sessions(login):
    """The sessions open on one login, one record each; `[]` for none.

    ⚠️ `doveadm who -1` prints a COLUMN HEADER even when nobody is logged in, so a line
    count reads one session where there are none - which is how a transfer comes to
    refuse every time, or, with the header subtracted wrongly, to rename an index tree
    under a live session. The JSON formatter has no header at all: no session is `[]`.
    The login is a mask here, not `-u`, which is why this does not go through `run`.
    """
    return _json([DOVEADM, "-f", "json", "who", "-1", login], f"who -1 {login}")


def kick(mask):
    """End every session whose login matches `mask` (`*@<domain>` for a whole domain).

    It only asks: each IMAP process ends on its own a moment later, writing on its way
    out, so a caller that removes the login's directories waits until `sessions` reads
    none. It answers `[{"count": "<n>"}]`, n being how many it asked to end.
    """
    return _json([DOVEADM, "-f", "json", "kick", mask], f"kick {mask}")


def _json(argv, command, input=None, timeout=TIMEOUT):
    """Run one doveadm command and read its answer as a JSON list."""
    try:
        done = subprocess.run(argv, input=input, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise DoveadmError(f"doveadm {command} timed out after {timeout} s") from None
    stderr = done.stderr.decode("utf-8", "replace").strip()
    if done.returncode != 0:
        raise DoveadmError(f"doveadm {command} exited {done.returncode}: {stderr}", done.returncode)
    text = done.stdout.decode("utf-8", "replace")
    try:
        answer = json.loads(text)
    except ValueError as err:
        error = Cut if text.lstrip().startswith("[") else DoveadmError
        raise error(f"doveadm {command} printed no JSON ({len(done.stdout)} bytes): {err}") from None
    if not isinstance(answer, list):
        raise DoveadmError(f"doveadm {command} printed JSON that is not a list")
    return answer


def subscribed_folder(login, folder):
    """Create a folder of a PERSON's mailbox through Dovecot and subscribe it; True if made.

    A folder that exists is subscribed all the same, so one the person made, or
    unsubscribed, is shown by every client that lists subscriptions alone. Never
    an archive's: its folders carry the archive's ACL, which `create_folder` gives them.
    """
    store.mailbox_name(*folder.split(store.SEPARATOR))
    if folder.upper() == "INBOX" or is_archive(login):
        raise ValueError(f"{folder} of {login} is not a person's folder to subscribe")
    try:
        run(("mailbox", "create", "-s"), login, folder)
        return True
    except DoveadmError as err:
        if err.returncode != EX_DATAERR or ALREADY_EXISTS not in str(err):
            raise
    run(("mailbox", "subscribe"), login, folder)
    return False


def mailbox_status(login, mailbox, *fields):
    """One mailbox's status fields (`messages`, `uidnext`, `uidvalidity`...) as a dict."""
    answer = run(("mailbox", "status"), login, " ".join(fields or ("messages",)), mailbox)
    if len(answer) != 1:
        raise DoveadmError(f"doveadm mailbox status {mailbox} for {login} answered {len(answer)} records")
    return answer[0]


def fetch(login, mailbox, fields, *search, root=store.STORE_ROOT, exists=False):
    """The records of the messages matching `search` in one mailbox, one dict each. A caller
    that has just read the mailbox's status says it `exists`, and it is not asked again.

    ⛔ A CUT ANSWER TO A UID SEARCH IS FETCHED AGAIN IN HALVES. Dovecot 2.4.2 (and 2.4.3,
    whose formatter is the same) can end a fetch's JSON in the middle of a string, exit 0
    and log nothing: when a character it escapes (a tab, a quote) falls where its output
    buffer fills. Where that falls depends on everything printed before it, so the same
    `uid <cursor+1>:*` cut the same way every minute and held a domain's pass for good,
    while every message fetched alone read whole. A half starting where the cut range
    started is cut again until it ends before the message, and the rest then start
    elsewhere.

    ⛔ A MESSAGE CUT ON ITS OWN IS READ FROM ITS FILE. One message whose headers are 8 KB,
    a quote at their end, does that however it is asked for, and any sender can make one
    (measured on 2.4.2): it held its domain's pass for good. Its UID and storage id, in
    which nothing is escaped, are asked for alone, and its headers read from the file under
    `root`, as doveadm would have handed them back. A field that is no header of the file,
    or a UID and storage id cut too, raises: that is the first fetch to fail on the way
    down, so a doveadm that never answers whole costs a few dozen runs, not one per UID.
    """
    for field in fields:
        if not isinstance(field, str) or not FIELD.match(field):
            raise ValueError(f"fetch field {field!r} is not one lowercase word")
    if not exists:
        mailbox_status(login, mailbox)  # raises for a mailbox that does not exist
    # a header searched for is somebody's text and may begin with `-`, and doveadm takes an
    # option anywhere in its arguments
    end = ("--",) if search[0] == "header" else ()
    try:
        return run(("fetch",), login, *end, " ".join(fields), "mailbox", mailbox, *search)
    except Cut as cut:
        if len(search) != 2 or search[0] != "uid":
            raise
        runs = _runs(search[1], lambda: int(mailbox_status(login, mailbox, "uidnext")["uidnext"]) - 1)
        return _uncut(login, mailbox, fields, runs, root, cut)


def _uncut(login, mailbox, fields, runs, root, cut):
    """The records of the UIDs in `runs`, whose one answer was `cut`: its halves fetched on
    their own, and a single UID's read from its file."""
    if _single(runs):
        return [from_file(login, mailbox, fields, runs[0][0], root, cut)]
    records = []
    for half in _halves(runs):
        try:
            records += run(("fetch",), login, " ".join(fields), "mailbox", mailbox, "uid", _uid_set(half))
        except Cut as err:
            records += _uncut(login, mailbox, fields, half, root, err)
    return records


def from_file(login, mailbox, fields, uid, root=store.STORE_ROOT, cut=None, most=-1):
    """One message's record with its headers read from its own file, as `fetch` hands them
    back; for `cut`, a whole answer that was, raised where a field is no header of the file.
    Of a file's first `most` bytes alone, where the caller bounds what it holds."""
    wanted = [field for field in fields if field not in ("uid", "storageid")]
    if not wanted or not all(HEADER_FIELD.match(field) for field in wanted):
        raise cut or ValueError(f"not every field of {wanted} is a header")
    account, _, domain = login.partition("@")
    path = message_file(domain, account, mailbox, uid, root)
    try:
        with open(path, "rb") as file:
            read = headers.values(headers.lines_of(file if most < 0 else io.BytesIO(file.read(most))),
                                  [field.removeprefix("hdr.") for field in wanted])
    except OSError as err:  # renamed since, or unreadable: the caller asks again later
        raise DoveadmError(f"{login} {mailbox}: UID {uid}'s file: {err}") from None
    known = {"uid": str(uid), "storageid": store.base_name(path)}
    return {field: known[field] if field in known else read[field.removeprefix("hdr.")]
            for field in fields}


def _runs(uid_set, newest):
    """An IMAP UID set as ascending `[first, last]` runs; `*` is `newest()`, asked once."""
    runs, top = [], None
    for part in uid_set.split(","):
        ends = []
        for end in part.split(":"):
            if end == "*":
                top = newest() if top is None else top
                ends.append(top)
            else:
                ends.append(int(end))
        runs.append([min(ends), max(ends)])  # `5:*` past the newest is the newest, as in IMAP
    return runs


def _single(runs):
    return len(runs) == 1 and runs[0][0] == runs[0][1]


def _halves(runs):
    """Two halves of the runs: by run where there are several, else the one run by number."""
    if len(runs) > 1:
        return runs[:len(runs) // 2], runs[len(runs) // 2:]
    first, last = runs[0]
    middle = (first + last) // 2
    return [[first, middle]], [[middle + 1, last]]


def _uid_set(runs):
    return ",".join(str(first) if first == last else f"{first}:{last}" for first, last in runs)


# ⛔ One `doveadm fetch` for as many UIDs as fit one UID set of this many bytes: every
# `doveadm` asked for a storage id reads the folder's whole `dovecot-uidlist`, 0.4 s of it
# at 400,000 messages, whatever it is asked. Runs of consecutive numbers are a few
# bytes; 10,000 scattered seven-digit numbers are five sets. The kernel's bound on one
# argument is 128 KiB.
UID_SET_BYTES = 16 * 1024


def uid_sets(uids):
    """The UIDs as IMAP sequence sets, as `doveadm fetch ... uid <set>` reads them: runs of
    consecutive numbers as `first:last`, joined by commas, each set at most `UID_SET_BYTES`
    long. Every UID is in exactly one set."""
    runs = []
    for uid in sorted({int(uid) for uid in uids}):
        if runs and uid == runs[-1][1] + 1:
            runs[-1][1] = uid
        else:
            runs.append([uid, uid])
    sets, parts, size = [], [], 0
    for first, last in runs:
        part = str(first) if first == last else f"{first}:{last}"
        if parts and size + 1 + len(part) > UID_SET_BYTES:
            sets.append(",".join(parts))
            parts, size = [], 0
        size += len(part) + bool(parts)
        parts.append(part)
    if parts:
        sets.append(",".join(parts))
    return sets



def storage_id(login, mailbox, uid):
    """The storage id of the message with this UID: its maildir base name."""
    records = fetch(login, mailbox, ["uid", "storageid"], "uid", str(int(uid)))
    matching = [r for r in records if r.get("uid") == str(int(uid)) and r.get("storageid")]
    if len(matching) != 1 or len(records) != 1:
        raise DoveadmError(f"{login} {mailbox}: UID {uid} answered {len(records)} records, not one")
    return matching[0]["storageid"]


def message_file(domain, account, folder, uid, root=store.STORE_ROOT):
    """The file of one message, by UID, in a mailbox's folder; looked up twice at most."""
    login = f"{account}@{domain}"
    folder_maildir = store.maildir(store.home(domain, account, root), folder)
    for _ in range(2):
        base = storage_id(login, folder, uid)
        path = store.resolve(folder_maildir, base)
        if path is not None:
            return path
    raise DoveadmError(f"{login} {folder}: UID {uid} (storage id {base!r}) has no file "
                       f"under new/ or cur/ of {folder_maildir}")


def create_folder(login, folder):
    """Create a folder through Dovecot; True if made, False if it existed already.

    In an archive the folder is made past the ACL and then given the archive's ACL,
    also when it existed, so a folder never stays open for want of its own ACL file.
    """
    store.mailbox_name(*folder.split(store.SEPARATOR))
    if folder.upper() == "INBOX":
        raise ValueError("INBOX is never created: to Dovecot the maildir is the INBOX")
    archive = is_archive(login)
    try:
        run(("mailbox", "create"), login, folder, acl=not archive)
        made = True
    except DoveadmError as err:
        if err.returncode != EX_DATAERR or ALREADY_EXISTS not in str(err):
            raise
        made = False
    if archive:
        run(("acl", "set"), login, folder, *ARCHIVE_ACL)
    return made
