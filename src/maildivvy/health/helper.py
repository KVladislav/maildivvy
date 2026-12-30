"""The readings `maildivvy-health` cannot take as its own user, and how it asks for them.

`maildivvy-health` runs as `maildivvy-health`: a read-only database role and the groups
`clamav`, `maildivvy-rspamd` and `systemd-journal`. Two sets of readings need more:

- **store**, as `vmail`: the mail store and the fetch state are the mail owner's, `0700`.
  The ledger's consistency check (`fanout/ledger.py`): every five minutes over
  the names changed since the last scan, and once a day over every name with the link
  counts and each archive's listing held to its rows; the rendered mpop
  configurations, and a body search against an archive's index.
  The ledger is read through the pipeline's
  role in a read-only session, since it is the mail owner's own view of the ledger that
  is held to the store.
- **system**, as root: the firewall's rules (`0640 root`) and the kernel's ruleset, the
  container runtime, fail2ban's socket, the outbound queue (showq sits behind Postfix's
  `public/`, `postdrop`'s, and `postqueue`'s set-group-id is gone under
  `NoNewPrivileges`), the milter's socket in Postfix's queue
  (`2750 maildivvy-milter:postfix`), and the locks of the backup, among its runs (`0700
  root`), and of the installer, which say whether anyone is behind a pause.

⛔ AN UNPRIVILEGED PROBE READS A PRIVILEGED PLACE AS EMPTY. A glob
over a `0700` directory stays literal and a bare `test -S` cannot cross a socket
directory: the predecessor's check read UNKNOWN on a healthy store and "missing" for sockets
that were listening. So each reading is taken with the privilege its place needs, by a
helper that systemd starts per connection on its own socket (`maildivvy-health-store.socket`,
`maildivvy-health-system.socket`, `0660 root:maildivvy-health`). It takes no argument but
the names of the readings asked for, from a closed list, and answers one JSON document
that ends `"complete": true`, so a helper cut short reads UNKNOWN, never empty.
The one exception is the ledger's window, which is given where the last
scan ended: numbers, checked here, which choose only the names a reading health
makes of itself covers. A wrong one narrows it, or widens it: `since` 0 reads every name
in the store, as the daily pass does, and is bounded by DEADLINE as any reading is.

A reading names what it read: paths, counts, versions. Never a credential and never a
message's content: the search reads a word out of a message to look for it and does not
hand the word back.
"""

import email
import email.policy
import grp
import itertools
import json
import os
import random
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
import unicodedata
from html.parser import HTMLParser
from pathlib import Path

from maildivvy.health import probe
from maildivvy.health.probe import Unreadable
from maildivvy.health.settings import STORE_SOCKET, SYSTEM_SOCKET
from maildivvy.lib import flocks
from maildivvy.lib.bound import OWN_WORK, Overran, deadline, memory

SOCKETS = {"store": STORE_SOCKET, "system": SYSTEM_SOCKET}
# ⛔ A SLOW READING IS ITS OWN UNKNOWN, NEVER A REPORT LOST. A five-minute run is
# bounded by its unit, `maildivvy_health_run_timeout` (900 s), and asks the store helper,
# then the system helper, each serving its readings one after another. Each reading has
# DEADLINE, the readings of one answer BUDGET together, and the client waits a minute
# longer than the helper's budget: a reading cut off answers its error in an answer still
# whole, and the run writes its report before its unit would kill it.
DEADLINE = 300
BUDGET = {"store": 420, "system": 180}
# The daily pass reads every name of every mailbox. The role bounds its units by
# `maildivvy_health_ledger_timeout`, many times what a year's volume took; the
# reading stops five minutes under it, so the pass's result is kept, as its error.
LEDGER_PASS_TIMEOUT = 3600
DEADLINES = {"ledger_pass": LEDGER_PASS_TIMEOUT - 300}
LEDGER_PASS_WAIT = DEADLINES["ledger_pass"] + 60
REQUEST_LIMIT = 16384
MILTER_SOCKET = Path("/var/spool/postfix/maildivvy/milter.sock")
RSPAMD_CONTAINER = "maildivvy-rspamd-1"   # <project>-<service>-<n>
UFW = Path("/etc/ufw")
# who holds a pause: backup/run.py's BACKUPS / LOCK, and installer/cli.py's LOCK
LOCKS = {"backup": Path("/var/backups/maildivvy/.lock"), "upgrade": Path("/run/maildivvy-install.lock")}
# ⛔ ANY SENDER CAN PUT A LETTER AMONG THE NEWEST, so no letter alone decides the search
# reading: of each archive the newest letters and as many again and more from anywhere in it,
# in turn; and an archive's index is broken only when no letter asked for proves it.
SEARCH_NEWEST, SEARCH_ANYWHERE = 5, 10
SEARCH_CANDIDATES = 60   # letters read in all, over every archive
SEARCH_ASKED = 6         # letters of one archive its index is asked for, two searches each
SEARCH_ASKING = 60       # seconds: no further letter is asked for after them
# What one letter may take: a parse takes many times the letter's size, and hours of
# processor time for one made to
LETTER_BYTES, LETTER_MEMORY, LETTER_SECONDS = 512 * 1024, 128 * 1024 * 1024, 2
# A word as Dovecot's index holds it (`20-fts.conf`: the generic tokenizer's `simple`
# algorithm): white space and most punctuation end a word, while a digit, `_`, `'` and any
# other character beyond ASCII are part of it. A word here is letters alone and stands
# between spaces or plain punctuation, a full stop only at a sentence's end. Six letters or
# more is also longer than any of Dovecot's English stopwords, which a search drops from
# its query.
WORD = re.compile(r"(?<![^\s,;:!?()\[\]\"<>])[^\W\d_]{6,24}(?=[\s,;:!?()\[\]\"<>]|\.(?:\s|$)|$)")
TOKEN_BYTES = 30   # the tokenizer cuts a longer word (`language_tokenizer_generic_token_maxlen`)


# --- the client: maildivvy-health asking ---------------------------------------------------


def waited(name):
    """How long the client waits for one helper's answer to a five-minute run."""
    return BUDGET[name] + 60


def ask(name, readings, path=None, timeout=None, given=None):
    """{reading: answer} from one helper, or Unreadable. `given` is {reading: argument}
    for a reading that takes one."""
    timeout = timeout or waited(name)
    path = Path(path or SOCKETS[name])
    request = {"want": sorted(readings)}
    if given:
        request["given"] = given
    request = json.dumps(request).encode() + b"\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(path))
            conn.sendall(request)
            conn.shutdown(socket.SHUT_WR)
            raw = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                raw += chunk
    except OSError as err:
        raise Unreadable(f"the {name} helper at {path} did not answer: {err}") from None
    try:
        answer = json.loads(raw)
    except ValueError:
        raise Unreadable(f"the {name} helper's answer was cut short ({len(raw)} bytes)") from None
    if not isinstance(answer, dict) or answer.get("complete") is not True \
            or not isinstance(answer.get("readings"), dict):
        raise Unreadable(f"the {name} helper's answer is not complete: {str(answer)[:200]}")
    return answer["readings"]


# --- the helper: one connection, one answer -----------------------------------------------------


def serve(name, readers, stdin=None, stdout=None):
    """Read the request, take each reading asked for, write one JSON answer."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    raw = stdin.readline(REQUEST_LIMIT)
    try:
        request = json.loads(raw)
        wanted, given = request["want"], request.get("given", {})
        if not isinstance(wanted, list) or not all(w in readers for w in wanted):
            raise ValueError(wanted)
        if not isinstance(given, dict) or not all(g in wanted and g in TAKES for g in given):
            raise ValueError(given)
    except (ValueError, KeyError, TypeError, AttributeError):
        stdout.write(json.dumps({"error": f"the {name} helper reads only: "
                                          f"{', '.join(sorted(readers))}", "complete": False}))
        return 2
    readings = {}
    started = time.monotonic()
    budget = max([BUDGET.get(name, DEADLINE)] + [DEADLINES[w] for w in wanted if w in DEADLINES])
    for reading in wanted:
        left = budget - (time.monotonic() - started)
        if left < 1:
            readings[reading] = {"error": f"not read: the readings before it took the "
                                          f"helper's {budget} s"}
            continue
        bound = min(DEADLINES.get(reading, DEADLINE), left)
        try:
            with deadline(bound):
                readings[reading] = readers[reading](given[reading]) if reading in given \
                    else readers[reading]()
        except Overran:
            readings[reading] = {"error": f"not read in {bound:.0f} s"}
        except Exception as err:  # noqa: BLE001 - one reading's failure is that reading's, and only its
            readings[reading] = {"error": " ".join(f"{type(err).__name__}: {err}".split())[:400]}
    stdout.write(json.dumps({"readings": readings, "complete": True}, default=str))
    stdout.flush()
    return 0


def run(argv, timeout=120):
    done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, errors="replace")
    return done


# --- store readings, as vmail -------------------------------------------------------------------


# ⛔ A READING'S DEADLINE REACHES THE QUERY IT WAITS ON. The driver comes back to Python only
# with the server's answer, so the deadline's signal waited with it, and a query behind a
# restore's or a migration's lock held the reading to its unit's own bound. The store helper
# waits for the server in Python, where the signal is raised (`wait_in_python`); and the
# server gives up a lock after LOCK_WAIT and a statement after the reading's own bound, so
# none is left running for a reader that has gone.
TIMEOUTS = {"lock_timeout": "10s"}


def wait_in_python():
    """⚠️ It is the whole process's, and the driver has no COPY then: for the helper, which
    is a process of its own for one answer."""
    from psycopg2 import extensions, extras
    extensions.set_wait_callback(extras.wait_select)


def pipeline_connection(bound=DEADLINE):
    from maildivvy.lib import db
    conn = db.connect("pipeline", settings={**TIMEOUTS, "statement_timeout": f"{bound}s"})
    conn.set_session(readonly=True, autocommit=True)
    return conn


# ⛔ One moment for a domain's cursors and its rows (`fanout/ledger.py`, `under_cursor`): the
# session commits each statement on its own, so the pass's reading of them is a
# transaction of its own, on one snapshot.
ONE_MOMENT = "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"


# One mailbox's rows at a time: a domain's every row held at once is millions
# of pairs for an archive given to ten people, over a gigabyte in this helper.
DELIVERY_COUNT = "SELECT count(*) FROM ({}) rows"   # of ledger.DELIVERIES
ROWS_OF_MAILBOX = "SELECT message_id FROM delivery WHERE mailbox_id = %s"

# The requests that make names in people's mailboxes and their rows, running for
# a domain: the mailbox's or the message's named in the payload. One whose domain cannot be
# read from it is taken for every domain's.
LINKING_KINDS = ["top_up", "connect", "transfer", "deliver_one", "release"]
LINKING = """
    SELECT r.id, d.label FROM request r
      LEFT JOIN mailbox mb ON mb.id = CASE WHEN r.payload ->> 'mailbox_id' ~ '^[0-9]{1,18}$'
                                           THEN (r.payload ->> 'mailbox_id')::bigint END
      LEFT JOIN message m ON m.id = CASE WHEN r.payload ->> 'message_id' ~ '^[0-9]{1,18}$'
                                         THEN (r.payload ->> 'message_id')::bigint END
      LEFT JOIN domain d ON d.id = coalesce(mb.domain_id, m.domain_id)
     WHERE r.state = 'running' AND r.kind = ANY(%s)
     ORDER BY r.id
"""
# Of the findings (message, mailbox), those whose mailbox is still there and still has no row.
STILL_UNACCOUNTED = """
    SELECT f.message_id, f.mailbox_id
      FROM unnest(%s::bigint[], %s::bigint[]) AS f (message_id, mailbox_id)
     WHERE EXISTS (SELECT 1 FROM mailbox mb WHERE mb.id = f.mailbox_id)
       AND NOT EXISTS (SELECT 1 FROM delivery dl
                        WHERE dl.message_id = f.message_id AND dl.mailbox_id = f.mailbox_id)
"""
# How long the daily pass waits, in all, for a linking request to commit the names it
# found with no row, read again every CONFIRM_POLL seconds.
CONFIRM_WAIT = 900
CONFIRM_POLL = 30


def linking(cur, label):
    """The ids of the linking requests running for this domain."""
    cur.execute(LINKING, (LINKING_KINDS,))
    return [request_id for request_id, of in cur.fetchall() if of is None or of == label]


def confirm(conn, label, findings):
    """(the findings still with no row, the linking requests running for the domain).

    ⛔ A NAME IS MADE BEFORE ITS ROW IS COMMITTED. A top-up or a connect commits
    a batch at a time, a transfer, a deliver-one and a release once at their end,
    and every name made since reads as one with no row. So a finding is read again: the
    requests running FIRST, then the rows, and one whose row was committed meanwhile, or
    whose mailbox is gone (a deletion commits its rows before it removes the files), is
    no finding. While no linking request runs, those left are."""
    with conn.cursor() as cur:
        running = linking(cur, label)
        if findings:
            cur.execute(STILL_UNACCOUNTED, ([f.message_id for f in findings],
                                            [f.mailbox_id for f in findings]))
            left = set(cur.fetchall())
            findings = [f for f in findings if (f.message_id, f.mailbox_id) in left]
    return findings, running


def read_ledger_pass(root=None):
    """The daily pass, per domain: the ledger's own check over every name, the
    delivery rows it held the store to, the archive's messages by how many names
    they have and how many a mailbox holds as a file of its own, and
    those at or below the pass's cursors that no row holds, from the one
    listing of the archive the check takes.

    A domain whose names with no row a linking request may still be committing is read
    again until it ends or CONFIRM_WAIT is spent; then its reading says `linking` and
    lists none of them."""
    from maildivvy.fanout import ledger
    from maildivvy.lib import store

    root = root or store.STORE_ROOT
    conn = pipeline_connection(DEADLINES["ledger_pass"])
    domains, pending = {}, {}
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT label FROM domain ORDER BY label")
            labels = [row[0] for row in cur.fetchall()]
        for label in labels:
            with conn.cursor() as cur:
                cur.execute(ONE_MOMENT)
                cur.execute(ledger.CURSORS, (label,))
                cursors = {folder: (last_uid, kept, base) for folder, last_uid, kept, base
                           in cur.fetchall()}
                cur.execute(ledger.MESSAGES, (label,))
                bases = ledger.by_base(cur.fetchall())
                cur.execute(DELIVERY_COUNT.format(ledger.DELIVERIES), (label,))
                deliveries = cur.fetchone()[0]
                cur.execute(ledger.MAILBOXES, (label,))
                mailboxes = list(cur.fetchall())
                cur.execute("COMMIT")
            listing = ledger.archive_listing(label, root)   # ⛔ after the rows, never before
            inodes = ledger.archive_inodes(label, bases, root, listing=listing)
            under = ledger.under_cursor(label, listing, bases, cursors)
            archived = {base for files in listing.values() for base in files if base in bases}
            del listing, bases   # the archive's size each: held from here, its inodes and names
            findings, copied = [], set()
            for mailbox_id, account in mailboxes:
                # this mailbox's rows, read before its names as the domain's were
                with conn.cursor() as cur:
                    cur.execute(ROWS_OF_MAILBOX, (mailbox_id,))
                    held = {message_id for (message_id,) in cur}
                findings += ledger.unaccounted_in(inodes, mailbox_id, account, held.__contains__,
                                                  label, root, archived, copied)
                del held
            del archived
            several = one = 0
            for folder in ledger.FOLDERS:
                box = store.maildir(store.archive_home(label, root), folder)
                for path in store.message_files(box):
                    try:
                        found = path.stat()
                    except OSError:
                        continue   # read while a person deleted: the next run reads it
                    if found.st_ino in inodes:
                        if found.st_nlink > 1:
                            several += 1
                        else:
                            one += 1
            del inodes
            if findings:
                findings, running = confirm(conn, label, findings)
                if findings and running:
                    pending[label] = findings
            domains[label] = {"deliveries": deliveries, "mailboxes": len(mailboxes),
                              "findings": [f.public() for f in findings],   # no path
                              "several_names": several, "one_name": one,
                              "copied": len(copied),
                              "under_cursor": under.read,
                              "unrecorded": [u._asdict() for u in under.unrecorded],
                              "renumbered": under.renumbered}
        deadline = time.monotonic() + CONFIRM_WAIT
        while pending:
            time.sleep(CONFIRM_POLL)
            for label in list(pending):
                findings, running = confirm(conn, label, pending[label])
                if findings and running and time.monotonic() < deadline:
                    pending[label] = findings
                    continue
                del pending[label]
                domains[label]["findings"] = [] if running else [f.public() for f in findings]
                if findings and running:
                    domains[label]["linking"] = {"requests": running, "names": len(findings)}
    finally:
        conn.close()
    return {"domains": domains}


def read_fetch_state():
    """Each rendered mpop configuration's `keep` lines. `listed` is the
    control that the directory was read at all."""
    from maildivvy.fetch import render

    root = render.DEFAULT_STATE_DIR
    configs = {}
    for child in sorted(root.iterdir()):   # raises for a directory that cannot be read
        if not child.name.isdigit() or not child.is_dir():
            continue
        path = child / "mpoprc"
        try:
            text = path.read_text()
        except FileNotFoundError:
            continue
        configs[child.name] = {"keep": [line.split()[1] for line in text.splitlines()
                                        if line.startswith("keep ") and len(line.split()) == 2]}
    return {"listed": True, "configs": configs}


class HtmlText(HTMLParser):
    """An HTML part's text as Dovecot's index reads it: tags, comments, scripts and styles
    dropped, character references decoded, a space where a tag was."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.chunks, self.hidden = [], 0

    def handle_starttag(self, tag, attrs):
        self.hidden += tag in ("script", "style")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.hidden:
            self.hidden -= 1

    def handle_data(self, data):
        if not self.hidden:
            self.chunks.append(data)


def search_word(message):
    """A word of the message's text, as written there, and an inner part of it no word of
    the message begins with, or None.

    ⛔ THE WORD IS ONE THE INDEX HOLDS. Dovecot indexes a letter's text decoded: its parts
    out of base64 and quoted-printable, in their charsets, an HTML part as text. A word of
    the raw letter - a part's header, a tag, a style, a comment - is not in the index, and a
    search for it rightly finds nothing: health read FAIL on a healthy index whenever the
    newest letter was HTML. So the word comes from the inline text/plain and text/html
    parts as decoded, and a letter with a text part Python cannot decode is skipped.

    ⛔ AND ONE THE INDEX FOLDS AS THE SEARCH DOES. It is asked for as the letter writes it,
    so Dovecot folds its case both times; a word with a letter that decomposes (`й`, `é`) is
    passed over. doveadm hands back a byte that is no UTF-8 as U+FFFD, so in a letter with
    one, written in another charset with no transfer encoding, only an ASCII word is as sent.

    The part must not begin any word of the letter's headers or text: the index answers a
    search by prefix, and with the word's stem as well, so the part's first three letters
    begin none of them. What only the raw letter holds, an attachment in base64, is in no
    index.
    """
    parsed = email.message_from_bytes(message.encode("utf-8", "surrogateescape"),
                                      policy=email.policy.default)
    whole = "\ufffd" not in message
    texts, held = [], []
    for part in parsed.walk():
        held += [f"{name}: {value}" for name, value in part.raw_items()]
        held += [part.preamble or "", part.epilogue or ""]
        if part.get_content_maintype() != "text":
            continue
        content = part.get_content()
        held.append(content)
        if part.get_content_disposition() == "attachment":
            continue
        if part.get_content_subtype() == "plain":
            texts.append(content)
        elif part.get_content_subtype() == "html":
            html = HtmlText()
            html.feed(content)
            html.close()
            texts.append(" ".join(html.chunks))
    starts = {token[:3] for token in re.findall(r"[^\W_]{3,}", " ".join(held).lower())}
    for word in sorted({m.group() for text in texts for m in WORD.finditer(text)}):
        if not (word.isalpha() and (word.isascii() or whole) and len(word.encode()) <= TOKEN_BYTES
                and unicodedata.normalize("NFD", word) == word):
            continue
        part = word[1:-1]
        if part.lower()[:3] not in starts:
            return word, part
    return None


def letter_word(message):
    """`search_word` of one letter, or None for a letter that gives none whatever it is made
    of: the reading is not a letter's to stop, nor its sender's."""
    try:
        with deadline(LETTER_SECONDS, OWN_WORK), memory(LETTER_MEMORY):
            return search_word(message)
    except (Overran, Exception):  # noqa: BLE001 - what a stranger's letter raises is any of them
        return None


def search_archives():
    """`(domain's label, its archive's INBOX as far as the pass has read it)`, the archive
    with the highest UID first."""
    conn = pipeline_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT d.label, c.last_uid FROM pass_cursor c JOIN domain d ON d.id = c.domain_id"
                        " WHERE c.mailbox = 'INBOX' AND c.last_uid > 0 ORDER BY c.last_uid DESC, d.label")
            return [(label, int(last)) for label, last in cur.fetchall()]
    finally:
        conn.close()


def search_letters(login, last):
    """The UIDs an archive's index is tried on, with each one's size: the newest and those
    from anywhere below them, in turn."""
    from maildivvy.lib import doveadm

    older = range(1, max(1, last - SEARCH_NEWEST + 1))
    picked = random.sample(older, min(SEARCH_ANYWHERE, len(older)))
    newest = range(last, len(older), -1)
    uids = [uid for pair in itertools.zip_longest(newest, picked) for uid in pair if uid is not None]
    # ⛔ never `size.physical`, which has the archive's whole uidlist written again (`pass_.LISTING`)
    records = doveadm.fetch(login, "INBOX", ["uid", "size.virtual"], "uid", ",".join(map(str, sorted(uids))))
    sizes = {int(record["uid"]): int(record["size.virtual"]) for record in records}
    return [(uid, sizes[uid]) for uid in uids if uid in sizes]


def search_answers(login, uid, word, part):
    """Whether the archive's search finds a letter by its word, and by the word's part."""
    from maildivvy.lib import doveadm

    def found(text):
        return any(int(r.get("uid", 0)) == uid
                   for r in doveadm.run(("search",), login, "mailbox", "INBOX", "body", text))
    try:
        return {"whole": found(word), "part": found(part)}
    except doveadm.DoveadmError as err:
        return {"error": str(err)}


def proved(answer):
    return bool(answer.get("whole")) and not answer.get("part")


def read_search():
    """A word a message holds found by the index, and a part of it not: of the
    first archive with a letter to ask for, the first that proves its index, or else the last
    one asked for. `read`: the letters read for a word, over every archive."""
    from maildivvy.lib import doveadm, store, textindex

    read, unopened, off = 0, None, 0
    taken = set(textindex.blocked(store.INDEX_ROOT))
    for label, last in search_archives():
        if store.INDEX_ROOT / "idx" / label / store.ARCHIVE / ".INBOX" / textindex.NAME in taken:
            off += 1   # the guard's directory answers it, and `search room` names it
            continue
        login = f"{store.ARCHIVE}@{label}"
        try:
            letters = search_letters(login, last)
        except doveadm.DoveadmError as err:
            unopened = err   # the next one, unless no other says anything either
            continue
        asked, answer, began = 0, None, None
        for uid, size in letters:
            if read >= SEARCH_CANDIDATES or asked >= SEARCH_ASKED or (
                    began is not None and time.monotonic() - began > SEARCH_ASKING):
                break
            read += 1
            if size > LETTER_BYTES:
                continue
            try:
                records = doveadm.fetch(login, "INBOX", ["text"], "uid", str(uid))
            except doveadm.DoveadmError:
                continue   # a message the archive no longer holds: the next one
            chosen = letter_word(records[0].get("text", "")) if records else None
            if chosen is None:
                continue
            began = time.monotonic() if began is None else began
            asked += 1
            answer = {"domain": label, "uid": uid, **search_answers(login, uid, *chosen)}
            if proved(answer):
                break
        if answer is not None:
            return {**answer, "asked": asked}
    if unopened is not None and not read:
        raise unopened
    return {"domain": None, "read": read, **({"off": off} if off else {})}


def read_blocked():
    """The folders whose search is off: the guard removed their index to keep room for mail."""
    from maildivvy.lib import store, textindex

    return [str(path) for path in textindex.blocked(store.INDEX_ROOT)]


def window_mark(given):
    """(since, newest delivery row, carried) from what health kept of the last scan, each
    checked: the helper is given numbers, never a path."""
    if given is None:
        return None, 0, []
    since, newest, carried = given["since"], given["delivery"], given["carried"]
    if not isinstance(since, (int, float)) or isinstance(since, bool) or since < 0:
        raise ValueError(f"since {since!r} is not a time")
    if not isinstance(newest, int) or isinstance(newest, bool) or newest < 0:
        raise ValueError(f"delivery {newest!r} is not a row id")
    from maildivvy.fanout import ledger

    if not isinstance(carried, list) or len(carried) > ledger.CARRIED or not all(
            isinstance(c, list) and len(c) == 3
            and all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in c)
            for c in carried):
        raise ValueError("carried is not a list of [mailbox, message, inode]")
    return float(since), newest, [tuple(c) for c in carried]


def read_ledger(given=None):
    """The five-minute window: the ledger's check over the names changed since the
    last scan, and the findings it carried still held; with the delivery rows added since,
    and what the next scan is given. With no last scan, nothing is read: the window starts
    now, and what came before is the daily pass's."""
    from maildivvy.fanout import ledger

    started = time.time()
    since, newest_before, carried = window_mark(given)
    conn = pipeline_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT coalesce(max(id), 0) FROM delivery")
            newest = cur.fetchone()[0]
            reading = {"since": since, "deliveries": newest, "added": 0, "checked": 0,
                       "findings": [], "linking": {}}
            carry, carry_linking = [], []
            if since is not None:
                cur.execute("SELECT count(*) FROM delivery WHERE id > %s", (newest_before,))
                reading["added"] = cur.fetchone()[0]
                cur.execute("SELECT label FROM domain ORDER BY label")
                for (label,) in cur.fetchall():
                    found = ledger.window(cur, label, since - ledger.SLACK, carried)
                    reading["checked"] += found.checked
                    findings, running = confirm(conn, label, found.findings)
                    if findings and running:
                        # a request still linking there: its names are read again by
                        # the next scan, after the other domains' findings
                        reading["linking"][label] = {"requests": running, "names": len(findings)}
                        carry_linking += found.carry
                        continue
                    reading["findings"] += [f.public() for f in findings]   # no path
                    kept = {(f.mailbox_id, f.message_id) for f in findings}
                    carry += [c for c in found.carry if (c[0], c[1]) in kept]
    finally:
        conn.close()
    carry += carry_linking
    reading["next"] = {"since": started, "delivery": newest, "carried": carry[:ledger.CARRIED]}
    return reading


# The rows that hold a directory, and the deletions that still list theirs.
HOLDERS = """
    SELECT d.label, a.login FROM mailbox m JOIN account a ON a.id = m.account_id
      JOIN domain d ON d.id = m.domain_id
"""
DELETING = """
    SELECT id, state, payload -> 'gone' FROM request
     WHERE payload ? 'gone' AND state IN ('running', 'failed') ORDER BY id
"""


def read_directories():
    """Every `<domain>/<name>` directory of the store and both index trees, and those no
    row holds. The rows are read FIRST: a deletion that finishes
    between the two readings has its directories gone by the listing, and one still
    running is skipped by what it lists; a domain with no directory under it is one
    entry with no name. The store's `_snapshots` and `_imports` are no domain and are not
    read: the snapshots of IMAP mailboxes live in one, the import's staging files
    in the other, and a domain's label admits no `_`."""
    from maildivvy.lib import store

    conn = pipeline_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT label FROM domain")
            domains = {row[0] for row in cur.fetchall()}
            cur.execute(HOLDERS)
            held = {(label, login) for label, login in cur.fetchall()}
            held |= {(label, store.ARCHIVE) for label in domains}
            cur.execute(DELETING)
            deleting = cur.fetchall()
    finally:
        conn.close()
    running, waiting = set(), {}
    for request_id, state, gone in deleting:
        for label, account in (json.loads(gone) if isinstance(gone, str) else gone):
            if state == "running":
                running.add((label, account))
            else:
                waiting[(label, account)] = request_id
    listed, stray, left = 0, [], []
    for root in (store.STORE_ROOT, store.INDEX_ROOT / "idx", store.INDEX_ROOT / "ctl"):
        # Dovecot makes an index tree at its first open of a mailbox, so a fresh machine
        # has none yet; the store itself is the install's and must be there
        if root != store.STORE_ROOT and not root.exists():
            continue
        for domain in sorted(root.iterdir()):   # raises for a root that cannot be read
            if not domain.is_dir() or domain.name == "lost+found" or (
                    root == store.STORE_ROOT and domain.name in store.NOT_DOMAINS):
                continue
            names = [child.name for child in sorted(domain.iterdir()) if child.is_dir()]
            for name in names or [None]:
                listed += 1
                slot = (domain.name, name)
                if (name is None and domain.name in domains) or slot in held:
                    continue
                path = str(domain / name) if name else str(domain)
                if slot in running or (domain.name, None) in running:
                    continue
                request_id = waiting.get(slot, waiting.get((domain.name, None)))
                if request_id is not None:
                    left.append({"path": path, "request": request_id})
                else:
                    stray.append(path)
    return {"listed": listed, "domains": len(domains), "held": listed - len(stray) - len(left),
            "stray": stray, "left": left}


STORE_READERS = {"ledger": read_ledger, "ledger_pass": read_ledger_pass,
                 "fetch_state": read_fetch_state, "search": read_search,
                 "directories": read_directories, "blocked": read_blocked}
# The readings that take an argument (`given`).
TAKES = {"ledger"}


# --- system readings, as root -------------------------------------------------------------------


def read_milter():
    """The socket's kind, group and mode, and a negotiation in the milter's own protocol."""
    from maildivvy.milter import probe as milter_probe

    reading = {"path": str(MILTER_SOCKET)}
    try:
        found = os.lstat(MILTER_SOCKET)
    except FileNotFoundError:
        reading["socket"] = {"exists": False}
    else:
        reading["socket"] = {"exists": True,
                             "kind": "socket" if stat.S_ISSOCK(found.st_mode) else "not a socket",
                             "group": grp.getgrgid(found.st_gid).gr_name,
                             "mode": f"{stat.S_IMODE(found.st_mode):04o}"}
    try:
        reading["negotiation"] = {"version": milter_probe.negotiate(MILTER_SOCKET).version}
    except milter_probe.NoAnswer as err:
        reading["negotiation"] = {"error": str(err)}
    return reading


def docker(*argv):
    done = run(["docker", *argv])
    if done.returncode != 0:
        raise RuntimeError(f"docker {argv[0]} exited {done.returncode}: {done.stderr.strip()[:200]}")
    return done.stdout


def published(inspected):
    """Every host port a container publishes, from both places the runtime records one."""
    ports = []
    for port, bindings in (inspected.get("NetworkSettings", {}).get("Ports") or {}).items():
        for binding in bindings or []:
            ports.append(f"{binding.get('HostIp') or '*'}:{binding.get('HostPort')}->{port}")
    for port, bindings in (inspected.get("HostConfig", {}).get("PortBindings") or {}).items():
        for binding in bindings or []:
            ports.append(f"{binding.get('HostIp') or '*'}:{binding.get('HostPort')}->{port}")
    return sorted(set(ports))


def read_containers():
    names = docker("ps", "--all", "--format", "{{.Names}}").split()
    found = []
    for name in names:
        inspected = json.loads(docker("inspect", name))[0]
        found.append({"name": name, "network_mode": inspected["HostConfig"].get("NetworkMode"),
                      "published": published(inspected)})
    return found


def read_rspamd():
    inspected = json.loads(docker("inspect", RSPAMD_CONTAINER))[0]
    container = {"name": RSPAMD_CONTAINER, "running": bool(inspected["State"].get("Running")),
                 "started_at": inspected["State"].get("StartedAt"),
                 "restarts": inspected.get("RestartCount", 0)}
    modules = docker("exec", RSPAMD_CONTAINER, "rspamadm", "configdump", "-m") \
        if container["running"] else ""
    return {"container": container, "modules": modules}


def input_policies(families):
    """{family: the INPUT chain's policy}, each read from its own family's rules: read from
    both run together, IPv6's was never seen."""
    found = {}
    for family, rules in families.items():
        policy = re.search(r"^-P INPUT (\w+)$", rules, re.MULTILINE)
        found[family] = policy.group(1) if policy else ""
    return found


def read_firewall():
    """ufw's own settings and rule records, and the kernel's ruleset as it stands."""
    conf = (UFW / "ufw.conf").read_text()
    enabled = re.search(r"^ENABLED=(\w+)", conf, re.MULTILINE)
    families = {}
    for family, tool in (("4", "iptables"), ("6", "ip6tables")):
        done = run([tool, "-S"])
        if done.returncode != 0:
            raise RuntimeError(f"{tool} -S exited {done.returncode}: {done.stderr.strip()[:200]}")
        families[family] = done.stdout
    rules = families["4"] + families["6"]
    block = "\n".join(line for line in rules.splitlines()
                      if line.startswith(("-A DOCKER-USER", "-A maildivvy-docker")))
    return {"enabled": enabled.group(1) if enabled else "",
            "input_policy": input_policies(families),
            "user_rules": (UFW / "user.rules").read_text() + (UFW / "user6.rules").read_text(),
            "docker_block": block, "families": families}


def read_fail2ban():
    if shutil.which("fail2ban-client") is None:
        return {"installed": False}
    ping = run(["fail2ban-client", "ping"], timeout=30)
    if ping.returncode != 0 or "pong" not in ping.stdout:
        return {"installed": True, "answers": False}
    status = run(["fail2ban-client", "status"], timeout=30)
    return {"installed": True, "answers": True, "status": status.stdout}


def read_queue():
    """The outbound queue as `postqueue -j` lists it, one JSON line per message, a relay's
    refusal quoted in it."""
    done = run(["postqueue", "-j"], timeout=60)
    if done.returncode != 0:
        raise RuntimeError(f"postqueue -j exited {done.returncode}: {done.stderr.strip()[:200]}")
    return {"lines": [line for line in probe.lines(done.stdout) if line.strip()]}


def read_pause_locks():
    """Whether a backup or a restore runs, and whether an installer does, a step left by a
    killed one included: each holds its lock to its end, and the kernel drops a killed one's.
    The locks are read and never asked for: each is taken without waiting (`flocks.holders`)."""
    return {holder: bool(flocks.holders(lock)) for holder, lock in LOCKS.items()}


SYSTEM_READERS = {"milter": read_milter, "containers": read_containers, "rspamd": read_rspamd,
                  "firewall": read_firewall, "fail2ban": read_fail2ban, "queue": read_queue,
                  "pause_locks": read_pause_locks}
READERS = {"store": STORE_READERS, "system": SYSTEM_READERS}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in READERS:
        sys.stderr.write(f"usage: maildivvy-health-helper {{{'|'.join(READERS)}}}\n")
        return 64
    if argv[0] == "store":
        wait_in_python()
    return serve(argv[0], READERS[argv[0]])
