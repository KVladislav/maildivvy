"""mpop's UIDL state file: what it has already retrieved, and how a skip is written into it.

⛔ THE FILE IS MPOP'S, NOT OURS. It is what suppresses duplicates - a
provider that offers thirty days again on every poll shows the fetcher each message
dozens of times - so it is backed up with the database and never treated as a cache.
Every rule below copies mpop's own source rather than guessing at one, because mpop
rewrites the file on its next run and a disagreement is a message delivered twice.

⛔ A LINE IS SPLIT ON THE LAST SPACE. mpop 1.4.23 writes `<uid> <epoch>`
and 1.4.21 wrote the identifier alone, and a POP3 identifier may itself hold spaces
(`pop3.c:1059-1063`). `split()[0]` reads `has` out of `has a space 1757000000`, and the
runner then believes a message it has already seen is new. `uidls.c:313` splits with
`strrchr`, and this is that rule.

⛔ A FILE WITH NO HEADER LINE IS VALID: mpop that has retrieved nothing
writes the comment block and nothing else, which is exactly the mailbox stopped on its
very first message. The header is then written from the host and login the runner
rendered, never guessed. A missing file is an error.

⛔ THE FILE HOLDS ONE LIST PER HOST AND LOGIN (`0101`). mpop picks the list whose header
names the host and login it was given, starts an empty one when none does, and writes
every list that is not empty back (`mpop.c:868-875`, `uidls.c:430-450`): after a new host
or login the old list stays in the file for good. A skip goes into the list of the host
and login the runner rendered, and every other list is written back as it was. A new
server for the same mailbox carries the old list to the new host and login (`carry`), on
the person's word alone: a different mailbox whose identifiers happened to match would
have those messages never delivered.

⛔ ONLY THE UIDL BLOCK OF A LISTING IS READ. LIST's answer has the same
`<-- n value` shape and comes first, so grepping the whole conversation mixes sizes in
with identifiers.
"""

import contextlib
import os
import re
import time
from pathlib import Path

LISTING_LINE = re.compile(r"^<-- (\d+) (\S.*)$")
UIDL_COMMAND = "--> UIDL"
END_OF_BLOCK = "<-- ."
NEVER = float("inf")   # no first sighting written: as late as any


class StateError(Exception):
    """A state file that cannot be written safely. The message names the file."""


def path_of(state):
    return Path(state) / "uidls"


def identifier_of(line):
    """The identifier in one state-file line, split on the LAST space."""
    identifier, space, _first_seen = line.rpartition(" ")
    return identifier if space else line


def known_identifiers(path):
    """Every identifier the file holds: neither a comment nor the header."""
    path = Path(path)
    if not path.exists():
        return set()
    return {identifier_of(line) for line in path.read_text().splitlines()
            if line and not line.startswith("#") and not line.startswith(" ")}


def parse_listing(text):
    """The (number, identifier) pairs of the UIDL block, and nothing outside it."""
    pairs, inside = [], False
    for line in text.splitlines():
        if line.startswith(UIDL_COMMAND):
            pairs, inside = [], True
            continue
        if not inside:
            continue
        if line == END_OF_BLOCK:
            inside = False
            continue
        found = LISTING_LINE.match(line)
        if found:
            pairs.append((int(found.group(1)), found.group(2)))
    return pairs


def choose_stuck(pairs, known, number):
    """(identifier, None) or (None, complaint): the message the mailbox is stuck on.

    It is the first offered identifier the state file does not hold. When mpop named a
    message number, the identifier must sit at that number: a message deleted at the
    provider between the failing run and the listing shifts the numbering, and a healthy
    neighbour's identifier would be skipped instead.
    """
    for offered, identifier in pairs:
        if identifier in known:
            continue
        if number is not None and offered != number:
            return None, "listing disagrees with the failing message number"
        return identifier, None
    return None, "listing offers nothing absent from the state file"


@contextlib.contextmanager
def listing_copy(state):
    """A 0600 copy of the state file for the listing session, removed on the way out.

    ⛔ The listing runs against the COPY, never the real file: mpop marks
    every identifier it already knows for deletion at UIDL time, and a session that
    nevertheless deleted something must not be able to record it.
    """
    real = path_of(state)
    copy = Path(state) / "uidls.listing"
    handle = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "wb") as out:
        out.write(real.read_bytes() if real.exists() else b"")
    try:
        yield copy
    finally:
        with contextlib.suppress(FileNotFoundError):
            copy.unlink()


def read_lists(path):
    """(comments, lists) of a state file: its comment block, then `[host, user, lines]`
    for each list in the file's order, `lines` its identifier lines as written."""
    comments, lists = [], []
    for line in Path(path).read_text().splitlines():
        if not line:
            continue
        if line.startswith(" "):
            parts = line.split()
            if len(parts) != 3 or not parts[0].isdigit():
                raise StateError(f"{path}: header {line!r} does not parse")
            lists.append([parts[1], parts[2], []])
        elif line.startswith("#") and not lists:
            comments.append(line)
        elif lists:
            lists[-1][2].append(line)
        else:
            raise StateError(f"{path}: {line!r} comes before any UID list header")
    return comments, lists


def write_lists(state, path, comments, lists):
    """The file again, each list not empty under its own header, its lines sorted by
    IDENTIFIER, which is how mpop's own qsort will rewrite them."""
    lines = list(comments)
    for host, user, entries in lists:
        if entries:
            lines.append(f" {len(entries)} {host} {user}")
            lines.extend(sorted(entries, key=identifier_of))
    _replace(state, path, lines)


def first_seen(line):
    """The first-sighting time of one identifier line, or None in mpop 1.4.21's format."""
    _identifier, space, seen = line.rpartition(" ")
    return int(seen) if space and seen.isdigit() else None


def record_skip(state, identifier, host, user, now=None):
    """Write one identifier into the state file as if it had been retrieved.

    ⛔ THE TIME IS THE ORDINARY ONE. A skipped message is not sheltered:
    it is deleted at the provider when the window since this moment has passed, without
    ever having been delivered, and the row records the identifier so the operator can
    see which and when. A sentinel far in the future would spare it for ever and would
    put a value in mpop's state that is not a first-sighting time.

    It goes into the list of the host and login the runner rendered, which is the one
    mpop reads, and a file with no such list gains one (`0101`).

    The write is atomic: a 0600 temporary file in the same directory, fsynced, then
    renamed over the real one. Returns False when the list already held
    the identifier.
    """
    path = path_of(state)
    if not path.exists():
        raise StateError(f"{path} does not exist; mpop has never written it")
    comments, lists = read_lists(path)
    entry = f"{identifier} {int(time.time() if now is None else now)}"
    mine = next((found for found in lists if found[:2] == [host, user]), None)
    if mine is None:
        lists.append([host, user, [entry]])
    elif identifier in {identifier_of(line) for line in mine[2]}:
        return False
    else:
        mine[2].append(entry)
    write_lists(state, path, comments, lists)
    return True


def carry(state, before, after):
    """Move the list of `before`'s host and login to `after`'s, both `(host, user)`, and
    return how many identifiers the list of `after` holds from it (`0101`).

    An identifier both lists hold keeps its earlier first sighting, which is when mpop's
    deletion window started for it. Nothing to carry, a missing file included, is 0 and
    writes nothing. The write is the skip's, atomic.
    """
    path = path_of(state)
    if tuple(before) == tuple(after) or not path.exists():
        return 0
    comments, lists = read_lists(path)
    old = next((found for found in lists if tuple(found[:2]) == tuple(before)), None)
    if old is None or not old[2]:
        return 0
    lists.remove(old)
    new = next((found for found in lists if tuple(found[:2]) == tuple(after)), None)
    if new is None:
        new = [after[0], after[1], []]
        lists.append(new)
    held = {identifier_of(line): line for line in new[2]}
    for line in old[2]:
        there = held.get(identifier_of(line))
        # a line in mpop 1.4.21's format has no time; mpop gives it the session's own
        if there is None or (first_seen(line) or NEVER) < (first_seen(there) or NEVER):
            held[identifier_of(line)] = line
    new[2] = list(held.values())
    write_lists(state, path, comments, lists)
    return len(old[2])


def _replace(state, path, lines):
    temporary = Path(state) / f"uidls.tmp.{os.getpid()}"
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(handle, "w") as out:
            out.write("\n".join(lines) + "\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
        raise
