"""The text indexes Dovecot's searches build, and the guard that keeps room for mail beside
them.

A search indexes what it searches, and an index follows the text of the folder: nothing in
Dovecot bounds it, and the filesystem it is on holds what filing a message needs too
(Dovecot's own index and the uidlist, and on one disk the store and the database). Full, it
stopped all mail until the half-built index was removed by hand.

So `maildivvy-index-guard.service` keeps a reserve free. Under it the guard ends the
processes that index, and removes the text index written last: the one that was being built.
In its place it leaves an empty directory its owner cannot write to, which Dovecot answers
with a failed search, at once, instead of building the same index again: health names each
one and the command that allows it again. Nothing is lost by it: a text index is made from
the mail, and filing, reading and every other folder's search go on.

⛔ A DELETED FOLDER'S INDEX DIRECTORY IS THE GUARD'S TO REMOVE. Dovecot before 2.4.5 leaves it,
at its full size and for good: a folder made again under the name takes it up, the
guard's closed directory too, and one renamed to the name loses its own index. The guard
looks for them every `SWEEP` seconds (`swept`).

⛔ IT MUST SEE THE DISK FILL BEFORE IT IS FULL, so it sleeps no longer than the fastest fill
would take to reach the reserve (`pause_for`). Losing that race costs no mail either: the
filter holds, the message stays at the provider, and the next look makes the room.
"""

import errno
import os
import shutil
import signal
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from maildivvy.lib import store

PROGRAM = "maildivvy-index-guard"
UNIT = f"{PROGRAM}.service"
NAME = "fts-flatcurve"            # Dovecot's, inside each folder's index directory
REMOVED = f"{NAME}.removed"       # one being emptied; found later, the guard died at it
COPY = "optimize"                 # the whole copy a release before had Dovecot make
INDEXER = "indexer-worker"        # the process name of what writes a text index
INBOX = ".INBOX"                  # its index directory; its mail is the maildir itself
GOING = "going"                   # begins the name of a deleted folder's directory being removed

GIB, MIB = 1024 ** 3, 1024 ** 2
RESERVE = GIB                     # kept free for mail, or a tenth of a smaller filesystem
# An index smaller than this is not what fills a disk, unless less than its size is left.
WORTH = 64 * MIB
LEAST = MIB
PACE = GIB                        # bytes a second: far over the fastest fill measured
SOONEST, LATEST = 0.1, 5.0        # seconds between two looks
NOTHING_TO_REMOVE = 1.0
SWEEP = 60.0                      # seconds between two looks for deleted folders


@dataclass(frozen=True)
class Index:
    path: Path
    size: int       # bytes it takes on the disk
    written: float  # when any file of it was last written


def reserve_of(total):
    return min(RESERVE, total // 10)


def room(root):
    """(free, reserve) of the filesystem that holds the indexes, in bytes. ⛔ `f_bavail`, what
    the mail owner may use: ext4 keeps a share for root that `f_bfree` counts."""
    found = os.statvfs(root)
    return found.f_bavail * found.f_frsize, reserve_of(found.f_blocks * found.f_frsize)


def pause_for(free, reserve):
    return min(LATEST, max(SOONEST, (free - reserve) / PACE))


def folders(root):
    """Every folder's index directory: idx/<domain>/<name>/<folder>."""
    return (root / "idx").glob("*/*/*")


def read(path):
    """The index at `path`, or None when it is gone. What vanishes meanwhile counts nothing."""
    size, written = 0, 0.0
    for top, _, files in os.walk(path):
        for name in files:
            try:
                found = os.lstat(os.path.join(top, name))
            except FileNotFoundError:
                continue
            size, written = size + found.st_blocks * 512, max(written, found.st_mtime)
    return Index(path, size, written) if path.is_dir() else None


def blocked(root):
    """The text indexes the guard removed, whose folders cannot be searched until the empty
    directory is removed: read by the mail owner, so by health too."""
    found = []
    for folder in folders(root):
        try:
            mode = os.lstat(folder / NAME).st_mode
        except (FileNotFoundError, NotADirectoryError):
            continue
        if stat.S_ISDIR(mode) and not mode & stat.S_IWUSR:
            found.append(folder / NAME)
    return sorted(found)


def empty(path):
    """Removes a tree and gives its room back now. ⚠️ CUT TO NOTHING FIRST: a mail client's
    session may hold the files open for hours, and an unlinked file keeps its blocks until
    the last one closes it."""
    for top, _, files in os.walk(path):
        for name in files:
            try:
                os.truncate(os.path.join(top, name), 0)
            except OSError:
                pass   # gone, or not to be cut: the removal below says which
    shutil.rmtree(path, ignore_errors=True)


def stop_indexers(proc=Path("/proc")):
    """Ends every process that writes a text index. ⛔ SIGKILL: asked to end, one first
    commits what it holds, which is more of what the disk has no room for. A search it was
    answering fails; an index that is not removed goes on from there at the next one."""
    for entry in proc.glob("[0-9]*"):
        try:
            if (entry / "comm").read_text().strip() == INDEXER:
                os.kill(int(entry.name), signal.SIGKILL)
        except (FileNotFoundError, ProcessLookupError):
            continue


def close(path):
    """Leaves the empty directory its owner cannot write to; False when the disk has no room
    even for that. One a search began again meanwhile stays: it is new, and small."""
    try:
        os.mkdir(path, 0o500)
    except FileExistsError:
        pass
    except OSError as err:
        if err.errno != errno.ENOSPC:
            raise
        return False
    return True


def block(path):
    """Takes the index away and leaves the unwritable empty directory in its place."""
    gone = path.with_name(REMOVED)
    os.rename(path, gone)
    closed = close(path)   # at once, so that no search begins the index again
    empty(gone)
    if not closed:
        close(path)


def leftovers(root):
    """What no search reads: a tree the guard was removing when it died, and the copy of a
    whole index an older release's Dovecot was writing when the disk filled."""
    return [path for folder in folders(root) for path in (folder / REMOVED, folder / NAME / COPY)
            if path.is_dir()]


def deleted(root, mail=store.STORE_ROOT):
    """The index directories whose folder the store does not hold, and those `discard` had not
    finished with. A folder has one name in both trees (Maildir++).

    ⛔ Only beside a maildir that is there, and only for a folder read as absent: with the
    store's disk not mounted, or not to be read, every folder would look deleted.
    """
    found = set()
    for path in folders(root):
        domain, account, name = path.parts[-3:]
        if name.startswith(GOING):
            found.add(path)
        elif name.startswith(".") and name != INBOX:
            box = store.maildir(store.home(domain, account, mail))
            if box.is_dir() and absent(box / name) and path.is_dir():
                found.add(path)
    return found


def absent(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        pass
    return False


def discard(path):
    """Removes a deleted folder's index directory, whole. ⛔ Renamed first, to what is no
    folder's name: a folder made again under its name meanwhile begins an index of its own."""
    going = path
    if not path.name.startswith(GOING):
        going = path.with_name(GOING + path.name)
        clear(going)
        os.rename(path, going)
    clear(going)


def clear(going):
    """⛔ Only the text index is cut to nothing (`empty`). Dovecot maps its own index and cache
    into memory, and a session that still has the folder open would end with a bus error."""
    for name in (NAME, REMOVED):
        empty(going / name)
    shutil.rmtree(going, ignore_errors=True)


def last_written(root, free):
    """The text index to remove: of those whose size matters, the one written last."""
    least = max(LEAST, min(WORTH, free))
    found = [read(folder / NAME) for folder in folders(root)]
    return max((i for i in found if i and i.size >= least), key=lambda i: i.written, default=None)


def say(text):
    print(f"{PROGRAM}: {text}", flush=True)


def discard_all(paths):
    """Discards each, and returns how many. One that went meanwhile was Dovecot's to move, and
    ⛔ one that will not go is said and left: the watch over the room goes on."""
    went = 0
    for path in sorted(paths):
        try:
            discard(path)
        except FileNotFoundError:
            continue
        except OSError as err:
            say(f"{path}, whose folder was deleted, could not be removed: {err}")
            continue
        went += 1
        say(f"removed {path}: its folder was deleted")
    return went


def swept(root, before, mail=store.STORE_ROOT):
    """Discards the directories of deleted folders this look and the one `before` both found;
    returns what this one did. ⛔ TWO LOOKS: Dovecot deletes or renames a folder's mail first and
    its index after, and between the two an index in use looks like one left behind."""
    found = deleted(root, mail)
    discard_all(found & before)
    return found


def make_room(root, measure=room, stop=stop_indexers, mail=store.STORE_ROOT):
    """Under the reserve: what no search reads goes first, then the text index written last,
    until the reserve is free or no index is worth removing. Returns how many trees went.

    ⛔ A deleted folder's goes at the first look here: Dovecot wrote it last of all, taking the
    mail out of it, so it would be the one closed, and a renamed folder's costs one search
    more where the alternative is a live folder's search."""
    free, reserve = measure(root)
    if free >= reserve:
        return 0
    went = discard_all(deleted(root, mail))
    for path in leftovers(root):
        stop()
        empty(path)
        went += 1
        say(f"removed {path}, which no search reads")
    while True:
        free, reserve = measure(root)
        index = last_written(root, free) if free < reserve else None
        if index is None:
            return went
        stop()
        try:
            block(index.path)
        except FileNotFoundError:   # its folder was deleted meanwhile, and its room is back
            continue
        went += 1
        say(f"stopped the search index {index.path} at {index.size // MIB} MiB and removed it: "
            f"{free // MIB} MiB were free of the {reserve // MIB} MiB kept for mail. That folder "
            f"cannot be searched until the empty directory is removed")


def main(root=store.INDEX_ROOT, sleep=time.sleep):
    short, found, look = False, set(), 0.0
    while True:
        if time.monotonic() >= look:
            found, look = swept(root, found), time.monotonic() + SWEEP
        went = make_room(root)
        free, reserve = room(root)
        if free >= reserve:
            short = False
        elif not went and not short:
            short = True
            say(f"{free // MIB} MiB free of the {reserve // MIB} MiB kept for mail, and no search index "
                "is large enough to make the room")
        sleep(NOTHING_TO_REMOVE if short else pause_for(free, reserve))


if __name__ == "__main__":
    sys.exit(main())
