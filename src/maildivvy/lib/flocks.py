"""Who holds a lock, read without asking for it.

Standard library alone, as `files.py` is, for the programs that import nothing else.
"""

import os
from pathlib import Path

LOCKS = Path("/proc/locks")


def holders(path):
    """The processes that hold a flock on `path`, as the kernel lists them; [] with no such
    file. One that is gone is still named while a child of its holds the lock it left.

    ⛔ NEVER BY TAKING IT, even shared and for an instant: a program that takes it whole
    without waiting is refused in that instant, as if another one ran.

    ⚠️ The kernel names the file by its filesystem's own device and its inode. On btrfs that
    is not the device `stat` gives, and a lock there is not found."""
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return []
    named = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
    # `1: FLOCK  ADVISORY  WRITE 1354 fc:00:2504735 0 EOF`; one that waits has `->` after its number
    listed = [line.split()[1:] for line in LOCKS.read_text().splitlines()]
    return [int(lock[3]) for lock in listed if lock[0] == "FLOCK" and lock[4] == named]
