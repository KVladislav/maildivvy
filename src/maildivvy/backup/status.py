"""The newest backup run as the rest of the machine may read it.

`/var/backups/maildivvy` is root's alone, so what other programs need to
know about it is written beside, world-readable and holding no secret: the newest run's
name and moment, what it held, what the operator's store copy did, and the newest run
whose store copy succeeded. The pipeline's enable gate reads it, and so does
health; nothing in it is a credential or a row.
"""

import json
from pathlib import Path

from maildivvy.lib.files import replace_whole

STATUS = Path("/var/lib/maildivvy/backup/status.json")
# what `store_copy` says from the dump until the copy ends, and for good of a run that was
# stopped or killed in between
UNFINISHED = "not finished"


def write(path, record):
    """Replace the status file whole: a reader never sees half of one."""
    replace_whole(path, json.dumps(record, indent=2, sort_keys=True) + "\n")


def read(path=STATUS):
    """The newest run's record, or None when there is none that names a run."""
    try:
        record = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or not isinstance(record.get("stamp"), str) \
            or not record["stamp"]:
        return None
    return record


def problem(path=STATUS):
    """Why the machine cannot be said to have a backup; None when it has one."""
    if read(path) is None:
        return (f"no backup of the database and the fetch state has been taken yet "
                f"({path} names no run; run maildivvy-backup)")
    return None
