"""A file replaced whole: the one way a program here keeps a record it reads back.

Standard library alone: the installer writes its settings with it before any package of the
product's is on the machine.
"""

import os
import tempfile
from pathlib import Path


def replace_whole(path, content, mode=0o644, **text):
    """Write `content` beside `path`, make it durable, and rename it over `path`. `mode` is
    the file's whatever the process's mask; `text` is `open`'s own `encoding` and `errors`.

    ⛔ THE HALF-WRITTEN FILE IS THIS RUN'S OWN. A run by hand may fall on the timer's, and
    through one shared name the first to finish took the file away from the second, which
    then failed with every check read, or put the second's half in the report's place.

    ⛔ BOTH ARE FSYNCED, THE FILE AND THEN ITS DIRECTORY. A power cut may keep a rename and not
    the bytes behind it, an empty file under the right name; or lose the rename: a pause's
    record that never was starts collection over a restore half done."""
    path = Path(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".partial")
    try:
        with os.fdopen(fd, "w", **text) as handle:
            os.fchmod(handle.fileno(), mode)  # mkstemp's own is 0600
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    fsync_directory(path.parent)


def fsync_directory(path):
    """Make durable the names in `path`: one that was given, and one that was taken away."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
