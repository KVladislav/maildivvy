"""Where the fetcher's state and the installed programs are, for every program that needs one.

The fetch runner renders each external mailbox's mpop configuration into its own state
directory and mpop keeps there what it has already retrieved; the request queue removes
that directory with the mailbox, and the backup copies the root. Each reads the layout
here rather than from the renderer.

⛔ A RUN SAYS WHICH MAILBOX IT IS ABOUT TO BEGIN WITH (`begin`), in the time of a file, and the
next run orders by it. Ordered by what a run writes at its end alone, a mailbox under which
the process was killed (its memory, its unit's timeout) stayed the least recently collected:
every run began with it, died in it, and no other mailbox was collected. The file is empty
and lost with the state it lies in, which costs one order.
"""

import contextlib
from pathlib import Path

STATE_DIR = Path("/var/lib/maildivvy/fetch")
BINDIR = Path("/opt/maildivvy/bin")


def state_dir(root, mailbox_id):
    """One external mailbox's state directory under `root`, named by its row's id."""
    return Path(root) / str(mailbox_id)


def began(root, mailbox_id):
    """The file whose time says when a run last began with this mailbox: a collection's under
    the fetch state's root, a slice's under the snapshots'."""
    return Path(root) / ".began" / str(mailbox_id)


def begin(root, mailbox_id):
    """Say that a run begins with this mailbox now. A disk that cannot take the file costs
    the order, never the mailbox's run."""
    path = began(root, mailbox_id)
    with contextlib.suppress(OSError):
        path.parent.mkdir(mode=0o700, exist_ok=True)
        path.touch(mode=0o600)


def began_at(root, mailbox_id):
    """When a run last began with this mailbox, 0 for never."""
    try:
        return began(root, mailbox_id).stat().st_mtime
    except OSError:
        return 0


def all_began(root):
    """{external mailbox id: when a run last began with it} under `root`."""
    try:
        return {int(path.name): path.stat().st_mtime for path in began(root, 0).parent.iterdir()
                if path.name.isdecimal()}
    except OSError:
        return {}
