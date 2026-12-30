"""Collection and fan-out paused around a backup, a restore or an upgrade.

⛔ THE RECORD IS THE PAUSE. The fetch, the pass, the requests and the snapshot units carry
`ConditionPathExists=!` on a backup's or a restore's record and on an upgrade's: while
either is there a start is skipped, whoever asks for it. So a pause is four things: the
record written, the services waited for until none runs, the work, the record removed. The
timers stay on, and no program here stops or starts one: a tick inside the pause starts
nothing, the first one after it runs, and a timer a person stopped is still stopped.

⛔ A RECORD KEEPS A NEW RUN OUT, NOT THE ONE GOING. A fetch holds its mailbox's lock and may
run for fifteen minutes; a pass holds its cursor rows, and a refetch beside it writes the
fetch state; a run of a snapshot's slices writes into the store and its rows for up
to an hour. So the pause WAITS until none of the services is running or has a job queued -
it never kills one, and it sets no bound of its own: each unit's own `TimeoutStartSec`
bounds its run, and the backup's unit bounds the backup.

⛔ NOT EVERYTHING THAT WRITES IS A UNIT. The import is started by hand, for hours, and so may
a fetch or a pass be. So each program holds a lock shared while it writes (`writing`), the
import for one file at a time, and looks for a record only once it has it; a pause, its record
written, passes through the lock whole (`wait_for_writers`). Whoever had it first is waited
for, and whoever comes after sees the record. The pause does not keep the lock: a backup
inside an upgrade's pause passes through it too.

⛔ EACH PROGRAM ENDS ITS OWN PAUSE AND NO OTHER. A backup and a restore share one record,
under the backup's lock; an upgrade has its own, under the installer's. The units obey both,
so a backup inside an upgrade's pause removes its record and collection stays held. The
record is removed in a `finally`; what a killed run left is ended by the backup's unit or its
next run, or by the next installer (`backup/run.py`, `installer/upgrade.py`).
"""

import contextlib
import datetime
import fcntl
import json
import os
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

from maildivvy.lib import flocks
from maildivvy.lib.files import fsync_directory, replace_whole

# what 0.5's pause stopped, and may have left stopped (`start_listed`)
TIMERS = ("maildivvy-fetch.timer", "maildivvy-pass.timer", "maildivvy-snapshot.timer")
# Every unit that refuses to start under a record. The pass's timer starts the requests unit
# too, by the pass's Wants=: a refetch it runs writes the fetch state the backup
# dumps, so its run is waited for as well.
SERVICES = ("maildivvy-fetch.service", "maildivvy-pass.service", "maildivvy-requests.service",
            "maildivvy-snapshot.service")
IDLE = ("inactive", "failed")
# what a program started by hand obeys as the units do: a backup's or a restore's record
# (run.py's PAUSED) and an upgrade's (installer/upgrade.py's PAUSE_RECORD)
BACKUP_RECORD = Path("/var/lib/maildivvy/backup/paused.json")
UPGRADE_RECORD = Path("/etc/maildivvy/upgrade-paused.json")
# The lock of what writes: a directory every such program and root can open, and nobody else,
# there before the first of them runs. It is the fetch state's, and holds the lock alone.
WRITERS = Path("/var/lib/maildivvy/fetch")
POLL = 2.0   # seconds between two readings of a service still running


class SystemdError(Exception):
    """systemctl refused or failed. The message names the unit."""


class Systemd:
    """The few systemctl questions and acts the pause needs."""

    def __init__(self, run=subprocess.run):
        self.run = run

    def _systemctl(self, *argv):
        done = self.run(["systemctl", *argv], capture_output=True, text=True)
        return done

    def active(self, unit):
        return self._systemctl("is-active", "--quiet", unit).returncode == 0

    def installed(self, unit):
        """Whether systemd has the unit at all: `LoadState` is `not-found` for one never
        installed (measured, systemd 259)."""
        done = self._systemctl("show", "-p", "LoadState", "--value", unit)
        return done.returncode != 0 or done.stdout.strip() != "not-found"

    def enabled(self, unit):
        """Whether a boot starts it: `is-enabled` answers exactly `enabled`, and other words
        (`static`, `disabled`, `not-found`) for one no boot starts by itself."""
        return self._systemctl("is-enabled", unit).stdout.strip() == "enabled"

    def _act(self, verb, unit):
        done = self._systemctl(verb, unit)
        if done.returncode != 0:
            raise SystemdError(f"systemctl {verb} {unit} exited {done.returncode}: "
                               f"{(done.stderr or done.stdout).strip()}")

    def enable(self, unit):
        self._act("enable", unit)

    def disable(self, unit):
        self._act("disable", unit)

    def stop(self, unit):
        self._act("stop", unit)

    def start(self, unit):
        """⚠️ Measured, systemd 259: a unit started five times in ten seconds is refused
        `start-limit-hit` and stays stopped. What is started here is a timer or a program
        that was running, left stopped if refused, so the count is cleared and it is tried
        again."""
        try:
            self._act("start", unit)
        except SystemdError:
            self._systemctl("reset-failed", unit)
            self._act("start", unit)

    def busy_with(self, unit):
        """Running, starting, stopping, or with a job queued for it (measured: systemd 259
        reports `Job=<id>` while a start is queued, and `activating` while a oneshot runs)."""
        done = self._systemctl("show", "-p", "ActiveState", "-p", "Job", unit)
        if done.returncode != 0:
            raise SystemdError(f"systemctl show {unit} exited {done.returncode}: "
                               f"{done.stderr.strip()}")
        shown = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
        return shown.get("ActiveState") not in IDLE or shown.get("Job", "") != ""


def wait_idle(systemd, sleep, say, poll=POLL, units=SERVICES):
    told = set()
    while True:
        busy = [unit for unit in units if systemd.busy_with(unit)]
        if not busy:
            return
        for unit in busy:
            if unit not in told:
                say(f"waiting for {unit} to finish its run")
                told.add(unit)
        sleep(poll)


class Paused(Exception):
    """A pause is recorded: nothing may begin to write. The message says whose."""


def recorded(backup=None, upgrade=None):
    """Why the machine is paused, for a program started by hand, or None."""
    for path, who in ((backup or BACKUP_RECORD, "a backup or a restore"), (upgrade or UPGRADE_RECORD, "an upgrade")):
        try:
            os.stat(path)
        except FileNotFoundError:
            continue
        except OSError:
            pass   # one we cannot even look for is read as there; `Path.exists` says it is not
        return f"{who} paused the machine ({path})"
    return None


@contextmanager
def _open(lock):
    """`lock` open, or None on a machine that has no fetch state: there is nothing to hold."""
    try:
        fd = os.open(lock, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        yield None
        return
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def writing(backup=None, upgrade=None, lock=None, waited_for=False):
    """Hold every pause off for the block, or raise `Paused` when one is recorded.

    `waited_for`: the program that started this one holds the lock itself, so the pause
    waits for both and a record written meanwhile stops nothing."""
    with _open(lock or WRITERS) as fd:
        if fd is not None:
            fcntl.flock(fd, fcntl.LOCK_SH)   # waits only while a pause passes through it
        why = None if waited_for else recorded(backup, upgrade)
        if why:
            raise Paused(why)
        yield


def wait_for_writers(sleep, say, poll=POLL, lock=None):
    """Called with the record written. What still holds the lock was started by hand."""
    lock, told = lock or WRITERS, False
    with _open(lock) as fd:
        while fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if not told:
                    who = ", ".join(f"process {pid}" for pid in flocks.holders(lock)) or "it has just ended"
                    say(f"waiting for a run by hand, or for an import to finish the file in hand ({who})")
                    told = True
            sleep(poll)


def start_each(systemd, units, say):
    """Start each unit that is installed; every failure is said, and all of them returned
    once every unit was tried."""
    errors = []
    for unit in units:
        if not systemd.installed(unit):
            continue
        try:
            systemd.start(unit)
        except SystemdError as err:
            say(f"could not resume {unit}: {err}")
            errors.append(err)
    return errors


def read(record):
    """The record, {"by": "backup" | "restore" | "upgrade"} and what its program adds to it (a
    restore its `stamp`, an upgrade what it stopped), or None when there is none to read."""
    try:
        found = json.loads(Path(record).read_text())
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def write_record(record, owner):
    """Replace the record whole: after a power cut it alone says what holds collection, and an
    upgrade's what to start. 0644 whatever the mask (the backup unit's is 0077): health, as
    its own user, names the pause from it. Its mtime is when collection was first held: one
    written again, or over a dead run's, keeps it."""
    since = _since(record)
    replace_whole(record, json.dumps(owner))
    if since is not None:
        os.utime(record, ns=(since, since))


def _since(record):
    try:
        return os.stat(record).st_mtime_ns
    except FileNotFoundError:
        return None


def last(record):
    """Where the end of the last pause under `record` is kept, for health (`ended`)."""
    return Path(record).with_name(f"last-{Path(record).name}")


def remove(record):
    """End the pause `record` holds, if there is one, and keep from when to when it held
    collection. ⛔ DURABLY: a power cut brought back a record that was only unlinked, with
    nobody behind it to end it."""
    since = _since(record)
    if since is None:
        return
    held = [datetime.datetime.fromtimestamp(moment, datetime.timezone.utc).isoformat()
            for moment in (since / 1e9, time.time())]
    with contextlib.suppress(OSError):   # a disk too full for it: the pause ends all the same
        replace_whole(last(record), json.dumps(dict(zip(("from", "to"), held))))
    Path(record).unlink(missing_ok=True)
    fsync_directory(Path(record).parent)


def ended(record):
    """`(from, to)` of the last pause under `record` that ended, or None when none is known."""
    try:
        return tuple(datetime.datetime.fromisoformat(read(last(record))[end]) for end in ("from", "to"))
    except (TypeError, KeyError, ValueError):
        return None


def start_listed(systemd, record, say):
    """Start the `timers` a record names; the first failure is raised once all were tried.

    ⛔ 0.5 STOPPED THE TIMERS, and its record is the only word of which: its backup, run by an
    upgrade from it, leaves them to that upgrade. So they are started before such a record is
    removed or written over, while it still holds their services. No later release lists any,
    and this goes once no upgrade starts from 0.5."""
    listed = (read(record) or {}).get("timers")
    errors = start_each(systemd, [timer for timer in TIMERS if isinstance(listed, list) and timer in listed], say)
    if errors:
        raise errors[0]


def end(systemd, record, say):
    """End a pause whose program is gone."""
    start_listed(systemd, record, say)
    remove(record)


@contextmanager
def paused(systemd, sleep, say, record, owner, keep=lambda: False, poll=POLL, writers=None):
    """Hold collection for the block: `owner`, {"by": ...}, written into `record`, and the
    services and what runs beside them waited for; the record removed however the block ends.

    `keep`, called at the end, may say to leave it: a restore that may have committed, an
    upgrade that failed after its migrations. A run that is killed leaves it too."""
    start_listed(systemd, record, say)
    try:
        write_record(record, owner)
        wait_idle(systemd, sleep, say, poll)
        wait_for_writers(sleep, say, poll, writers)
        yield
    finally:
        if not keep():
            remove(record)
