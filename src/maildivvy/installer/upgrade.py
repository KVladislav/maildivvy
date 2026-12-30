"""Which Maildivvy this machine runs, what the installer does with this release, and the
upgrade.

The installed version is `/etc/maildivvy/version`; the release carries its own in
`VERSION`. The installer:

- installs when no Maildivvy is installed. A first install records the release it is
  installing in `/etc/maildivvy/installing` until its steps passed, so one that did not
  finish is installed again, never taken for an installed machine. Another release
  installs it afresh only while no one used it: one given an account, a domain or an
  external mailbox before it finished (the interface runs from step 15) runs the release
  recorded, and is upgraded from it;
- refuses a machine with our schema and no version file, one installed before 0.1.0: a
  0.1 release upgrades it, never this one, and nothing installs it afresh;
- re-runs every step for the same version, which re-proves the machine;
- upgrades to a newer release: while the major is 0 only to the next minor, so each
  migration path is one that was tested; from 1.0 within the major;
- refuses an older release, and a jump past the next minor.

An upgrade runs in this order:

1. the new release's step 1 alone, whose checks change nothing;
2. a backup already running waited for, collection, fan-out and the snapshots paused,
   `maildivvy-backup` (its unit's run, as the daily timer does it, and one taken after the
   pause, never one joined);
3. when the release brings migrations the database lacks: steps 2 to 5, the scanner's image
   and mpop, which may wait for a person or a server (`BEFORE_THE_STOP`). Mail works until here;
4. then every program that reads the database (`PROGRAMS`) is disabled, so that no boot
   starts it, and stopped, and the migrations are applied by the release's own applier.
   Nothing runs on the database while it changes, so a migration may drop what the previous
   release read;
5. every installation step, each starting its program and enabling it at boot again: step 8
   Dovecot, 9 Postfix, 14 the milter, 15 the interface, 16 and 17 the backup's timer and
   health. Step 13 starts a timer the release adds, and leaves one a person stopped stopped;
6. the version written, and the pause ended.

A release with no such migration skips 3 and the stop: each step replaces its own program.
A run after one that failed past its migrations stops everything again whether or not it has
more to apply: a person may have started the programs in place on the new database.

What fails before the migrations committed leaves the release that was there, running:
what was stopped is enabled and started again by the upgrade itself (`untouched` asks
the database, never the applier's exit), and the records go only after that, so one
interrupted there is ended by the next run. What fails after them starts nothing, and
neither does a reboot: the database is the new release's, and the programs in place may
still be the old ones. The run says what is stopped, that running the installer again
goes on from there, and the way back.

The pause is `/etc/maildivvy/upgrade-paused.json` (`backup/pause.py`): while it is there no
fetch, pass, request or slice starts, whatever a backup inside it does with its own record.
It also names the programs a run stopped and those a boot started, before the first of them
stops: what a run left stopped (a failed upgrade, or one killed) is started again by the
next one. Before its migrations a run records its backup's stamp in
`/etc/maildivvy/upgrade-held`: once they are in the database, and until an upgrade
finishes, every later run keeps collection paused whatever fails, even having applied
nothing itself, and names that backup as the way back, since its own already holds the
new migrations; `maildivvy-backup` keeps that run beside its count while the record is
there. An installer run that finishes (the upgrade, or the old version's run that goes
back) removes both records.
"""

import datetime
import json
import pwd
import re
import subprocess
import time
import traceback
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from maildivvy.backup import archive, pause, status
from maildivvy.backup import run as backup_run
from maildivvy.installer import FAILED, Refusal, shown
from maildivvy.lib.files import replace_whole

import maildivvy_installed   # ansible/library: maildivvy-install puts it on the path

VERSION_FILE = Path("/etc/maildivvy/version")
UNFINISHED = Path("/etc/maildivvy/installing")
PAUSE_RECORD = Path("/etc/maildivvy/upgrade-paused.json")
HELD = backup_run.HELD                            # maildivvy-backup reads it too
BACKUP_PAUSE_RECORD = status.STATUS.parent / backup_run.PAUSED   # a backup's own pause
BACKUPS = backup_run.BACKUPS
MANIFEST = "manifest.json"                        # a complete run holds it (backup/archive.py)
RELEASE_FILE = "VERSION"
PSQL = maildivvy_installed.PSQL
PYTHON = "/usr/bin/python3"
BACKUP_UNIT = "maildivvy-backup.service"
BACKUP_PROGRAM = "/opt/maildivvy/bin/maildivvy-backup"
BACKUP_TIMER = "maildivvy-backup.timer"
INSTALLED_SCHEMA = Path("/opt/maildivvy/schema")   # the migrations the programs in place ship

# Everything that reads the database beside the paused collection (pause.py), in the order an
# upgrade stops it: health first, whose runs would report the others down; the backup's timer,
# then a run of it waited for; the daemons last, so mail is off for the shortest time. The
# reverse is the order they are started again in.
PROGRAMS = ("maildivvy-health.timer", "maildivvy-health-ledger.timer", "maildivvy-health-store.socket",
            "maildivvy-health-system.socket", BACKUP_TIMER, "maildivvy-admin.service", "postfix.service",
            "maildivvy-milter.service", "dovecot.service")
# health's runs, which their timers and sockets start: ended, and never started again by hand
RUNS = ("maildivvy-health.service", "maildivvy-health-ledger.service", "maildivvy-health-store@*.service",
        "maildivvy-health-system@*.service")
# those of PROGRAMS that write to the database
DAEMONS = ("maildivvy-admin.service", "postfix.service", "maildivvy-milter.service", "dovecot.service")
# What a boot starts that the release an upgrade comes from does not have (a test holds it to
# that release's roles): its installer takes the program away and leaves the unit, so the way
# back disables it
ADDED = ("maildivvy-index-guard.service",)
WHAT_FOR = {"dovecot.service": "dovecot (reading mail)", "postfix.service": "postfix (sending mail)",
            "maildivvy-milter.service": "maildivvy-milter (sending mail: without it every message is answered "
                                        "\"try again later\")",
            "maildivvy-admin.service": "maildivvy-admin (the interface)"}

PREFLIGHT = ("preflight",)
# steps 2 to 5, step 11's image and step 12, by their tags: none touches a table or a program
# that runs then (only the paused collection runs mpop), and each may wait for a person (3 and
# 4, a new SSH login) or for someone else's server (5, 11 and 12), so an upgrade runs them
# before it stops mail
BEFORE_THE_STOP = ("disks", "firewall", "docker_block", "certificate", "rspamd_image", "mpop")

_VERSION = re.compile(r"(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})")


class Failed(Exception):
    """A part of the installation that did not do its work. The message says what it said."""


def parse_version(text, where):
    """(major, minor, patch) from a version file's one line."""
    match = _VERSION.fullmatch(text.removesuffix("\n"))
    if not match:
        raise Refusal(f"{where} does not hold a version (X.Y.Z): {text.strip()[:40]!r}")
    return tuple(int(n) for n in match.groups())


def release_version(root):
    """The version of the release unpacked at `root`."""
    path = Path(root) / RELEASE_FILE
    try:
        text = path.read_text()
    except FileNotFoundError:
        raise Refusal(f"no {RELEASE_FILE}: {root} is not an unpacked release") from None
    return parse_version(text, RELEASE_FILE)


# --- what is installed ----------------------------------------------------------------------


@dataclass(frozen=True)
class Found:
    version: tuple | None = None   # what the version file says, or a used unfinished install's record
    first_version: bool = False    # our schema and no version file: installed before 0.1.0
    unfinished: bool = False       # a first install whose steps have not all passed yet


def _read(run, psql, account):
    """maildivvy_installed's reading, which step 1 of a control machine's run makes too."""
    found = maildivvy_installed.read(run=run, psql=psql, account=account)
    if found["error"] is not None:
        raise Refusal(f"cannot tell whether Maildivvy is installed: its database did not answer: {found['error']}")
    return found


def schema_versions(run=subprocess.run, psql=PSQL, account=pwd.getpwnam):
    """The migrations our database records, [] when there is no Maildivvy database."""
    return _read(run, psql, account)["versions"]


def used(run=subprocess.run, psql=PSQL, account=pwd.getpwnam):
    """Whether someone used our database: a row in an account, a domain or an external mailbox."""
    return _read(run, psql, account)["used"]


def installed(release=None, schema=schema_versions, used=used):
    """What of Maildivvy this machine holds, for installing `release`."""
    if VERSION_FILE.exists():
        return Found(version=parse_version(VERSION_FILE.read_text(), str(VERSION_FILE)))
    if UNFINISHED.exists():
        began = parse_version(UNFINISHED.read_text(), str(UNFINISHED))
        if began != release and used():
            # used before it finished: its data is the release that began it, and only an
            # upgrade from that one (a backup, the version rule) may migrate it
            return Found(version=began, unfinished=True)
        return Found(unfinished=True)
    if schema():
        return Found(first_version=True)
    return Found()


# --- the version rule -----------------------------------------------------------------------


@dataclass(frozen=True)
class Plan:
    action: str                    # install, reprove or upgrade
    release: tuple
    installed: tuple | None        # None: nothing
    unfinished: bool = False

    @property
    def came_from(self):
        return shown(self.installed)

    @property
    def still(self):
        """What the machine records after a failed upgrade: still the version it came from."""
        if self.unfinished:
            return f"There is no version file: the unfinished installation of {self.came_from} is still recorded."
        return f"The version file still says {self.came_from}."

    def says(self):
        if self.action == "install":
            again = " again: the first installation did not finish" if self.unfinished else ""
            return f"installing Maildivvy {shown(self.release)}{again}"
        if self.action == "reprove":
            return f"Maildivvy {shown(self.release)} is installed: every step is run again, and proves the machine"
        came_from = f"the unfinished installation of {self.came_from}" if self.unfinished else self.came_from
        return (f"upgrading Maildivvy from {came_from} to {shown(self.release)}: step 1's checks and a backup "
                "while mail works; then, if the database changes, mail stops until the steps have started it again")


def decide(found, release):
    """What to do with this release on this machine, or a Refusal saying why nothing."""
    if found.first_version:
        raise Refusal(f"this machine runs Maildivvy from before 0.1.0, and {shown(release)} is past "
                      "the next minor: upgrade it with a 0.1 release first")
    if found.version is None:
        return Plan("install", release, None, unfinished=found.unfinished)
    old = found.version
    if release == old:
        return Plan("reprove", release, old)
    if release < old:
        raise Refusal(f"this release, {shown(release)}, is older than the installed {shown(old)}: a release "
                      "is never installed over a newer one")
    if old[0] == 0 and not (release[0] == 0 and release[1] <= old[1] + 1):
        raise Refusal(f"this release, {shown(release)}, is past the next minor of the installed {shown(old)}: "
                      f"upgrade to 0.{old[1] + 1} first")
    if old[0] > 0 and release[0] != old[0]:
        raise Refusal(f"this release, {shown(release)}, is a major version past the installed {shown(old)}: "
                      "its release notes say how to reach it")
    return Plan("upgrade", release, old, unfinished=found.unfinished)


# --- the records ----------------------------------------------------------------------------


def _write(path, text):
    path = Path(path)
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    replace_whole(path, text)


def mark_unfinished(release):
    _write(UNFINISHED, shown(release) + "\n")


def write_version(release):
    """The installed version, once every step passed; a first install is finished then, and
    no upgrade is held any more: the database and the programs are one release again."""
    _write(VERSION_FILE, shown(release) + "\n")
    UNFINISHED.unlink(missing_ok=True)
    HELD.unlink(missing_ok=True)


def finished(release, write=lambda line: None, systemd=None):
    """A run that was no upgrade passed every step: as write_version, and the pause of a
    failed upgrade ends here, as its way back does; so does one a killed backup left. An
    upgrade's own record goes when its pause ends."""
    write_version(release)
    pause.remove(PAUSE_RECORD)
    end_backups_pause(systemd or pause.Systemd(), write)


def held_since():
    """The stamp of the backup an earlier upgrade took before the migrations it applied, when
    no upgrade finished since; else None."""
    return backup_run.held_stamp(HELD)


# --- the upgrade's parts --------------------------------------------------------------------


def shipped(directory):
    """The migrations a tree ships, by number."""
    return sorted(path.name[:4] for path in Path(directory).glob("[0-9][0-9][0-9][0-9]_*.sql"))


def untouched(stamp, versions):
    """Whether the machine is still the release that took run `stamp`: its database holds the
    migrations that run holds and no other, and the programs in place ship the same ones.
    What cannot be read is no."""
    try:
        before = json.loads((BACKUPS / stamp / MANIFEST).read_text())["migrations"]
        return versions() == before == shipped(INSTALLED_SCHEMA)
    except (OSError, ValueError, KeyError, TypeError, Refusal):
        return False


def recorded():
    """What an upgrade's pause records of the programs: `programs`, those it stopped, and
    `at_boot`, those a boot started, which it disabled. Only ours are ever read from it."""
    found = pause.read(PAUSE_RECORD) or {}
    return {key: [unit for unit in PROGRAMS if unit in (found.get(key) or [])] for key in ("programs", "at_boot")}


def stop_programs(systemd, sleep, write):
    """Stop everything that reads the database, and let no boot start it: after the migrations
    a reboot would start the programs in place, which may be the old ones, on the new
    database. Both are recorded in the pause's record first, and what an earlier run
    recorded stays, since that run left nothing running or enabled to read it from.

    `busy_with`, never `active`: a program that keeps failing is not active between two
    tries, and its automatic restart would bring it up under the migrations."""
    before = recorded()
    running = [unit for unit in PROGRAMS if unit in before["programs"] or systemd.busy_with(unit)]
    at_boot = [unit for unit in PROGRAMS if unit in before["at_boot"] or systemd.enabled(unit)]
    pause.write_record(PAUSE_RECORD, {"by": "upgrade", "programs": running, "at_boot": at_boot})
    for unit in at_boot:
        if systemd.enabled(unit):
            systemd.disable(unit)
    write("mail stops now: reading, sending and the interface, until the steps below have started them again")
    for unit in PROGRAMS:
        if systemd.busy_with(unit):
            systemd.stop(unit)
        if unit == BACKUP_TIMER:
            wait_for_backup(systemd, sleep, write)
    for unit in RUNS:
        if systemd.installed(unit):
            systemd.stop(unit)


def start_programs(systemd, programs, at_boot, write):
    """Enable `at_boot`, what a boot started, then start `programs`, what ran, the last stopped
    first: the two are not the same units where a person had set one so. Returned are those
    that would not be enabled, and those that would not start."""
    programs, at_boot = ([unit for unit in PROGRAMS if unit in units and systemd.installed(unit)]
                         for units in (programs, at_boot))
    for unit in at_boot:
        try:
            systemd.enable(unit)
        except pause.SystemdError as err:
            write(f"could not enable {unit} at boot again: {err}")
    pause.start_each(systemd, reversed(programs), write)
    return ([unit for unit in at_boot if not systemd.enabled(unit)],
            [unit for unit in programs if not systemd.active(unit)])


def _logged(log, argv, done):
    log.write(f"$ {' '.join(argv)}\n{done.stdout or ''}{done.stderr or ''}")
    log.flush()


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def wait_for_backup(systemd, sleep, write):
    """A backup already running is waited out: its dump is from before the upgrade's pause, and
    a start of its unit would join it. Its unit's timeout bounds it, systemd stopping it
    there (the backup role's `maildivvy_backup_run_timeout`)."""
    if systemd.busy_with(BACKUP_UNIT):
        write(f"waiting for the backup already running ({BACKUP_UNIT}) to finish, at most its "
              "unit's timeout: the upgrade pauses collection and takes its own after it")
        pause.wait_idle(systemd, sleep, lambda line: None, units=(BACKUP_UNIT,))


def take_backup(write, log, run=subprocess.run, status_path=status.STATUS, *, since):
    """One run of the backup's unit, as its timer does it; returns the stamp of the run,
    which must have been taken after `since`, the pause: `systemctl start` joins a run
    already going, whose dump is from before it."""
    journal_since = f"@{int(time.time())}"
    argv = ["systemctl", "start", BACKUP_UNIT]
    done = run(argv, capture_output=True, text=True)
    _logged(log, argv, done)
    if done.returncode != 0:
        # the program's own lines, not systemd's about the unit
        journal = ["journalctl", "-q", "-o", "cat", "--no-pager", f"_SYSTEMD_UNIT={BACKUP_UNIT}", "--since",
                   journal_since]
        said = run(journal, capture_output=True, text=True)
        _logged(log, journal, said)
        lines = [line for line in (said.stdout or "").splitlines() if line.strip()]
        own = [line for line in lines if line.startswith("maildivvy-backup:")] or lines
        raise Failed(f"{BACKUP_UNIT} failed: {own[-1] if own else (done.stderr or '').strip()}")
    after = status.read(status_path)
    if not after or after["stamp"] < archive.stamp_of(since):
        newest = f": the newest, {after['stamp']}, began before it" if after else ""
        raise Failed(f"{BACKUP_UNIT} ended and left no run taken since the pause in {status_path}{newest}")
    return after["stamp"]


def apply_migrations(root, write, log, run=subprocess.run):
    """The release's migrations the database lacks, by the release's own applier; how many it applied."""
    root = Path(root)
    argv = [PYTHON, str(root / "bin" / "maildivvy-schema"), "--dir", str(root / "schema")]
    done = run(argv, capture_output=True, text=True, cwd="/")
    _logged(log, argv, done)
    if done.returncode != 0:
        # its one error, which PostgreSQL may run over several lines; without it, a traceback's last
        _, ours, said = (done.stderr or done.stdout or "").rpartition("maildivvy-schema: ")
        lines = [line for line in said.splitlines() if line.strip()][0 if ours else -1:]
        raise Failed("\n  ".join(lines) if lines else f"the applier exited {done.returncode}")
    applied = 0
    for line in done.stdout.splitlines():
        if line.strip():
            write(f"  {line.strip()}")
            applied += line.startswith("applied ")
    return applied


def rollback(plan, stamp, store_copy, held, stopped=(), from_earlier_run=False, taken=None):
    """What the operator reads when the upgrade failed after its backup. `stamp` is the way
    back; with `from_earlier_run` it is an earlier run's, taken before the migrations that
    run applied, and `taken` this run's own, which already holds them. `stopped`: the
    programs the upgrade stopped and nothing has started again."""
    back = (f"Run the installer of {plan.came_from} again, from its unpacked release: it "
            + ("finishes the installation" if plan.unfinished else "re-proves the machine at that version")
            + ", starts mail, collection and fan-out and removes the upgrade's records.")
    store = ("the store from the copy that run made" if store_copy else
             "the store from your own copy of it (maildivvy_backup_store_copy is not set: the backup holds no store)")
    if from_earlier_run:
        lines = [f"The upgrade to {shown(plan.release)} failed. {plan.still} An earlier run applied the new "
                 f"migrations after backup {stamp} was taken"
                 + (f"; this run's backup {taken} already holds them and is no way back." if taken else ".")]
        if not (BACKUPS / stamp / MANIFEST).is_file():
            lines.append(f"Warning: run {stamp} is no longer in {BACKUPS}. Restore it from a copy of it if you "
                         f"have one; without it there is no way back to {plan.came_from}, and the way on is to fix "
                         "what failed and run this installer again.")
    else:
        lines = [f"The upgrade to {shown(plan.release)} failed after backup {stamp} was taken. {plan.still}"]
    if stopped:
        lines.append(f"Stopped now: {', '.join(WHAT_FOR.get(unit, unit) for unit in stopped)}.")
    if held:
        lines.append(("They stay stopped, and collection and fan-out" if stopped else "Collection and fan-out stay")
                     + f" paused: the database is {shown(plan.release)}'s, and the programs in place may still be "
                     f"{plan.came_from}'s. Start none by hand; a restart of the machine starts none that the steps "
                     "had not reached. Nothing that arrives meanwhile is lost: it waits at the providers.")
    return [*lines,
            "Fix what failed and run this installer again: it takes a new backup, goes on from here and starts "
            "everything.",
            f"To go back to {plan.came_from} instead:",
            # disabled too: neither a boot nor a certificate renewed meanwhile, whose publication
            # reloads each daemon a boot starts, is to meet one that is stopped
            f"  1. sudo systemctl disable --now {' '.join(DAEMONS + ADDED)}: whatever of them runs is not to write "
            f"to the restored database before {plan.came_from}'s installer has replaced it, which enables again each "
            "that it knows; one it does not know, left on, would fail for good. systemctl names one that is not "
            "installed yet, and stops the others.",
            f"  2. Restore run {stamp} as the administration guide's Restore says: {store}, then "
            f"sudo {BACKUP_PROGRAM} --restore {stamp}.",
            f"  3. {back}"]


def upgrade(plan, root, steps, write, log, *, store_copy=True, systemd=None, sleep=time.sleep,
            backup=take_backup, migrate=apply_migrations, versions=schema_versions):
    """The upgrade in its order; 0 when the new version is installed, else FAILED.

    `steps(tags=(), mail_stopped=False)` runs the release's play, or only the steps of
    `tags`, and returns its exit code; told that mail is stopped, it asks no outside server
    what the run, or the one before it, asked already. `versions()` is the migrations the
    database records."""
    if not store_copy:
        write("warning: maildivvy_backup_store_copy is not set: the backup before the upgrade holds the "
              "database, not the store; copy the store yourself first if you may need to go back")
    systemd = systemd or pause.Systemd()
    earlier = held_since()   # an earlier run failed or was killed past its stop
    if earlier and untouched(earlier, versions):
        HELD.unlink()        # killed before its migrations committed
        earlier = None
    held = earlier is not None
    not_enabled = not_started = []
    if not held and PAUSE_RECORD.exists():
        # the old release, stopped: it runs again first, and does not wait for this run's backup
        write("an earlier upgrade was killed before it changed the database: starting what it stopped")
        not_enabled, not_started = start_programs(systemd, **recorded(), write=write)
        pause.end(systemd, PAUSE_RECORD, write)

    def stopped(reason=None):
        if not held:
            because = f"{reason}, and " if reason else ""
            was = (f"the unfinished installation of {plan.came_from} is as it was: finish it with that release's "
                   "installer" if plan.unfinished else f"Maildivvy {plan.came_from} is installed as it was")
            write(f"The upgrade stopped before any change: {because}{was}.")
            if not_enabled or not_started:
                write(f"What an earlier run stopped did not start again whole. {finish_it()}")
            return
        for line in rollback(plan, earlier, store_copy, held, still_stopped(), from_earlier_run=True):
            write(line)

    def still_stopped():
        return [unit for unit in recorded()["programs"] if not systemd.active(unit)]

    def finish_it():
        return "Finish it: " + "; ".join(f"sudo systemctl {act} {' '.join(units)}" for act, units in
                                         (("enable", not_enabled), ("start", not_started)) if units)

    def run_steps(tags=(), mail_stopped=False):
        code = steps(tags, mail_stopped)
        if code != 0:
            raise Failed(f"an installation step failed (exit {code}); nothing after it ran")

    def change_the_database():
        """The migrations, with nothing running on the database. What fails before they
        committed starts again what was stopped, whatever ended the run."""
        nonlocal held, not_enabled, not_started
        if not held:
            # before the stop: a run killed in the migrations is held too, until one asks the database
            _write(HELD, stamp + "\n")
            held = True
        try:
            stop_programs(systemd, sleep, write)
            migrate(root, write, log)
        except BaseException:
            if earlier is None and untouched(stamp, versions):
                # ⛔ THE RECORDS GO AFTER THE STARTS. A hangup among them would leave the rest
                # stopped, health with it, and nothing to say so or to start them from
                before = recorded()
                not_enabled, not_started = start_programs(systemd, before["programs"] + not_started,
                                                          before["at_boot"] + not_enabled, write)
                HELD.unlink()
                held = False
            raise

    code = steps(PREFLIGHT, held)   # held: mail may be stopped already
    if code != 0:
        stopped(f"step 1 refused (exit {code})")
        return FAILED
    wait_for_backup(systemd, sleep, write)
    PAUSE_RECORD.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with with_the_backups(systemd, write), pause.paused(systemd, sleep, write, PAUSE_RECORD,
                                                        {"by": "upgrade", **recorded()}, keep=lambda: held):
        write("collection and fan-out are paused; taking a backup")
        try:
            stamp = backup(write, log, since=now())
            pending = set(shipped(Path(root) / "schema")) - set(versions())
        except (Failed, Refusal) as failure:
            write(f"failed: {failure}")
            stopped()
            return FAILED
        write(f"backup {stamp} taken before the upgrade")
        as_it_was = f"The upgrade stopped before it stopped mail or changed the database: Maildivvy {plan.came_from}"
        try:
            stops = bool(pending) or held   # held: a person may have started the old programs on this database
            if pending:
                run_steps(BEFORE_THE_STOP, mail_stopped=held)
            as_it_was = f"Nothing was changed in the database: Maildivvy {plan.came_from}"
            if stops:
                change_the_database()
            else:
                migrate(root, write, log)
            as_it_was = None
            run_steps(mail_stopped=stops)
            write_version(plan.release)
            held = False
        except Exception as failure:   # noqa: BLE001 - whatever failed, the operator gets the way back
            if not isinstance(failure, Failed):
                log.write(traceback.format_exc())
                log.flush()
            write(f"failed: {failure}")
            if held or as_it_was is None:
                lines = rollback(plan, earlier or stamp, store_copy, held, still_stopped(),
                                 from_earlier_run=earlier is not None, taken=stamp if earlier else None)
            elif not_enabled or not_started:
                lines = [f"{as_it_was} is installed, and did not start again whole. {finish_it()}"]
            else:
                lines = [f"{as_it_was} runs as before. Fix what failed and run this installer again."]
            for line in lines:
                write(line)
            return FAILED
        except BaseException:   # told to stop, or Ctrl-C: no failure, and no way back to print
            if held:
                where = (f"The database was not changed, and Maildivvy {plan.came_from} was being started again: run "
                         "this installer again, which starts the rest first."
                         if earlier is None and untouched(stamp, versions) else
                         f"The database is {shown(plan.release)}'s already: run this installer again, which goes on "
                         "from here.")
                write(f"{where} Stopped now: {', '.join(still_stopped()) or 'collection and fan-out'}.")
            raise
    return 0


@contextmanager
def with_the_backups(systemd, write):
    """Entered before the upgrade's pause, so it ends after it, whichever way the upgrade went.

    ⛔ 0.5'S BACKUP LEAVES ITS PAUSE TO THE UPGRADE. Run under the upgrade's record, it stops
    the timers, starts none and keeps its own record, which names them: ended here, or
    collection waits for the next backup. After the upgrade's own record is gone, since a
    run of it by hand that ends sooner leaves its pause too. This goes once no upgrade
    starts from 0.5."""
    try:
        yield
    finally:
        end_backups_pause(systemd, write)


def end_backups_pause(systemd, write):
    """End the pause a backup left behind; not a restore's, nor that of one still running. While
    an upgrade that failed holds collection, its own record goes on holding it."""
    backup_run.resume(systemd, BACKUPS, BACKUP_PAUSE_RECORD, write)
