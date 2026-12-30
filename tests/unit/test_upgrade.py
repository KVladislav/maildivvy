"""The installed version and the upgrade to a release: what the installer finds on
the machine, what it decides to do with this release, and the order an upgrade runs in.

systemctl, the backup's unit, the schema applier and the play are fakes here; the upgrade
of a real first-version machine, a re-run of the same version and an upgrade to a next
version with a migration are proved on the test VM.
"""

import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

import pytest

import maildivvy_hold
from maildivvy.backup import pause
from maildivvy.backup import run as backup_run
from maildivvy.installer import cli, manifest, settings, upgrade
from maildivvy.installer.upgrade import Found
from maildivvy.lib import textindex
from test_installer import tasks_of

REPO = Path(__file__).resolve().parents[2]
UBUNTU_2604 = 'NAME="Ubuntu"\nVERSION_ID="26.04"\nID=ubuntu\nID_LIKE=debian\n'
TIMERS = ("maildivvy-fetch.timer", "maildivvy-pass.timer")
PROGRAMS = upgrade.PROGRAMS
EVERYTHING = TIMERS + PROGRAMS


@pytest.fixture
def log(tmp_path):
    with open(tmp_path / "install.log", "w") as f:
        yield f


def ship(directory, versions):
    """The migrations a tree ships, as files; what was there goes."""
    directory.mkdir(parents=True, exist_ok=True)
    for old in directory.iterdir():
        old.unlink()
    for version in versions:
        (directory / f"{version}_some.sql").write_text("")


@pytest.fixture
def records(tmp_path, monkeypatch):
    """The installer's records under tmp_path: (version file, unfinished record)."""
    etc = tmp_path / "etc"
    etc.mkdir()
    monkeypatch.setattr(upgrade, "VERSION_FILE", etc / "version")
    monkeypatch.setattr(upgrade, "UNFINISHED", etc / "installing")
    monkeypatch.setattr(upgrade, "PAUSE_RECORD", etc / "upgrade-paused.json")
    monkeypatch.setattr(upgrade, "HELD", etc / "upgrade-held")
    monkeypatch.setattr(upgrade, "BACKUP_PAUSE_RECORD", tmp_path / "paused.json")
    monkeypatch.setattr(upgrade, "BACKUPS", tmp_path / "backups")
    upgrade.BACKUPS.mkdir()
    monkeypatch.setattr(upgrade, "INSTALLED_SCHEMA", tmp_path / "opt-schema")
    ship(upgrade.INSTALLED_SCHEMA, ["0001"])
    return etc / "version", etc / "installing"


# --- versions ---------------------------------------------------------------------


@pytest.mark.parametrize("text, version", [("0.1.0\n", (0, 1, 0)), ("0.12.3", (0, 12, 3)),
                                           ("1.0.0\n", (1, 0, 0))])
def test_a_version_is_three_numbers(text, version):
    assert upgrade.parse_version(text, "VERSION") == version


@pytest.mark.parametrize("text", ["", "0.1", "v0.1.0", "0.1.0-rc1", "01.1.0", "0.1.0\n0.2.0\n", "0.1.0 x"])
def test_anything_else_is_refused_naming_the_file(text):
    with pytest.raises(settings.Refusal, match="VERSION"):
        upgrade.parse_version(text, "VERSION")


def test_the_release_carries_its_version_and_it_is_the_projects():
    version = upgrade.release_version(REPO)
    project = (REPO / "pyproject.toml").read_text()
    assert f'version = "{upgrade.shown(version)}"' in project
    assert (REPO / "VERSION").read_text() == upgrade.shown(version) + "\n"


def test_a_tree_without_a_version_is_not_a_release(tmp_path):
    with pytest.raises(settings.Refusal, match="no VERSION"):
        upgrade.release_version(tmp_path)


# --- what is installed ------------------------------------------------------------


def test_a_machine_with_no_maildivvy_has_nothing_installed(records):
    version, unfinished = records
    found = upgrade.installed(schema=lambda: [])
    assert found == Found()


def test_a_first_version_machine_is_our_schema_without_a_version_file(records):
    version, unfinished = records
    found = upgrade.installed(schema=lambda: ["0001"])
    assert found == Found(first_version=True)


def test_the_version_file_is_what_is_installed(records):
    version, unfinished = records
    version.write_text("0.1.0\n")
    assert upgrade.installed(schema=lambda: pytest.fail("not asked")) == Found(version=(0, 1, 0))


def test_a_first_install_that_did_not_finish_is_installed_again(records):
    """Its record is there, no version: the database it may have made holds no one's mail."""
    version, unfinished = records
    unfinished.write_text("0.1.0\n")
    assert upgrade.installed((0, 1, 0), schema=lambda: ["0001"]) == Found(unfinished=True)


def test_an_unfinished_install_is_resumed_by_its_own_release_without_reading_the_database(records):
    version, unfinished = records
    unfinished.write_text("0.2.1\n")
    assert upgrade.installed((0, 2, 1), used=lambda: pytest.fail("not asked")) == Found(unfinished=True)


def test_an_unfinished_install_no_one_used_is_installed_afresh_by_another_release(records):
    version, unfinished = records
    unfinished.write_text("0.2.1\n")
    found = upgrade.installed((0, 3, 0), used=lambda: False)
    assert found == Found(unfinished=True)
    assert upgrade.decide(found, (0, 3, 0)).action == "install"


def test_an_unfinished_install_someone_used_is_upgraded_from_the_release_that_began_it(records):
    """Stopped at step 17 and used anyway: another release's installer must take the backup
    and keep the version rule, not apply its migrations on that mail as a first install."""
    version, unfinished = records
    unfinished.write_text("0.2.1\n")
    found = upgrade.installed((0, 3, 0), used=lambda: True)
    assert found == Found(version=(0, 2, 1), unfinished=True)
    plan = upgrade.decide(found, (0, 3, 0))
    assert (plan.action, plan.installed, plan.unfinished) == ("upgrade", (0, 2, 1), True)
    assert "upgrading Maildivvy from the unfinished installation of 0.2.1 to 0.3.0" in plan.says()
    with pytest.raises(settings.Refusal, match="past the next minor"):
        upgrade.decide(found, (0, 4, 0))
    with pytest.raises(settings.Refusal, match="older"):
        upgrade.decide(upgrade.installed((0, 2, 0), used=lambda: True), (0, 2, 0))


def test_a_malformed_unfinished_record_is_refused(records):
    version, unfinished = records
    unfinished.write_text("")
    with pytest.raises(settings.Refusal, match=str(unfinished)):
        upgrade.installed((0, 2, 1), used=lambda: False)


def test_a_malformed_version_file_is_refused(records):
    version, unfinished = records
    version.write_text("latest\n")
    with pytest.raises(settings.Refusal, match=str(version)):
        upgrade.installed(schema=lambda: [])


def psql(returncode=0, stdout="", stderr=""):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv + [kwargs.get("input", "")])
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)
    return run, calls


def postgres(name):
    """A machine with a postgres account, whatever this one has."""


def no_postgres(name):
    raise KeyError(name)


@pytest.fixture
def program(tmp_path):
    path = tmp_path / "psql"
    path.write_text("")
    return path


def test_the_schema_is_read_as_postgres_and_asked_as_data(program):
    run, calls = psql(stdout="version 0001\nversion 0002\n")
    assert upgrade.schema_versions(run=run, psql=program, account=postgres) == ["0001", "0002"]
    argv = calls[0]
    assert argv[:4] == ["runuser", "-u", "postgres", "--"] and argv[4] == str(program)
    assert argv[argv.index("-d") + 1] == "postgres" and "ON_ERROR_STOP=1" in argv
    script = argv[-1]
    assert "FROM pg_database WHERE datname = 'maildivvy'" in script and "\\connect maildivvy" in script
    assert all(f"to_regclass('public.{table}')" in script
               for table in ("schema_version", "account", "domain", "external_mailbox"))
    # an empty answer: no database, no table or no migration recorded
    assert upgrade.schema_versions(run=psql()[0], psql=program, account=postgres) == []


def test_a_machine_whose_postgresql_speaks_german_and_holds_no_maildivvy_database_has_no_schema(program):
    """Whether Maildivvy is installed is asked as data, never read from an error's words:
    with another lc_messages the server's refusal to open a database that is not there is
    translated. This stand-in answers as such a cluster would: no `maildivvy` database to
    connect to, and an empty answer to a question asked of the `postgres` one."""
    def run(argv, **kwargs):
        if argv[argv.index("-d") + 1] == "maildivvy":
            return subprocess.CompletedProcess(argv, 2, "", (
                'psql: Fehler: Verbindung zum Server auf Socket »/var/run/postgresql/.s.PGSQL.5432« '
                'fehlgeschlagen: FATAL:  Datenbank »maildivvy« existiert nicht'))
        return subprocess.CompletedProcess(argv, 0, "", "")
    assert upgrade.schema_versions(run=run, psql=program, account=postgres) == []
    assert upgrade.used(run=run, psql=program, account=postgres) is False


def test_no_psql_or_no_postgres_account_is_no_schema(tmp_path, program):
    run, calls = psql()
    assert upgrade.schema_versions(run=run, psql=tmp_path / "absent", account=postgres) == []
    assert upgrade.schema_versions(run=run, psql=program, account=no_postgres) == []
    assert upgrade.used(run=run, psql=program, account=no_postgres) is False
    assert calls == []


@pytest.mark.parametrize("stderr", ["psql: error: connection to server on socket failed: No such file",
                                    'psql: error: FATAL:  database "maildivvy" does not exist', ""])
def test_a_database_that_does_not_answer_is_refused_whatever_it_says(program, stderr):
    """Any exit but 0 is a database that did not answer: its words decide nothing."""
    run, _ = psql(returncode=2, stderr=stderr)
    with pytest.raises(settings.Refusal, match="cannot tell whether Maildivvy is installed: its database did not answer"):
        upgrade.schema_versions(run=run, psql=program, account=postgres)
    with pytest.raises(settings.Refusal, match="did not answer"):
        upgrade.used(run=run, psql=program, account=postgres)


def test_whether_anyone_used_the_database_is_a_row_in_its_tables(program):
    run, calls = psql(stdout="version 0001\nused\n")
    assert upgrade.used(run=run, psql=program, account=postgres) is True
    assert all(f"EXISTS (SELECT 1 FROM {table})" in calls[0][-1] for table in ("account", "domain", "external_mailbox"))
    # unused, or stopped before its tables were made: the script prints no `used`
    assert upgrade.used(run=psql(stdout="version 0001\n")[0], psql=program, account=postgres) is False


# --- the version rule -------------------------------------------------------------


def test_no_maildivvy_installs():
    plan = upgrade.decide(Found(), (0, 1, 0))
    assert plan.action == "install"
    assert "installing Maildivvy 0.1.0" in plan.says()


def test_an_unfinished_first_install_is_installed_again():
    plan = upgrade.decide(Found(unfinished=True), (0, 1, 0))
    assert plan.action == "install"
    assert "did not finish" in plan.says()


def test_a_first_version_machine_is_refused_and_never_installed_afresh():
    with pytest.raises(settings.Refusal, match="before 0.1.0.*0.1 release first"):
        upgrade.decide(Found(first_version=True), (0, 6, 0))


def test_the_same_version_re_proves():
    plan = upgrade.decide(Found(version=(0, 1, 0)), (0, 1, 0))
    assert plan.action == "reprove"
    assert "0.1.0 is installed: every step is run again" in plan.says()


@pytest.mark.parametrize("installed, release", [((0, 1, 0), (0, 2, 0)), ((0, 1, 0), (0, 1, 1)),
                                                ((0, 1, 3), (0, 2, 1)), ((1, 0, 0), (1, 3, 0))])
def test_a_newer_release_upgrades(installed, release):
    plan = upgrade.decide(Found(version=installed), release)
    assert plan.action == "upgrade" and plan.installed == installed and plan.release == release


@pytest.mark.parametrize("installed, release", [((0, 1, 0), (0, 3, 0)), ((0, 1, 0), (1, 0, 0)),
                                                ((1, 2, 0), (2, 0, 0))])
def test_a_jump_past_the_next_minor_in_0_x_or_to_another_major_is_refused(installed, release):
    with pytest.raises(settings.Refusal, match="past"):
        upgrade.decide(Found(version=installed), release)


@pytest.mark.parametrize("installed, release", [((0, 2, 0), (0, 1, 0)), ((0, 1, 1), (0, 1, 0))])
def test_an_older_release_is_refused(installed, release):
    with pytest.raises(settings.Refusal, match="older than"):
        upgrade.decide(Found(version=installed), release)


# --- the upgrade's order ----------------------------------------------------------


class Systemd:
    """The upgrade's systemctl, recording what it stopped and started. Every unit is installed
    but those in `missing`; the snapshot's timer is installed and off unless a test says.
    `refuses`: a unit that will not stop, or not start. `restarting`: one that failed and
    waits for its automatic restart, which is not active and is not stopped. `at_boot` is what
    a boot starts: every program but those in `disabled`."""

    def __init__(self, events, active=EVERYTHING, backup_running=0, missing=(), refuses=(), restarting=(),
                 disabled=()):
        self.at_boot = set(PROGRAMS) - set(disabled)
        self.events, self.on, self.refuses = events, set(active) - set(restarting), set(refuses)
        self.restarting = set(restarting)
        self.backup_running = backup_running   # the daily backup's polls left
        self.missing = set(missing)

    def active(self, unit):
        return unit in self.on

    def installed(self, unit):
        return unit not in self.missing

    def enabled(self, unit):
        return unit in self.at_boot

    def enable(self, unit):
        self.events.append(f"enable {unit}")
        if f"enable {unit}" in self.refuses:
            raise pause.SystemdError(f"systemctl enable {unit} exited 1: refused")
        self.at_boot.add(unit)

    def disable(self, unit):
        self.events.append(f"disable {unit}")
        if f"disable {unit}" in self.refuses:
            raise pause.SystemdError(f"systemctl disable {unit} exited 1: refused")
        self.at_boot.discard(unit)

    def stop(self, unit):
        self.events.append(f"stop {unit}")
        if f"stop {unit}" in self.refuses:
            raise pause.SystemdError(f"systemctl stop {unit} exited 1: refused")
        self.on.discard(unit)
        self.restarting.discard(unit)

    def start(self, unit):
        self.events.append(f"start {unit}")
        if f"start {unit}" in self.refuses:
            raise pause.SystemdError(f"systemctl start {unit} exited 1: refused")
        self.on.add(unit)
        self.restarting.discard(unit)

    def busy_with(self, unit):
        if unit != upgrade.BACKUP_UNIT or not self.backup_running:
            return unit in self.on or unit in self.restarting
        self.backup_running -= 1
        self.events.append("the daily backup runs")
        return True


def taken(stamp, migrations=("0001",)):
    """A complete run, as maildivvy-backup leaves it, of a database that held `migrations`."""
    run = upgrade.BACKUPS / stamp
    run.mkdir(parents=True, exist_ok=True)
    (run / "manifest.json").write_text(json.dumps({"migrations": list(migrations)}))
    return stamp


# what an upgrade with a migration does to the machine, from the stop to the migrations: no boot
# starts a program any more, with mail still working; then the sockets, timers and daemons are
# stopped in their order, then the runs of health still going
DISABLES = [f"disable {unit}" for unit in PROGRAMS]
STOPS = [f"stop {unit}" for unit in PROGRAMS + upgrade.RUNS]
UPGRADED = ["step 1", "backup", "steps 2 to 5", *DISABLES, *STOPS, "migrations", "steps"]


class Machine:
    """The upgrade's acts, each recorded in order, and as one with collection on when the
    pause's record is not there from the backup on; any of them may fail. The database starts
    at migration 0001, which the installed programs ship; the release ships 0002 too unless
    `applied` is 0. The whole play starts every program and enables it at boot, one that fails
    those of `reached`."""

    def __init__(self, records, log, fail=None, step_code=0, check_code=0, applied=1, active=EVERYTHING,
                 backup_running=0, missing=(), before_code=0, schema=("0001",), refuses=(), reached=(),
                 restarting=(), disabled=()):
        self.events, self.fail, self.step_code, self.check_code = [], fail, step_code, check_code
        self.before_code, self.schema, self.reached = before_code, list(schema), reached
        self.version, _ = records
        self.log, self.said, self.told_stopped = log, [], []
        self.systemd = Systemd(self.events, active, backup_running, missing, refuses, restarting,
                               disabled)
        self.since = None
        self.root = self.version.parent.parent / "release"
        ship(self.root / "schema", ["0001", "0002"] if applied or len(schema) > 1 else ["0001"])

    def act(self, name):
        self.events.append(name if upgrade.PAUSE_RECORD.exists() else f"{name}, collection on")

    def backup(self, write, log, since):
        self.act("backup")
        self.since = since
        if self.fail == "backup":
            raise upgrade.Failed("maildivvy-backup.service failed: the store copy exited 3")
        return taken("20261001T120000Z", self.schema)

    def migrate(self, root, write, log):
        self.act("migrations")
        if self.fail == "migrations":
            raise upgrade.Failed("0002_new.sql failed, and nothing was applied: division by zero")
        if self.fail == "crash":
            raise OSError("No space left on device")
        if self.fail == "hangup":
            raise cli.Stopped("told to stop (signal 1)")
        shipped = upgrade.shipped(root / "schema")
        pending, self.schema = len(set(shipped) - set(self.schema)), shipped
        if self.fail == "after the commit":
            raise upgrade.Failed("the applier was killed")
        return pending

    def versions(self):
        if self.fail == "no answer":
            raise settings.Refusal("its database did not answer")
        return list(self.schema)

    def steps(self, tags=(), mail_stopped=False):
        said = {("preflight",): "step 1", upgrade.BEFORE_THE_STOP: "steps 2 to 5", (): "steps"}[tuple(tags)]
        self.events.append(said) if said == "step 1" else self.act(said)
        self.told_stopped += [said] if mail_stopped else []
        if said == "step 1":
            return self.check_code
        if said == "steps 2 to 5":
            return self.before_code
        if not self.step_code:
            self.systemd.on.update(PROGRAMS)
            self.systemd.at_boot.update(PROGRAMS)
        self.systemd.on.update(self.reached)
        self.systemd.at_boot.update(self.reached)
        return self.step_code

    def run(self, plan, **kwargs):
        return upgrade.upgrade(plan, self.root, self.steps, self.said.append, self.log,
                               systemd=self.systemd, sleep=lambda s: None, backup=self.backup,
                               migrate=self.migrate, versions=self.versions, **kwargs)

    @property
    def started(self):
        return [event.removeprefix("start ") for event in self.events if event.startswith("start ")]


PLAN = upgrade.Plan("upgrade", (0, 2, 0), (0, 1, 0))


def test_an_upgrade_stops_every_reader_after_the_backup_and_what_can_wait_and_before_the_migrations(records, log):
    """Mail works through step 1, the backup and steps 2 to 5 (with them the scanner's image and
    mpop's build, `test_installer.py`), which may take long or wait for a person or a server; then every program that reads the database is stopped, health's first, so none
    of its runs reports the others down; and the whole play starts them again."""
    machine = Machine(records, log)
    assert machine.run(PLAN) == 0
    assert machine.events == UPGRADED
    assert machine.version.read_text() == "0.2.0\n"
    said = "\n".join(machine.said)
    assert "backup 20261001T120000Z taken before the upgrade" in said
    assert said.index("taken before the upgrade") < said.index("mail stops now")
    assert not upgrade.PAUSE_RECORD.exists() and not upgrade.HELD.exists()


def test_a_release_with_no_migration_stops_no_program(records, log):
    """The database does not change, so nothing has to stop: each step replaces its own."""
    machine = Machine(records, log, applied=0)
    assert machine.run(PLAN) == 0
    assert machine.events == ["step 1", "backup", "migrations", "steps"]
    assert "mail stops" not in "\n".join(machine.said)


def test_what_the_upgrade_stops_is_every_program_that_reads_the_database():
    """Each unit the roles install that is not the paused collection's, and both mail daemons.
    The index guard reads no database, and goes on keeping room through an upgrade."""
    roles = REPO / "ansible" / "roles"
    units = {path.name.removesuffix(".j2") for path in roles.glob("*/templates/maildivvy-*.*.j2")
             if path.name.removesuffix(".j2").endswith((".service", ".timer", ".socket"))}
    paused = set(pause.TIMERS + pause.SERVICES) | {upgrade.BACKUP_UNIT, textindex.UNIT}
    ours = {unit.replace("@*", "@") for unit in PROGRAMS + upgrade.RUNS}
    assert ours - {"dovecot.service", "postfix.service"} == units - paused
    assert {"dovecot.service", "postfix.service"} <= ours


@pytest.mark.parametrize("off, disabled", [
    ((), ()), (("maildivvy-admin.service", "maildivvy-backup.timer"), ("maildivvy-admin.service",)),
    ((), ("maildivvy-milter.service",))])
def test_a_failed_migration_starts_exactly_what_it_stopped_and_the_old_release_goes_on(records, log, off, disabled):
    """Nothing was committed, so the old programs run on the database they know: started in
    the reverse order, and never one a person had stopped; and a boot starts what it did
    before, one a person had disabled still not among it."""
    active = [unit for unit in EVERYTHING if unit not in off]
    machine = Machine(records, log, fail="migrations", active=active, disabled=disabled)
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.started == [unit for unit in reversed(PROGRAMS) if unit not in off]
    assert machine.systemd.on == set(active)
    assert machine.systemd.at_boot == set(PROGRAMS) - set(disabled)
    assert "steps" not in machine.events
    assert not upgrade.PAUSE_RECORD.exists() and not upgrade.HELD.exists()
    said = "\n".join(machine.said)
    assert "0002_new.sql failed, and nothing was applied: division by zero" in said
    assert "Nothing was changed in the database" in said and "Maildivvy 0.1.0 runs as before" in said
    assert "--restore" not in said and "stay" not in said
    assert not machine.version.exists()


def test_a_program_waiting_for_its_automatic_restart_is_stopped_and_started_again_like_a_running_one(records, log):
    """It is not active between two tries, and would come up under the migrations."""
    machine = Machine(records, log, fail="migrations", restarting=["maildivvy-milter.service"])
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.events.index("stop maildivvy-milter.service") < machine.events.index("migrations")
    assert machine.started == [*reversed(PROGRAMS)]


def test_the_stop_is_recorded_before_the_first_unit_is_disabled_or_stopped(records, log):
    """Killed at any point after it, the next run finds what to enable and what to start."""
    machine = Machine(records, log, active=[u for u in EVERYTHING if u != "maildivvy-admin.service"],
                      disabled=["maildivvy-milter.service"])
    seen = []
    original = machine.systemd.disable

    def disable(unit):
        seen.append(json.loads(upgrade.PAUSE_RECORD.read_text()))
        original(unit)
    machine.systemd.disable = disable
    machine.run(PLAN)
    assert seen[0] == {"by": "upgrade",
                       "programs": [u for u in PROGRAMS if u != "maildivvy-admin.service"],
                       "at_boot": [u for u in PROGRAMS if u != "maildivvy-milter.service"]}


def test_after_a_failure_past_the_migrations_a_boot_starts_only_what_the_steps_had_started(records, log):
    """The programs in place may be the old ones: started on the new database by a reboot, the
    old Sent hook would lose the record of every message sent."""
    machine = Machine(records, log, step_code=2, reached=("dovecot.service",))
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.systemd.at_boot == {"dovecot.service"}
    said = "\n".join(machine.said)
    assert "do not restart the machine" not in said
    assert "a restart of the machine starts none that the steps had not reached" in said
    again = Retried(records, log, active=("dovecot.service",),
                    disabled=[unit for unit in PROGRAMS if unit != "dovecot.service"])
    assert again.run(PLAN) == 0
    assert again.systemd.at_boot == set(PROGRAMS)


def test_what_a_boot_started_before_the_upgrade_outlives_a_retry_in_the_record(records, log):
    """A retry finds every unit disabled and rewrites the record. The database restored by
    hand over the old programs is the old release again: everything is started and enabled."""
    Machine(records, log, step_code=2).run(PLAN)
    Retried(records, log, step_code=2, active=(), disabled=PROGRAMS).run(PLAN)
    assert json.loads(upgrade.PAUSE_RECORD.read_text())["at_boot"] == list(PROGRAMS)
    back = Machine(records, log, active=TIMERS, disabled=PROGRAMS, check_code=2)
    assert back.run(PLAN) == upgrade.FAILED
    assert back.systemd.on == set(EVERYTHING) and back.systemd.at_boot == set(PROGRAMS)


def test_a_program_that_will_not_be_enabled_again_is_named_and_everything_is_started(records, log):
    machine = Machine(records, log, fail="migrations", refuses=["enable postfix.service"])
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.systemd.on == set(EVERYTHING)
    assert machine.systemd.at_boot == set(PROGRAMS) - {"postfix.service"}
    said = "\n".join(machine.said)
    assert "could not enable postfix.service" in said and "runs as before" not in said
    assert machine.said[-1].endswith("Finish it: sudo systemctl enable postfix.service")


def test_the_printed_way_to_start_again_enables_nothing_a_person_had_disabled(records, log):
    """Postfix ran, disabled; the interface ran and was enabled; neither starts, and a boot
    would not start the milter any more."""
    machine = Machine(records, log, fail="migrations", disabled=["postfix.service"],
                      refuses=["start postfix.service", "start maildivvy-admin.service",
                               "enable maildivvy-milter.service"])
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.said[-1].endswith("Finish it: sudo systemctl enable maildivvy-milter.service; "
                                     "sudo systemctl start maildivvy-admin.service postfix.service")


def test_a_program_that_will_not_be_disabled_ends_the_upgrade_with_mail_never_stopped(records, log):
    machine = Machine(records, log, refuses=["disable postfix.service"])
    assert machine.run(PLAN) == upgrade.FAILED
    assert "migrations" not in machine.events and "stop dovecot.service" not in machine.events
    assert machine.systemd.on == set(EVERYTHING) and machine.systemd.at_boot == set(PROGRAMS)
    assert not upgrade.HELD.exists() and not upgrade.PAUSE_RECORD.exists()


def enabled_by_the_roles():
    """Every unit a role enables at boot: each task's words, the role's variables and the lists
    behind a registered loop filled in."""
    import yaml
    for role in sorted((REPO / "ansible" / "roles").iterdir()):
        known, tasks = {}, []
        for path in (*role.glob("defaults/*.yml"), *role.glob("vars/*.yml")):
            known.update(yaml.safe_load(path.read_text()) or {})
        for path in role.glob("tasks/*.yml"):
            tasks += tasks_of(yaml.safe_load(path.read_text()) or [])
        known.update({task["register"]: task["loop"] for task, _ in tasks if "register" in task and "loop" in task})
        for task, _ in tasks:
            unit = task.get("ansible.builtin.systemd") or task.get("ansible.builtin.systemd_service") or {}
            words = f"{unit.get('name')} {task.get('loop')}" if unit.get("enabled") is True else ""
            for _depth in range(3):
                words = re.sub(r"maildivvy_\w+", lambda name, known=known: str(known.get(name[0], name[0])), words)
            yield from re.findall(r"[\w.@-]+", words)


def test_every_program_an_upgrade_disables_is_enabled_again_by_the_step_that_starts_it():
    """A finished upgrade, and the way back through the old release's installer, enable
    nothing themselves: a step that only started its program would leave it off at boot."""
    enabled = {unit.removesuffix(".service") for unit in enabled_by_the_roles()}
    assert {unit.removesuffix(".service") for unit in PROGRAMS} <= enabled


def test_a_step_that_fails_after_the_migrations_starts_nothing_and_names_what_is_stopped(records, log):
    """The database is the new release's and the programs in place may be the old ones: what
    the play had not started yet stays stopped, and the operator reads which."""
    machine = Machine(records, log, step_code=2, reached=("dovecot.service", "postfix.service"))
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.started == []
    said = "\n".join(machine.said)
    [stopped] = [line for line in machine.said if line.startswith("Stopped now: ")]
    assert "maildivvy-milter" in stopped and "maildivvy-admin" in stopped
    assert "dovecot" not in stopped and "postfix.service" not in stopped
    assert said.index("run this installer again") < said.index("To go back to 0.1.0")
    # going back begins by stopping what the play did start, for a boot too: it is the new release's
    back = said[said.index("To go back to 0.1.0"):]
    assert back.index("sudo systemctl disable --now maildivvy-admin.service postfix.service maildivvy-milter.service "
                      "dovecot.service maildivvy-index-guard.service: ") < back.index("--restore")
    assert "maildivvy-backup --restore 20261001T120000Z" in said
    record = json.loads(upgrade.PAUSE_RECORD.read_text())
    assert record["programs"] == record["at_boot"] == list(PROGRAMS)
    assert upgrade.HELD.read_text() == "20261001T120000Z\n"


# --- the way back, met by the previous release's own code -------------------------------------

PREVIOUS = "v0.5.0"
# Its installer and its backup, on what this release's failed upgrade left in `etc`
ITS_WAY_BACK = """
import json, shutil, sys
from pathlib import Path
from maildivvy.backup import pause
from maildivvy.installer import upgrade
from test_backup import machine

etc, here, restores = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] == "its own backup"
backup = machine(here, [])
assert backup.take() == 0
upgrade.VERSION_FILE, upgrade.UNFINISHED = etc / "version", etc / "installing"
upgrade.PAUSE_RECORD, upgrade.HELD = backup.paths.upgrade_paused, backup.paths.held
upgrade.BACKUP_PAUSE_RECORD, upgrade.BACKUPS = backup.paused_record, backup.paths.backups
shutil.copy(etc / "upgrade-paused.json", upgrade.PAUSE_RECORD)
shutil.copy(etc / "upgrade-held", upgrade.HELD)
if restores:   # it stops the timers, and leaves them to the upgrade
    assert backup.restore("20260923T000000Z") == 0 and not backup.systemd.timers
plan = upgrade.decide(upgrade.installed((0, 5, 0)), (0, 5, 0))
upgrade.finished(plan.release, systemd=backup.systemd)
left = [path.name for path in (upgrade.PAUSE_RECORD, upgrade.HELD, upgrade.BACKUP_PAUSE_RECORD) if path.exists()]
print(json.dumps([plan.action, sorted(backup.systemd.timers), left]))
"""
# Its certificate step publishing a renewed certificate, with the daemons in the state given
ITS_RENEWAL = """
import json, sys
import maildivvy_cert
on, at_boot = json.loads(sys.argv[1])
answers = {"is-enabled": at_boot, "reload": on}   # systemd refuses to reload what does not run
print(maildivvy_cert.reload_consumers(lambda argv: int(argv[-1] not in answers[argv[1]]), lambda line: None))
"""


def test_the_way_back_disables_every_unit_the_previous_release_does_not_have():
    """Its installer replaces the programs whole and knows no such unit: one left enabled fails
    from the next boot on, the index guard once a second."""
    listed = subprocess.run(["git", "ls-tree", "-r", "--name-only", PREVIOUS, "ansible/roles"], cwd=REPO,
                            capture_output=True, text=True)
    if listed.returncode:
        pytest.skip(f"no tag {PREVIOUS} here")

    def bootable(names):
        return {Path(name).name.removesuffix(".j2") for name in names
                if re.search(r"/templates/maildivvy-[\w@.-]+\.(service|timer|socket)\.j2$", name)}
    here = {str(path.relative_to(REPO)) for path in (REPO / "ansible" / "roles").glob("*/templates/*.j2")
            if "[Install]" in path.read_text()}
    its = bootable(listed.stdout.splitlines())
    assert "maildivvy-admin.service" in its & bootable(here)   # the control: both were read
    assert bootable(here) - its == set(upgrade.ADDED)


@pytest.fixture(scope="module")
def its_code(tmp_path_factory):
    """Runs a script on the code the previous release was published with; returns its answer."""
    tree = tmp_path_factory.mktemp("previous")
    packed = subprocess.run(["git", "archive", PREVIOUS, "src", "tests", "ansible", "schema"], cwd=REPO,
                            capture_output=True)
    if packed.returncode:
        pytest.skip(f"no tag {PREVIOUS} here")
    subprocess.run(["tar", "-x", "-C", tree], input=packed.stdout, check=True)
    path = os.pathsep.join(str(tree / part) for part in ("src", "tests", "tests/unit", "ansible/library",
                                                         "ansible/roles/certificate/files"))

    def run(script, *argv):
        done = subprocess.run([sys.executable, "-c", script, *map(str, argv)], cwd=tree, capture_output=True,
                              text=True, env={**os.environ, "PYTHONPATH": path})
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout.splitlines()[-1])
    return run


@pytest.mark.parametrize("restored_by", ["its own backup", "this release's"])
def test_the_previous_releases_installer_ends_what_a_failed_upgrade_left(records, log, tmp_path, its_code, restored_by):
    """Its backup is in place when the upgrade failed before the code was replaced."""
    machine = Machine(records, log, step_code=2)
    assert machine.run(PLAN) == upgrade.FAILED
    records[0].write_text("0.5.0\n")
    (tmp_path / "its").mkdir()
    assert its_code(ITS_WAY_BACK, records[0].parent, tmp_path / "its", restored_by) == [
        "reprove", sorted(pause.TIMERS), []]


def test_the_way_back_leaves_no_daemon_the_previous_releases_certificate_step_fails_on(records, log, its_code):
    """It reloads each daemon a boot starts, and one that is stopped refuses: a certificate
    due that day would end the way back at its step 5, with mail off."""
    machine = Machine(records, log, step_code=2, reached=("dovecot.service", "postfix.service"))
    assert machine.run(PLAN) == upgrade.FAILED
    [(act, units)] = re.findall(r"^  1\. sudo systemctl ([a-z -]+?) (\S+\.service(?: \S+\.service)*):",
                                "\n".join(machine.said), re.MULTILINE)

    def renewal():
        return its_code(ITS_RENEWAL, json.dumps([[unit.removesuffix(".service") for unit in found] for found in (
            {*machine.systemd.on, "nginx"}, {*machine.systemd.at_boot, "nginx"})]))
    for unit in units.split():
        machine.systemd.stop(unit)
    assert renewal() == 1   # the control: stopped alone
    if act == "disable --now":
        for unit in units.split():
            machine.systemd.disable(unit)
    assert renewal() == 0


def test_a_step_before_the_stop_that_fails_leaves_mail_working(records, log):
    """mpop's among them: a release that changes its build downloads the source and a compiler,
    and either server may be down."""
    assert "mpop" in upgrade.BEFORE_THE_STOP
    machine = Machine(records, log, before_code=2)
    assert machine.run(PLAN) == upgrade.FAILED
    assert not [e for e in machine.events if e.removeprefix("stop ") in PROGRAMS]
    assert machine.started == [] and "migrations" not in machine.events and machine.schema == ["0001"]
    said = "\n".join(machine.said)
    assert "an installation step failed (exit 2)" in said
    assert "The upgrade stopped before it stopped mail or changed the database" in said
    assert "Maildivvy 0.1.0 runs as before" in said and "--restore" not in said
    assert not upgrade.HELD.exists() and not upgrade.PAUSE_RECORD.exists()


def test_a_program_that_will_not_stop_ends_the_upgrade_before_the_migrations(records, log):
    machine = Machine(records, log, refuses=["stop postfix.service"])
    assert machine.run(PLAN) == upgrade.FAILED
    assert "migrations" not in machine.events
    assert machine.systemd.on == set(EVERYTHING)
    assert "systemctl stop postfix.service" in "\n".join(machine.said)
    assert not upgrade.HELD.exists() and not upgrade.PAUSE_RECORD.exists()


def test_a_program_that_will_not_start_again_is_named_and_the_others_are_started(records, log):
    machine = Machine(records, log, fail="migrations", refuses=["start postfix.service"])
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.systemd.on == set(EVERYTHING) - {"postfix.service"}
    said = "\n".join(machine.said)
    assert "could not resume postfix.service" in said and "sudo systemctl start postfix.service" in said
    assert "runs as before" not in said


def test_a_backup_that_began_since_the_upgrades_own_is_waited_for_with_mail_on(records, log):
    """Steps 3 and 4 may have waited for a person: the daily timer fired meanwhile. Its dump
    would hold the tables the migrations change."""
    machine = Machine(records, log)
    steps = machine.steps

    def slow(tags=(), mail_stopped=False):
        if tuple(tags) == upgrade.BEFORE_THE_STOP:
            machine.systemd.backup_running = 1
        return steps(tags, mail_stopped)
    machine.steps = slow
    assert machine.run(PLAN) == 0
    waited = machine.events.index("the daily backup runs")
    assert machine.events.index("stop maildivvy-backup.timer") < waited < machine.events.index("stop postfix.service")


def test_a_database_that_does_not_say_what_it_holds_stops_the_upgrade_before_the_stop(records, log):
    machine = Machine(records, log, fail="no answer")
    assert machine.run(PLAN) == upgrade.FAILED
    assert "migrations" not in machine.events and "stop postfix.service" not in machine.events
    assert machine.started == []
    assert "The upgrade stopped before any change" in "\n".join(machine.said)


def test_an_applier_killed_after_its_commit_is_read_from_the_database(records, log):
    """Whether anything was committed is asked of the database, never of the applier's exit."""
    machine = Machine(records, log, fail="after the commit")
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.started == [] and upgrade.HELD.exists()
    assert "To go back to 0.1.0" in "\n".join(machine.said)


def killed(machine):
    """The machine as a SIGKILL or a power cut leaves it: the records, and no `finally`."""
    machine.run(PLAN)
    upgrade.PAUSE_RECORD.write_text(json.dumps(
        {"by": "upgrade", "programs": list(PROGRAMS), "at_boot": list(PROGRAMS)}))
    upgrade.HELD.write_text("20261001T120000Z\n")


def test_the_run_after_one_killed_before_its_migrations_committed_brings_mail_back_first(records, log):
    """The database is as it was and the old programs are in place, so mail does not wait for
    the next run's own checks and backup."""
    back = [*(f"enable {unit}" for unit in PROGRAMS), *(f"start {unit}" for unit in reversed(PROGRAMS))]
    killed(Machine(records, log, fail="migrations"))
    again = Machine(records, log, active=TIMERS, disabled=PROGRAMS, check_code=2)
    assert again.run(PLAN) == upgrade.FAILED
    assert again.events == back + ["step 1"]
    assert not upgrade.HELD.exists()
    # and one that goes on stops them again, and ends with everything started
    killed(Machine(records, log, fail="migrations"))
    last = Machine(records, log, active=TIMERS, disabled=PROGRAMS)
    assert last.run(PLAN) == 0
    assert last.events == back + UPGRADED
    assert last.systemd.on == set(EVERYTHING) and last.systemd.at_boot == set(PROGRAMS) and not upgrade.PAUSE_RECORD.exists()


@pytest.mark.parametrize("by_hand", [False, True])
def test_the_run_after_one_killed_past_its_migrations_goes_on_from_the_record(records, log, by_hand):
    """The database is ahead of the programs: nothing is started before the play does it, and
    what a failure leaves stopped is still named from the first run's record."""
    first = Machine(records, log, step_code=2)
    first.run(PLAN)
    active = EVERYTHING if by_hand else ()
    failing = Retried(records, log, step_code=2, active=active)
    assert failing.run(PLAN) == upgrade.FAILED
    assert failing.started == [] and "steps 2 to 5" not in failing.events
    assert json.loads(upgrade.PAUSE_RECORD.read_text())["programs"] == list(PROGRAMS)
    # what a person started may be the old release's, on the new database: stopped again,
    # with nothing left to migrate, before the play replaces it
    assert not failing.systemd.on & set(PROGRAMS) and "Stopped now: " in "\n".join(failing.said)
    if by_hand:
        assert failing.events.index("stop dovecot.service") < failing.events.index("steps")
    again = Retried(records, log, active=active)
    assert again.run(PLAN) == 0
    assert set(PROGRAMS) <= again.systemd.on and not upgrade.PAUSE_RECORD.exists()


def test_what_a_person_started_is_stopped_again_before_another_migration(records, log):
    """A failed upgrade, everything started by hand, then a release with one migration more:
    a failure of that migration starts none of it, since the first run's migrations are in
    the database."""
    Machine(records, log, step_code=2).run(PLAN)
    again = Retried(records, log, fail="migrations")
    ship(again.root / "schema", ["0001", "0002", "0003"])
    assert again.run(PLAN) == upgrade.FAILED
    assert [e for e in again.events if e.startswith("stop ")][-len(STOPS):] == STOPS
    assert again.started == []
    said = "\n".join(again.said)
    assert "Stopped now: " in said and "maildivvy-backup --restore 20261001T120000Z" in said


def test_the_new_code_over_a_restored_database_is_no_old_release_to_start(records, log):
    """The way back stopped half way: the database is the backup's again, and the programs in
    place are the new release's. Neither mail nor collection starts on that pair."""
    Machine(records, log, step_code=2).run(PLAN)
    ship(upgrade.INSTALLED_SCHEMA, ["0001", "0002"])
    again = Retried(records, log, active=(), check_code=2)
    assert again.run(PLAN) == upgrade.FAILED
    assert again.started == [] and upgrade.HELD.exists()


def test_an_upgrade_started_during_the_daily_backup_waits_for_it_then_pauses_and_takes_its_own(records, log):
    """The running backup's dump is from before the upgrade's pause, and a start of its unit
    would join it. The upgrade waits it out, then pauses, and its own backup is a run of its
    own."""
    machine = Machine(records, log, backup_running=2)
    assert machine.run(PLAN) == 0
    assert machine.events == ["step 1", "the daily backup runs", "the daily backup runs", *UPGRADED[1:]]
    assert any("waiting for the backup already running" in line for line in machine.said), machine.said


def test_the_backup_is_asked_for_a_run_taken_after_the_pause(records, log, monkeypatch):
    machine = Machine(records, log)
    paused_at = []
    wait_idle = pause.wait_idle
    monkeypatch.setattr(pause, "wait_idle", lambda *a, **k: (wait_idle(*a, **k), paused_at.append(upgrade.now())))
    machine.run(PLAN)
    assert upgrade.PAUSE_RECORD.exists() is False and paused_at and machine.since >= max(paused_at)


class From05(Machine):
    """A machine of 0.5, whose backup, run under the upgrade's record, stops the timers that
    run and leaves them to the upgrade in its own record, `left`, whether or not it fails."""

    def __init__(self, records, log, left=None, **kwargs):
        super().__init__(records, log, **kwargs)
        self.left = left

    def backup(self, write, log, since):
        stopped = [timer for timer in pause.TIMERS if timer in self.systemd.on]
        self.systemd.on -= set(stopped)
        upgrade.BACKUP_PAUSE_RECORD.write_text(json.dumps(self.left or {"by": "backup", "timers": stopped}))
        return super().backup(write, log, since)


@pytest.mark.parametrize("fail, step_code, applied, ended", [
    (None, 0, 1, 0), ("backup", 0, 1, upgrade.FAILED), ("migrations", 0, 1, upgrade.FAILED),
    (None, 2, 0, upgrade.FAILED), ("after the commit", 0, 1, upgrade.FAILED), (None, 2, 1, upgrade.FAILED)])
def test_the_timers_0_5s_backup_left_to_the_upgrade_are_started_however_it_ends(
        records, log, fail, step_code, applied, ended):
    """Left, they would stay stopped until the next backup. One that a person had stopped is
    not among them. After the migrations the upgrade's own record goes on holding collection."""
    active = [unit for unit in EVERYTHING if unit != "maildivvy-fetch.timer"]
    machine = From05(records, log, fail=fail, step_code=step_code, applied=applied, active=active)
    assert machine.run(PLAN) == ended
    assert machine.systemd.on & set(pause.TIMERS) == {"maildivvy-pass.timer"}
    assert not upgrade.BACKUP_PAUSE_RECORD.exists()
    assert upgrade.PAUSE_RECORD.exists() is upgrade.HELD.exists() is (fail == "after the commit" or
                                                                      step_code == 2 and applied == 1)


def test_a_restores_pause_is_never_the_upgrades_to_end(records, log):
    restores = {"by": "restore", "stamp": "20261001T120000Z"}
    machine = From05(records, log, left=restores)
    assert machine.run(PLAN) == 0
    assert json.loads(upgrade.BACKUP_PAUSE_RECORD.read_text()) == restores
    assert any("maildivvy-backup --restore 20261001T120000Z" in line for line in machine.said)


def test_the_pause_of_a_backup_run_by_hand_is_its_own_while_it_runs(records, log):
    """It has no unit to be asked for: the lock it holds says that it runs. An upgrade beside
    it is refused its own backup, and ends with collection held by the run by hand."""
    machine = Machine(records, log, fail="backup")
    upgrade.BACKUP_PAUSE_RECORD.write_text(json.dumps({"by": "backup"}))
    with backup_run.Lock(upgrade.BACKUPS / backup_run.LOCK):
        assert machine.run(PLAN) == upgrade.FAILED
        assert upgrade.BACKUP_PAUSE_RECORD.exists() and not upgrade.PAUSE_RECORD.exists()
        assert any("another maildivvy-backup is running" in line for line in machine.said), machine.said
    upgrade.end_backups_pause(machine.systemd, machine.said.append)   # it was killed
    assert not upgrade.BACKUP_PAUSE_RECORD.exists()


def test_an_upgrades_own_old_record_starts_the_timers_it_names(records, log):
    """0.5's installer stopped the timers itself: killed in its upgrade, it left them named in
    its record, which the next run ends before anything else."""
    upgrade.PAUSE_RECORD.write_text(json.dumps({"by": "upgrade", "timers": list(TIMERS)}))
    machine = Machine(records, log, active=PROGRAMS, check_code=2)
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.systemd.on == set(EVERYTHING) and not upgrade.PAUSE_RECORD.exists()


def test_the_version_is_written_before_collection_resumes(records, log, monkeypatch):
    machine = Machine(records, log)
    seen = []
    write_version = upgrade.write_version
    monkeypatch.setattr(upgrade, "write_version",
                        lambda release: (write_version(release), seen.append(upgrade.PAUSE_RECORD.exists())))
    machine.run(PLAN)
    assert seen == [True] and machine.version.exists() and not upgrade.PAUSE_RECORD.exists()


def test_a_timer_the_operator_had_stopped_stays_stopped(records, log):
    machine = Machine(records, log, active=("maildivvy-pass.timer", *PROGRAMS))
    machine.run(PLAN)
    assert machine.systemd.on == {"maildivvy-pass.timer", *PROGRAMS}


def test_step_1_refusing_stops_the_upgrade_before_the_pause_and_the_backup(records, log):
    """A typo in the settings, a disk or an expired certificate is found before the new
    migrations could run under the old programs."""
    machine = Machine(records, log, check_code=2)
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.events == ["step 1"]
    assert not machine.version.exists()
    said = "\n".join(machine.said)
    assert "The upgrade stopped before any change: step 1 refused (exit 2)" in said
    assert "rollback" not in said.lower() and "--restore" not in said


def test_a_failed_backup_stops_the_upgrade_before_any_change(records, log):
    machine = Machine(records, log, fail="backup")
    assert machine.run(PLAN) == upgrade.FAILED
    assert "migrations" not in machine.events and "steps" not in machine.events
    assert not machine.version.exists() and not upgrade.PAUSE_RECORD.exists()
    said = "\n".join(machine.said)
    assert "the store copy exited 3" in said
    assert "The upgrade stopped before any change: Maildivvy 0.1.0 is installed as it was." in said
    assert "rollback" not in said.lower()


@pytest.mark.parametrize("fail, step_code, cause", [
    ("after the commit", 0, "the applier was killed"),
    (None, 2, "an installation step failed (exit 2)")])
def test_a_failure_past_the_migrations_says_to_run_it_again_and_how_to_go_back(records, log, fail, step_code, cause):
    machine = Machine(records, log, fail=fail, step_code=step_code)
    assert machine.run(PLAN) == upgrade.FAILED
    assert not machine.version.exists()
    said = "\n".join(machine.said)
    assert cause in said
    assert "The upgrade to 0.2.0 failed after backup 20261001T120000Z" in said
    assert "Fix what failed and run this installer again" in said
    assert "maildivvy-backup --restore 20261001T120000Z" in said
    assert "the installer of 0.1.0" in said


@pytest.mark.parametrize("fail, step_code", [("after the commit", 0), (None, 2)])
def test_after_a_migration_collection_stays_paused_and_recorded_for_the_next_run(records, log, fail, step_code):
    """The database may be ahead of the programs in place: the record stays, and the next run
    that finishes removes it."""
    machine = Machine(records, log, fail=fail, step_code=step_code)
    machine.run(PLAN)
    assert machine.started == [] and upgrade.PAUSE_RECORD.exists()
    assert "collection and fan-out paused" in "\n".join(machine.said)
    again = Retried(records, log, active=TIMERS)
    assert again.run(PLAN) == 0
    assert not upgrade.PAUSE_RECORD.exists()


@pytest.mark.parametrize("fail", ["crash", "hangup"])
def test_whatever_ends_the_migrations_uncommitted_starts_mail_and_collection_again(records, log, fail):
    """A full disk, and a dropped SSH session too: nothing was committed, so nothing is left
    stopped, whether or not anyone is there to read it."""
    machine = Machine(records, log, fail=fail)
    if fail == "hangup":
        with pytest.raises(cli.Stopped):
            machine.run(PLAN)
    else:
        assert machine.run(PLAN) == upgrade.FAILED
    assert machine.systemd.on == set(EVERYTHING)
    assert not upgrade.HELD.exists() and not upgrade.PAUSE_RECORD.exists()


@pytest.mark.parametrize("fail", ["migrations", "hangup"])
def test_a_hangup_while_what_was_stopped_is_started_again_leaves_the_rest_to_the_next_run(records, log, fail):
    """After a failed migration, or a second signal. The records go only once everything was
    started, so the run says what is still stopped and the next one starts it first."""
    machine = Machine(records, log, fail=fail)
    start = machine.systemd.start

    def told(unit):
        if unit == "postfix.service":
            raise cli.Stopped("told to stop (signal 1)")
        start(unit)
    machine.systemd.start = told
    with pytest.raises(cli.Stopped):
        machine.run(PLAN)
    assert "dovecot.service" in machine.systemd.on and "postfix.service" not in machine.systemd.on
    [said] = [line for line in machine.said if line.startswith("The database was not changed")]
    assert "postfix.service" in said and "dovecot" not in said
    again = Machine(records, log, active=machine.systemd.on, check_code=2)
    assert again.run(PLAN) == upgrade.FAILED
    assert again.systemd.on == set(EVERYTHING)
    assert not upgrade.HELD.exists() and not upgrade.PAUSE_RECORD.exists()


def test_what_a_killed_run_stopped_and_will_not_start_again_is_named(records, log):
    killed(Machine(records, log, fail="migrations"))
    again = Machine(records, log, active=(), check_code=2, refuses=["start postfix.service"])
    assert again.run(PLAN) == upgrade.FAILED
    assert "did not start again whole. Finish it: sudo systemctl start postfix.service" in again.said[-1]
    # and it is tried again, not forgotten, when the run goes on to a migration that fails
    killed(Machine(records, log, fail="migrations"))
    last = Machine(records, log, active=(), disabled=PROGRAMS, fail="migrations",
                   refuses=["start postfix.service", "enable dovecot.service"])
    assert last.run(PLAN) == upgrade.FAILED
    assert last.said[-1].endswith("Finish it: sudo systemctl enable dovecot.service; "
                                  "sudo systemctl start postfix.service")


def test_the_play_is_told_that_mail_is_stopped_so_it_asks_no_outside_server_again(records, log):
    """Before the stop it asks them all. After it, and in every run that goes on from one that
    failed past its migrations, a CA or a resolver that is down must not keep mail stopped."""
    machine = Machine(records, log, step_code=2)
    assert machine.run(PLAN) == upgrade.FAILED
    assert machine.told_stopped == ["steps"]
    again = Retried(records, log, active=())
    assert again.run(PLAN) == 0
    assert again.told_stopped == ["step 1", "steps"]
    # the control: a release with nothing to apply stops nothing, and asks as ever
    plain = Machine(records, log, applied=0)
    assert plain.run(PLAN) == 0 and plain.told_stopped == []


class Retried(Machine):
    """The next run after one that failed past its migrations: they are applied already."""

    def __init__(self, records, log, schema=("0001", "0002"), **kwargs):
        super().__init__(records, log, schema=schema, **kwargs)

    def backup(self, write, log, since):
        self.act("backup")
        if self.fail == "backup":
            raise upgrade.Failed("maildivvy-backup.service failed: the store copy exited 3")
        return taken("20261002T090000Z", self.schema)


def failed_past_its_migrations(records, log):
    first = Machine(records, log, step_code=2)
    assert first.run(PLAN) == upgrade.FAILED
    return first


@pytest.mark.parametrize("fail, step_code, check_code", [
    (None, 2, 0), ("migrations", 0, 0), ("backup", 0, 0), (None, 0, 2)])
def test_a_retry_after_a_failure_past_the_migrations_keeps_collection_paused_whatever_fails(
        records, log, fail, step_code, check_code):
    """The retry applies no migration (they are there already), yet the database is still
    ahead of the programs: collection stays paused until an upgrade finishes."""
    failed_past_its_migrations(records, log)
    again = Retried(records, log, fail=fail, step_code=step_code, check_code=check_code, active=())
    assert again.run(PLAN) == upgrade.FAILED
    assert again.started == [] and upgrade.PAUSE_RECORD.exists()
    assert "collection and fan-out paused" in "\n".join(again.said)


@pytest.mark.parametrize("fail, step_code, check_code", [
    (None, 2, 0), ("migrations", 0, 0), ("backup", 0, 0), (None, 0, 2)])
def test_a_retry_names_the_backup_from_before_the_first_runs_migrations_as_the_way_back(
        records, log, fail, step_code, check_code):
    failed_past_its_migrations(records, log)
    again = Retried(records, log, fail=fail, step_code=step_code, check_code=check_code, active=())
    again.run(PLAN)
    said = "\n".join(again.said)
    assert "maildivvy-backup --restore 20261001T120000Z" in said
    assert "--restore 20261002T090000Z" not in said
    assert "before any change" not in said


def test_a_retry_whose_held_run_is_gone_says_there_is_no_way_back_from_it(records, log):
    failed_past_its_migrations(records, log)
    import shutil
    shutil.rmtree(upgrade.BACKUPS / "20261001T120000Z")
    again = Retried(records, log, step_code=2, active=())
    again.run(PLAN)
    said = "\n".join(again.said)
    assert f"run 20261001T120000Z is no longer in {upgrade.BACKUPS}" in said
    assert "collection and fan-out paused" in said
    # the control: while the run is there, nothing says it is gone
    present = Retried(records, log, step_code=2, active=())
    taken("20261001T120000Z")
    present.run(PLAN)
    assert "no longer in" not in "\n".join(present.said)


def test_a_retry_that_finishes_forgets_the_hold_and_resumes(records, log):
    failed_past_its_migrations(records, log)
    assert upgrade.HELD.exists()
    again = Retried(records, log, active=())
    assert again.run(PLAN) == 0
    assert not upgrade.HELD.exists() and not upgrade.PAUSE_RECORD.exists()


def test_a_retry_after_a_failure_before_the_migrations_is_not_held(records, log):
    Machine(records, log, fail="backup").run(PLAN)
    again = Retried(records, log, step_code=2, applied=0, schema=("0001",))
    again.run(PLAN)
    assert not upgrade.PAUSE_RECORD.exists()
    assert "--restore 20261002T090000Z" in "\n".join(again.said)
    assert not upgrade.HELD.exists()


def test_a_step_that_fails_after_no_migration_resumes_collection(records, log):
    machine = Machine(records, log, step_code=2, applied=0)
    assert machine.run(PLAN) == upgrade.FAILED
    assert not upgrade.PAUSE_RECORD.exists()
    assert "stay paused" not in "\n".join(machine.said)


def test_an_unexpected_failure_leaves_its_traceback_in_the_log(records, tmp_path):
    with open(tmp_path / "install.log", "w") as log:
        Machine(records, log, fail="crash").run(PLAN)
    assert "OSError: No space left on device" in (tmp_path / "install.log").read_text()


def test_an_upgrade_from_an_unfinished_install_says_there_is_no_version_file(records, log):
    plan = upgrade.Plan("upgrade", (0, 3, 0), (0, 2, 1), unfinished=True)
    refused = Machine(records, log, check_code=2)
    refused.run(plan)
    assert ("The upgrade stopped before any change: step 1 refused (exit 2), and the unfinished installation "
            "of 0.2.1 is as it was: finish it with that release's installer.") in "\n".join(refused.said)
    for _retry in range(2):   # its own backup, then an earlier run's
        machine = Machine(records, log, step_code=2)
        machine.run(plan)
        said = "\n".join(machine.said)
        assert "The version file still says" not in said
        assert "There is no version file: the unfinished installation of 0.2.1 is still recorded." in said
        assert "Run the installer of 0.2.1 again, from its unpacked release: it finishes the installation" in said


def test_without_a_store_copy_the_upgrade_warns_and_the_way_back_says_whose_copy(records, log):
    machine = Machine(records, log, step_code=2)
    machine.run(PLAN, store_copy=False)
    said = "\n".join(machine.said)
    assert machine.said[0].startswith("warning: maildivvy_backup_store_copy is not set")
    assert "the store from your own copy of it" in said and "the copy that run made" not in said


def test_health_reads_the_pause_record_the_upgrade_writes():
    from maildivvy.health import context
    assert context.UPGRADE_PAUSE == upgrade.PAUSE_RECORD


def test_the_version_file_is_0644_and_the_unfinished_record_goes(records):
    version, unfinished = records
    upgrade.mark_unfinished((0, 1, 0))
    assert unfinished.read_text() == "0.1.0\n"
    upgrade.write_version((0, 1, 0))
    assert version.read_text() == "0.1.0\n" and oct(version.stat().st_mode & 0o777) == "0o644"
    assert not unfinished.exists()


# --- the backup and the migrations ------------------------------------------------


class Recorder:
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        code, out = self.answers.pop(0) if self.answers else (0, "")
        return subprocess.CompletedProcess(argv, code, out, "")


def moment(stamp):
    import datetime
    return datetime.datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)


def status_file(tmp_path, stamp):
    path = tmp_path / "status.json"
    path.write_text(json.dumps({"stamp": stamp, "store_copy": "none configured"}))
    return path


def test_the_backup_is_the_backup_units_run_and_its_stamp_a_new_one(tmp_path, log):
    path = status_file(tmp_path, "20260930T010000Z")
    run = Recorder([])

    def start(argv, **kwargs):
        run(argv)
        if argv[:2] == ["systemctl", "start"]:
            path.write_text(json.dumps({"stamp": "20261001T120000Z", "store_copy": "ok"}))
        return subprocess.CompletedProcess(argv, 0, "", "")
    said = []
    assert upgrade.take_backup(said.append, log, run=start, status_path=path,
                               since=moment("20261001T115959Z")) == "20261001T120000Z"
    assert ["systemctl", "start", "maildivvy-backup.service"] in run.calls


def test_a_backup_unit_that_fails_fails_the_backup_with_its_last_line(tmp_path, log):
    path = status_file(tmp_path, "20260930T010000Z")
    run = Recorder([(1, ""), (0, "backup 20261001T120000Z: 20 tables\nmaildivvy-backup: the store copy exited 3\n")])
    with pytest.raises(upgrade.Failed, match="the store copy exited 3"):
        upgrade.take_backup(lambda line: None, log, run=run, status_path=path, since=moment("20261001T115959Z"))


def test_a_backup_that_left_no_new_run_is_no_backup(tmp_path, log):
    path = status_file(tmp_path, "20260930T010000Z")
    with pytest.raises(upgrade.Failed, match="no run taken since the pause"):
        upgrade.take_backup(lambda line: None, log, run=Recorder([]), status_path=path,
                            since=moment("20261001T115959Z"))


def test_a_backup_run_that_began_before_the_pause_is_no_backup_of_the_upgrades(tmp_path, log):
    """`systemctl start` joins a run already going: its dump is from before the pause."""
    path = status_file(tmp_path, "20260930T010000Z")

    def joined(argv, **kwargs):
        if argv[:2] == ["systemctl", "start"]:
            path.write_text(json.dumps({"stamp": "20261001T115958Z", "store_copy": "ok"}))
        return subprocess.CompletedProcess(argv, 0, "", "")
    with pytest.raises(upgrade.Failed, match="20261001T115958Z.*began before"):
        upgrade.take_backup(lambda line: None, log, run=joined, status_path=path,
                            since=moment("20261001T115959Z"))


def test_the_migrations_are_the_releases_applied_by_its_own_applier(tmp_path, log):
    run = Recorder([(0, "applied 0002_new.sql\n")])
    said = []
    assert upgrade.apply_migrations(Path("/release"), said.append, log, run=run) == 1
    assert run.calls == [["/usr/bin/python3", "/release/bin/maildivvy-schema", "--dir", "/release/schema"]]
    assert "  applied 0002_new.sql" in said


def test_a_migration_that_fails_is_a_failure_with_the_appliers_words(tmp_path, log):
    """PostgreSQL's own message runs over several lines (a CONTEXT, a DETAIL): the last alone
    names neither the file nor the cause."""
    def run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, "", (
            "a warning of python's\nmaildivvy-schema: 0002_new.sql failed, and nothing was applied: a row has no name\n"
            "CONTEXT:  PL/pgSQL function inline_code_block line 3 at RAISE\n\n"))
    with pytest.raises(upgrade.Failed) as failure:
        upgrade.apply_migrations(Path("/release"), lambda line: None, log, run=run)
    assert str(failure.value) == ("0002_new.sql failed, and nothing was applied: a row has no name\n"
                                  "  CONTEXT:  PL/pgSQL function inline_code_block line 3 at RAISE")


# --- the installer's run ----------------------------------------------------------


def release(tmp_path, version="0.2.0"):
    root = tmp_path / "release"
    (root / "ansible").mkdir(parents=True)
    (root / "maildivvy-install").write_text("#!/usr/bin/python3\n")
    (root / "VERSION").write_text(version + "\n")
    manifest.write(root)
    return root


@pytest.fixture
def machine(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "read_os_release", lambda: UBUNTU_2604)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(cli, "LOCK", tmp_path / "lock")
    acted = []
    monkeypatch.setattr(cli, "prepare_log", lambda: (tmp_path / "log", open(tmp_path / "log", "w")))
    monkeypatch.setattr(cli, "install_ansible", lambda log, write: acted.append("ansible"))
    monkeypatch.setattr(cli, "load_or_ask", lambda *a: (acted.append("settings") or ({}, {})))
    monkeypatch.setattr(maildivvy_hold, "hold_for_the_installer", lambda say: ["apt-daily.timer"])
    monkeypatch.setattr(maildivvy_hold, "release", lambda timers: [])
    return acted


def test_an_older_release_is_refused_before_anything_changes(tmp_path, monkeypatch, machine):
    root = release(tmp_path, "0.1.0")
    monkeypatch.setattr(upgrade, "installed", lambda release: Found(version=(0, 2, 0)))
    out = []
    assert cli.main([], root=root, write=out.append) == cli.REFUSED
    assert machine == []
    text = "\n".join(out)
    assert "refused: this release, 0.1.0, is older than the installed 0.2.0" in text
    assert "nothing was changed" in text


def test_a_release_without_its_version_is_refused(tmp_path, machine):
    root = release(tmp_path)
    (root / "VERSION").unlink()
    manifest.write(root)
    out = []
    assert cli.main([], root=root, write=out.append) == cli.REFUSED
    assert "refused: no VERSION" in "\n".join(out) and machine == []


def test_each_plan_takes_its_own_path_through_the_run(tmp_path, monkeypatch, machine):
    root = release(tmp_path)
    taken = []
    monkeypatch.setattr(cli, "run_install", lambda root, args, values, secrets, log, log_path, write, plan, lock:
                        taken.append(plan.action) or 0)
    for found, _action in ((Found(), "install"), (Found(version=(0, 2, 0)), "reprove"),
                          (Found(version=(0, 1, 0)), "upgrade")):
        monkeypatch.setattr(upgrade, "installed", lambda release, found=found: found)
        out = []
        assert cli.main([], root=root, write=out.append) == 0
    assert taken == ["install", "reprove", "upgrade"]


def test_the_installer_reads_what_is_installed_for_its_own_release(tmp_path, monkeypatch, machine):
    asked = []
    monkeypatch.setattr(upgrade, "installed", lambda release: asked.append(release) or Found())
    monkeypatch.setattr(cli, "run_install", lambda *a: 0)
    assert cli.main([], root=release(tmp_path, "0.2.0"), write=lambda line: None) == 0
    assert asked == [(0, 2, 0)]


def test_an_apt_get_that_keeps_failing_is_a_failure_not_a_refusal(tmp_path, monkeypatch, machine):
    root = release(tmp_path)
    monkeypatch.setattr(upgrade, "installed", lambda release: Found())

    def failing(log, write):
        raise upgrade.Failed("apt-get -q update failed 3 times; its output is in the log")
    monkeypatch.setattr(cli, "install_ansible", failing)
    out = []
    assert cli.main([], root=root, write=out.append) == cli.FAILED
    text = "\n".join(out)
    assert "failed: apt-get -q update failed 3 times" in text and "refused" not in text
    assert machine == []   # no settings asked for


def ends_by(ending):
    def run_install(*a):
        if isinstance(ending, BaseException):
            raise ending
        return ending
    return run_install


@pytest.mark.parametrize("ending, code", [(0, 0), (cli.FAILED, cli.FAILED), (OSError("no space"), cli.FAILED),
                                          (cli.Stopped("told to stop (signal 1)"), cli.FAILED),
                                          (settings.Refusal("no settings file"), cli.REFUSED)])
def test_ubuntus_own_upgrades_are_held_from_the_first_package_to_the_end_however_it_ends(
        tmp_path, monkeypatch, machine, ending, code):
    """And a refusal before anything changes, as another installer's, holds nothing."""
    monkeypatch.setattr(upgrade, "installed", lambda release: Found())
    monkeypatch.setattr(maildivvy_hold, "hold_for_the_installer", lambda say: machine.append("held") or ["a.timer"])
    monkeypatch.setattr(maildivvy_hold, "release", lambda timers: machine.append("released") or timers)
    monkeypatch.setattr(cli, "stop_on_signals", lambda: None)
    refused = isinstance(ending, settings.Refusal)
    monkeypatch.setattr(cli, "load_or_ask" if refused else "run_install", ends_by(ending))
    out = []
    assert cli.main([], root=release(tmp_path), write=out.append) == code
    assert machine == ["held", "ansible", *([] if refused else ["settings"]), "released"]
    # one that did not start again is named, with what starts it
    assert "sudo systemctl start a.timer" in out[-1]
    machine.clear()
    monkeypatch.setattr(upgrade, "installed", lambda release: Found(version=(0, 3, 0)))
    assert cli.main([], root=tmp_path / "release", write=out.append) == cli.REFUSED and machine == []


def test_an_upgrade_of_ubuntus_that_does_not_end_fails_the_run_before_it_installs_a_package(
        tmp_path, monkeypatch, machine):
    def unheld(say):
        raise maildivvy_hold.Unheld("Ubuntu's own upgrade still runs after 30 minutes")
    monkeypatch.setattr(upgrade, "installed", lambda release: Found())
    monkeypatch.setattr(maildivvy_hold, "hold_for_the_installer", unheld)
    out = []
    assert cli.main([], root=release(tmp_path), write=out.append) == cli.FAILED
    assert "failed: Ubuntu's own upgrade still runs after 30 minutes" in "\n".join(out) and machine == []


def test_a_first_install_is_recorded_as_unfinished_until_its_steps_pass(records, log, monkeypatch):
    version, unfinished = records
    seen = []

    def steps(tags=()):
        seen.append((unfinished.read_text(), version.exists()))
        return 0
    out = []
    assert cli.finish(upgrade.Plan("install", (0, 1, 0), None), Path("/release"), steps, out.append,
                      log) == 0
    assert seen == [("0.1.0\n", False)]
    assert version.read_text() == "0.1.0\n" and not unfinished.exists()


def test_a_first_install_that_fails_writes_no_version(records, log, monkeypatch):
    version, unfinished = records
    assert cli.finish(upgrade.Plan("install", (0, 1, 0), None), Path("/release"), lambda: 2, lambda line: None,
                      log) == cli.FAILED
    assert not version.exists() and unfinished.exists()


@pytest.mark.parametrize("action, installed", [("reprove", (0, 1, 0)), ("install", None)])
def test_an_installer_run_that_finishes_removes_a_failed_upgrades_records(records, log, action, installed):
    """The way back from a failed upgrade ends in the old version's installer: the upgrade's
    pause must not outlive it."""
    upgrade.PAUSE_RECORD.write_text(json.dumps({"by": "upgrade"}))
    upgrade.HELD.write_text("20261001T120000Z\n")
    assert cli.finish(upgrade.Plan(action, (0, 1, 0), installed), Path("/release"), lambda: 0,
                      lambda line: None, log) == 0
    assert not upgrade.PAUSE_RECORD.exists() and not upgrade.HELD.exists()


def test_an_installer_run_that_fails_keeps_a_failed_upgrades_records(records, log):
    upgrade.PAUSE_RECORD.write_text(json.dumps({"by": "upgrade"}))
    upgrade.HELD.write_text("20261001T120000Z\n")
    assert cli.finish(upgrade.Plan("reprove", (0, 1, 0), (0, 1, 0)), Path("/release"), lambda: 2,
                      lambda line: None, log) == cli.FAILED
    assert upgrade.PAUSE_RECORD.exists() and upgrade.HELD.exists()


def test_the_rollback_says_the_old_versions_run_removes_the_upgrades_records(records, log):
    machine = Machine(records, log, step_code=2)
    machine.run(PLAN)
    assert "removes the upgrade's records" in "\n".join(machine.said)


@pytest.mark.parametrize("applied, resumed", [(0, True), (1, False)])
def test_a_hangup_inside_the_upgrade_unwinds_through_its_pause(records, log, applied, resumed):
    """SIGHUP's default ended the installer without its `finally`, and the record stayed for
    good. Unwound, the pause ends unless a migration holds it."""
    machine = Machine(records, log, applied=applied)

    steps = machine.steps

    def hung_up(tags=(), mail_stopped=False):
        if not tags:
            raise cli.Stopped("told to stop (signal 1)")
        return steps(tags)
    machine.steps = hung_up
    with pytest.raises(cli.Stopped):
        machine.run(PLAN)
    assert machine.started == [] and upgrade.PAUSE_RECORD.exists() is not resumed
    assert not any("way back" in line or "To go back" in line for line in machine.said)


def test_the_installer_unwinds_on_a_hangup_and_a_stop(monkeypatch):
    installed = {}
    monkeypatch.setattr(cli.signal, "getsignal", lambda signum: cli.signal.SIG_DFL)
    monkeypatch.setattr(cli.signal, "signal", lambda signum, handler: installed.update({signum: handler}))
    cli.stop_on_signals()
    assert set(installed) == {cli.signal.SIGINT, cli.signal.SIGHUP, cli.signal.SIGTERM}
    with pytest.raises(cli.Stopped):
        installed[cli.signal.SIGHUP](cli.signal.SIGHUP, None)
    # a second one does not end the unwinding, which may be starting mail again
    assert set(installed.values()) == {cli.signal.SIG_IGN}


HUNG_UP = """
import os, signal, sys
from maildivvy.backup import run
from maildivvy.installer import cli
{program}.stop_on_signals()
try:
    os.kill(os.getpid(), signal.SIGHUP)
    print("goes on", flush=True)
    os.kill(os.getpid(), signal.SIGTERM)
except (cli.Stopped, run.Terminated) as stop:
    print(stop, flush=True)
"""


@pytest.mark.parametrize("program", ["cli", "run"])
def test_a_run_started_with_nohup_outlives_its_session_and_can_still_be_stopped(tmp_path, program):
    """nohup starts a program with SIGHUP ignored: the installer and the backup took it back."""
    def said(*before):
        return subprocess.run([*before, sys.executable, "-c", HUNG_UP.format(program=program)], cwd=tmp_path,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL),   # whatever ours is
                              env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}).stdout.splitlines()
    assert said("nohup") == ["goes on", "told to stop (signal 15)"]
    assert said() == ["told to stop (signal 1)"]   # the control: without it the drop ends the run


def test_a_line_that_no_terminal_is_left_for_ends_nothing(monkeypatch):
    def gone(*args, **kwargs):
        raise OSError(5, "Input/output error")
    monkeypatch.setattr("builtins.print", gone)
    cli.say("starting what it stopped")


def test_an_installer_run_that_finishes_ends_the_pause_a_killed_backup_left(records, log):
    """And no restore's: that one is to be run again, and the run says so."""
    version, _ = records
    version.write_text("0.1.0\n")

    def rerun(record):
        said = []
        upgrade.BACKUP_PAUSE_RECORD.write_text(json.dumps(record))
        assert cli.finish(upgrade.Plan("reprove", (0, 1, 0), (0, 1, 0)), Path("/release"), lambda: 0,
                          said.append, log, systemd=Systemd([], active=())) == 0
        return "\n".join(said)

    rerun({"by": "backup"})
    assert not upgrade.BACKUP_PAUSE_RECORD.exists()
    restores = {"by": "restore", "stamp": "20261001T120000Z"}
    assert "maildivvy-backup --restore 20261001T120000Z" in rerun(restores)
    assert json.loads(upgrade.BACKUP_PAUSE_RECORD.read_text()) == restores


def test_a_re_run_of_the_same_version_takes_no_backup(records, log, monkeypatch):
    version, unfinished = records
    version.write_text("0.1.0\n")
    monkeypatch.setattr(upgrade, "upgrade", lambda *a, **k: pytest.fail("a re-run is no upgrade"))
    assert cli.finish(upgrade.Plan("reprove", (0, 1, 0), (0, 1, 0)), Path("/release"), lambda: 0,
                      lambda line: None, log) == 0
    assert version.read_text() == "0.1.0\n" and not unfinished.exists()
