"""The backup's own decisions, kept in plain functions: names, retention, judging a dump
and the fetch state by what they hold, the pause around them, and the order of a run.

The real pg_dump, pg_restore, systemd and the unit's sandbox are driven on the test VM;
here each of them is a recorder, so what is proved
is the logic between them.
"""

import datetime
import hashlib
import io
import json
import os
import signal
import stat
import subprocess
import tarfile
from types import SimpleNamespace

import pytest

from maildivvy.backup import archive, pause, run, status
from maildivvy.fanout import pass_, provider
from maildivvy.fetch import runner
from maildivvy.lib import config, flocks, schema, store

UTC = datetime.timezone.utc

# What pg_restore --list printed for the installed schema (measured on the test VM,
# PostgreSQL 18.6): a TABLE line per table, and TABLE DATA and ACL lines that are not.
LISTING = """\
;
; Archive created at 2026-09-23 09:30:00 UTC
;
3726; 0 0 ACL public FUNCTION check_grants() maildivvy_owner
225; 1259 16480 TABLE public account maildivvy_owner
3729; 0 0 ACL public TABLE account maildivvy_owner
3730; 0 0 ACL public COLUMN account.id maildivvy_owner
235; 1259 16604 TABLE public audit maildivvy_owner
223; 1259 16448 TABLE public domain maildivvy_owner
3601; 0 16480 TABLE DATA public account maildivvy_owner
3602; 0 16604 TABLE DATA public audit maildivvy_owner
3603; 0 16448 TABLE DATA public domain maildivvy_owner
"""

SCRIPT = """\
--
-- PostgreSQL database dump
--
SET statement_timeout = 0;
COPY public.account (id, login, password_hash) FROM stdin;
1\tivan\t$6$x
2\tolga\t$6$y
\\.

COPY public.audit (id, at, detail) FROM stdin;
\\.

COPY public."domain" (id, label) FROM stdin;
1\tlittle\\nwith a newline, escaped
\\.

"""


# --- names: UTC, sortable, and nothing that only looks like a dump ----------


def test_a_run_is_named_by_its_utc_moment_whatever_the_machines_zone():
    kyiv = datetime.timezone(datetime.timedelta(hours=3))
    moment = datetime.datetime(2026, 9, 23, 3, 30, 5, tzinfo=kyiv)
    assert archive.stamp_of(moment) == "20260923T003005Z"
    assert archive.STAMP.fullmatch(archive.stamp_of(moment))


def test_a_moment_with_no_zone_is_refused_rather_than_guessed():
    with pytest.raises(ValueError, match="zone"):
        archive.stamp_of(datetime.datetime(2026, 9, 23, 3, 30, 5))


def test_only_complete_runs_count_as_runs():
    names = ["20260921T000000Z", ".20260923T000000Z.partial", ".lock", "20260922T000000Z",
             "notes.txt", "20260920T000000Z.old"]
    assert archive.complete_runs(names) == ["20260921T000000Z", "20260922T000000Z"]


# --- retention by count, never by age ---------------------------------------------

LATER = datetime.datetime(2026, 9, 30, tzinfo=UTC)   # after every run named here


def test_the_newest_runs_are_kept_by_count_and_the_rest_named_for_removal():
    names = [f"202609{day:02d}T000000Z" for day in range(1, 12)] + [".x.partial", ".lock"]
    assert archive.beyond_keep(names, 8, LATER) == ["20260901T000000Z", "20260902T000000Z",
                                             "20260903T000000Z"]


def test_a_machine_that_stopped_for_a_fortnight_keeps_every_one_of_its_last_runs():
    """Age-based deletion would remove all of these on the same day; count keeps them."""
    old = [f"202608{day:02d}T000000Z" for day in range(1, 9)]
    assert archive.beyond_keep(old, 8, LATER) == []


def test_the_run_an_upgrade_holds_is_neither_counted_nor_named_for_removal():
    names = [f"202609{day:02d}T000000Z" for day in range(1, 5)]
    assert archive.beyond_keep(names, 1, LATER, held="20260901T000000Z") == ["20260902T000000Z", "20260903T000000Z"]
    assert archive.beyond_keep(names, 1, LATER, held=None) == names[:-1]


def test_the_newest_run_marked_store_copied_is_the_pair(tmp_path):
    for name in ["20260901T000000Z", "20260902T000000Z", "20260903T000000Z", ".x.partial"]:
        (tmp_path / name).mkdir()
    assert archive.newest_paired(tmp_path, LATER) is None
    for name in ["20260901T000000Z", "20260902T000000Z", ".x.partial"]:
        (tmp_path / name / archive.PAIRED).touch()
    assert archive.newest_paired(tmp_path, LATER) == "20260902T000000Z"


def test_a_run_made_while_the_clock_ran_ahead_is_the_oldest_once_it_is_set_right(tmp_path):
    """Its name put it above every real run for a year: retention kept it in place of one, and
    it was the run named to restore from, over a store of another day."""
    backup, said = machine(tmp_path, [], store_copy="copy-the-store", keep=2), []
    backup.say = said.append
    right, backup.now = backup.now, lambda: datetime.datetime(2027, 9, 23, tzinfo=UTC)
    assert backup.take() == 0   # nothing says that the clock is wrong yet
    ahead = "20270923T000000Z"
    assert json.loads(backup.paths.status.read_text())["newest_store_copied"] == ahead
    said.clear()
    backup.now, backup.store_copy = right, lambda command, stamp: 3
    assert backup.take() == 1
    # the only one with a store copy is still named, and kept, however wrong its date
    assert json.loads(backup.paths.status.read_text())["newest_store_copied"] == ahead
    assert any(ahead in line and "ahead of the clock" in line for line in said), said
    backup.store_copy = lambda command, stamp: 0
    assert backup.take() == 0
    paired = json.loads(backup.paths.status.read_text())
    assert paired["newest_store_copied"] == paired["stamp"] < ahead
    assert backup.restore(ahead) == 0   # named, it is restored as any other
    assert backup.take() == 0
    assert archive.complete_runs(os.listdir(backup.paths.backups)) == [paired["stamp"], "20260923T000002Z"]


def test_a_run_is_kept_though_the_clock_was_set_back_while_it_was_taken(tmp_path):
    backup = machine(tmp_path, [], keep=1)
    assert backup.take() == 0
    moments = iter([datetime.datetime(2027, 9, 23, tzinfo=UTC)])
    backup.now = lambda: next(moments, datetime.datetime(2026, 9, 24, tzinfo=UTC))
    assert backup.take() == 0
    assert archive.complete_runs(os.listdir(backup.paths.backups)) == ["20270923T000000Z"]


@pytest.mark.parametrize("keep", [0, -1])
def test_keeping_nothing_is_refused(keep):
    with pytest.raises(ValueError):
        archive.beyond_keep(["20260901T000000Z"], keep, LATER)


# --- the dump judged by content, never by size ------------------------------------


def test_the_tables_are_read_off_the_listing_and_nothing_else_counts_as_one():
    assert archive.tables_listed(LISTING) == {"account", "audit", "domain"}


def test_the_rows_are_counted_off_the_decoded_dump_one_line_each():
    counted = archive.rows_counted(io.StringIO(SCRIPT))
    assert counted == {"account": 2, "audit": 0, "domain": 1}


def test_a_copy_block_that_never_ends_is_a_dump_cut_short():
    cut = "COPY public.account (id) FROM stdin;\n1\n2\n"
    with pytest.raises(archive.BackupError, match="account"):
        archive.rows_counted(io.StringIO(cut))


def test_a_dump_holding_every_table_with_the_snapshots_rows_is_good():
    expected = {"account": 2, "audit": 0, "domain": 1}
    assert archive.dump_problems(expected, {"account", "audit", "domain"}, expected) == []


def test_a_dump_missing_a_table_or_a_row_is_refused_by_name():
    expected = {"account": 2, "audit": 0, "domain": 1}
    problems = archive.dump_problems(expected, {"account", "audit"},
                                     {"account": 1, "audit": 0})
    assert any("domain" in p and "not in the dump" in p for p in problems)
    assert any("account" in p and "2" in p and "1" in p for p in problems)


def test_a_database_with_no_tables_is_never_judged_a_good_dump():
    """An empty expectation compared with an empty dump agrees - and proves nothing."""
    assert archive.dump_problems({}, set(), {}) != []


# --- the fetch state: every file, byte for byte --------------------------


def state_tree(tmp_path):
    root = tmp_path / "fetch"
    (root / "5").mkdir(parents=True)
    (root / "5" / "uidls").write_text("# mpop\n 1 pop.example.org ivan\nabc 1757000000\n")
    (root / "5" / "mpoprc").write_text("account default\n")
    os.chmod(root, 0o700)
    os.chmod(root / "5", 0o700)
    for name in ("uidls", "mpoprc"):
        os.chmod(root / "5" / name, 0o600)
    return root


def test_the_state_archive_lists_every_file_of_the_state_with_its_owner_mode_and_bytes(tmp_path):
    root = state_tree(tmp_path)
    tar = tmp_path / "fetch.tar"
    archive.write_state(root, tar)
    entries = archive.tar_entries(tar)
    assert entries == archive.state_entries(root)
    by_name = {entry[0]: entry for entry in entries}
    assert set(by_name) == {"fetch", "fetch/5", "fetch/5/mpoprc", "fetch/5/uidls"}
    uidls = by_name["fetch/5/uidls"]
    assert uidls[1:4] == ("file", 0o600, os.getuid())
    assert uidls[-1] == hashlib.sha256((root / "5" / "uidls").read_bytes()).hexdigest()


def test_a_state_archive_short_of_a_file_is_told_apart_from_a_whole_one(tmp_path):
    """The predecessor's failure: a 45-byte archive of nothing, after the dump was written."""
    root = state_tree(tmp_path)
    tar = tmp_path / "fetch.tar"
    with tarfile.open(tar, "w") as out:
        out.add(root, arcname="fetch", recursive=False)
    problems = archive.state_problems(archive.state_entries(root), archive.tar_entries(tar))
    assert any("fetch/5/uidls" in p for p in problems)


def test_a_changed_byte_in_the_state_is_a_problem(tmp_path):
    root = state_tree(tmp_path)
    tar = tmp_path / "fetch.tar"
    archive.write_state(root, tar)
    (root / "5" / "uidls").write_text("# mpop\n 1 pop.example.org ivan\nabd 1757000000\n")
    problems = archive.state_problems(archive.state_entries(root), archive.tar_entries(tar))
    assert problems and "fetch/5/uidls" in problems[0]


def test_a_missing_state_directory_fails_the_run_and_is_never_a_warning(tmp_path):
    with pytest.raises(archive.BackupError, match="no fetch state"):
        archive.state_entries(tmp_path / "fetch")
    with pytest.raises(archive.BackupError, match="no fetch state"):
        archive.write_state(tmp_path / "fetch", tmp_path / "fetch.tar")


def test_the_state_comes_back_as_it_was_taken(tmp_path):
    root = state_tree(tmp_path)
    tar = tmp_path / "fetch.tar"
    archive.write_state(root, tar)
    restored = archive.extract_state(tar, tmp_path / "staged")
    assert restored == tmp_path / "staged" / "fetch"
    assert archive.state_entries(restored) == archive.state_entries(root)
    assert stat.S_IMODE(os.stat(restored / "5" / "uidls").st_mode) == 0o600


def test_an_archive_reaching_outside_its_directory_is_refused(tmp_path):
    tar = tmp_path / "evil.tar"
    with tarfile.open(tar, "w") as out:
        data = b"x"
        info = tarfile.TarInfo("fetch/../../escaped")
        info.size = len(data)
        out.addfile(info, io.BytesIO(data))
    with pytest.raises(Exception):  # noqa: B017 - refused, whichever way the archive module says it
        archive.extract_state(tar, tmp_path / "staged")
    assert not (tmp_path / "escaped").exists()


# --- the pause -----------------------------------------------------------------------------


class Systemd:
    """systemctl as a recorder: which timers are active, which are not installed at all,
    and what each service is doing. `calls` is every unit stopped or started."""

    def __init__(self, active=pause.TIMERS, busy=None, fail_start=(), missing=()):
        self.timers = set(active)
        self.busy = dict(busy or {})     # service -> how many more polls it stays busy
        self.fail_start = set(fail_start)
        self.missing = set(missing)      # units systemd has never been given
        self.calls = []

    def installed(self, unit):
        return unit not in self.missing

    def start(self, unit):
        self.calls.append(("start", unit))
        if unit in self.fail_start:
            raise pause.SystemdError(f"could not start {unit}")
        self.timers.add(unit)

    def stop(self, unit):
        self.calls.append(("stop", unit))
        self.busy[unit] = 0

    def busy_with(self, unit):
        left = self.busy.get(unit, 0)
        if left:
            self.busy[unit] = left - 1
        return bool(left)


def quiet(*_):
    pass


BY_BACKUP = {"by": "backup"}


def test_collection_is_held_by_the_record_before_anything_is_waited_for_until_the_block_ends(tmp_path):
    """No unit starts under the record (its `ConditionPathExists=!`). Written after the wait, it
    would let a tick between the two start a fetch under the dump."""
    record, seen = tmp_path / "paused.json", []

    class Watched(Systemd):
        def busy_with(self, unit):
            seen.append((unit, record.exists()))
            return False

    systemd = Watched()
    with pause.paused(systemd, quiet, quiet, record, BY_BACKUP):
        assert pause.read(record) == BY_BACKUP and record.stat().st_mode & 0o777 == 0o644
    assert seen == [(service, True) for service in pause.SERVICES]
    assert not record.exists() and systemd.calls == []


def test_a_run_already_going_is_waited_for_and_never_cut_short(tmp_path):
    """A fetch holds its mailbox's lock and may run fifteen minutes: the record keeps a new
    run out, not that one, so the dump waits until neither service is doing anything."""
    systemd = Systemd(busy={"maildivvy-fetch.service": 3, "maildivvy-pass.service": 1})
    slept, said = [], []
    with pause.paused(systemd, slept.append, said.append, tmp_path / "paused.json", BY_BACKUP):
        assert systemd.busy == {"maildivvy-fetch.service": 0, "maildivvy-pass.service": 0}
    assert len(slept) == 3 and systemd.calls == []
    assert any("maildivvy-fetch.service" in line for line in said)


@pytest.mark.parametrize("service", ["maildivvy-requests.service", "maildivvy-snapshot.service"])
def test_a_refetch_beside_the_pass_and_a_snapshots_slice_are_waited_for_too(tmp_path, service):
    """The pass's timer starts the requests unit too, and a refetch there writes the fetch
    state the backup takes; a slice writes into the store and onto its row for up to ten
    minutes."""
    systemd, slept, said = Systemd(busy={service: 2}), [], []
    with pause.paused(systemd, slept.append, said.append, tmp_path / "paused.json", BY_BACKUP):
        assert systemd.busy == {service: 0}
    assert len(slept) == 2 and said == [f"waiting for {service} to finish its run"]


@pytest.fixture
def by_hand(tmp_path, monkeypatch):
    """Where a program started by hand looks for a pause, and what it holds while it writes."""
    monkeypatch.setattr(pause, "BACKUP_RECORD", tmp_path / "paused.json")
    monkeypatch.setattr(pause, "UPGRADE_RECORD", tmp_path / "upgrade-paused.json")
    monkeypatch.setattr(pause, "WRITERS", tmp_path)
    return tmp_path


@pytest.mark.parametrize("program, argv, refused", [
    (runner, [], 0), (runner, ["--only", "2"], 75), (runner, ["--snapshot"], 0),
    (pass_, [], 0), (pass_, ["--provider-requests"], 0), (pass_, ["--only", "alpha", "--uid", "7"], 75)])
def test_a_run_by_hand_holds_a_pause_off_while_it_writes_and_begins_under_none(
        by_hand, monkeypatch, capsys, program, argv, refused):
    """A pause waited for its units alone: a fetch or a pass started from a shell went on
    inside it, and could begin in the middle of a restore. A skipped start is no failure, as
    for the units; an act on one named thing that was not done is one."""
    at_work = []

    def connect(*_args, **_kwargs):
        at_work.append(flocks.holders(by_hand))
        raise config.ConfigError("far enough")

    monkeypatch.setattr(program.db, "connect", connect)
    assert program.main(argv) == program.EX_CONFIG and at_work == [[os.getpid()]]
    assert flocks.holders(by_hand) == []
    capsys.readouterr()
    for record, who in ((pause.BACKUP_RECORD, "a backup or a restore"), (pause.UPGRADE_RECORD, "an upgrade")):
        pause.write_record(record, BY_BACKUP)
        assert program.main(argv) == refused and len(at_work) == 1
        said = capsys.readouterr().err
        assert f"{who} paused the machine ({record})" in said and "nothing was done" in said
        pause.remove(record)


def test_the_fetch_a_request_runs_goes_on_under_a_pause_that_waits_for_the_request(by_hand, monkeypatch):
    """The pause waits for the requests' run, which waits for this one. Refused here, a check
    of a password asked for as the night's backup began would have failed."""
    monkeypatch.setattr(runner.db, "connect", lambda *a, **k: (_ for _ in ()).throw(config.ConfigError("ran")))
    ran = []
    monkeypatch.setattr(provider.subprocess, "run", lambda argv, **kw: ran.append(argv))
    provider.run_runner(SimpleNamespace(fetch_runner="maildivvy-fetch"), ["--only", "2"], 1, "the fetch")
    pause.write_record(pause.BACKUP_RECORD, BY_BACKUP)
    assert runner.main(ran[0][1:]) == runner.EX_CONFIG   # it went on


def test_a_timer_the_operator_had_stopped_stays_stopped(tmp_path):
    systemd = Systemd(active={"maildivvy-pass.timer"})
    with pause.paused(systemd, quiet, quiet, tmp_path / "paused.json", BY_BACKUP):
        pass
    assert systemd.timers == {"maildivvy-pass.timer"}


def test_collection_resumes_even_when_what_ran_inside_the_pause_failed(tmp_path):
    record = tmp_path / "paused.json"
    with pytest.raises(RuntimeError, match="the dump broke"):
        with pause.paused(Systemd(), quiet, quiet, record, BY_BACKUP):
            raise RuntimeError("the dump broke")
    assert not record.exists()


def test_a_timer_refused_for_starting_too_often_is_cleared_and_started_again():
    """Measured on systemd 259: a unit started five times in ten seconds is refused
    `start-limit-hit`, and a timer refused that way stays stopped - collection with it.
    The limit protects nothing on a timer, so the resume clears it and tries once more."""
    calls = []

    def run(argv, **kwargs):
        calls.append(argv[1:])
        refused = argv[1] == "start" and calls.count(argv[1:]) == 1
        return type("Done", (), {"returncode": 1 if refused else 0, "stdout": "",
                                 "stderr": "Job failed." if refused else ""})()

    pause.Systemd(run=run).start("maildivvy-fetch.timer")
    assert calls == [["start", "maildivvy-fetch.timer"], ["reset-failed", "maildivvy-fetch.timer"],
                     ["start", "maildivvy-fetch.timer"]]


def test_a_unit_systemd_reads_as_not_found_is_one_never_installed():
    shown = {"maildivvy-fetch.timer": "loaded\n", "maildivvy-snapshot.timer": "not-found\n"}
    asked = []

    def run(argv, **kwargs):
        asked.append(argv[1:])
        return type("Done", (), {"returncode": 0, "stdout": shown[argv[-1]], "stderr": ""})()

    systemd = pause.Systemd(run=run)
    assert systemd.installed("maildivvy-fetch.timer")
    assert not systemd.installed("maildivvy-snapshot.timer")
    assert asked[0] == ["show", "-p", "LoadState", "--value", "maildivvy-fetch.timer"]


@pytest.mark.parametrize("answer, at_boot", [("enabled\n", True), ("disabled\n", False), ("static\n", False),
                                             ("enabled-runtime\n", False), ("not-found\n", False)])
def test_a_boot_starts_the_units_systemd_reads_as_enabled_and_no_other(answer, at_boot):
    def run(argv, **kwargs):
        assert argv == ["systemctl", "is-enabled", "postfix.service"]
        return type("Done", (), {"returncode": 0, "stdout": answer, "stderr": ""})()
    assert pause.Systemd(run=run).enabled("postfix.service") is at_boot


def killed(paths):
    """What a run that dies inside its pause leaves: the record, and no lock."""
    pause.write_record(paths.paused, BY_BACKUP)


def test_a_run_killed_inside_the_pause_is_ended_by_its_units_stop_or_by_the_next_run(tmp_path):
    """A SIGKILLed backup never reaches its `finally`. Its record holds collection until the
    unit's ExecStopPost removes it, or, for a run by hand, the next run does."""
    backup = machine(tmp_path, [])
    killed(backup.paths)
    assert resume(backup) == 0 and not backup.paths.paused.exists()
    killed(backup.paths)
    assert backup.take() == 0 and not backup.paths.paused.exists()
    # after an ordinary run there is nothing to end, on a machine with no run directory either
    assert resume(backup) == 0
    assert run.resume(backup.systemd, tmp_path / "none", backup.paths.paused, quiet) == 0


@pytest.mark.parametrize("ended_by", ["the unit's stop", "the next run", "a restore"])
def test_the_store_copy_a_killed_run_left_going_is_stopped_before_its_pause_ends(tmp_path, ended_by):
    """The copy runs in a unit of its own, which a kill of the backup leaves going: collection
    started beside it, and the copy held mail its dump does not know."""
    backup = machine(tmp_path, [])
    assert backup.take() == 0 and backup.systemd.calls == []   # the control: none to stop
    killed(backup.paths)
    backup.systemd.busy = {run.STORE_COPY_UNIT: 100}
    held, stop = [], backup.systemd.stop
    backup.systemd.stop = lambda unit: (stop(unit), held.append(backup.paths.paused.exists()))
    assert {"the unit's stop": lambda: resume(backup), "the next run": backup.take,
            "a restore": lambda: backup.restore("20260923T000000Z")}[ended_by]() == 0
    assert backup.systemd.calls == [("stop", run.STORE_COPY_UNIT)] and held == [True]
    assert not backup.paths.paused.exists()


def test_a_run_by_hand_keeps_its_store_copy_when_the_unit_beside_it_stops(tmp_path):
    backup = machine(tmp_path, [])
    killed(backup.paths)
    backup.systemd.busy = {run.STORE_COPY_UNIT: 100}
    with run.Lock(backup.paths.backups / run.LOCK):
        assert backup.take() == 1 and resume(backup) == 0
    assert backup.systemd.calls == [] and backup.paths.paused.exists()


# what 0.5 left: its pause stopped the timers, and only its record says which
OF_0_5 = {"by": "backup", "timers": ["maildivvy-fetch.timer", "maildivvy-pass.timer"]}


@pytest.mark.parametrize("ended_by", ["the unit's stop", "the next run"])
def test_the_timers_0_5_stopped_for_a_pause_are_started_while_its_record_still_holds_them(tmp_path, ended_by):
    """An upgrade from 0.5 runs 0.5's backup, which stops the timers and leaves them to the
    upgrade. One that a person had stopped is not named, and stays stopped."""
    backup = machine(tmp_path, [])
    backup.systemd = Systemd(active=())
    start = backup.systemd.start
    backup.systemd.start = lambda unit: (start(unit), held.append(backup.paths.paused.exists()))
    held = []
    pause.write_record(backup.paths.paused, OF_0_5)
    assert (resume(backup) if ended_by == "the unit's stop" else backup.take()) == 0
    assert backup.systemd.timers == set(OF_0_5["timers"]) and held == [True, True]
    assert not backup.paths.paused.exists()


def test_a_timer_0_5_stopped_that_will_not_start_keeps_its_record_and_the_other_starts(tmp_path):
    """Removed, the record would take the only word of the stopped timer with it."""
    backup, said = machine(tmp_path, []), []
    backup.systemd = Systemd(active=(), fail_start={"maildivvy-fetch.timer"})
    pause.write_record(backup.paths.paused, OF_0_5)
    assert resume(backup, said.append) == 1 and backup.take() == 1
    assert pause.read(backup.paths.paused) == OF_0_5
    assert backup.systemd.timers == {"maildivvy-pass.timer"}
    assert any("could not resume maildivvy-fetch.timer" in line for line in said)
    backup.systemd.fail_start.clear()
    assert resume(backup) == 0 and backup.systemd.timers == set(OF_0_5["timers"])
    # a timer that is not installed is none to start
    backup.systemd = Systemd(active=(), missing={"maildivvy-fetch.timer"})
    pause.write_record(backup.paths.paused, OF_0_5)
    assert resume(backup) == 0 and backup.systemd.timers == {"maildivvy-pass.timer"}


# --- one run, in order ----------------------------------------------------


# what this tree's programs ship, which a restore compares a run's schema with
SHIPPED = [m.version for m in schema.migrations()]


class Database:
    """pg_dump and pg_restore as a recorder, writing files a judge can read. `record` is the
    pause's: an act taken without it is recorded as one with collection on."""

    def __init__(self, calls, rows=None, listed=None, fail=None, migrations=None, record=None):
        self.calls = calls
        self.record = record
        self.rows = rows or {"account": 2, "audit": 0, "domain": 1}
        self.listed = listed
        self.fail = fail
        self.held_migrations = SHIPPED if migrations is None else migrations

    def migrations(self, path):
        return list(self.held_migrations)

    def act(self, name):
        self.calls.append(name if self.record is None or self.record.exists() else f"{name}, collection on")

    def dump(self, path):
        self.act("dump")
        path.write_bytes(b"PGDMP")
        if self.fail == "dump":
            raise archive.BackupError("pg_dump exited 1")
        return dict(self.rows)

    def listing(self, path):
        tables = self.listed if self.listed is not None else self.rows
        return "".join(f"1; 1259 1 TABLE public {name} maildivvy_owner\n" for name in tables)

    def script(self, path):
        return io.StringIO("".join(
            f"COPY public.{name} (id) FROM stdin;\n" + "1\n" * rows + "\\.\n"
            for name, rows in self.rows.items()))

    def restore(self, path):
        self.act("restore")
        if self.fail == "restore":
            raise run.NotRestored("pg_restore exited 1, nothing was restored")


def resume(backup, say=quiet):
    """The backup unit's ExecStopPost."""
    return run.resume(backup.systemd, backup.paths.backups, backup.paths.paused, say)


def machine(tmp_path, calls, store_copy=None, copy_exit=0, keep=8, **database):
    backups = tmp_path / "backups"
    backups.mkdir(mode=0o700)
    paths = run.Paths(backups=backups, fetch=state_tree(tmp_path),
                      status=tmp_path / "status" / "status.json", held=tmp_path / "upgrade-held",
                      version=tmp_path / "version")
    paths.status.parent.mkdir()
    paths.version.write_text("0.3.0\n")

    def copy(command, stamp):
        calls.append(f"store copy {command} {stamp}" + ("" if paths.paused.exists() else ", collection on"))
        # the pair it makes: the dump it copies alongside is already in place
        calls.append(sorted(p.name for p in backups.iterdir() if not p.name.startswith(".")))
        return copy_exit

    moments = iter(datetime.datetime(2026, 9, 23, 0, 0, s, tzinfo=UTC) for s in range(60))
    return run.Backup(paths=paths, settings=run.Settings(keep=keep, store_copy=store_copy),
                      systemd=Systemd(), database=Database(calls, record=paths.paused, **database),
                      store_copy=copy, now=lambda: next(moments), sleep=quiet, say=quiet)


def test_a_run_pauses_takes_the_dump_and_the_state_then_the_store_copy_then_resumes(tmp_path):
    calls = []
    backup = machine(tmp_path, calls, store_copy="copy-the-store")
    assert backup.take() == 0
    assert calls == ["dump", "store copy copy-the-store 20260923T000000Z", ["20260923T000000Z"]]
    assert not backup.paths.paused.exists()
    taken = backup.paths.backups / "20260923T000000Z"
    assert sorted(p.name for p in taken.iterdir()) == sorted(
        [archive.DUMP, archive.MANIFEST, archive.STATE, archive.PAIRED])


def test_a_run_and_everything_in_it_is_readable_by_root_alone(tmp_path):
    backup = machine(tmp_path, [])
    assert backup.take() == 0
    taken = backup.paths.backups / "20260923T000000Z"
    assert stat.S_IMODE(taken.stat().st_mode) == 0o700
    assert {stat.S_IMODE(p.stat().st_mode) for p in taken.iterdir()} == {0o600}


def test_a_failed_dump_leaves_nothing_that_looks_like_one_and_collection_resumes(tmp_path):
    calls = []
    backup = machine(tmp_path, calls, fail="dump")
    assert backup.take() == 1
    assert list(backup.paths.backups.iterdir()) == [backup.paths.backups / ".lock"]
    assert not backup.paths.paused.exists()
    assert not backup.paths.status.exists()


def test_a_dump_short_of_a_table_is_not_renamed_into_place(tmp_path):
    backup = machine(tmp_path, [], listed={"account": 2, "audit": 0})
    assert backup.take() == 1
    assert archive.complete_runs(os.listdir(backup.paths.backups)) == []


def test_a_run_with_no_fetch_state_fails_after_the_dump_and_keeps_no_dump(tmp_path):
    calls = []
    backup = machine(tmp_path, calls)
    for child in sorted(backup.paths.fetch.rglob("*"), reverse=True):
        child.unlink() if child.is_file() else child.rmdir()
    backup.paths.fetch.rmdir()
    assert backup.take() == 1
    assert "dump" in calls
    assert archive.complete_runs(os.listdir(backup.paths.backups)) == []
    assert not backup.paths.paused.exists()


def test_a_store_copy_that_fails_fails_the_run_but_keeps_the_dump_and_resumes(tmp_path):
    calls = []
    backup = machine(tmp_path, calls, store_copy="false", copy_exit=3)
    assert backup.take() == 1
    assert archive.complete_runs(os.listdir(backup.paths.backups)) == ["20260923T000000Z"]
    assert not backup.paths.paused.exists()
    assert json.loads(backup.paths.status.read_text())["store_copy"] == "failed, exit 3"


def test_a_run_ended_in_its_store_copy_is_the_one_the_status_names(tmp_path):
    """The unit's timeout ends a copy that hangs, and a kill any run: the dump is in place by
    then, and the status went on naming the run before, whose copy had succeeded."""
    backup = machine(tmp_path, [], store_copy="copy-the-store")
    assert backup.take() == 0
    paired = json.loads(backup.paths.status.read_text())["stamp"]
    seen = []

    def hangs(_command, stamp):
        seen.append((stamp, json.loads(backup.paths.status.read_text())))
        raise run.Terminated("told to stop (signal 15)")

    backup.store_copy = hangs
    assert backup.take() == 1
    [(stamp, during)] = seen
    assert stamp != paired
    assert (during["stamp"], during["store_copy"], during["newest_store_copied"]) == (
        stamp, "not finished", paired)
    assert json.loads(backup.paths.status.read_text()) == during   # a kill leaves the same


def test_the_store_copys_command_reaches_its_shell_as_the_operator_wrote_it():
    """systemd would empty `${day}` and halve `$$` before the shell sees them."""
    command = "day=$(date +%F); rsync -aH /srv/maildivvy/store/ /copies/${day}.$$/"
    seen = []

    def ran(argv, **_):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    assert run.store_copy(command, "20260923T000000Z", run=ran) == 0
    options, program = seen[0][:seen[0].index("--")], seen[0][seen[0].index("--") + 1:]
    assert program == ["/bin/sh", "-c", command]
    assert "--expand-environment=no" in options
    assert "--setenv=MAILDIVVY_BACKUP_STAMP=20260923T000000Z" in options


def test_the_store_copy_never_runs_with_the_stores_disk_absent():
    """The boot goes on without the disk; an `rsync --delete` of the empty mount point would
    then empty the copy too."""
    seen = []
    run.store_copy("true", "20260923T000000Z",
                   run=lambda argv, **_: seen.append(argv) or subprocess.CompletedProcess(argv, 0))
    assert f"--property=RequiresMountsFor={store.STORE_ROOT}" in seen[0][:seen[0].index("--")]


def test_with_no_store_copy_configured_nothing_is_run_and_the_status_says_so(tmp_path):
    calls = []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    assert not any(isinstance(c, str) and c.startswith("store copy") for c in calls)
    assert json.loads(backup.paths.status.read_text())["store_copy"] == "none configured"


def test_a_run_removes_the_runs_beyond_the_count_and_a_dead_runs_leftovers(tmp_path):
    backup = machine(tmp_path, [], keep=2)
    (backup.paths.backups / ".20260101T000000Z.partial").mkdir()
    for _ in range(3):
        assert backup.take() == 0
    left = sorted(os.listdir(backup.paths.backups))
    assert left == [".lock", "20260923T000001Z", "20260923T000002Z"]


def test_days_of_a_failing_store_copy_never_remove_the_last_dump_that_has_one(tmp_path):
    """The dump is half of a pair: once the store copy fails every night, the runs that
    follow have no store to restore with, and the count alone would rotate out the last
    one that has."""
    backup = machine(tmp_path, [], store_copy="copy-the-store", keep=8)
    assert backup.take() == 0
    paired = archive.complete_runs(os.listdir(backup.paths.backups))[-1]
    assert (backup.paths.backups / paired / archive.PAIRED).is_file()
    copied = backup.store_copy
    backup.store_copy = lambda command, stamp: 3
    for _ in range(9):
        assert backup.take() == 1
    left = archive.complete_runs(os.listdir(backup.paths.backups))
    assert left[0] == paired and len(left) == 9
    assert [run for run in left if (backup.paths.backups / run / archive.PAIRED).exists()] == [paired]

    backup.store_copy = copied
    for _ in range(2):
        assert backup.take() == 0
    assert paired not in os.listdir(backup.paths.backups)   # a newer pair took its place


def test_the_status_names_the_newest_run_whose_store_copy_succeeded(tmp_path):
    """Health reads the restore point from the status: the runs are root's alone."""
    def newest():
        return json.loads(backup.paths.status.read_text())["newest_store_copied"]

    backup = machine(tmp_path, [], store_copy="copy-the-store")
    backup.store_copy = lambda command, stamp: 3
    assert backup.take() == 1
    assert newest() is None   # failed, and no run before it has a store copy
    backup.store_copy = lambda command, stamp: 0
    assert backup.take() == 0
    paired = json.loads(backup.paths.status.read_text())["stamp"]
    assert newest() == paired
    backup.store_copy = lambda command, stamp: 3
    assert backup.take() == 1
    assert json.loads(backup.paths.status.read_text())["stamp"] != paired
    assert newest() == paired


def test_the_run_a_failed_upgrade_holds_as_its_way_back_outlives_the_count_until_the_hold_ends(tmp_path):
    """The backup from before an upgrade's migrations is the only one the old version can
    restore: the nightly runs and the retries taken while it is held never remove it."""
    backup = machine(tmp_path, [], keep=1)
    assert backup.take() == 0
    backup.paths.held.write_text("20260923T000000Z\n")
    for _ in range(2):
        assert backup.take() == 0
    assert sorted(os.listdir(backup.paths.backups)) == [".lock", "20260923T000000Z", "20260923T000002Z"]
    backup.paths.held.unlink()   # an upgrade finished
    assert backup.take() == 0
    assert sorted(os.listdir(backup.paths.backups)) == [".lock", "20260923T000003Z"]


def test_the_backup_and_the_upgrade_read_one_hold_and_one_backups_pause():
    from maildivvy.installer import upgrade
    assert run.Paths().held == upgrade.HELD
    assert run.Paths().paused == upgrade.BACKUP_PAUSE_RECORD and run.Paths().backups == upgrade.BACKUPS
    # and what a program started by hand looks for, and holds, is what they write and wait for
    assert (pause.BACKUP_RECORD, pause.UPGRADE_RECORD) == (run.Paths().paused, upgrade.PAUSE_RECORD)
    assert pause.WRITERS == run.Paths().fetch


def test_a_record_that_cannot_be_looked_for_is_read_as_a_pause(tmp_path):
    closed = tmp_path / "closed"
    closed.mkdir()
    assert pause.recorded(closed / "paused.json", tmp_path / "none") is None   # the control
    closed.chmod(0)
    try:
        assert "a backup or a restore paused" in pause.recorded(closed / "paused.json", tmp_path / "none")
    finally:
        closed.chmod(0o700)


def test_the_status_names_the_newest_run_and_what_it_held(tmp_path):
    backup = machine(tmp_path, [])
    assert backup.take() == 0
    written = json.loads(backup.paths.status.read_text())
    assert written["stamp"] == "20260923T000000Z"
    assert (written["tables"], written["rows"], written["state_entries"]) == (3, 3, 4)
    assert stat.S_IMODE(backup.paths.status.stat().st_mode) == 0o644
    assert status.problem(backup.paths.status) is None


def test_a_restore_puts_back_the_database_and_the_state_of_one_run_together(tmp_path):
    calls = []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    taken = archive.state_entries(backup.paths.fetch)
    (backup.paths.fetch / "5" / "uidls").write_text("moved on\n")
    (backup.paths.fetch / "9").mkdir()
    calls.clear()
    assert backup.restore("20260923T000000Z") == 0
    assert calls == ["restore"] and not backup.paths.paused.exists()
    assert archive.state_entries(backup.paths.fetch) == taken


def test_a_database_restore_that_fails_leaves_the_state_as_it_was(tmp_path):
    calls = []
    backup = machine(tmp_path, calls, fail="restore")
    backup.database.fail = None
    assert backup.take() == 0
    (backup.paths.fetch / "5" / "uidls").write_text("moved on\n")
    now = archive.state_entries(backup.paths.fetch)
    backup.database.fail = "restore"
    assert backup.restore("20260923T000000Z") == 1
    assert archive.state_entries(backup.paths.fetch) == now
    assert not backup.paths.paused.exists()
    assert [p.name for p in backup.paths.fetch.parent.iterdir() if "restore" in p.name] == []


@pytest.mark.parametrize("signum", [signal.SIGHUP, signal.SIGINT, signal.SIGTERM],
                         ids=["SIGHUP", "SIGINT", "SIGTERM"])
def test_a_run_by_hand_told_to_stop_resumes_collection_on_its_way_out(tmp_path, signum):
    """Run from a shell, the program has no unit's ExecStopPost behind it: an SSH session
    that drops (SIGHUP) or a Ctrl-C (SIGINT) unwinds it through the pause's `finally` as
    systemd's SIGTERM does, instead of leaving collection stopped until the next run."""
    calls = []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    (backup.paths.fetch / "5" / "uidls").write_text("moved on\n")
    now = archive.state_entries(backup.paths.fetch)
    backup.database = ClientDatabase(tmp_path, signal_from="pg_restore", signum=signum)
    handlers = {s: signal.getsignal(s) for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    try:
        signal.signal(signum, signal.SIG_DFL)   # a shell starts what it puts in the background with SIGINT ignored
        run.stop_on_signals()
        assert backup.restore("20260923T000000Z") == 1
    finally:
        for s, handler in handlers.items():
            signal.signal(s, handler)
    assert not backup.paths.paused.exists()
    assert archive.state_entries(backup.paths.fetch) == now


@pytest.fixture
def told_to_stop():
    """The three signals as a shell leaves them to a program, then as the program takes them."""
    stops = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
    before = {s: signal.signal(s, signal.SIG_DFL) for s in stops}
    run.stop_on_signals()
    yield
    for s, handler in before.items():
        signal.signal(s, handler)


@pytest.mark.parametrize("second", [signal.SIGHUP, signal.SIGINT, signal.SIGTERM],
                         ids=["SIGHUP", "SIGINT", "SIGTERM"])
def test_a_second_signal_does_not_cut_off_the_stop_of_the_store_copy(told_to_stop, second):
    """A terminal that closes sends SIGHUP twice, milliseconds apart: the second ended the
    `systemctl stop` the first had begun, and the copy ran on beside collection."""
    acts = []

    def runs(argv, **_):
        if argv[0] == "systemd-run":
            os.kill(os.getpid(), signal.SIGHUP)
        os.kill(os.getpid(), second)
        acts.append(argv)

    with pytest.raises(run.Terminated, match=r"signal 1\)"):
        run.store_copy("copy-the-store", "20260923T000000Z", run=runs)
    assert acts == [["systemctl", "stop", run.STORE_COPY_UNIT]]


def test_a_second_signal_does_not_cut_off_a_restores_way_back(tmp_path, told_to_stop, monkeypatch):
    """Nothing was committed and the live state was going back when the second one came: the
    record stayed, with collection held for a restore that had restored nothing, and what of
    the live state was not back yet was removed."""
    backup = machine(tmp_path, [])
    assert backup.take() == 0
    (backup.paths.fetch / "5" / "uidls").write_text("moved on\n")
    (backup.paths.fetch / "9").mkdir()
    now = archive.state_entries(backup.paths.fetch)
    backup.database = ClientDatabase(tmp_path, signal_from="pg_restore", signum=signal.SIGHUP)
    swap, swaps = backup._swap_state, []

    def swapped(*state):
        swaps.append(state)
        if len(swaps) == 2:   # the way back
            os.kill(os.getpid(), signal.SIGHUP)
        swap(*state)

    monkeypatch.setattr(backup, "_swap_state", swapped)
    assert backup.restore("20260923T000000Z") == 1
    assert len(swaps) == 2
    assert archive.state_entries(backup.paths.fetch) == now
    assert not backup.paths.paused.exists()


def test_the_state_is_the_runs_before_the_database_can_commit(tmp_path):
    """A restore stopped between its two steps must leave the state older than the
    database, never newer: an older state fetches mail again, a newer one skips it."""
    backup = machine(tmp_path, [])
    assert backup.take() == 0
    taken = archive.state_entries(backup.paths.fetch)
    (backup.paths.fetch / "5" / "uidls").write_text("moved on\n")
    seen = []
    backup.database.restore = lambda path: seen.append(archive.state_entries(backup.paths.fetch))
    assert backup.restore("20260923T000000Z") == 0
    assert seen == [taken]


def test_a_restore_stopped_inside_its_commit_leaves_collection_stopped_until_run_again(tmp_path):
    """psql told to stop after the COMMIT was sent: the database may hold either side. The
    state stays the run's, which at worst fetches again, and collection stays stopped until
    the restore is run again."""
    calls, said = [], []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    taken = archive.state_entries(backup.paths.fetch)
    (backup.paths.fetch / "5" / "uidls").write_text("moved on\n")
    backup.database = ClientDatabase(tmp_path, signal_from="psql", signum=signal.SIGTERM)
    backup.say = said.append
    calls.clear()
    handlers = {s: signal.getsignal(s) for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    try:
        run.stop_on_signals()
        assert backup.restore("20260923T000000Z") == 1
    finally:
        for s, handler in handlers.items():
            signal.signal(s, handler)
    assert archive.state_entries(backup.paths.fetch) == taken
    assert backup.paths.paused.exists()
    assert any("--restore 20260923T000000Z" in line for line in said), said
    assert sorted(p.name for p in backup.paths.fetch.parent.iterdir() if p.name.startswith(".")) == []

    backup.database = Database(calls)
    assert backup.restore("20260923T000000Z") == 0
    assert archive.state_entries(backup.paths.fetch) == taken
    assert not backup.paths.paused.exists()


def test_a_restore_stopped_inside_its_state_swap_is_completed_by_a_second_run(tmp_path, monkeypatch):
    calls = []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    taken = archive.state_entries(backup.paths.fetch)
    (backup.paths.fetch / "5" / "uidls").write_text("moved on\n")
    (backup.paths.fetch / "9").mkdir()
    renames, rename = [], os.rename

    def stopped_at_the_second(source, target):
        renames.append(source)
        if len(renames) == 2:
            raise run.Terminated("told to stop (signal 15)")
        rename(source, target)

    monkeypatch.setattr(run.os, "rename", stopped_at_the_second)
    calls.clear()
    assert backup.restore("20260923T000000Z") == 1
    monkeypatch.undo()
    assert "restore" not in calls and backup.paths.paused.exists()

    assert backup.restore("20260923T000000Z") == 0
    assert archive.state_entries(backup.paths.fetch) == taken
    assert not backup.paths.paused.exists()


def torn(tmp_path, calls):
    """A restore stopped after its COMMIT went out: collection left stopped, the record its."""
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    backup.database.restore = lambda path: (_ for _ in ()).throw(
        archive.BackupError("psql exited 2 after the COMMIT was sent"))
    assert backup.restore("20260923T000000Z") == 1
    backup.database = Database(calls)
    calls.clear()
    return backup


def test_a_backup_after_a_torn_restore_is_refused_and_leaves_collection_stopped(tmp_path):
    """Its dump would be the database a restore may not have reached, beside the run's
    state, as the newest run; and its resume would fetch over that pair. It refuses until
    the restore is run again, and names it."""
    calls, said = [], []
    backup = torn(tmp_path, calls)
    backup.say = said.append
    newest = backup.paths.status.read_text()
    assert backup.take() == 1
    assert calls == [] and backup.paths.paused.exists()
    assert backup.paths.status.read_text() == newest
    assert any("maildivvy-backup --restore 20260923T000000Z" in line for line in said), said
    assert sorted(p.name for p in backup.paths.backups.iterdir()) == [".lock", "20260923T000000Z"]

    assert backup.restore("20260923T000000Z") == 0
    assert not backup.paths.paused.exists()
    assert backup.take() == 0 and not backup.paths.paused.exists()


@pytest.mark.parametrize("broken", ["the database is down", "the disk is full", "told to stop"])
@pytest.mark.parametrize("again", ["20260923T000000Z", "20260923T000001Z"])
def test_a_second_restore_that_fails_early_leaves_the_first_ones_hold(
        tmp_path, monkeypatch, broken, again):
    """It changed nothing, so what the first left is still there: the run's fetch state, and
    a database that may not be that run's. Collection started on it would fetch the
    provider's whole window again."""
    calls, said = [], []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0 and backup.take() == 0
    backup.database.restore = lambda path: (_ for _ in ()).throw(
        archive.BackupError("psql exited 2 after the COMMIT was sent"))
    assert backup.restore("20260923T000000Z") == 1
    held = pause.read(backup.paths.paused)
    state = archive.state_entries(backup.paths.fetch)
    calls.clear()

    backup.say = said.append
    backup.database = Database(calls, fail="restore" if broken == "the database is down" else None)
    if broken != "the database is down":
        error = OSError(28, "No space left on device") if "disk" in broken else run.Terminated(broken)
        monkeypatch.setattr(archive, "extract_state", lambda *a: (_ for _ in ()).throw(error))
    assert backup.restore(again) == 1
    monkeypatch.undo()
    # the record names the run whose state is live, whichever the second was asked for
    assert pause.read(backup.paths.paused) == held and held["stamp"] == "20260923T000000Z"
    assert archive.state_entries(backup.paths.fetch) == state
    assert "the fetch state is 20260923T000000Z's" in said[-1]
    assert "maildivvy-backup --restore 20260923T000000Z" in said[-1]
    assert backup.take() == 1 and resume(backup) == 1 and pause.read(backup.paths.paused) == held

    # any restore that completes ends it
    backup.database = Database(calls)
    assert backup.restore(again) == 0
    assert not backup.paths.paused.exists()


def test_the_units_stop_ends_no_pause_a_restore_left_or_is_still_holding(tmp_path):
    """The daily run fails on the lock while a restore by hand runs, and its ExecStopPost
    reads the restore's record; or the restore was torn. Neither is the unit's to end."""
    calls, said = [], []
    backup = torn(tmp_path, calls)
    assert resume(backup, said.append) == 1
    assert calls == [] and backup.paths.paused.exists()
    assert any("maildivvy-backup --restore 20260923T000000Z" in line for line in said), said
    with run.Lock(backup.paths.backups / run.LOCK):
        assert resume(backup, said.append) == 0 and backup.paths.paused.exists()


def test_the_unit_refused_by_a_run_by_hand_leaves_that_runs_pause_alone(tmp_path):
    """Midnight during a long store copy: the unit's run meets the lock and exits 1, and its
    ExecStopPost read the other run's record and started collection under it. The copy,
    marked as paired with its dump, then held mail the dump does not know."""
    said, unit = [], []
    backup = machine(tmp_path, [], store_copy="copy")

    def copy(command, stamp):
        nightly = run.Backup(paths=backup.paths, settings=backup.settings, systemd=backup.systemd,
                             database=backup.database, store_copy=None, now=backup.now,
                             sleep=quiet, say=said.append)
        unit.extend([nightly.take(), resume(backup, said.append)])
        assert backup.paths.paused.exists()
        return 0

    backup.store_copy = copy
    assert backup.take() == 0
    assert unit == [1, 0] and any("another maildivvy-backup is running" in line for line in said)
    assert not backup.paths.paused.exists()
    # the control: a run that was killed holds no lock, and its pause is ended
    killed(backup.paths)
    assert resume(backup) == 0 and not backup.paths.paused.exists()


def test_a_second_restore_that_cannot_write_the_record_leaves_the_first_ones(tmp_path, monkeypatch):
    """The record is what refuses the next backup and names the restore to run again: a run
    that could not even begin its pause does not take it away."""
    calls = []
    backup = torn(tmp_path, calls)
    left = {"by": "restore", "stamp": "20260923T000000Z"}

    def full(record, owner):
        raise OSError("No space left on device")
    monkeypatch.setattr(pause, "write_record", full)
    assert backup.restore("20260923T000000Z") == 1
    assert pause.read(backup.paths.paused) == left and "restore" not in calls


@pytest.mark.parametrize("by, how", [("backup", "take"), ("restore", "restore")])
def test_the_record_says_whose_the_pause_is(tmp_path, by, how):
    backup = machine(tmp_path, [])
    assert backup.take() == 0
    seen = []
    backup.database.dump = backup.database.restore = lambda *a: seen.append(
        pause.read(backup.paths.paused)) or {}
    getattr(backup, how)(*(["20260923T000000Z"] if how == "restore" else []))
    assert seen == [{"by": by} | ({"stamp": "20260923T000000Z"} if by == "restore" else {})]


def test_a_restore_of_a_run_that_is_not_there_changes_nothing(tmp_path):
    calls = []
    backup = machine(tmp_path, calls)
    assert backup.restore("20260101T000000Z") == 1
    assert calls == [] and not backup.paths.paused.exists()


# --- which release took a run, and whether this machine may restore it ----------------------


def manifest_of(backup, stamp):
    return json.loads((backup.paths.backups / stamp / archive.MANIFEST).read_text())


def test_a_runs_manifest_names_the_release_the_schema_and_a_hold_it_was_taken_under(tmp_path):
    backup = machine(tmp_path, [])
    assert backup.take() == 0
    found = manifest_of(backup, "20260923T000000Z")
    assert (found["release"], found["migrations"], found["upgrade_held"]) == ("0.3.0", SHIPPED, None)
    backup.paths.held.write_text("20260923T000000Z\n")
    assert backup.take() == 0
    assert manifest_of(backup, "20260923T000001Z")["upgrade_held"] == "20260923T000000Z"
    backup.paths.version.unlink()   # a first install that has not finished
    assert backup.take() == 0
    assert manifest_of(backup, "20260923T000002Z")["release"] is None


OLDER = SHIPPED[:-1]


@pytest.mark.parametrize("manifest, installed, refused", [
    # the schema the installed programs ship, whichever release took it
    ({"release": "0.3.0", "migrations": SHIPPED}, "0.3.1", None),
    ({"release": "0.3.0", "migrations": SHIPPED, "upgrade_held": "20260101T000000Z"}, "0.3.0", None),
    # the way back from a failed upgrade: its programs may be in place, its version is not
    ({"release": "0.2.1", "migrations": OLDER}, "0.2.1", None),
    # a rebuilt machine on the newest release, a run of an older one
    ({"release": "0.2.1", "migrations": OLDER}, "0.3.0", "install 0.2.1 first"),
    # taken while a failed upgrade held its way back: the new migrations are in it
    ({"release": "0.2.1", "migrations": OLDER, "upgrade_held": "20260101T000000Z"}, "0.2.1",
     "Restore that run"),
    ({"release": None, "migrations": OLDER}, None, "no finished install"),
])
def test_a_run_is_restored_only_on_its_own_schema_or_its_own_release(manifest, installed, refused):
    said = run.not_restorable("20260923T000000Z", manifest, installed, SHIPPED, None)
    assert said is None if refused is None else refused in said


def test_a_restore_on_another_release_and_schema_is_refused_before_it_pauses_anything(tmp_path):
    calls, said = [], []
    backup = machine(tmp_path, calls, migrations=OLDER)
    assert backup.take() == 0
    calls.clear()
    backup.paths.version.write_text("0.3.1\n")
    backup.say = said.append
    assert backup.restore("20260923T000000Z") == 1
    assert calls == [] and "taken by Maildivvy 0.3.0" in said[-1] and "install 0.3.0 first" in said[-1]
    backup.paths.version.write_text("0.3.0\n")   # the release that took it: restored
    assert backup.restore("20260923T000000Z") == 0 and "restore" in calls


def test_the_run_a_failed_upgrade_holds_is_restored_on_a_machine_that_records_no_version(tmp_path):
    """A first install that never finished, put to use and upgraded: neither its run nor the
    machine names a release, and the failed upgrade's programs ship its migrations already.
    The run is the way back the installer printed, and there is no other."""
    calls, said = [], []
    backup = machine(tmp_path, calls, migrations=OLDER)
    backup.paths.version.unlink()
    assert backup.take() == 0
    backup.say = said.append
    assert backup.restore("20260923T000000Z") == 1 and "no finished install" in said[-1]
    backup.paths.held.write_text("20260101T000000Z\n")   # another run is the way back
    assert backup.restore("20260923T000000Z") == 1
    backup.paths.held.write_text("20260923T000000Z\n")
    assert backup.restore("20260923T000000Z") == 0 and "restore" in calls


def test_a_run_from_before_its_manifest_named_a_release_is_restored_with_a_warning(tmp_path):
    calls, said = [], []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    found = backup.paths.backups / "20260923T000000Z" / archive.MANIFEST
    old = {k: v for k, v in json.loads(found.read_text()).items()
           if k not in ("release", "migrations", "upgrade_held")}
    found.write_text(json.dumps(old))
    backup.say = said.append
    assert backup.restore("20260923T000000Z") == 0
    assert "records neither the release nor the schema" in said[0]


@pytest.mark.parametrize("file, digests", [
    (archive.STATE, True), (archive.DUMP, True),
    (archive.STATE, False),   # a run of 0.5.0 or older: its count of the state's entries tells
])
def test_a_run_whose_files_are_not_the_ones_it_wrote_is_refused_before_anything_is_touched(
        tmp_path, monkeypatch, file, digests):
    """The operator's copy of a run, copied back short. ⛔ `tarfile` takes an archive cut
    inside a member's header for a whole one with fewer members, so what it lists agrees
    with what it unpacks."""
    calls, said = [], []
    backup = machine(tmp_path, calls)
    assert backup.take() == 0
    taken = backup.paths.backups / "20260923T000000Z"
    if not digests:
        written = {k: v for k, v in manifest_of(backup, taken.name).items() if k != "sha256"}
        (taken / archive.MANIFEST).write_text(json.dumps(written))
    if file == archive.STATE:
        with tarfile.open(taken / file) as tar:
            last = tar.getmembers()[-1].offset
        os.truncate(taken / file, last)
        assert len(archive.tar_entries(taken / file)) == 3   # of the four, and no error
    else:
        os.truncate(taken / file, 3)
    now = archive.state_entries(backup.paths.fetch)
    calls.clear()
    backup.say = said.append
    monkeypatch.setattr(run.pause, "paused", lambda *_, **__: pytest.fail("collection was paused"))
    assert backup.restore(taken.name) == 1
    assert calls == [] and file in said[-1] and "damaged" in said[-1]
    assert archive.state_entries(backup.paths.fetch) == now


def test_the_schema_is_read_from_the_dumps_own_rows():
    decoded = ["COPY public.account (id) FROM stdin;\n", "0002\tnot a version\n", "\\.\n",
               "COPY public.schema_version (version, name, applied_at) FROM stdin;\n",
               "0002\t0002_x.sql\t2026-01-01\n", "0001\t0001_initial.sql\t2026-01-01\n", "\\.\n"]
    assert archive.migrations_of(decoded) == ["0001", "0002"]
    assert archive.migrations_of([]) == []


def test_the_backup_reads_the_version_file_the_installer_writes():
    from maildivvy.installer import upgrade
    assert run.Paths().version == upgrade.VERSION_FILE


# --- the database restore: what pg_restore decodes goes to psql in one transaction --------------


class ClientDatabase(run.Database):
    """The real restore, with pg_restore and psql replaced by scripts that record."""

    def __init__(self, tmp_path, decode_exit=0, client_fails=False, psql_exit=0,
                 signal_from=None, signum=signal.SIGTERM):
        super().__init__()
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        self.sent = tmp_path / "psql-stdin"
        # the run told to stop while one of its two children works: the child signals us
        stop = {name: f"kill -s {signal.Signals(signum).name[3:]} $PPID\n" if name == signal_from
                else "" for name in ("pg_restore", "psql")}
        (bin_dir / "pg_restore").write_text(
            "#!/bin/sh\n"
            f"echo \"$@\" > {tmp_path / 'pg_restore-argv'}\n"
            "echo 'CREATE TABLE public.account ();'\n"
            + stop["pg_restore"] + f"exit {decode_exit}\n")
        (bin_dir / "psql").write_text(
            f"#!/bin/sh\necho \"$@\" > {tmp_path / 'psql-argv'}\n" + (
                "echo 'psql: error: connection refused' >&2\nexit 2\n" if client_fails
                else f"cat > {self.sent}\n" + stop["psql"] + f"exit {psql_exit}\n"))
        for name in ("pg_restore", "psql"):
            (bin_dir / name).chmod(0o755)
        self.path = f"{bin_dir}:{os.environ['PATH']}"

    def _environment(self):
        return {"PATH": self.path, "PGDATABASE": "maildivvy", "PGUSER": "maildivvy_owner"}


def test_a_restore_replaces_what_the_owner_holds_and_commits_only_a_checked_whole(tmp_path):
    """A migration's objects that the dump does not know (a view over a dumped table) would
    stop pg_restore's own clean: what the owner holds goes first, in the same transaction
    as the restore and the grants' check."""
    database = ClientDatabase(tmp_path)
    database.restore(tmp_path / "database.dump")
    assert "--file=-" in (tmp_path / "pg_restore-argv").read_text().split()
    assert "ON_ERROR_STOP=1" in (tmp_path / "psql-argv").read_text()
    sent = database.sent.read_text()
    order = ["BEGIN;", "DROP OWNED BY CURRENT_USER;", "CREATE TABLE public.account ();",
             "RESET search_path;", "SELECT check_grants();", "COMMIT;"]
    assert [line for line in sent.splitlines() if line] == order


def test_a_dump_that_does_not_decode_to_its_end_is_never_committed(tmp_path):
    database = ClientDatabase(tmp_path, decode_exit=1)
    with pytest.raises(run.NotRestored, match="nothing was restored"):
        database.restore(tmp_path / "database.dump")
    assert "COMMIT" not in database.sent.read_text()


def test_an_error_inside_the_transaction_is_known_to_have_restored_nothing(tmp_path):
    """psql's exit 3 is a statement that failed under ON_ERROR_STOP: the COMMIT never ran,
    or was the statement that failed."""
    with pytest.raises(run.NotRestored, match="psql exited 3"):
        ClientDatabase(tmp_path, psql_exit=3).restore(tmp_path / "database.dump")


def test_a_client_lost_after_the_commit_was_sent_is_not_known_to_have_restored_nothing(tmp_path):
    with pytest.raises(archive.BackupError, match="may or may not") as raised:
        ClientDatabase(tmp_path, psql_exit=2).restore(tmp_path / "database.dump")
    assert not isinstance(raised.value, run.NotRestored)


# --- the settings ----------------------------------------------------------------------------------


def test_the_settings_default_to_eight_runs_and_no_store_copy(tmp_path):
    conf = tmp_path / "backup.conf"
    conf.write_text("# nothing set\n")
    assert run.read_settings(conf) == run.Settings(keep=8, store_copy=None)


def test_the_store_copy_is_the_whole_rest_of_its_line(tmp_path):
    conf = tmp_path / "backup.conf"
    conf.write_text("keep=3\nstore_copy=rsync -aH --delete /srv/maildivvy/store/ /copy/a=b/\n")
    assert run.read_settings(conf) == run.Settings(
        keep=3, store_copy="rsync -aH --delete /srv/maildivvy/store/ /copy/a=b/")


@pytest.mark.parametrize("text", ["keep=0\n", "keep=many\n", "retain=3\n", "keep=2\nkeep=3\n"])
def test_a_setting_that_cannot_be_meant_is_refused(tmp_path, text):
    conf = tmp_path / "backup.conf"
    conf.write_text(text)
    with pytest.raises(archive.BackupError):
        run.read_settings(conf)


# --- what the enable gate reads --------------------------------------------------------


def test_no_status_file_means_no_backup_has_been_taken(tmp_path):
    assert "no backup" in status.problem(tmp_path / "status.json")


@pytest.mark.parametrize("text", ["", "{", "[]", '{"taken_at": "2026-09-23T00:00:00+00:00"}'])
def test_a_status_file_that_names_no_run_is_no_backup(tmp_path, text):
    path = tmp_path / "status.json"
    path.write_text(text)
    assert status.problem(path) is not None


def test_a_client_that_cannot_connect_is_named_as_the_reason(tmp_path):
    with pytest.raises(archive.BackupError, match="psql exited 2.*connection refused"):
        ClientDatabase(tmp_path, client_fails=True).restore(tmp_path / "database.dump")
