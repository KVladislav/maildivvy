"""Every record a program here keeps and reads back is replaced whole, by one helper: the
bytes on the disk before the name is theirs, the name before the write is done, through a
file of the writer's own."""

import datetime
import errno
import os
import stat
import types

import pytest

from maildivvy.backup import pause, status
from maildivvy.fetch import state
from maildivvy.health import data, report, upstream
from maildivvy.installer import settings as installer_settings
from maildivvy.installer import upgrade

NOW = datetime.datetime(2026, 9, 23, 12, 0, tzinfo=datetime.timezone.utc)


def a_report(path, n):
    report.write_json(path, report.Report(NOW + datetime.timedelta(minutes=n), []))


# each writer with the mode its file is to have, whatever the process's mask
WRITERS = {
    "health's report": (a_report, 0o644),
    "the upstream cache": (lambda path, n: upstream.save(path, {"run": n}), 0o644),
    "the ledger's window": (lambda path, n: data.save_window({"run": n}, path), 0o600),
    "the backup's status": (lambda path, n: status.write(path, {"stamp": str(n)}), 0o644),
    "a pause's record": (lambda path, n: pause.write_record(path, {"by": "backup", "n": n}), 0o644),
    "the installed version": (lambda path, n: upgrade._write(path, f"0.{n}.0\n"), 0o644),
    "the installer's settings": (lambda path, n: installer_settings.save(
        path, {"maildivvy_backup_keep": n}), 0o600),
    "a mailbox's fetch state": (lambda path, n: state.write_lists(
        path.parent, path, [], [["h", "u", [f"abc {n}"]]]), 0o600),
}
each_writer = pytest.mark.parametrize(("write", "mode"), WRITERS.values(), ids=WRITERS)


@each_writer
def test_a_record_is_on_the_disk_before_its_name_and_its_name_before_the_write_is_done(
        tmp_path, monkeypatch, write, mode):
    """The installer's settings and a pause's record were not: a pause whose record went with
    the power is no pause, and collection starts over what it held off."""
    path, done = tmp_path / "kept", []
    replace, fsync = os.replace, os.fsync
    monkeypatch.setattr(os, "replace", lambda a, b: (done.append(("rename", str(a))), replace(a, b))[1])
    monkeypatch.setattr(os, "fsync", lambda fd: (done.append(("fsync", os.readlink(f"/proc/self/fd/{fd}"))),
                                                 fsync(fd))[1])
    before = os.umask(0o077)
    try:
        write(path, 1)
    finally:
        os.umask(before)
    beside = done[0][1]
    assert done == [("fsync", beside), ("rename", beside), ("fsync", str(tmp_path))]
    assert os.path.dirname(beside) == str(tmp_path) and beside != str(path)
    assert stat.S_IMODE(path.stat().st_mode) == mode


@each_writer
def test_a_run_that_ends_inside_anothers_write_takes_nothing_from_it(tmp_path, monkeypatch, write, mode):
    """An operator's run beside the timer's: both wrote through one half-written file, so
    the second to rename it found nothing and failed with every check read."""
    path, other, rename = tmp_path / "kept.json", tmp_path / "other.json", os.replace
    write(other, 1)

    def beside(source, target):
        monkeypatch.setattr(os, "replace", rename)
        write(path, 2)   # the other run, from its first byte to its rename
        rename(source, target)

    monkeypatch.setattr(os, "replace", beside)
    write(path, 1)
    assert path.read_text() == other.read_text()   # the last to end is kept, whole
    assert sorted(p.name for p in tmp_path.iterdir()) == ["kept.json", "other.json"]


@each_writer
def test_a_write_that_fails_leaves_the_file_as_it_was_and_nothing_beside_it(tmp_path, monkeypatch, write, mode):
    path = tmp_path / "kept"
    path.write_text("as it was")

    def full(_fd):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(OSError):
        write(path, 1)
    assert path.read_text() == "as it was" and [p.name for p in tmp_path.iterdir()] == ["kept"]


def test_a_pause_that_ended_is_off_the_disk_before_its_program_goes_on(tmp_path, monkeypatch):
    """A power cut right after it brought the record back, and nobody was behind it: nothing
    was collected until the next backup."""
    record, done, fsync = tmp_path / "paused.json", [], os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (done.append((os.readlink(f"/proc/self/fd/{fd}"), record.exists())),
                                                 fsync(fd))[1])
    idle = types.SimpleNamespace(busy_with=lambda unit: False)
    with pause.paused(idle, None, None, record, {"by": "backup"}):
        done.clear()
    assert done[-1] == (str(tmp_path), False)
    pause.write_record(record, {"by": "backup"})   # a killed run's, ended by the next
    done.clear()
    pause.end(None, record, None)
    assert done[-1] == (str(tmp_path), False)
    done.clear()
    pause.end(None, record, None)   # nothing left to end
    assert done == []


def test_a_pause_ends_on_a_disk_too_full_to_say_when(tmp_path, monkeypatch):
    record = tmp_path / "paused.json"
    pause.write_record(record, {"by": "backup"})

    def full(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(pause, "replace_whole", full)
    pause.remove(record)
    assert not record.exists() and pause.ended(record) is None
