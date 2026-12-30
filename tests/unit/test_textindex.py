"""The guard of the index filesystem: what it removes, what it leaves, and that it
looks in time. What Dovecot does with the directory it leaves is the VM's to say."""

import errno
import os
import signal
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from maildivvy.lib import store, textindex
from maildivvy.lib.textindex import GIB, NAME

MIB = 4096   # a page stands for a mebibyte: /tmp is often memory
RESERVE = 100 * MIB


@pytest.fixture
def disk(tmp_path, monkeypatch):
    for name in ("WORTH", "LEAST", "MIB"):   # itself last
        monkeypatch.setattr(textindex, name, getattr(textindex, name) // textindex.MIB * MIB)
    return Disk(tmp_path)


class Disk:
    """An index tree on a filesystem of a stated size, whose free room is what its files leave."""

    def __init__(self, root):
        self.root, self.size, self.stops = root, 0, 0
        (root / "idx").mkdir()

    def index(self, folder, size, written, part="index.1"):
        """A folder's text index of `size` MiB, last written at `written`."""
        path = self.root / "idx" / folder / NAME
        (path / part).mkdir(parents=True)
        with open(path / part / "postlist.glass", "wb") as f:
            os.posix_fallocate(f.fileno(), 0, size * MIB)
        os.utime(path / part / "postlist.glass", (written, written))
        return path

    def used(self):
        return sum(textindex.read(folder).size for folder in textindex.folders(self.root))

    def measure(self, root):
        return self.size - self.used(), RESERVE

    def stop(self):
        self.stops += 1

    def make_room(self):
        return textindex.make_room(self.root, self.measure, self.stop, self.root / "store")

    def mail(self, box, *folders):
        """The maildir of `<domain>/<account>` in the store, with these folders in it."""
        maildir = store.maildir(self.root / "store" / box)
        maildir.mkdir(parents=True, exist_ok=True)
        for folder in folders:
            (maildir / folder).mkdir()
        return maildir

    def sweep(self, before):
        return textindex.swept(self.root, before, self.root / "store")

    def held(self):
        return {str(path.relative_to(self.root / "idx")) for path in textindex.folders(self.root)}


def test_the_index_being_built_goes_and_an_older_larger_one_stays(disk, capsys):
    old = disk.index("example/archive/.INBOX", 200, written=1000)
    building = disk.index("example/anna/.INBOX", 80, written=2000)
    disk.size = 280 * MIB + RESERVE - 1
    assert disk.make_room() == 1 and disk.stops == 1
    assert textindex.read(old).size >= 200 * MIB
    # what stays in its place is there, empty, and closed to its owner
    assert list(building.iterdir()) == [] and not stat.S_IMODE(building.stat().st_mode) & 0o222
    assert textindex.blocked(disk.root) == [building]
    assert os.listdir(building.parent) == [NAME]
    said = capsys.readouterr().out
    assert str(building) in said and "80 MiB" in said


def test_with_the_reserve_free_nothing_is_stopped_or_removed(disk):
    disk.index("example/anna/.INBOX", 80, written=2000)
    disk.size = 81 * MIB + RESERVE
    assert disk.make_room() == 0 and disk.stops == 0 and textindex.blocked(disk.root) == []


def test_a_small_index_is_left_when_something_else_fills_the_disk(disk, capsys):
    """Below the reserve for the mail's own sake, every folder a person searched would lose
    its search for a few megabytes."""
    disk.index("example/anna/.INBOX", 10, written=2000)
    disk.size = 10 * MIB + RESERVE // 2
    assert disk.make_room() == 0 and disk.stops == 0
    assert textindex.blocked(disk.root) == []


def test_a_full_disk_gives_up_an_index_smaller_than_that(disk):
    """The race lost: nothing is left, and any index of a megabyte is worth more to the mail."""
    building = disk.index("example/anna/.INBOX", 10, written=2000)
    disk.size = disk.used()
    assert disk.make_room() == 1 and textindex.blocked(disk.root) == [building]


def test_the_copy_an_older_release_left_goes_before_any_index_does(disk, capsys):
    index = disk.index("example/anna/.INBOX", 80, written=2000)
    disk.index("example/anna/.INBOX", 120, written=2001, part=textindex.COPY)
    disk.size = disk.used()
    assert disk.make_room() == 1
    assert [p.name for p in index.iterdir()] == ["index.1"] and textindex.blocked(disk.root) == []


def test_a_removal_that_was_cut_short_is_finished(disk):
    folder = disk.index("example/anna/.INBOX", 120, written=2000).parent
    os.rename(folder / NAME, folder / textindex.REMOVED)
    disk.size = disk.used()
    assert disk.make_room() == 1 and list(folder.iterdir()) == []


def test_the_room_comes_back_while_a_session_holds_the_files_open(disk):
    path = disk.index("example/anna/.INBOX", 80, written=2000)
    with open(path / "index.1" / "postlist.glass", "rb") as held:
        textindex.block(path)
        assert os.fstat(held.fileno()).st_blocks == 0


def test_a_disk_with_no_room_for_a_directory_gets_it_once_the_index_is_gone(disk, monkeypatch):
    """To the last block full, as the disk of was: without the directory the next search
    built the same index again."""
    path = disk.index("example/anna/.INBOX", 80, written=2000)
    mkdir = os.mkdir

    def full(at, mode):
        if (path.parent / textindex.REMOVED).exists():
            raise OSError(errno.ENOSPC, "No space left on device")
        mkdir(at, mode)
    monkeypatch.setattr(textindex.os, "mkdir", full)
    textindex.block(path)
    assert textindex.blocked(disk.root) == [path]


def test_an_index_begun_again_during_the_removal_is_left(disk, monkeypatch):
    path = disk.index("example/anna/.INBOX", 80, written=2000)
    rename = os.rename

    def raced(old, new):
        rename(old, new)
        disk.index("example/anna/.INBOX", 1, written=3000)
    monkeypatch.setattr(textindex.os, "rename", raced)
    textindex.block(path)
    assert (path / "index.1").is_dir() and not (path.parent / textindex.REMOVED).exists()


def test_a_deleted_folders_index_goes_at_the_second_look_and_no_other_does(disk, capsys):
    """Dovecot 2.4.2 leaves it at its full size, and the guard's closed directory too,
    which then refuses every search of a folder made again under the name."""
    box = disk.mail("example/anna", ".Sent", ".Old^2email.2024")
    for folder in (".INBOX", ".Sent", ".Old^2email.2024", ".Gone"):
        disk.index(f"example/anna/{folder}", 1, written=1000)
    shut = disk.index("example/anna/.Shut", 1, written=1000)
    textindex.block(shut)
    (disk.root / "idx/example/anna/dovecot.list.index.log").touch()
    assert textindex.blocked(disk.root) == [shut]
    first = disk.sweep(set())
    assert len(disk.held()) == 6, "one look alone may be the middle of a rename"
    disk.sweep(first)
    assert disk.held() == {"example/anna/.INBOX", "example/anna/.Sent", "example/anna/.Old^2email.2024",
                           "example/anna/dovecot.list.index.log"}
    assert textindex.blocked(disk.root) == []
    assert "example/anna/.Gone: its folder was deleted" in capsys.readouterr().out
    # a folder being renamed: its mail is under the new name, its index not yet
    (box / ".Sent").rename(box / ".Sent 2026")
    seen = disk.sweep(set())
    (disk.root / "idx/example/anna/.Sent").rename(disk.root / "idx/example/anna/.Sent 2026")
    disk.sweep(seen)
    assert "example/anna/.Sent 2026" in disk.held()


def test_no_folder_looks_deleted_while_the_store_is_not_there_to_ask(disk, monkeypatch):
    """The store has a disk of its own: not mounted, it holds no folder of anybody's."""
    disk.index("example/anna/.Sent", 1, written=1000)
    assert disk.sweep(set()) == set()
    disk.mail("example/anna")
    lstat = os.lstat

    def unread(path, *args, **kwargs):
        if str(path).endswith("Maildir/.Sent"):
            raise OSError(errno.EIO, "Input/output error")
        return lstat(path, *args, **kwargs)
    with monkeypatch.context() as failing:
        failing.setattr(textindex.os, "lstat", unread)
        assert disk.sweep(set()) == set()
    assert len(disk.sweep(set())) == 1


def test_under_the_reserve_a_deleted_folders_index_goes_before_a_live_one(disk):
    """Dovecot writes it as it deletes the folder, so it is the one written last."""
    live = disk.index("example/anna/.INBOX", 80, written=2000)
    disk.index("example/anna/.Gone", 80, written=3000)
    disk.mail("example/anna")
    disk.size = 160 * MIB + RESERVE - 1
    assert disk.make_room() == 1 and disk.stops == 0
    assert disk.held() == {"example/anna/.INBOX"} and textindex.blocked(disk.root) == []
    assert (live / "index.1").is_dir()


def test_a_folder_made_again_during_the_removal_keeps_what_it_began(disk, monkeypatch, capsys):
    disk.mail("example/anna")
    path = disk.index("example/anna/.Gone", 1, written=1000).parent
    rename = os.rename

    def raced(old, new):
        rename(old, new)
        disk.index("example/anna/.Gone", 2, written=3000)
    with monkeypatch.context() as racing:
        racing.setattr(textindex.os, "rename", raced)
        textindex.discard(path)
    assert textindex.read(path).written == 3000 and disk.held() == {"example/anna/.Gone"}
    # one that cannot be removed stops nothing, and is tried again
    def full(old, new):
        raise OSError(errno.ENOSPC, "No space left on device")
    with monkeypatch.context() as failing:
        failing.setattr(textindex.os, "rename", full)
        disk.sweep(disk.sweep(set()))
    assert "could not be removed" in capsys.readouterr().out and disk.held() == {"example/anna/.Gone"}
    # and a removal the guard died in is finished
    os.rename(path, path.with_name(textindex.GOING + path.name))
    disk.sweep(disk.sweep(set()))
    assert disk.held() == set()


def test_a_session_still_in_a_deleted_folder_keeps_dovecots_own_index_under_it(disk):
    """Dovecot maps its index and its cache into memory: cut under a session that has the
    folder open, they end it with a bus error."""
    disk.mail("example/anna")
    text = disk.index("example/anna/.Gone", 1, written=1000)
    cache = text.with_name("dovecot.index.cache")
    cache.write_bytes(b"x" * 100_000)
    with open(cache, "rb") as mapped, open(text / "index.1/postlist.glass", "rb") as searched:
        disk.sweep(disk.sweep(set()))
        assert disk.held() == set()
        assert os.fstat(mapped.fileno()).st_size == 100_000
        assert os.fstat(searched.fileno()).st_blocks == 0   # what takes the room comes back at once


def test_the_guard_looks_for_deleted_folders_once_a_minute_and_keeps_its_watch(disk, monkeypatch):
    clock, looks = [1000.0], []

    def sleep(seconds):
        clock[0] += seconds
        if clock[0] > 1000 + 3 * textindex.SWEEP:
            raise KeyboardInterrupt
    monkeypatch.setattr(textindex, "room", lambda root: (100 * GIB, GIB))
    monkeypatch.setattr(textindex.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(textindex, "swept", lambda root, before: looks.append((clock[0], before)) or {len(looks)})
    with pytest.raises(KeyboardInterrupt):
        textindex.main(disk.root, sleep)
    assert looks == [(1000, set()), (1060, {1}), (1120, {2}), (1180, {3})]


def test_only_the_processes_that_index_are_ended(tmp_path):
    ended = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    left = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        for process, name in ((ended, textindex.INDEXER), (left, "imap")):
            (tmp_path / str(process.pid)).mkdir()
            (tmp_path / str(process.pid) / "comm").write_text(f"{name}\n")
        (tmp_path / "self").mkdir()
        textindex.stop_indexers(tmp_path)
        assert ended.wait(10) == -signal.SIGKILL and left.poll() is None
    finally:
        for process in (ended, left):
            process.kill()
            process.wait()


def test_it_looks_again_before_the_fastest_fill_could_reach_the_reserve():
    # 371 MB a second in the fastest quarter of one, on two processors
    fastest = 700 * 1024 ** 2
    for free in range(0, 40 * GIB, GIB // 10):
        wait = textindex.pause_for(free, GIB)
        assert textindex.SOONEST <= wait <= textindex.LATEST
        assert wait * fastest <= max(free - GIB, 0) + GIB / 8, "seven eighths of the reserve are left"


def test_the_reserve_is_a_gibibyte_or_a_tenth_of_a_small_disk():
    assert textindex.reserve_of(6 * GIB) == 6 * GIB // 10
    assert textindex.reserve_of(500 * GIB) == GIB


def test_it_says_once_that_no_index_takes_the_room(disk, monkeypatch, capsys):
    disk.size = RESERVE // 2
    monkeypatch.setattr(textindex, "room", disk.measure)
    monkeypatch.setattr(textindex, "make_room", lambda root: 0)
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        if len(waits) == 3:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        textindex.main(disk.root, sleep)
    assert waits == [textindex.NOTHING_TO_REMOVE] * 3
    assert capsys.readouterr().out.count("no search index is large enough") == 1


def test_the_guard_runs_as_the_mail_owner_with_the_one_capability_it_needs():
    text = (Path(__file__).resolve().parents[2] / "ansible" / "roles" / "dovecot" / "templates"
            / "maildivvy-index-guard.service.j2").read_text().splitlines()
    for line in ("User=vmail", "CapabilityBoundingSet=CAP_KILL", "AmbientCapabilities=CAP_KILL",
                 "ReadWritePaths={{ maildivvy_index }}", "Restart=always", "StartLimitIntervalSec=0"):
        assert line in text
