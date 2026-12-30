"""The unit tier's own server (`postgres.py`): what a killed session of it leaves behind."""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

import postgres
from maildivvy.lib import schema

# a session of its own that starts a server, says where, and waits to be killed
SESSION = ("import postgres, sys\nmade = postgres.Cluster().start()\n"
           "print(made.root, flush=True)\nsys.stdin.read()\nmade.stop()\n")


@pytest.fixture
def temporary(cluster, monkeypatch):
    """A temporary root for this test's servers alone, short enough for a socket's path."""
    root = Path(tempfile.mkdtemp(prefix="pg-left-"))
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    yield root
    for left in root.glob("*/data"):   # of a test that failed
        subprocess.run([str(cluster.bin / "pg_ctl"), "-D", str(left), "-m", "immediate", "-w", "stop"],
                       capture_output=True, check=False)
    shutil.rmtree(root)


def a_session(temporary):
    path = os.pathsep.join([str(Path(postgres.__file__).parent), str(Path(schema.__file__).parents[2])])
    started = subprocess.Popen([sys.executable, "-c", SESSION], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               text=True, env={**os.environ, "TMPDIR": str(temporary), "PYTHONPATH": path})
    return started, Path(started.stdout.readline().strip())


def test_the_next_session_clears_the_server_of_a_killed_one_and_no_other(cluster, temporary):
    """Nothing runs the `finally` of a session killed outright: its server ran for a week, on
    a machine short of memory, with its data in a small `/tmp`."""
    killed, left = a_session(temporary)
    running, kept = a_session(temporary)
    try:
        killed.send_signal(signal.SIGKILL)
        killed.wait(30)
        assert postgres.answers(left) and postgres.answers(kept)
        # one whose session nobody can name is not this one's to judge
        unnamed = temporary / f"{postgres.PREFIX}unnamed"
        unnamed.mkdir()
        postgres.clear_abandoned(cluster.bin)
        assert not left.exists() and not postgres.answers(left)
        assert postgres.answers(kept) and unnamed.is_dir()
    finally:
        said, _ = running.communicate("", timeout=30)
    assert running.returncode == 0 and not kept.exists()   # and a session that ends clears its own
