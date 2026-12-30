"""What an installation run holds from its first task to its last: Ubuntu's own upgrades, and
the lock that keeps a second run out (`ansible/library/maildivvy_hold.py`).

The unit is a real one, under this account's own systemd, with timers of the test's own in
the place of apt's: what brings them back after a run that was killed is systemd, not a line
of ours. Without a systemd of the account's own those tests are skipped. site.yml's part is
run by ansible-playbook with a line in the place of each step.
"""

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import maildivvy_hold
from maildivvy.installer import cli, settings
from test_installer import ANSIBLE_PLAYBOOK, site

needs_systemd = pytest.mark.skipif(
    subprocess.run(["systemctl", "--user", "show", "-p", "Version"], capture_output=True).returncode != 0,
    reason="this account has no systemd of its own (systemctl --user)")


def ours(argv, **kwargs):
    """A command of the hold's, for this account's own systemd: what the unit runs as well."""
    words = [word.replace("/usr/bin/systemctl start", "/usr/bin/systemctl --user start") for word in argv[1:]]
    return subprocess.run([argv[0], "--user", *words], **kwargs)


def is_active(unit):
    return ours(["systemctl", "is-active", "--quiet", unit]).returncode == 0


def wait_until(true, seconds=10):
    deadline = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < deadline, "it never came"
        time.sleep(0.02)


@pytest.fixture
def timers(tmp_path, monkeypatch):
    """Two timers of this account's in the place of apt's: the first runs, a person stopped the
    second. Each would start a service that takes a second."""
    name = f"maildivvy-test-{os.getpid()}"
    kinds = [f"{name}-lists", f"{name}-upgrade"]
    for kind in kinds:
        (tmp_path / f"{kind}.timer").write_text("[Timer]\nOnCalendar=yearly\n")
        (tmp_path / f"{kind}.service").write_text("[Service]\nType=oneshot\nExecStart=/usr/bin/sleep 1\n")
    files = [str(tmp_path / f"{kind}.{what}") for kind in kinds for what in ("timer", "service")]
    ours(["systemctl", "link", "--runtime", *files], check=True, capture_output=True)
    ours(["systemctl", "start", f"{kinds[0]}.timer"], check=True)
    monkeypatch.setattr(maildivvy_hold, "UNIT", f"{name}-hold.service")
    monkeypatch.setattr(maildivvy_hold, "LOCK", tmp_path / "lock")
    monkeypatch.setattr(cli, "LOCK", tmp_path / "lock")
    monkeypatch.setattr(maildivvy_hold, "TIMERS", tuple(f"{kind}.timer" for kind in kinds))
    monkeypatch.setattr(maildivvy_hold, "SERVICES", tuple(f"{kind}.service" for kind in kinds))
    monkeypatch.setattr(maildivvy_hold, "POLL", 1)
    yield maildivvy_hold.TIMERS
    units = [Path(file).name for file in files]
    ours(["systemctl", "stop", maildivvy_hold.UNIT, *units], capture_output=True)
    ours(["systemctl", "disable", "--runtime", *units], capture_output=True)
    ours(["systemctl", "reset-failed", *units], capture_output=True)


@needs_systemd
def test_a_run_from_a_control_machine_holds_the_lock_and_the_timers_until_its_last_task(timers):
    running, stopped = timers
    assert maildivvy_hold.hold_for_a_play(run=ours) == [running]
    assert not is_active(running) and is_active(maildivvy_hold.UNIT)
    # neither way to install begins beside it, and each is told whose it is and how to end it
    with pytest.raises(settings.Refusal, match="from a control machine, begun .*systemctl stop maildivvy-test-"):
        cli.only_one().__enter__()
    with pytest.raises(maildivvy_hold.Unheld, match="from a control machine, begun .*systemctl stop maildivvy-test-"):
        maildivvy_hold.hold_for_a_play(run=ours)
    assert is_active(maildivvy_hold.UNIT) and not is_active(running)   # the refused one ended nothing

    assert maildivvy_hold.release([running], run=ours) == []
    assert is_active(running) and not is_active(stopped)   # what a person had stopped stays so
    with cli.only_one():
        # and beside an installer no play begins
        with pytest.raises(maildivvy_hold.Unheld, match=f"process {os.getpid()}, begun "):
            maildivvy_hold.hold_for_a_play(run=ours)


@needs_systemd
@pytest.mark.parametrize("ended", ["interrupted", "killed"])
def test_a_plays_hold_ends_without_its_last_task(timers, monkeypatch, ended):
    running, stopped = timers
    monkeypatch.setattr(maildivvy_hold, "BOUND", 1 if ended == "interrupted" else 600)
    maildivvy_hold.hold_for_a_play(run=ours)
    assert not is_active(running)
    if ended == "killed":
        ours(["systemctl", "kill", "-s", "KILL", maildivvy_hold.UNIT], check=True)
    wait_until(lambda: is_active(running))
    assert not is_active(stopped)
    with cli.only_one():
        pass


# an installer in a process of its own, with a step beside it that has the lock too
INSTALLER = """
import subprocess, sys, time
from pathlib import Path
import maildivvy_hold
from maildivvy.installer import cli
from test_install_hold import ours
lock, maildivvy_hold.UNIT, *units = sys.argv[1:]
maildivvy_hold.LOCK = cli.LOCK = Path(lock)
maildivvy_hold.TIMERS, maildivvy_hold.SERVICES = units[:2], units[2:]
with cli.only_one() as held:
    maildivvy_hold.hold_for_the_installer(run=ours)
    step = subprocess.Popen(["sleep", "60"], pass_fds=(held,), stdout=subprocess.DEVNULL)
    print(step.pid, flush=True)
    time.sleep(60)
"""


@needs_systemd
def test_an_installer_killed_outright_gives_the_timers_back_once_its_step_has_ended(timers, tmp_path):
    running, stopped = timers
    installer = subprocess.Popen(
        [sys.executable, "-c", INSTALLER, str(tmp_path / "lock"), maildivvy_hold.UNIT, *timers, *maildivvy_hold.SERVICES],
        stdout=subprocess.PIPE, text=True, env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
    step = int(installer.stdout.readline())
    try:
        assert not is_active(running)
        installer.kill()
        installer.communicate()
        time.sleep(0.3)
        assert not is_active(running) and is_active(maildivvy_hold.UNIT)   # the step still works
    finally:
        os.kill(step, signal.SIGKILL)
    wait_until(lambda: is_active(running))
    assert not is_active(stopped)


@needs_systemd
def test_the_next_run_after_a_killed_one_gives_back_what_that_one_had_stopped(timers):
    """Its hold may still be there when the next run has the lock. Read then, no timer runs, and
    the next run would give back none."""
    running, stopped = timers
    with cli.only_one():
        maildivvy_hold.hold_for_the_installer(run=ours)   # and killed: nobody ended its hold
        assert not is_active(running)
        assert maildivvy_hold.hold_for_the_installer(run=ours) == [running]
        assert not is_active(running)
        assert maildivvy_hold.release([running], run=ours) == [] and is_active(running)


@needs_systemd
def test_an_upgrade_already_going_is_waited_for_and_not_without_end(timers, monkeypatch):
    running, _ = timers
    service = maildivvy_hold.SERVICES[1]
    said = []
    with cli.only_one():
        ours(["systemctl", "start", "--no-block", service], check=True)
        wait_until(lambda: maildivvy_hold._upgrading(ours))
        maildivvy_hold.hold_for_the_installer(run=ours, say=said.append)
        assert not maildivvy_hold._upgrading(ours)
        assert len(said) == 1 and "waiting for Ubuntu's own upgrade" in said[0]
        maildivvy_hold.release([running], run=ours)

        monkeypatch.setattr(maildivvy_hold, "WAIT", 1)
        ours(["systemctl", "start", "--no-block", service], check=True)
        wait_until(lambda: maildivvy_hold._upgrading(ours))
        with pytest.raises(maildivvy_hold.Unheld, match="still runs after"):
            maildivvy_hold.hold_for_the_installer(run=ours, sleep=lambda seconds: None)
        assert is_active(running)   # refused, and nothing is held


@pytest.mark.parametrize("answer, upgrading", [
    ("ActiveState=inactive\nJob=\n\nActiveState=failed\nJob=\n", False),
    ("ActiveState=inactive\nJob=\n\nActiveState=activating\nJob=\n", True),    # a oneshot that runs
    ("ActiveState=inactive\nJob=\n\nActiveState=inactive\nJob=4711\n", True),  # queued behind the other
    ("", True),   # an upgrade of systemd itself: nobody answered
])
def test_only_an_answer_says_that_an_upgrade_has_ended(answer, upgrading):
    assert maildivvy_hold._upgrading(lambda argv, **kw: subprocess.CompletedProcess(argv, 0, answer, "")) is upgrading


# --- site.yml's part -----------------------------------------------------------------------

STAND_IN = """#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule
module = AnsibleModule(argument_spec=dict(state=dict(), timers=dict(type="list", default=[])))
if module.params["state"] == "held" and {refuses}:
    module.fail_json(msg="another one runs")
module.exit_json(timers=["a.timer", "b.timer"] if module.params["state"] == "held" else module.params["timers"])
"""


def play(tmp_path, *argv, refuses=False, fails=None, **given):
    """(exit, what ran in its order) of site.yml's own play, each step and each record one
    task that only says so. The hold is a stand-in, and says which timers it was given."""
    import yaml
    (tmp_path / "library").mkdir(exist_ok=True)
    (tmp_path / "library" / "maildivvy_hold.py").write_text(STAND_IN.format(refuses=refuses))
    shape = {**site(), "become": False, "post_tasks": []}
    [steps] = shape["tasks"]

    def line(task):
        role = task.get("ansible.builtin.import_role", {}).get("name")
        name = role or task["name"].split()[0]
        return {**{key: task[key] for key in ("tags", "when") if key in task}, "name": name,
                ("ansible.builtin.fail" if name == fails else "ansible.builtin.debug"): {"msg": "it ran"}}
    shape["tasks"] = [{**steps, "block": [line(task) for task in steps["block"]]}]
    (tmp_path / "site.yml").write_text(yaml.safe_dump([shape], sort_keys=False))
    (tmp_path / "hosts").write_text("[maildivvy]\nlocalhost ansible_connection=local\n")
    done = subprocess.run([str(ANSIBLE_PLAYBOOK), "-v", "-i", "hosts", *argv, "-e", json.dumps(given), "site.yml"],
                          cwd=tmp_path, capture_output=True, text=True,
                          env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"})
    ran = []
    for name, result in re.findall(r"^TASK \[(.*?)\] \*+\n(.*(?:\n.+)*)", done.stdout, re.MULTILINE):
        timers = re.search(r'"timers": \[(.*?)\]', result)
        if not result.startswith("skipping"):
            ran.append(" ".join([name.split()[0], *re.findall(r"\w+\.timer", timers[1] if timers else "")]))
    return done.returncode, ran


needs_ansible = pytest.mark.skipif(not ANSIBLE_PLAYBOOK.exists(), reason="no ansible-playbook beside this python")


@needs_ansible
def test_a_play_holds_before_its_first_step_and_lets_go_after_its_records_or_a_failure(tmp_path):
    code, ran = play(tmp_path)
    assert code == 0 and ran[:2] == ["Hold a.timer b.timer", "preflight"], ran
    assert ran[-5:] == ["publish", "Record", "Remove", "End", "Let a.timer b.timer"]
    # a step that fails ends the run as failed, and the hold with it
    code, ran = play(tmp_path, fails="dovecot")
    assert code != 0 and ran[-2:] == ["dovecot", "Let a.timer b.timer"]
    # some steps alone are a run too
    assert play(tmp_path, "--tags", "milter") == (
        0, ["Hold a.timer b.timer", "preflight", "milter", "Let a.timer b.timer"])


@needs_ansible
def test_a_play_that_is_refused_runs_no_step_and_ends_nobodys_hold(tmp_path):
    code, ran = play(tmp_path, refuses=True)
    assert code != 0 and ran == ["Hold"]


@needs_ansible
def test_the_installers_own_plays_leave_the_hold_to_the_installer(tmp_path):
    code, ran = play(tmp_path, **{settings.INSTALLER_RUN: True})
    assert code == 0 and ran[0] == "preflight" and ran[-1] == "publish"
