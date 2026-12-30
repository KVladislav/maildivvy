#!/usr/bin/python
"""What holds for as long as an installation run goes: Ubuntu's own upgrades wait, and no
other run begins.

An `unattended-upgrade` that fires inside a run replaces packages, and needrestart restarts
PostgreSQL under the step that works on it. So the timers of Ubuntu's upgrades are stopped
from a run's first step to its last, and an upgrade already going is waited for.

⛔ A RUN THAT IS KILLED STARTS NOTHING AGAIN. The machine would go without its security
updates and nobody would know. So the timers are given back by systemd, not by the run: the
hold is a transient unit, and its ExecStopPost starts the timers it found running, however
the unit ends. After a reboot there is no unit, and the boot starts the timers as always:
they are stopped, never disabled or masked.

One unit for both ways to install, told apart by what it runs:

- `maildivvy-install` holds the installation lock itself, and its step holds it too. The unit
  waits for that lock, so it ends when neither is there any more.
- A run from a control machine has no process on this one that lasts from its first task to
  its last. The unit takes the lock for it and sleeps, until the play's last task stops it.
  A play that is interrupted, or loses the machine, stops nothing: the hold then ends by
  itself after BOUND, and what it says in the lock names the command that ends it at once.
"""

import datetime
import fcntl
import os
import subprocess
import time
from pathlib import Path

DOCUMENTATION = r"""
module: maildivvy_hold
short_description: Hold Ubuntu's own upgrades and the installation lock for a run from a control machine
description:
  - With state=held, refuses while another installation run has the machine, then holds it
    and returns timers, those it stopped. With state=released, ends that hold.
options:
  state: {required: true, type: str, choices: [held, released]}
  timers: {type: list, elements: str, default: [], description: With released, the timers held said it stopped.}
"""

LOCK = Path("/run/maildivvy-install.lock")
UNIT = "maildivvy-install-hold.service"
TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer")
SERVICES = ("apt-daily.service", "apt-daily-upgrade.service")   # what they start
WAIT = 1800          # seconds an upgrade already going is given; one has taken 3 min 20 s
POLL = 2
BOUND = 6 * 3600     # of a play's hold: as long as the longest backup may take
SYSTEMCTL = "/usr/bin/systemctl"

# The play's part: `flock` has the lock for as long as this runs, and the start is done once
# the lock says whose it is
SLEEPER = 'echo "$1" > "$2"; systemd-notify --ready; exec sleep "$3"'


class Unheld(Exception):
    """The hold could not be taken; nothing is held. The message says why."""


def refusal(said):
    """What a run is told when another one has the machine. `said`: what the lock holds."""
    return ("another maildivvy-install is running on this machine, or a step it left when it was killed, or a run "
            f"from a control machine ({said.strip() or 'just begun'}): wait for it to end, then run this again")


def _systemctl(run, *argv):
    return run([SYSTEMCTL, *argv], capture_output=True, text=True)


def _upgrading(run):
    """Whether one of Ubuntu's upgrades runs or is about to. An upgrade of systemd itself leaves
    the question without an answer for a moment, which is not the end of it."""
    lines = _systemctl(run, "show", "-p", "ActiveState", "-p", "Job", *SERVICES).stdout.splitlines()
    ended = [line for line in lines if line in ("ActiveState=inactive", "ActiveState=failed")]
    return len(ended) != len(SERVICES) or any(line.startswith("Job=") and line != "Job=" for line in lines)


def hold(keeps, kind, run=subprocess.run, sleep=time.sleep, say=lambda line: None):
    """Stop the timers that run and wait for what they started; the timers stopped. `keeps` is
    what the unit runs, for as long as the hold goes, `kind` systemd-run's words for its start."""
    timers = [timer for timer in TIMERS if _systemctl(run, "is-active", "--quiet", timer).returncode == 0]
    # the unit before the stop: killed in between, a run has stopped no timer
    begun = run(["systemd-run", "--quiet", "--collect", f"--unit={UNIT}", "--expand-environment=no",
                 "--description=Maildivvy: an installation run holds Ubuntu's own upgrades", *kind,
                 *([f"--property=ExecStopPost={SYSTEMCTL} start {' '.join(timers)}"] if timers else []),
                 "--", *keeps], capture_output=True, text=True)
    if begun.returncode != 0:
        raise Unheld(f"{UNIT} did not start: {(begun.stderr or begun.stdout).strip() or f'exit {begun.returncode}'}")
    try:
        stopped = _systemctl(run, "stop", *timers) if timers else None
        if stopped and stopped.returncode != 0:
            raise Unheld(f"Ubuntu's own upgrades could not be held: {stopped.stderr.strip()}")
        for waited in range(0, WAIT, POLL):
            if not _upgrading(run):
                return timers
            if not waited:
                say(f"waiting for Ubuntu's own upgrade to finish ({', '.join(SERVICES)}), at most {WAIT // 60} minutes")
            sleep(POLL)
        raise Unheld(f"Ubuntu's own upgrade still runs after {WAIT // 60} minutes ({', '.join(SERVICES)}): "
                     "see `systemctl status` of both, and run this again once it has ended")
    except Unheld:
        release(timers, run)
        raise


def release(timers, run=subprocess.run):
    """End the hold, which starts `timers` again; those that did not start."""
    _systemctl(run, "stop", UNIT)
    return [timer for timer in timers if _systemctl(run, "is-active", "--quiet", timer).returncode != 0]


# ⛔ Each of the two stops, before it begins, a hold that a killed run left, and has the lock
# while it does: nobody else is there, so it is no other run's. The timers which that one
# gives back are then read as running, and not given back under this run.


def hold_for_the_installer(run=subprocess.run, **kwargs):
    """The hold of the maildivvy-install that has the lock."""
    _systemctl(run, "stop", UNIT)
    return hold(["/usr/bin/flock", "--shared", str(LOCK), "/usr/bin/true"], ["--service-type=exec"], run, **kwargs)


def hold_for_a_play(run=subprocess.run, **kwargs):
    """The hold of a run from a control machine, the lock with it."""
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _systemctl(run, "stop", UNIT)
    except BlockingIOError:
        raise Unheld(refusal(os.read(fd, 400).decode())) from None
    finally:
        os.close(fd)   # for the unit to take; one who comes first makes its start fail
    whose = (f"a run from a control machine, begun {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M} UTC; "
             f"if it was interrupted, `sudo systemctl stop {UNIT}` ends its hold")
    return hold(["/usr/bin/flock", "--nonblock", str(LOCK), "/bin/sh", "-c", SLEEPER, "sh", whose, str(LOCK),
                 str(BOUND)], ["--service-type=notify", "--property=NotifyAccess=all"], run, **kwargs)


def main():
    from ansible.module_utils.basic import AnsibleModule   # maildivvy-install imports this before ansible-core is there

    module = AnsibleModule(argument_spec={
        "state": {"required": True, "type": "str", "choices": ["held", "released"]},
        "timers": {"type": "list", "elements": "str", "default": []}})
    if module.params["state"] == "released":
        for timer in release(module.params["timers"]):
            module.warn(f"{timer} did not start again, so Ubuntu's upgrades do not run: sudo systemctl start {timer}")
        module.exit_json(changed=False)
    try:
        timers = hold_for_a_play()
    except Unheld as err:
        module.fail_json(msg=str(err))
    module.exit_json(changed=False, timers=timers)


if __name__ == "__main__":
    main()
