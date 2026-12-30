"""What one run of the checks shares: the time, the bounds, the database, and the helpers'
readings - each taken once, so every check of a run reads the same moment.

A reading that cannot be taken raises `Unreadable` in every check that asks for it, and
each of those checks becomes UNKNOWN; the others go on.
"""

import datetime
import functools
from dataclasses import replace
from pathlib import Path

from maildivvy.health import helper, probe, settings as settings_module
from maildivvy.health.probe import Unreadable
from maildivvy.health.report import FAIL, PASS, UNKNOWN, WARN, Check


# ⛔ A CHECK WAITS ON THE DATABASE FOR A BOUNDED TIME ( way): behind a restore's or a
# migration's lock each is UNKNOWN in seconds, and the run writes its report before its
# unit would kill it. Together the checks' queries take under what the helpers leave of it.
TIMEOUTS = {"statement_timeout": "10s", "lock_timeout": "5s"}


def check(name):
    """Names a check function: the name its UNKNOWN carries when it raises."""
    def mark(function):
        function.check_name = name
        return function
    return mark


class Context:
    def __init__(self, conf=None, now=None, wants=None, given=None, keep=False):
        self.settings = conf or settings_module.Settings()
        self.now = now or datetime.datetime.now(datetime.timezone.utc)
        self.wants = wants or {}   # {helper: [reading, ...]} for the subsystems that run
        self.given = given or {}   # {helper: {reading: argument}} for a reading that takes one
        # a run of every subsystem, whose report is kept: it alone keeps what a check
        # carries to the next run (the ledger's window)
        self.keep = keep
        self._db = None
        self._helpers = {}

    # --- the database, as maildivvy_health: read, and nothing else ---------------------

    def query(self, sql, params=()):
        if self._db is None:
            try:
                from maildivvy.lib import db
                conn = db.connect("health", settings=TIMEOUTS)
                conn.set_session(readonly=True, autocommit=True)
            except Exception as err:  # noqa: BLE001 - the driver's own errors, and ConfigError
                self._db = err
            else:
                self._db = conn
        if isinstance(self._db, Exception):
            raise Unreadable(f"the database as maildivvy_health: {one_line(self._db)}")
        try:
            with self._db.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall()
        except Exception as err:  # noqa: BLE001 - the driver's errors are not a closed list
            raise Unreadable(f"the database as maildivvy_health: {one_line(err)}") from None

    def close(self):
        if self._db is not None and not isinstance(self._db, Exception):
            self._db.close()

    # --- the helpers: one connection each per run --------------------------------------

    def helper(self, name, reading):
        """One reading of a helper (`store` or `system`), all of this run's taken at once."""
        if name not in self._helpers:
            wanted = sorted(set(self.wants.get(name, ())) | {reading})
            try:
                self._helpers[name] = helper.ask(name, wanted, given=self._given(name, wanted))
            except Unreadable as err:
                self._helpers[name] = err
        answer = self._helpers[name]
        if isinstance(answer, Unreadable):
            raise answer
        if reading not in answer:
            # a reading this run did not ask for at first: asked for on its own
            try:
                answer.update(helper.ask(name, [reading], given=self._given(name, [reading])))
            except Unreadable as err:
                raise err from None
        found = answer[reading]
        if isinstance(found, dict) and "error" in found:
            raise Unreadable(f"the {name} helper could not read {reading}: {found['error']}")
        return found

    def _given(self, name, wanted):
        return {r: v for r, v in self.given.get(name, {}).items() if r in wanted}

    # --- files other steps write for health to read --------------------------------------

    def certificate(self):
        found = probe.load_json(settings_module.CERTIFICATE)
        if not isinstance(found, dict) or not found.get("cert_name") or not found.get("mode"):
            raise Unreadable(f"{settings_module.CERTIFICATE} names no certificate and mode")
        return found

    def anchor(self):
        """The trust anchor endpoints are verified with: the system store in `acme` mode,
        the published certificate itself otherwise (it is self-signed, the staging CA's, or
        the operator's own, whose CA may be a private one)."""
        cert = self.certificate()
        return None if cert["mode"] == "acme" else cert["published_cert"]

    def ago(self, **delta):
        return self.now - datetime.timedelta(**delta)


def one_line(err):
    return " ".join(str(err).split())[:300] or type(err).__name__


def run_check(function, ctx):
    """A check's own result, or UNKNOWN naming why it could not be read."""
    name = getattr(function, "check_name", function.__name__)
    try:
        found = function(ctx)
    except Unreadable as err:
        return [Check(name, UNKNOWN, "not read", one_line(err))]
    except Exception as err:  # noqa: BLE001 - a check that breaks is a reading not taken, never a pass
        return [Check(name, UNKNOWN, "not read",
                      f"the check itself failed: {type(err).__name__}: {one_line(err)}")]
    if isinstance(found, Check):
        return [found]
    return list(found)


def passed(name, reading):
    return Check(name, PASS, reading)


# maildivvy-install's record of an upgrade's pause (installer.upgrade.PAUSE_RECORD): there
# while an upgrade runs its steps, and after one that failed past its migrations
UPGRADE_PAUSE = Path("/etc/maildivvy/upgrade-paused.json")


def upgrading():
    """Whether an upgrade's pause is recorded. ⛔ A FAILED RUN UNDER IT IS THE REPLACED
    RELEASE'S. The fetch, the pass and the requests refuse to start under the record,
    so the last run of each ended before the upgrade began, on the code it
    replaces: when the release fixes that very failure, a FAIL of it stopped step 17 of the
    upgrade that installs the fix (measured 0.4.1 to 0.4.2, 2026-11-25). It reads WARN,
    printed, and the first run after the upgrade, the new release's, is judged as ever."""
    return UPGRADE_PAUSE.exists()


def not_the_upgrades(found):
    """A check's result, each FAIL of it a WARN while an upgrade's pause is recorded.

    ⛔ FOR WHAT NO STEP OF THE INSTALL MAKES AND NOTHING CLEARS UNDER THE PAUSE. What the
    fetch or the pass alone writes (a mailbox's last fetch, its rendered window, a hold, a
    request left running) says how it stood before the upgrade, and both refuse to start
    under the record; a message queued for a day was queued before it too. Read FAIL, one
    provider's expired password stopped the upgrade at step 17, and once a migration was
    applied for good: the fetch, held by that very stop, was the only thing that could
    clear it. So is how many people are connected.
    """
    if not upgrading():
        return found
    return [replace(one, state=WARN, problem=f"{one.problem}; no step of the upgrade makes this or can "
                                             "end it, and it does not stop the upgrade")
            if one.state == FAIL else one
            for one in ([found] if isinstance(found, Check) else found)]


def no_upgrade_stops_on(function):
    """A check whose every FAIL is one `not_the_upgrades`."""
    @functools.wraps(function)
    def read(ctx):
        return not_the_upgrades(function(ctx))
    return read
