"""A sign-in throttle, keyed on the client's address and the login.

say the interface reads the client's address from the proxy - the one it
forwards over the unix socket, validated as an address, trusted because of the transport
and never from a header from anywhere else - and feeds it to a login throttle. This is
that throttle: it counts a login's recent attempts from one address, and once there are
too many within the window it turns further attempts away until the window passes. A
success clears the count, so only failures are left in it and an ordinary fumble costs
nothing.

⛔ THE KEY IS (address, login), NOT the address alone: a shared proxy or NAT would put a
whole office behind one address, and one person's typos must not lock out the rest. A
different address, or a different login, has a count of its own.

It is in-process memory: one interface process serves a handful of administrators,
the ban of a published service is fail2ban's on the mail ports,
and the firewall already holds this port to the administrator networks.
A restart clears it, which is the safe direction - it never locks anyone out for longer
than the window.
"""

import collections
import math
import threading
import time
from typing import NamedTuple

# The chosen limits (recorded as a decision line in the progress log). A brute-force
# attempt from one address against one login is slowed to a crawl; a person who mistypes
# a password a few times is not touched.
WINDOW_SECONDS = 15 * 60
MAX_FAILURES = 10
# How many logins one address may have failing at once: past it, a login it has no count for
# yet is checked without being kept. Without it one address could flood the store until its
# own count on one login is pushed out.
# ⛔ THE CAP BOUNDS THE STORE, NOT THE PEOPLE. It once turned such a login away outright, so a
# hundred made-up logins from the office's NAT answered every administrator's right password
# with 429 for as long as they kept coming.
MAX_LOGINS = 100
# The most (address, login) pairs kept at once, a backstop for many addresses: every key
# is swept once its window has passed, and past this the oldest goes first.
MAX_KEYS = 10_000


class Throttle:
    def __init__(self, window=WINDOW_SECONDS, limit=MAX_FAILURES, logins=MAX_LOGINS,
                 keys=MAX_KEYS, clock=time.monotonic):
        self.window = window
        self.limit = limit
        self.logins = logins
        self.keys = keys
        self.clock = clock
        # (address, login) -> [timestamps], in the order each key was last tried, so the
        # keys whose windows have passed gather at the front, where the sweep reads
        self._failures = {}
        self._per_address = collections.Counter()     # address -> keys it holds
        self._lock = threading.Lock()

    def __len__(self):
        return len(self._failures)

    def attempt(self, address, login):
        """Count an attempt BEFORE its password is checked: True to check it, False to turn it
        away, None to check it uncounted, the address holding its cap of other logins.

        ⛔ Counting first is what makes the limit hold under concurrency: requests that
        are all in flight at once cannot each pass the check before any is recorded. A
        right password clears the count again (`record_success`).
        """
        key = (address or "", login or "")
        now = self.clock()
        with self._lock:
            self._sweep(now)
            if key in self._failures:
                recent = self._recent(self._failures.pop(key), now)
            elif self._per_address[key[0]] < self.logins:
                recent = []
                self._per_address[key[0]] += 1
            else:
                return None
            # moved to the back even when turned away, so a key under attack is never the
            # oldest one
            self._failures[key] = recent + [now] if len(recent) < self.limit else recent
            return len(recent) < self.limit

    def spent(self, address, login):
        """Whether the next attempt would be turned away, counting nothing."""
        with self._lock:
            times = self._failures.get((address or "", login or ""), [])
            return len(self._recent(times, self.clock())) >= self.limit

    def _recent(self, times, now):
        return [t for t in times if now - t < self.window]

    def _sweep(self, now):
        while self._failures:
            key, times = next(iter(self._failures.items()))
            if len(self._failures) < self.keys and now - times[-1] < self.window:
                return
            self._drop(key)

    def _drop(self, key):
        if self._failures.pop(key, None) is not None:
            self._per_address[key[0]] -= 1
            if not self._per_address[key[0]]:
                del self._per_address[key[0]]

    def record_success(self, address, login):
        """A right password clears the count, so only a run of failures ever throttles."""
        with self._lock:
            self._drop((address or "", login or ""))


class Verdict(NamedTuple):
    away: bool       # turned away, and told so (429)
    heard: bool      # False: refused whatever the password, in the words of a wrong one
    crowded: bool    # the address holds its cap of logins, which any login's answer may say


class SignIns:
    """The sign-in's throttle: what is counted for every login, and what is told of it.

    ⛔ WHAT IT TELLS MUST NOT SAY WHO IS AN ADMINISTRATOR. Past an address's cap
    of logins only an administrator's can still be guessed at, so only theirs is counted
    there. Counted in the one store, it answered 429 from the 11th try while any other login
    never did. So the store every login shares never asks whose it is, and the administrators'
    count past the cap is a second one that is never told: past its limit the password is not
    heard, and the answer is a wrong password's, after the same work.
    """

    def __init__(self, logins=MAX_LOGINS, **bounds):
        self._told = Throttle(logins=logins, **bounds)
        # no cap of logins: it holds the administrators' alone
        self._untold = Throttle(logins=math.inf, **bounds)

    def __len__(self):
        return len(self._told) + len(self._untold)

    def attempt(self, address, login, is_administrators):
        """The `Verdict` on an attempt, made and counted before its password is checked.
        `is_administrators(login)` is asked only past the cap, and then for every login."""
        counted = self._told.attempt(address, login)
        if counted is None and is_administrators(login):
            heard = self._untold.attempt(address, login)
        else:
            heard = not self._untold.spent(address, login)
        return Verdict(away=counted is False, heard=heard, crowded=counted is None)

    def record_success(self, address, login):
        self._told.record_success(address, login)
        self._untold.record_success(address, login)
