"""Bounds on this process's own work: `deadline` raises `Overran` once the time is spent,
`memory` once the work asks for more memory than it may (`Outgrown`, an `Overran` too).

⛔ `Overran` IS NOT AN `Exception`: the work's own `except Exception` must not take it for
one of its errors and go on.

⛔ IT IS RAISED AGAIN EVERY SECOND UNTIL THE WORK ENDS. The standard library's header
parser holds a bare `except: pass`, and a bound raised once inside it would be gone.
"""

import contextlib
import resource
import signal
import threading

CLOCK = (signal.ITIMER_REAL, signal.SIGALRM)
# The processor time this process spends in its own code, and nothing it waits for: a
# parse is as long on a loaded machine as on an idle one. It is a timer apart from the
# clock's, so one may be set inside the other.
OWN_WORK = (signal.ITIMER_VIRTUAL, signal.SIGVTALRM)
AGAIN = 1.0  # seconds


class Overran(BaseException):
    """The work was not done within its bound."""


class Outgrown(Overran):
    """The work needed more memory than its bound."""


@contextlib.contextmanager
def memory(more):
    """Raise `Outgrown` in the work once this process would grow by over `more` bytes.

    The bound is on the address space (RLIMIT_AS), the one the kernel holds a process to by
    refusing it: Python then raises `MemoryError`, which the work's own `except Exception`
    may take for one of its errors, and its answer is then the work's. It is lifted before
    anything else is asked for."""
    before = resource.getrlimit(resource.RLIMIT_AS)
    with open("/proc/self/statm") as statm:
        now = int(statm.read().split()[0]) * resource.getpagesize()
    # never above a bound that already stands
    allowed = min([now + more, *(limit for limit in before if limit != resource.RLIM_INFINITY)])
    resource.setrlimit(resource.RLIMIT_AS, (allowed, before[1]))
    try:
        try:
            yield
        finally:
            resource.setrlimit(resource.RLIMIT_AS, before)
    except MemoryError:
        raise Outgrown(f"not done in {more // 1048576} MiB of memory") from None


@contextlib.contextmanager
def deadline(seconds, timer=CLOCK):
    """Raise `Overran` in the work once `seconds` of `timer` have passed. A child it runs
    through `subprocess.run` is killed as the exception passes. Only the main thread
    receives signals: elsewhere (a test serving from a thread) the work is not bounded."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    which, number = timer

    def overran(*_):
        raise Overran(f"not done in {seconds:g} s")

    previous = signal.signal(number, overran)
    signal.setitimer(which, max(seconds, 0.001), AGAIN)
    try:
        yield
    finally:
        signal.setitimer(which, 0)
        signal.signal(number, previous)
