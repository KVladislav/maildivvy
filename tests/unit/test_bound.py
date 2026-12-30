"""The bound on a program's own work (`lib/bound.py`)."""

import resource
import threading
import time

import pytest

from maildivvy.lib import bound


def busy(seconds):
    until = time.process_time() + seconds
    while time.process_time() < until:
        pass


@pytest.mark.parametrize("timer", [bound.CLOCK, bound.OWN_WORK])
def test_work_past_its_bound_is_ended_and_its_own_except_does_not_take_it(timer):
    with pytest.raises(bound.Overran, match="not done in 0.05 s"), bound.deadline(0.05, timer):
        try:
            busy(5)
        except Exception:  # noqa: BLE001 - what the header parser and the filter do
            pytest.fail("taken for an error of the work's own")


def test_a_bare_except_inside_the_work_does_not_end_the_bound(monkeypatch):
    """The standard library's header parser has one: raised once in it, the bound was gone."""
    monkeypatch.setattr(bound, "AGAIN", 0.05)
    swallowed = []
    with pytest.raises(bound.Overran), bound.deadline(0.05, bound.OWN_WORK):
        try:
            busy(5)
        except:  # noqa: E722 - the parser's own
            swallowed.append(1)
        busy(5)
    assert swallowed == [1]


def test_time_spent_waiting_is_the_clocks_and_never_the_works_own():
    with bound.deadline(0.05, bound.OWN_WORK):
        time.sleep(0.2)
    with pytest.raises(bound.Overran), bound.deadline(0.05):
        time.sleep(5)


def test_a_bound_on_the_parse_inside_one_on_the_whole_leaves_the_outer_one_standing():
    with pytest.raises(bound.Overran, match="0.3 s"), bound.deadline(0.3):
        with pytest.raises(bound.Overran, match="0.05 s"), bound.deadline(0.05, bound.OWN_WORK):
            busy(5)
        time.sleep(5)


def test_work_done_in_time_leaves_no_timer_behind():
    with bound.deadline(0.05):
        pass
    time.sleep(0.1)


def test_a_thread_that_receives_no_signals_runs_unbounded():
    done = []

    def work():
        with bound.deadline(0.01):
            time.sleep(0.05)
        done.append(1)

    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    assert done == [1]


MIB = 1048576


def test_work_that_needs_more_memory_than_its_bound_is_ended_and_the_bound_lifted():
    standing = resource.getrlimit(resource.RLIMIT_AS)
    with pytest.raises(bound.Overran, match="not done in 16 MiB of memory"), bound.memory(16 * MIB):
        bytes(64 * MIB)
    assert resource.getrlimit(resource.RLIMIT_AS) == standing
    with bound.memory(16 * MIB):
        assert len(bytes(4 * MIB)) == 4 * MIB
    assert len(bytes(64 * MIB)) == 64 * MIB


def test_a_bound_on_memory_inside_a_smaller_one_does_not_widen_it():
    with bound.memory(16 * MIB):
        standing = resource.getrlimit(resource.RLIMIT_AS)
        with pytest.raises(bound.Outgrown), bound.memory(256 * MIB):
            bytes(64 * MIB)
        assert resource.getrlimit(resource.RLIMIT_AS) == standing


def test_a_bound_on_the_time_of_bounded_work_is_not_taken_for_one_on_its_memory():
    with pytest.raises(bound.Overran) as ended, bound.deadline(0.05), bound.memory(16 * MIB):
        busy(5)
    assert not isinstance(ended.value, bound.Outgrown)
