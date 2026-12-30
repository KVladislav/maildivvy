"""mpop's own state file, and the listing that finds the message the mailbox is stuck on.

The file is mpop's format, not ours: a comment block, one header line ` N host user`,
and one line per identifier. Everything here copies a rule of mpop's own source rather
than guessing at one, because a file mpop then rewrites has to agree with it.
"""

import os
import stat

import pytest

from maildivvy.fetch import state

PAIR = ("pop.example.org", "ivan@example.org")
HEADER = " 2 " + " ".join(PAIR)
COMMENT = ("# This file was written by mpop version 1.4.23.",
           "# Use 'mpop --help' for more information.")


def write(path, *lines):
    path.write_text("\n".join(lines) + "\n")
    return path


def uidls(tmp_path, *lines):
    return write(tmp_path / "uidls", *COMMENT, *lines)


# --- reading a line ---------------------------------------------------------------


@pytest.mark.parametrize("line, identifier", [
    ("abc123 1757000000", "abc123"),                  # 1.4.23: identifier and first sighting
    ("abc123", "abc123"),                             # 1.4.21: the identifier alone
    ("has a space 1757000000", "has a space"),        # POP3 permits a space in one
    ("  1757000000", " "),
    # a 1.4.21 line whose identifier holds a space is ambiguous, and mpop's own
    # `strrchr` reads it exactly this way; the rule is copied, not improved on
    ("has a space", "has a"),
])
def test_a_line_is_split_on_the_last_space(line, identifier):
    assert state.identifier_of(line) == identifier


def test_splitting_on_the_first_space_would_read_a_message_as_new():
    """`split()[0]` reads `has` out of `has a space 1757000000` - the defect this repairs."""
    assert state.identifier_of("has a space 1757000000") != "has a space 1757000000".split()[0]


def test_the_identifiers_known_are_the_lines_that_are_neither_comment_nor_header(tmp_path):
    uidls(tmp_path, HEADER, "abc 1757000000", "has a space 1757000001")
    assert state.known(tmp_path, *PAIR) == {"abc", "has a space"}


DAY = 86400
NOW = 1_757_000_000


def test_what_mpop_forgot_is_put_back_with_its_first_sighting_until_its_window_has_passed(tmp_path):
    """One empty session left mpop's list empty, and the next filed the mailbox again. What
    mpop deleted at its window is not put back: a provider may give that identifier to
    another message."""
    before = [f"a {NOW - DAY}", f"has a space {NOW - 13 * DAY}", f"gone {NOW - 14 * DAY}", f"b {NOW - 9}"]
    uidls(tmp_path, " 1 other.example.org x", f"y {NOW}", " 2 " + " ".join(PAIR), f"b {NOW - 9}", f"new {NOW}")
    assert state.put_back(tmp_path, before, *PAIR, 14, now=NOW) == 2
    assert state.lines_of(tmp_path, *PAIR) == [
        f"a {NOW - DAY}", f"b {NOW - 9}", f"has a space {NOW - 13 * DAY}", f"new {NOW}"]
    assert state.lines_of(tmp_path, "other.example.org", "x") == [f"y {NOW}"]
    # the whole list gone, its header with it, as an empty session leaves it
    uidls(tmp_path)
    assert state.put_back(tmp_path, before, *PAIR, 14, now=NOW) == 3
    assert state.known(tmp_path, *PAIR) == {"a", "b", "has a space"}


def test_a_mailbox_kept_at_the_provider_forgets_only_past_a_bound_and_the_oldest_first(
        tmp_path, monkeypatch):
    before = [f"{name} {NOW - age * DAY}" for name, age in (("old", 900), ("older", 901), ("late", 1))]
    uidls(tmp_path)
    assert state.put_back(tmp_path, [*before, "untimed"], *PAIR, None, now=NOW) == 4
    assert f"untimed {NOW}" in state.lines_of(tmp_path, *PAIR)   # as mpop reads such a line
    monkeypatch.setattr(state, "KEPT_MOST", 2)
    uidls(tmp_path)
    assert state.put_back(tmp_path, before, *PAIR, None, now=NOW) == 2
    assert state.known(tmp_path, *PAIR) == {"late", "old"}


def test_a_run_that_forgot_nothing_leaves_the_file_as_mpop_wrote_it(tmp_path):
    path = uidls(tmp_path, HEADER, f"a {NOW}", f"b {NOW}")
    was = (path.stat().st_ino, path.read_bytes())
    assert state.put_back(tmp_path, [f"a {NOW}"], *PAIR, 14, now=NOW) == 0
    assert (path.stat().st_ino, path.read_bytes()) == was
    assert state.put_back(tmp_path / "none", [], *PAIR, 14, now=NOW) == 0


def test_what_another_servers_list_holds_is_not_known(tmp_path):
    uidls(tmp_path, " 1 pop.old.example ivan@example.org", "old 1700000000", HEADER,
          "abc 1757000000", "def 1757000001", " 1 pop.example.org olga@example.org", "hers 1")
    assert state.known(tmp_path, *PAIR) == {"abc", "def"}
    assert state.known(tmp_path, "pop.new.example", "ivan@example.org") == set()


def test_a_state_file_that_does_not_exist_knows_nothing(tmp_path):
    assert state.known(tmp_path, *PAIR) == set()


# --- the listing's UIDL block -----------------------------------------------------

LISTING = """\
--> CAPA
<-- +OK
--> LIST
<-- +OK
<-- 1 4096
<-- 2 8192
<-- .
--> UIDL
<-- +OK
<-- 1 abc
<-- 2 has a space
<-- .
--> QUIT
"""


def test_only_the_uidl_block_is_read():
    assert state.parse_listing(LISTING) == [(1, "abc"), (2, "has a space")]


def test_the_list_answer_alone_yields_nothing():
    without = LISTING.split("--> UIDL")[0]
    assert state.parse_listing(without) == []


def test_a_second_uidl_block_replaces_the_first():
    assert state.parse_listing(LISTING + "--> UIDL\n<-- +OK\n<-- 1 zzz\n<-- .\n") == [(1, "zzz")]


def test_the_sizes_are_the_list_blocks_and_never_an_identifier_that_is_a_number():
    assert state.parse_sizes(LISTING) == {1: 4096, 2: 8192}
    assert state.parse_sizes(LISTING.replace("<-- 1 abc", "<-- 1 99999999999")) == {1: 4096, 2: 8192}
    assert state.parse_sizes(LISTING.split("--> LIST")[0]) == {}


# --- choosing the stuck message ---------------------------------------------------


def test_the_stuck_message_is_the_first_offered_identifier_the_file_does_not_hold():
    chosen, complaint = state.choose_stuck([(1, "abc"), (2, "def")], {"abc"}, 2)
    assert (chosen, complaint) == ("def", None)


def test_a_listing_that_disagrees_with_the_failing_number_is_refused():
    """A message deleted at the provider between the two sessions shifts the numbering."""
    chosen, complaint = state.choose_stuck([(1, "abc"), (2, "def")], {}, 2)
    assert chosen is None and "disagrees" in complaint


def test_a_listing_with_nothing_new_is_refused():
    chosen, complaint = state.choose_stuck([(1, "abc")], {"abc"}, None)
    assert chosen is None and "nothing" in complaint


def test_the_first_message_of_all_can_be_the_stuck_one():
    assert state.choose_stuck([(1, "abc")], set(), 1) == ("abc", None)


def test_a_failure_that_named_no_number_takes_the_first_one_not_held():
    assert state.choose_stuck([(1, "abc"), (2, "def")], {"abc"}, None) == ("def", None)


# --- writing the skip --------------------------------------------------------


def test_a_skip_is_added_with_the_ordinary_time_and_the_count_raised(tmp_path):
    path = uidls(tmp_path, HEADER, "abc 1757000000", "def 1757000001")
    assert state.record_skip(tmp_path, "zzz", "pop.example.org", "ivan@example.org", now=1757000099)
    lines = path.read_text().splitlines()
    assert lines[2] == " 3 pop.example.org ivan@example.org"
    assert lines[3:] == ["abc 1757000000", "def 1757000001", "zzz 1757000099"]


def test_the_skip_carries_the_ordinary_time_so_the_provider_deletes_it_on_schedule(tmp_path):
    uidls(tmp_path, HEADER, "abc 1757000000")
    state.record_skip(tmp_path, "zzz", "pop.example.org", "ivan@example.org", now=1757000099)
    written = (tmp_path / "uidls").read_text().splitlines()[-1]
    assert written == "zzz 1757000099"  # not a sentinel far in the future


def test_the_identifiers_are_sorted_by_identifier_as_mpops_own_sort_will_rewrite_them(tmp_path):
    uidls(tmp_path, " 2 h u", "bbb 1", "ccc 2")
    state.record_skip(tmp_path, "aaa", "h", "u", now=3)
    assert [state.identifier_of(line) for line in
            (tmp_path / "uidls").read_text().splitlines()[3:]] == ["aaa", "bbb", "ccc"]


def test_an_identifier_already_in_the_file_is_not_written_twice(tmp_path):
    uidls(tmp_path, HEADER, "abc 1757000000", "def 1757000001")
    assert state.record_skip(tmp_path, "abc", "pop.example.org", "ivan@example.org") is False
    assert (tmp_path / "uidls").read_text().count("abc") == 1


def test_a_file_with_no_header_is_valid_and_the_header_is_written_from_what_was_rendered(tmp_path):
    """mpop that retrieved nothing writes the comment block and nothing else."""
    path = uidls(tmp_path)
    assert state.record_skip(tmp_path, "zzz", "pop.example.org", "ivan@example.org", now=5)
    assert path.read_text().splitlines() == [*COMMENT, " 1 pop.example.org ivan@example.org",
                                             "zzz 5"]


def test_a_missing_state_file_is_an_error_naming_it(tmp_path):
    with pytest.raises(state.StateError) as raised:
        state.record_skip(tmp_path, "zzz", "h", "u")
    assert str(tmp_path / "uidls") in str(raised.value)


def test_a_skip_goes_into_the_list_of_the_rendered_host_and_login_and_keeps_the_others(
        tmp_path):
    """mpop keeps the list of an old host or login for good (`uidls.c:430-450`), so a file
    with two lists is one a new server leaves, and a skip must still be written."""
    path = uidls(tmp_path, " 1 old.example.org ivan", "abc 1", " 1 h u", "def 2")
    assert state.record_skip(tmp_path, "zzz", "h", "u", now=3)
    assert path.read_text().splitlines()[2:] == [" 1 old.example.org ivan", "abc 1",
                                                 " 2 h u", "def 2", "zzz 3"]
    # a file whose only list is another server's gains one for the rendered pair
    other = tmp_path / "other"
    other.mkdir()
    uidls(other, " 1 old.example.org ivan", "abc 1")
    assert state.record_skip(other, "abc", "h", "u", now=4)
    assert (other / "uidls").read_text().splitlines()[2:] == [
        " 1 old.example.org ivan", "abc 1", " 1 h u", "abc 4"]


def test_a_carry_moves_the_old_list_under_the_new_host_and_login(tmp_path):
    path = uidls(tmp_path, " 2 old.example.org ivan", "def 20", "abc 10", " 1 h u", "abc 30")
    assert state.carry(tmp_path, ("old.example.org", "ivan"), ("h", "u")) == 2
    # one list: the earlier first sighting of an identifier both held, sorted as mpop does
    assert path.read_text().splitlines() == [*COMMENT, " 2 h u", "abc 10", "def 20"]


def test_a_carry_with_nothing_to_carry_writes_nothing(tmp_path):
    assert state.carry(tmp_path, ("a", "u"), ("b", "u")) == 0       # no file at all
    path = uidls(tmp_path, " 1 h u", "abc 1")
    before = path.read_text()
    assert state.carry(tmp_path, ("old", "u"), ("h", "u")) == 0     # no such list
    assert state.carry(tmp_path, ("h", "u"), ("h", "u")) == 0       # the same pair
    assert path.read_text() == before
    assert state.carry(tmp_path, ("h", "u"), ("new", "v")) == 1
    assert path.read_text().splitlines()[2:] == [" 1 new v", "abc 1"]


def test_a_list_dropped_leaves_every_other_and_the_mailbox_is_new_to_its_server(tmp_path):
    assert state.drop(tmp_path, ("h", "u")) == 0                    # no file at all
    path = uidls(tmp_path, " 2 h u", "abc 1", "def 2", " 1 old.example.org ivan", "abc 1")
    assert state.drop(tmp_path, ("h", "other")) == 0
    assert state.known(tmp_path, "h", "u") == {"abc", "def"}
    assert state.drop(tmp_path, ("h", "u")) == 2
    assert path.read_text().splitlines() == [*COMMENT, " 1 old.example.org ivan", "abc 1"]
    assert state.drop(tmp_path, ("old.example.org", "ivan")) == 1   # no list left: mpop's own empty file
    assert path.read_text().splitlines() == [*COMMENT] and state.known(tmp_path, "h", "u") == set()


def test_a_header_that_does_not_parse_is_an_error(tmp_path):
    uidls(tmp_path, " not a header", "abc 1")
    with pytest.raises(state.StateError):
        state.record_skip(tmp_path, "zzz", "h", "u")


def test_the_write_is_atomic_and_leaves_no_temporary_file_behind(tmp_path, monkeypatch):
    uidls(tmp_path, HEADER, "abc 1")
    replaced = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (replaced.append((a, b)), real(a, b))[1])
    state.record_skip(tmp_path, "zzz", "h", "u", now=2)
    assert len(replaced) == 1 and str(replaced[0][1]) == str(tmp_path / "uidls")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["uidls"]


def test_the_rename_is_on_disk_before_the_write_is_done(tmp_path, monkeypatch):
    """The directory is fsynced after the rename: a power loss brought the old list back, and
    its messages were fetched again."""
    uidls(tmp_path, HEADER, "abc 1")
    done = []
    replace, fsync = os.replace, os.fsync
    monkeypatch.setattr(os, "replace", lambda a, b: (done.append("rename"), replace(a, b))[1])
    monkeypatch.setattr(os, "fsync", lambda fd: (done.append(os.readlink(f"/proc/self/fd/{fd}")),
                                                 fsync(fd))[1])
    state.record_skip(tmp_path, "zzz", "h", "u", now=2)
    assert done[0].startswith(f"{tmp_path}/.uidls.") and done[1:] == ["rename", str(tmp_path)]


@pytest.mark.parametrize("odd", [b"\x0b", b"\x0c", b"\x1c", b"\x1d", b"\x1e", b"\r",
                                 "\x85".encode(), "\u2028".encode(), b"\xff"])
def test_a_line_of_the_state_file_ends_at_a_newline_and_nowhere_else(tmp_path, odd):
    """mpop reads it so; split at anything more, one identifier was two that are no message's,
    and the file was written back with them."""
    held = b"abc" + odd + b"def 1\n"
    path = uidls(tmp_path, HEADER.replace("2", "1"))
    path.write_bytes(path.read_bytes() + held)
    assert len(state.known(tmp_path, *PAIR)) == 1
    state.record_skip(tmp_path, "zzz", *PAIR, now=2)
    assert path.read_bytes().endswith(f" 2 {' '.join(PAIR)}\n".encode() + held + b"zzz 2\n")


@pytest.mark.parametrize("odd", ["\x0b", "\x0c", "\x1c", "\x85", "\u2028"])
def test_a_line_of_the_listing_ends_at_a_newline_and_nowhere_else(odd):
    said = f"--> UIDL\n<-- +OK\n<-- 1 abc{odd}def\n<-- .\n"
    assert state.parse_listing(said) == [(1, f"abc{odd}def")]


def test_the_temporary_file_is_created_0600(tmp_path, monkeypatch):
    uidls(tmp_path, HEADER, "abc 1")
    modes = []
    real = os.open
    monkeypatch.setattr(os, "open", lambda p, f, m=0o777, **k: (modes.append(m), real(p, f, m, **k))[1])
    state.record_skip(tmp_path, "zzz", "h", "u", now=2)
    assert modes[0] == 0o600 and (tmp_path / "uidls").stat().st_mode & 0o777 == 0o600


def test_the_listings_copy_of_the_state_file_is_0600_and_is_removed(tmp_path):
    uidls(tmp_path, HEADER, "abc 1")
    with state.listing_copy(tmp_path) as copy:
        assert stat.S_IMODE(copy.stat().st_mode) == 0o600
        assert copy.read_text() == (tmp_path / "uidls").read_text()
        assert copy != tmp_path / "uidls"
    assert not copy.exists()


def test_the_copy_is_removed_even_when_the_listing_raises(tmp_path):
    uidls(tmp_path, HEADER, "abc 1")
    with pytest.raises(ZeroDivisionError):
        with state.listing_copy(tmp_path) as copy:
            1 / 0  # noqa: B018 - the failure inside the block
    assert not copy.exists()


def test_a_copy_is_made_even_when_there_is_no_state_file_yet(tmp_path):
    with state.listing_copy(tmp_path) as copy:
        assert copy.read_bytes() == b""
    assert not (tmp_path / "uidls").exists()  # the real one is never created by this
