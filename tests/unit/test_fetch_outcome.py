"""Reading mpop: the four outcomes, the structured cause, and what counts as a message.

The exit codes and the lines here are the ones measured on the test VM against the stub
provider. The table is repeated
as parameters rather than prose so that a change in mpop shows up here first.
"""

import re
from pathlib import Path

import pytest

from maildivvy.deliver.filter import PAST_BOUND_SAID
from maildivvy.fetch import outcome

TRAILER = "mpop: error during mail retrieval (account em7 from /var/lib/maildivvy/fetch/7/mpoprc)\n"
COMMAND = "/opt/maildivvy/bin/maildivvy-deliver --domain alpha --spam-threshold 8.00"

# measured 2026-09-19: (case, mpop's exit code, mpop's own line).
MEASURED = {
    "hold": (74, f"mpop: {COMMAND} returned exit status 75 (EX_TEMPFAIL: temporary failure)"),
    # the line's shape is mpop's for any status, the 65 and 77 below measured
    "store": (74, f"mpop: {COMMAND} returned exit status 73 (EX_CANTCREAT: can't create "
                  "(user) output file)"),
    "refusal 65": (74, f"mpop: {COMMAND} returned exit status 65 (EX_DATAERR: data format error)"),
    "refusal 77": (74, f"mpop: {COMMAND} returned exit status 77 (EX_NOPERM: permission denied)"),
    "dropped at RETR": (74, "mpop: cannot read from TLS connection: The TLS connection "
                            "was non-properly terminated."),
    "-ERR on RETR": (76, "mpop: command RETR 2 failed"),
    "refused login": (77, "mpop: authentication failed (method USER)"),
}


def said(case):
    rc, line = MEASURED[case]
    return rc, line + "\n" + TRAILER


def read(case):
    return outcome.read(*said(case))


# --- the four outcomes ---------------------------------------------


@pytest.mark.parametrize("printed", [
    "alice@example.test at 127.0.0.1:\nno messages\n",                     # 1.4.23, empty
    "alice@example.test at 127.0.0.1:\nnew: no messages, total: 1 message in 20 bytes\n",
    "new: no messages\n",                                                  # 1.4.21's wording
])
def test_exit_zero_with_nothing_retrieved_is_no_new_mail(printed):
    """⚠️ 1.4.23 prints `no messages` alone for an EMPTY maildrop, with no `new:`."""
    assert outcome.read(0, printed).status == outcome.NO_NEW_MAIL


@pytest.mark.parametrize("printed", [
    "alice@example.test at 127.0.0.1:\nnew: 1 message in 20 bytes, total: 1 message in 20 bytes\n",
    "new: 3 messages in 2048 bytes\n",
])
def test_exit_zero_with_something_retrieved_is_ok(printed):
    assert outcome.read(0, printed).status == outcome.OK


# mpop 1.4.23 with `skipsize`, measured against the stub: a message over it stays "new"
# at every run, whatever was collected before.
ONE_LARGE = ("alice@example.test at 127.0.0.1:\nnew: 1 message in 250 MiB, total: 3 messages in 250 MiB\n"
             "skipping message 2 of 3 (reason: skipsize)\n")


def test_a_run_that_only_passed_over_a_large_message_is_no_new_mail_and_says_so():
    found = outcome.read(0, ONE_LARGE)
    assert (found.status, found.cause, found.oversized) == (outcome.NO_NEW_MAIL, None, 1)
    assert "1 message(s) over the" in found.detail and "left at the provider" in found.detail
    assert not found.message_level and not found.scanner_answered and not found.delivered


def test_a_run_that_filed_mail_beside_a_large_message_is_ok_and_says_what_it_left():
    found = outcome.read(0, ONE_LARGE + "retrieving message 3 of 3 (21 bytes):   0% 61 99100\n")
    assert (found.status, found.oversized) == (outcome.OK, 1) and found.scanner_answered
    assert "left at the provider" in found.detail


def test_a_run_that_failed_behind_a_large_message_keeps_its_own_words_and_counts_the_large_one():
    """The message that failed is the first the run asked for: a large one was never asked."""
    began = ONE_LARGE + "retrieving message 3 of 3 (21 bytes):   0% 61"
    dropped = outcome.read(74, began + "\nmpop: cannot read from TLS connection: closed\n" + TRAILER)
    assert dropped.message_level and dropped.retr_number == 3
    refused = outcome.read(76, ONE_LARGE + "mpop: command RETR 3 failed\n" + TRAILER)
    assert (refused.retr_number, refused.oversized) == (3, 1)
    assert refused.detail == "mpop: command RETR 3 failed"
    late = outcome.timed_out(900, out=ONE_LARGE)
    assert late.oversized == 1 and late.retr_number is None


def test_only_mpops_own_line_says_a_message_was_passed_over():
    """The filter's words and a provider's reach the same output."""
    printed = ("new: 1 message in 20 bytes, total: 1 message in 20 bytes\n"
               "mpop: server message: skipping message 2 of 3 (reason: skipsize)\n"
               "skipping message 2 of 3 (reason: filter)\n"
               "retrieving message 1 of 1 (20 bytes): 100\n")
    assert (outcome.read(0, printed).oversized, outcome.read(0, printed).detail) == (0, None)


def test_a_refused_login_is_auth_failed_and_never_error():
    read_it = read("refused login")
    assert read_it.status == outcome.AUTH_FAILED
    assert "authentication failed" in read_it.detail


@pytest.mark.parametrize("case", ["hold", "refusal 65", "dropped at RETR", "-ERR on RETR"])
def test_every_other_exit_is_an_error(case):
    assert read(case).status == outcome.ERROR


def test_a_successful_outcome_carries_no_cause_and_no_detail():
    clean = outcome.read(0, "new: 1 message in 10 bytes\n")
    assert clean.cause is None and clean.detail is None


# --- the structured cause, from a closed list ------------------


SCHEMA = Path(__file__).resolve().parents[2] / "schema"
CAUSE_CHECK = re.compile(r"last_fetch_cause\s+IN\s*\(([^)]*)\)", re.IGNORECASE)


def schema_causes():
    """The closed list as the newest migration that sets it has it."""
    found = None
    for path in sorted(SCHEMA.glob("[0-9][0-9][0-9][0-9]_*.sql")):
        for listed in CAUSE_CHECK.findall(path.read_text()):
            found = tuple(re.findall(r"'([a-z_]+)'", listed))
    return found


def test_the_causes_are_the_schemas_closed_list_in_its_order():
    assert outcome.CAUSES == schema_causes() == (
        "unrecorded", "timeout", "mark", "stuck_message", "store", "unreachable", "transient")


@pytest.mark.parametrize("case, cause", [
    ("hold", "transient"),            # the antivirus is down; `held_since` says which
    ("store", "store"),               # the store cannot take mail
    ("refusal 65", "stuck_message"),  # our delivery refused this message
    ("refusal 77", "stuck_message"),
    ("dropped at RETR", "unreachable"),
    ("-ERR on RETR", "stuck_message"),
])
def test_each_measured_failure_has_its_cause(case, cause):
    assert read(case).cause == cause


def test_an_identifier_list_mpop_refuses_says_what_ends_it():
    """One identifier POP3 does not allow, and mpop takes none of the list, at every run: its
    own words name neither the cause nor the way out, and nothing of ours ends it."""
    said_it = "mpop: invalid reply to command UIDL\n" + TRAILER
    refused = outcome.read(76, said_it)
    assert (refused.status, refused.cause) == (outcome.ERROR, outcome.TRANSIENT)
    assert not refused.message_level and refused.retr_number is None
    assert refused.detail.startswith("mpop: invalid reply to command UIDL; ")
    assert "collect it over IMAP" in refused.detail and len(refused.detail) < outcome.DETAIL_MAX
    # the control: another command's reply is not the list's
    assert "IMAP" not in outcome.read(76, "mpop: invalid reply to command LIST\n" + TRAILER).detail
    assert "IMAP" not in outcome.read(76, "a filter's mpop: invalid reply to command UIDL\n").detail


def test_a_refused_credential_never_goes_through_the_classification():
    assert read("refused login").cause is None


@pytest.mark.parametrize("line, cause", [
    ("mpop: cannot connect to pop.example.org, port 995: Connection refused", "unreachable"),
    ("mpop: cannot locate host pop.example.org: Name or service not known", "unreachable"),
    ("mpop: network connection timed out", "unreachable"),
    ("mpop: the server sent an empty reply", "transient"),
])
def test_a_reachability_failure_is_told_from_a_transient_one(line, cause):
    assert outcome.read(74, line + "\n" + TRAILER).cause == cause


def test_an_error_mpop_said_nothing_about_is_transient_and_says_so():
    empty = outcome.read(74, "")
    assert empty.status == outcome.ERROR and empty.cause == "transient"
    assert empty.detail is None


def test_a_timeout_is_an_error_with_its_own_cause_and_none_of_the_childs_output():
    for ended in (outcome.timed_out(900), outcome.timed_out(900, killed=True)):
        assert ended.status == outcome.ERROR and ended.cause == "timeout"
        assert not ended.message_level and not ended.held
    # mpop stopped by SIGTERM saved its state; one killed after the grace saved nothing
    assert outcome.timed_out(900).detail == (
        "timed out after 900 s; mpop stopped, and the next run continues after what it "
        "delivered")
    assert outcome.timed_out(900, killed=True).detail == "timed out after 900 s; mpop killed"


def test_the_bookkeeping_cause_is_named_for_the_runner_to_use():
    assert outcome.UNRECORDED == "unrecorded"


# --- the detail is mpop's own lines -----------------------------------------------


def test_the_generic_trailer_is_dropped_and_the_informative_line_kept():
    detail = read("-ERR on RETR").detail
    assert detail == "mpop: command RETR 2 failed"
    assert "error during mail retrieval" not in detail


def test_several_lines_are_joined_in_the_order_mpop_printed_them():
    text = ("mpop: command RETR 2 failed\nmpop: POP3 server message: -ERR no such message\n"
            + TRAILER)
    assert outcome.read(76, text).detail == \
        "mpop: command RETR 2 failed; mpop: POP3 server message: -ERR no such message"


def test_the_detail_is_capped_at_five_hundred_characters():
    long = "\n".join(f"mpop: line {i} " + "x" * 80 for i in range(20))
    assert len(outcome.read(74, long).detail) == outcome.DETAIL_MAX == 500


def test_a_failure_with_no_mpop_line_falls_back_to_the_last_line_it_printed():
    assert outcome.read(74, "something else entirely\n\n").detail == "something else entirely"


# --- message-level only when mpop named the message -----------------------


@pytest.mark.parametrize("case, counts", [
    ("-ERR on RETR", True),        # 76 with `command RETR n failed`
    ("refusal 65", True),          # 74 with `returned exit status`, our delivery refusing it
    ("refusal 77", True),
    ("hold", False),               # the antivirus, not the message
    ("store", False),              # the store, not the message
    ("dropped at RETR", False),    # 74 over TLS, naming no message
    ("refused login", False),
])
def test_only_a_failure_naming_the_message_counts(case, counts):
    assert read(case).message_level is counts


# Measured on mpop 1.4.23 with a delivery command that ends so: what mpop prints then.
UNANSWERED = {
    "killed, the message read": f"mpop: {COMMAND} failed to execute",
    "killed, the message half read": "mpop: cannot write mail: output error",
    "ended before mpop's last write": f"mpop: {COMMAND} did not read mail data",
    "Python could not load it": f"mpop: {COMMAND} returned exit status 1",
    "Python refused its command line": f"mpop: {COMMAND} returned exit status 2",
    "the shell could not run it": f"mpop: {COMMAND} returned exit status 126",
    "the shell did not find it": f"mpop: {COMMAND} returned exit status 127",
}


@pytest.mark.parametrize("case", UNANSWERED)
def test_a_filter_that_ended_without_an_answer_is_told_apart_and_judged_by_its_own_check(case):
    """Nobody knows yet whose the failure is: the message ended the filter, or no message
    can be filed. Its own check says which, and only the first counts toward the hour."""
    out = UNANSWERED[case] + "\n" + TRAILER
    assert outcome.unanswered(74, out)
    unread = outcome.read(74, out)
    assert not unread.message_level and not unread.held and not unread.store_held
    assert not unread.scanner_answered  # it ended, and said nothing of the scanner

    this_message = outcome.without_answer(unread, None)
    assert (this_message.cause, this_message.message_level) == (outcome.STUCK_MESSAGE, True)
    assert not this_message.store_held and not this_message.scanner_answered
    any_message = outcome.without_answer(unread, "no such file")
    assert (any_message.cause, any_message.store_held) == (outcome.STORE, True)
    assert not any_message.message_level and not any_message.scanner_answered
    assert UNANSWERED[case] in any_message.detail and "no such file" in any_message.detail


def test_every_answer_of_the_filter_and_every_failure_of_the_provider_is_read_as_before():
    assert not [case for case in MEASURED if outcome.unanswered(*said(case))]
    assert not outcome.unanswered(74, "mpop: cannot write mail: No space left\n" + TRAILER)
    assert not outcome.unanswered(0, UNANSWERED["killed, the message read"])
    forged = "maildivvy-deliver: a sender's text: mpop: x failed to execute\n"
    assert not outcome.unanswered(74, forged + TRAILER)


def test_exit_seventysix_without_the_retr_line_names_no_message():
    assert not outcome.read(76, "mpop: the connection was closed\n" + TRAILER).message_level


def test_exit_seventyfour_naming_our_own_output_names_no_message():
    assert not outcome.read(74, "mpop: cannot write mail: No space left\n" + TRAILER).message_level


def test_the_hold_is_the_one_line_naming_exit_status_seventyfive():
    assert read("hold").held is True
    assert [case for case in MEASURED if outcome.read(*said(case)).held] == ["hold"]


def test_a_delivery_verdict_marks_the_scanner_answered_and_the_hold_does_not():
    """The runner clears a hold once the delivery filter answers, whatever the
    answer. Every delivery-side verdict but EX_TEMPFAIL says the scanner was up; the hold
    (EX_TEMPFAIL) and a failure that never reached delivery do not."""
    answered = [case for case in MEASURED if outcome.read(*said(case)).scanner_answered]
    assert answered == ["store", "refusal 65", "refusal 77"]  # a delivery-side verdict, not TEMPFAIL
    assert read("hold").scanner_answered is False            # the antivirus was unreachable
    assert read("dropped at RETR").scanner_answered is False  # the connection died before delivery
    assert read("-ERR on RETR").scanner_answered is False     # the provider refused before delivery
    assert read("refused login").scanner_answered is False    # never got as far as a message


def test_a_hold_never_starts_the_stuck_message_hour():
    held = read("hold")
    assert held.held and not held.message_level
    assert held.cause != outcome.STUCK_MESSAGE


def test_the_stores_hold_is_the_one_line_naming_exit_status_seventythree():
    store = read("store")
    assert (store.status, store.cause) == (outcome.ERROR, outcome.STORE)
    assert store.store_held and not store.held and not store.message_level
    assert [case for case in MEASURED if outcome.read(*said(case)).store_held] == ["store"]
    assert "returned exit status 73" in store.detail


def test_seventythree_from_something_other_than_the_delivery_is_not_the_store():
    """Only mpop's own line naming the delivery command's status is read."""
    line = "maildivvy-deliver: returned exit status 73 in a body line\n"
    assert not outcome.read(74, line + TRAILER).store_held
    assert not outcome.read(76, said("store")[1]).store_held


def test_the_failing_message_number_is_read_from_mpops_line():
    assert read("-ERR on RETR").retr_number == 2
    assert read("refusal 65").retr_number is None  # our delivery names no number


# --- the password check's own reading ----------------------------------------


def test_the_password_check_has_three_statuses_and_no_no_new_mail():
    assert outcome.read_test(0, "").status == outcome.OK
    assert outcome.read_test(0, "no messages\n").status == outcome.OK
    assert outcome.read_test(77, said("refused login")[1]).status == outcome.AUTH_FAILED
    assert outcome.read_test(74, said("dropped at RETR")[1]).status == outcome.ERROR


def test_the_checks_detail_never_falls_back_to_arbitrary_output():
    """A `--debug` line, the credential in it, is what a fallback would put on a screen."""
    debug = "--> PASS hunter2\n<-- +OK\nsomething unexpected\n"
    assert outcome.read_test(74, debug).detail == outcome.NO_MPOP_DETAIL
    assert "hunter2" not in outcome.read_test(74, debug).detail
    # the control: the same reading for a fetch does fall back
    assert outcome.read(74, debug).detail == "something unexpected"


@pytest.mark.parametrize("says", [
    "-ERR unknown command: PASS p@ss word", "-ERR p@ss word is not it",
    "-ERR AUTH PLAIN AGl2YW4AcEBzcyB3b3Jk", "-ERR cEBzcyB3b3Jk"])
def test_no_detail_keeps_a_servers_words_that_repeat_the_password(says):
    """As typed, and as AUTH PLAIN and AUTH LOGIN send it. The cut at the row's length comes
    after: a password it cut in two would be recognized by nobody."""
    hidden = outcome.spellings("ivan", "p@ss word")
    for before in ("it", "x" * (outcome.DETAIL_MAX - 60)):
        out = f"mpop: refused {before}\nmpop: POP3 server message: {says}\n"
        for read in (outcome.read(77, out, hidden), outcome.read(76, out, hidden),
                     outcome.read_test(77, out, hidden)):
            assert read.detail == f"mpop: refused {before}; mpop: {outcome.ECHOED}"[:outcome.DETAIL_MAX]
    # the fallback to the last thing printed, and the control: any other words are kept
    assert "p@ss" not in outcome.read(74, f"{says}\n", hidden).detail
    assert outcome.read(77, f"mpop: {says}\n", outcome.spellings("ivan", None)).detail == f"mpop: {says}"


def test_the_checks_detail_is_mpops_own_lines_when_it_has_them():
    assert outcome.read_test(77, said("refused login")[1]).detail == \
        "mpop: authentication failed (method USER)"


# --- only mpop's own lines are read for its phrases ----------------------------------------------


FILTER_SAID = ("maildivvy-deliver: the delivery agent refused the message (exit 74): "
               "a sender's text that says returned exit status 75 and no messages\n")


def test_a_filters_stderr_line_carrying_mpops_phrases_changes_nothing():
    """The delivery filter's stderr reaches mpop's output, and with `--debug` so do the
    message bodies; a phrase of mpop's inside them is not mpop saying it."""
    rc, line = MEASURED["dropped at RETR"]
    dropped = outcome.read(rc, FILTER_SAID + line + "\n" + TRAILER)
    assert dropped == outcome.read(*said("dropped at RETR"))
    assert not dropped.held and not dropped.message_level and not dropped.scanner_answered

    retrieved = "new: 1 message in 20 bytes, total: 1 message in 20 bytes\n"
    for noise in (FILTER_SAID, "<-- there are no messages in this thread yet\r\n"):
        assert outcome.read(0, noise + retrieved).status == outcome.OK


def test_a_nul_never_reaches_the_row_from_any_outcome():
    """The database refuses a NUL in text, and the runner's record of that refusal raised
    again, out of the run and past every mailbox after this one."""
    assert outcome.Outcome(outcome.ERROR, None, "a\x00b").detail == "a b"
    assert outcome.Outcome(outcome.ERROR, None, None).detail is None


# --- a message that outlasts the run, and what the run filed before it stopped ---------

ABORTED = "mpop: operation aborted\nmpop: error during mail retrieval (account em7 from rc)\n"
WHOLE = "retrieving message {} of 3 (2.1 KiB):   0%\b\b\b\b 47\b\b\b 97\b\b\b100\n"
CUT_OFF = "retrieving message {} of 3 (2.1 KiB):   0%\b\b\b\b 47\b\b\b\n"
HEAD = "a@x.test at 127.0.0.1:\nnew: 3 messages in 6.5 KiB, total: 3 messages in 6.5 KiB\n"


@pytest.mark.parametrize("out, message, delivered", [
    (HEAD + CUT_OFF.format(1), 1, False),                    # the first of the run, not whole
    (HEAD + CUT_OFF.format(2), 2, False),                    # the first it asked for is number 2
    (HEAD + WHOLE.format(1) + CUT_OFF.format(2), None, True),   # a backlog that converges
    (HEAD + WHOLE.format(1), None, True),                    # its filter was still at work
    ("", None, False),                                       # silent before any message
    (HEAD + WHOLE.format(1) + "mpop: exec deliver returned exit status 75\n", None, False),
])
def test_a_timeout_names_the_message_it_could_not_finish_only_when_it_filed_nothing(
        out, message, delivered):
    for killed in (False, True):
        ended = outcome.timed_out(900, killed, out + ABORTED)
        assert (ended.status, ended.cause) == (outcome.ERROR, outcome.TIMEOUT)
        assert (ended.retr_number, ended.message_level) == (message, message is not None)
        assert ended.delivered == delivered
        assert "KiB" not in ended.detail and "aborted" not in ended.detail
        assert ("message 1 was not whole by then" in ended.detail) == (message == 1)


DROPPED = said("dropped at RETR")[1]


@pytest.mark.parametrize("out, message, delivered", [
    (HEAD + CUT_OFF.format(1) + DROPPED, 1, False),          # inside the first of the run
    (HEAD + CUT_OFF.format(2) + DROPPED, 2, False),          # the first it asked for is number 2
    (HEAD + WHOLE.format(1) + CUT_OFF.format(2) + DROPPED, None, True),   # the mailbox moved on
    (HEAD + DROPPED, None, False),                           # before any body: the provider's
    (HEAD + CUT_OFF.format(1) + "mpop: cannot write mail: output error\n", None, False),
])
def test_a_connection_lost_inside_a_body_names_its_message_only_when_it_filed_nothing(
        out, message, delivered):
    """A server that dies over the same message every time held the mailbox at it for good, and
    the row said only that the provider was not reached. The cause is still that."""
    read_it = outcome.read(74, out)
    assert (read_it.retr_number, read_it.message_level) == (message, message is not None)
    assert read_it.delivered == delivered and not read_it.held and not read_it.store_held
    assert ("was not whole" in read_it.detail) == (message is not None)
    if DROPPED in out:
        assert read_it.cause == outcome.UNREACHABLE
        assert read_it.detail.startswith("mpop: cannot read from TLS connection")


@pytest.mark.parametrize("rc, said, delivered", [
    (76, "mpop: command RETR 2 failed\n", True),
    (74, WHOLE.format(2) + "mpop: exec deliver returned exit status 74\n", True),
    (74, CUT_OFF.format(2) + "mpop: cannot write mail: output error\n", True),
])
def test_a_run_that_failed_says_whether_it_filed_anything_first(rc, said, delivered):
    assert outcome.read(rc, HEAD + WHOLE.format(1) + said).delivered == delivered
    alone = said.replace(WHOLE.format(2), WHOLE.format(1)).replace(CUT_OFF.format(2),
                                                                   CUT_OFF.format(1))
    assert not outcome.read(rc, HEAD + alone).delivered


@pytest.mark.parametrize("rc, out, said", [
    (-9, "", "mpop was ended by SIGKILL"),
    (-11, "mpop: " + "x" * 600 + "\n", "mpop was ended by SIGSEGV; mpop: xxx"),
    (-9, HEAD + CUT_OFF.format(1), "mpop was ended by SIGKILL; "),
    (-99, "", "mpop was ended by signal 99"),
])
def test_an_mpop_ended_by_a_signal_says_so_before_its_own_words(rc, out, said):
    """Killed at every run for its memory, it read as a provider with bad days."""
    ended = outcome.read(rc, out)
    assert ended.status == outcome.ERROR and ended.detail.startswith(said)


PAST_BOUND = (PAST_BOUND_SAID + "2026-12-20T10:00:00, past the 3600-second bound; delivering "
              "this message marked unavailable\n")


@pytest.mark.parametrize("ended", [
    lambda said: outcome.read(76, said + "mpop: command RETR 3 failed\n"),
    lambda said: outcome.read(74, said + CUT_OFF.format(3) + "mpop: cannot read from TLS "
                                                             "connection: EOF\n"),
    lambda said: outcome.read(74, said + WHOLE.format(3) + "mpop: d returned exit status 75\n"),
    lambda said: outcome.timed_out(900, False, said + CUT_OFF.format(3) + ABORTED),
    lambda said: outcome.timed_out(900, True, said + CUT_OFF.format(3)),
], ids=["refused", "dropped", "held", "timeout", "killed"])
def test_a_run_that_filed_mail_the_antivirus_read_says_so_however_it_then_stopped(ended):
    """Two messages went through before the third stopped the run, so the antivirus was up,
    unless both were filed past the hold's bound without it."""
    said = HEAD + WHOLE.format(1) + WHOLE.format(2)
    assert ended(said).scanner_answered
    assert ended(said + PAST_BOUND).scanner_answered
    assert not ended(said + PAST_BOUND * 2).scanner_answered
    assert not ended(HEAD).scanner_answered


def test_a_run_that_failed_nowhere_is_the_antiviruss_answer_only_when_it_read_a_message():
    """Every message of the run filed past the hold's bound without it: the run is `ok`, and
    the antivirus still down."""
    said = HEAD + WHOLE.format(1) + WHOLE.format(2)
    assert outcome.read(0, said).scanner_answered
    assert outcome.read(0, said + PAST_BOUND).scanner_answered
    assert not outcome.read(0, said + PAST_BOUND * 2).scanner_answered
    assert not outcome.read(0, "new: no messages, total: 1 message in 20 bytes\n").scanner_answered


def test_a_refusal_past_the_holds_bound_is_no_answer_of_the_antivirus():
    refusal = HEAD + WHOLE.format(1) + "mpop: d returned exit status 74 (EX_IOERR)\n"
    assert outcome.read(74, refusal).scanner_answered
    assert not outcome.read(74, refusal + PAST_BOUND).scanner_answered
