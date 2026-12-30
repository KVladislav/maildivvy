"""What one mpop run was: its status, its structured cause and its detail.

Four outcomes go on the row (`ok`, `no_new_mail`, `auth_failed`, `error`) with a detail
naming the cause. Beside the detail the runner writes a
CAUSE FROM A CLOSED LIST, so that no screen ever classifies an error from its wording;
the list and its order are the schema's.

⛔ THE DETAIL IS MPOP'S OWN LINES, NOT THE LAST LINE OF THE OUTPUT. mpop
ends every failure with a generic trailer naming the account and the file and nothing
about what went wrong; the informative lines come before it.

⛔ A FAILURE IS MESSAGE-LEVEL ONLY WHEN MPOP NAMED THE MESSAGE, because
only then is there a message to be stuck on. mpop prints the message number only where
the server answered the RETR. Everything in this module about exit codes was measured
on the test VM against the stub provider:

    exit 74 + `returned exit status 75 (EX_TEMPFAIL`  the antivirus hold
    exit 74 + `returned exit status 73`               the store's hold
    exit 74 + `returned exit status <other>`          our delivery refused THIS message
    exit 74 + `cannot read from TLS connection`       the connection died, at RETR or in a body
    exit 76 + `command RETR n failed`                 the provider refused THIS message
    exit 77                                           the credential was refused

⛔ THE HOLD IS NOT A STUCK MESSAGE. mpop's exit code is 74 for it and for a
plain refusal alike, so the two are told apart by mpop's own line; counting the hold
toward the stuck-message hour would start skipping mail the antivirus was only late for.

⛔ NOR IS A STORE THAT CANNOT TAKE MAIL. The filter exits 73 when its probe
finds the store full, read-only or Dovecot not answering; counted as this message's,
a store outage longer than the hour skipped each mailbox's next message.

⛔ A FILTER THAT ENDED WITHOUT AN ANSWER IS NOBODY'S FAILURE YET. Killed by a
signal it has no exit status, and mpop names none; a program Python could not load, or the
shell could not find, exits with a status that is not the filter's. Measured on mpop 1.4.23:

    exit 74 + `failed to execute`                     killed, the message read
    exit 74 + `cannot write mail: output error`       ended before it had read the message
    exit 74 + `returned exit status 1`, `127`         not loaded, not there

Read as the provider's trouble, a message that kills the filter was asked for again at
every run for good; read as the message's, a broken release skipped one message in every
mailbox. So the runner puts the filter's own check to it (`filter.own_check`), and
`without_answer` reads the run by what that said.

⛔ A MESSAGE THE WHOLE RUN WAS NOT ENOUGH FOR IS THAT MESSAGE'S FAILURE. The next
run asks for it from its first byte, so one that never comes whole within the timeout held
everything behind it for good. mpop names it: it prints `retrieving message n of m` as it
begins one and `100` when it has it whole, and stopped by our timeout it still says so. Only
the run's first message counts, and only when it was not whole: a run that filed anything
before it stopped is a backlog that converges.

⛔ SO IS ONE THE CONNECTION DIED INSIDE, read off the same line. A server whose process ends
over the same message every time held the mailbox on it for good, and the row said only that
the provider was not reached; it still says that, since a line also drops for reasons that
are no message's. One that goes silent ends at our timeout: over TLS mpop never gives up.
"""

import base64
import re
import signal
from dataclasses import dataclass, replace

from maildivvy.deliver.filter import PAST_BOUND_SAID
from maildivvy.fetch.imap import ECHOED
from maildivvy.fetch.render import POP3_CAP

EX_OK = 0
EX_CANTCREAT = 73  # what the delivery filter exits while the store cannot take mail
EX_IOERR = 74
EX_TEMPFAIL = 75  # what the delivery filter exits while the antivirus is unreachable
EX_PROTOCOL = 76
EX_NOPERM = 77

DETAIL_MAX = 500

OK, NO_NEW_MAIL, AUTH_FAILED, ERROR = "ok", "no_new_mail", "auth_failed", "error"
STATUSES = (OK, NO_NEW_MAIL, AUTH_FAILED, ERROR)

# `external_mailbox_run.last_fetch_cause`'s closed list, in the schema's order, which is
# the order of reading.
UNRECORDED = "unrecorded"      # the runner could not record what it decided
TIMEOUT = "timeout"            # our own timeout killed mpop
MARK = "mark"                  # an IMAP row with no mark it can trust collects nothing
STUCK_MESSAGE = "stuck_message"  # mpop named one message it could not take
STORE = "store"                # the archive's store could not take any message
UNREACHABLE = "unreachable"    # the provider could not be reached
TRANSIENT = "transient"        # anything else, the antivirus hold included
CAUSES = (UNRECORDED, TIMEOUT, MARK, STUCK_MESSAGE, STORE, UNREACHABLE, TRANSIENT)

# The generic trailers. They name the account and the configuration file and nothing
# about the failure, so the LAST line is the one line worth dropping.
GENERIC = ("error during mail retrieval", "error during delivery")

RETR_FAILED = re.compile(r"^mpop: command RETR (\d+) failed", re.M)
# mpop names the delivery command's own sysexits status in a line of its own.
# ⛔ Anchored to mpop's own lines: the delivery filter's stderr reaches the same output,
# and under `--debug` so do message bodies, so a phrase found anywhere is not mpop's.
DELIVERY_STATUS = re.compile(r"^mpop: .* returned exit status (\d+)", re.M)
# mpop's lines for a delivery command that ended with no exit status it could name. The last
# is its write into the command's pipe failing, and no other write of a retrieval says so.
NO_STATUS = re.compile(r"^mpop: (?:.* (?:failed to execute|did not read mail data)"
                       r"|cannot write mail: output error)\s*$", re.M)
# mpop's progress line of each message it began, and how it ends once the message is whole
RETRIEVING = re.compile(r"^retrieving message (\d+) of \d+(.*)$", re.M)
WHOLE = "100"
# mpop's line for each message over `skipsize`, which it passes over at every run
PASSED_OVER = re.compile(r"^skipping message \d+ of \d+ \(reason: skipsize\)$", re.M)
# Exits that are never the filter's own: Python's, for a program it could not load (1) or a
# command line the program refused (2), and the shell's, for one it could not run or find
NOT_ITS_OWN = frozenset({1, 2, 126, 127})
# Words that mean the provider was not reached. Lower case: the reading folds the line.
UNREACHABLE_WORDS = ("connect", "timed out", "refused", "unreachable", "resolve",
                     "cannot locate host", "network", "no route")

# ⛔ One identifier outside what RFC 1939 allows (0x21 to 0x7E), or a list out of number, and
# mpop takes none of the list, at every run. Its words say neither, and nothing of
# ours ends it: the detail names what does.
LIST_REFUSED = re.compile(r"^mpop: invalid reply to command UIDL", re.M)
LIST_REFUSED_SAID = ("the provider's list of message identifiers has an entry POP3 does not allow, "
                     "and mpop takes none of the list: no mail is collected until the provider "
                     "mends it or that message is gone from there; or collect it over IMAP")

NO_MPOP_DETAIL = "mpop reported no message of its own"

# ⚠️ The rule records `new: no messages`, measured against mpop 1.4.21. mpop 1.4.23
# was measured on the test VM to print THREE shapes on exit 0:
#   an empty maildrop        `no messages`
#   nothing new to retrieve  `new: no messages, total: 1 message in 20 bytes`
#   something retrieved      `new: 1 message in 20 bytes, total: …`
# So the 1.4.21 wording alone would read an empty provider mailbox as `ok`. The words
# that mean "nothing came" are the two below, and only a retrieval removes them. They
# are read at the start of a line, where mpop's status line has them, and nowhere else.
NOTHING_RETRIEVED = re.compile(r"^(?:new: )?no messages(?:,|$)", re.M)


@dataclass(frozen=True)
class Outcome:
    status: str
    cause: str | None
    detail: str | None
    held: bool = False
    store_held: bool = False  # the store could not take mail, collection holds
    message_level: bool = False
    retr_number: int | None = None
    # ⛔ The antivirus answered on at least one message of the run: one filed, or refused
    # with a real verdict - a store that refused the message included - whatever stopped the
    # run after it. It is NOT the antivirus-unreachable answer (EX_TEMPFAIL), which is the
    # hold, nor a message filed past the hold's bound without it (`PAST_BOUND_SAID`). The
    # runner clears `held_since` on this, whether the run failed or not.
    scanner_answered: bool = False
    # mpop filed at least one message before it ended, so the mailbox is not stopped on
    # the message an earlier run was: the runner ends that one's stuck episode
    delivered: bool = False
    oversized: int = 0  # messages mpop passed over for their size; the runner names them

    def __post_init__(self):
        # ⛔ A NUL in the detail is refused by the database, and the record of that refusal
        # raised again, out of the run and past every mailbox after this one. The
        # detail is words for a screen: a NUL there says nothing.
        if self.detail and "\x00" in self.detail:
            object.__setattr__(self, "detail", self.detail.replace("\x00", " "))


def spellings(login, secret):
    """What of a login a server may repeat: the password as typed, and as AUTH LOGIN and
    AUTH PLAIN send it. No password, none."""
    if not secret:
        return ()
    return (secret, *(base64.b64encode(sent.encode()).decode()
                      for sent in (secret, f"\0{login}\0{secret}")))


def without(lines, hidden):
    """`lines` for a detail, each that holds one of `hidden` replaced whole. ⛔ Before a
    detail is joined and cut: the password's first half, left by the cut, is found by nobody."""
    return [f"mpop: {ECHOED}" if any(h in line for h in hidden) else line for line in lines]


def mpop_lines(out):
    """mpop's own complaints, the generic trailers dropped."""
    said = [line.strip() for line in out.splitlines() if line.strip().startswith("mpop:")]
    return [line for line in said if not any(g in line for g in GENERIC)]


def fetch_detail(out, hidden=()):
    """The detail for a fetch: mpop's lines, else the last thing it printed."""
    said = without(mpop_lines(out), hidden)
    if said:
        return "; ".join(said)[:DETAIL_MAX]
    printed = without([line.strip() for line in out.splitlines() if line.strip()], hidden)
    return printed[-1][:DETAIL_MAX] if printed else None


def test_detail(out, hidden=()):
    """The detail for a password check, and it has NO fallback.

    The column is shown by the interface, and a fallback to arbitrary output is how a
    `--debug` line, the credential in it, would reach a screen.
    """
    said = without(mpop_lines(out), hidden)
    return "; ".join(said)[:DETAIL_MAX] if said else NO_MPOP_DETAIL


def delivery_status(out):
    """The sysexits status our delivery command returned, as mpop named it."""
    found = DELIVERY_STATUS.search(out)
    return int(found.group(1)) if found else None


def held(rc, out):
    """the antivirus is unreachable and this message waits at the provider."""
    return rc == EX_IOERR and delivery_status(out) == EX_TEMPFAIL


def store_held(rc, out):
    """the archive's store cannot take mail and this message waits at the provider."""
    return rc == EX_IOERR and delivery_status(out) == EX_CANTCREAT


def unanswered(rc, out):
    """The delivery filter ended without an answer of its own: `without_answer` judges it."""
    return rc == EX_IOERR and (NO_STATUS.search(out) is not None
                               or delivery_status(out) in NOT_ITS_OWN)


def retr_number(out):
    """The message number in `command RETR n failed`, or None."""
    found = RETR_FAILED.search(out)
    return int(found.group(1)) if found else None


def filed(out):
    """How many messages mpop filed in this run. The first not filed ends it, so every one it
    began but the last was; the last was when it came whole and nothing says it failed."""
    begun = RETRIEVING.findall(out)
    if not begun:
        return 0
    last = (begun[-1][1].endswith(WHOLE) and delivery_status(out) is None
            and NO_STATUS.search(out) is None)
    return len(begun) - 1 + last


def scanned(out):
    """Whether the antivirus answered on a message of this run (`Outcome.scanner_answered`):
    more were filed or refused by the filter than it says it filed without one."""
    refused = delivery_status(out) not in (None, EX_TEMPFAIL, *NOT_ITS_OWN)
    return filed(out) + refused > out.count(PAST_BOUND_SAID)


def unfinished(out):
    """The number of the message a stopped run was still reading, when it was the run's first;
    otherwise None."""
    begun = RETRIEVING.findall(out)
    if len(begun) != 1 or begun[0][1].endswith(WHOLE):
        return None
    return int(begun[0][0])


def cut_off(rc, out):
    """The number of the message a connection ended inside, when it was the run's first and
    the delivery filter had not ended on it; otherwise None."""
    if rc != EX_IOERR or delivery_status(out) is not None or NO_STATUS.search(out):
        return None
    return unfinished(out)


def oversized(out):
    """How many messages of the provider's mpop passed over for their size."""
    return len(PASSED_OVER.findall(out))


def left_there(number):
    return (f"{number} message(s) over the {POP3_CAP}-byte cap left at the provider"
            if number else None)


def not_whole(number):
    return (f"message {number} was not whole by then, and nothing was filed before it"
            if number is not None else None)


def ended_by_signal(rc):
    """What ended an mpop that did not exit, or None: killed for its memory at every run, it
    read as a provider with bad days."""
    if rc >= 0:
        return None
    named = {each.value: each.name for each in signal.Signals}
    return f"mpop was ended by {named.get(-rc, f'signal {-rc}')}"


def message_level(rc, out):
    """, minus the holds."""
    if rc == EX_PROTOCOL:
        return RETR_FAILED.search(out) is not None
    if rc == EX_IOERR:
        status = delivery_status(out)
        return status is not None and status not in (EX_TEMPFAIL, EX_CANTCREAT, *NOT_ITS_OWN)
    return False


def cause_of(rc, out, stuck):
    if stuck:
        return STUCK_MESSAGE
    if store_held(rc, out):
        return STORE
    folded = "\n".join(mpop_lines(out)).lower()
    if any(word in folded for word in UNREACHABLE_WORDS):
        return UNREACHABLE
    return TRANSIENT


def read(rc, out, hidden=()):
    """What one fetch run was. `hidden` is what no detail may hold
    (`spellings`): a server may repeat the command it refuses, the password in it."""
    over = oversized(out)
    if rc == EX_OK:
        # ⛔ A message passed over stays "new" to mpop for good, so with one there its
        # status line never says that nothing came
        nothing = NOTHING_RETRIEVED.search(out) or (over and not filed(out))
        return Outcome(NO_NEW_MAIL if nothing else OK, None, left_there(over),
                       scanner_answered=scanned(out), oversized=over)
    if rc == EX_NOPERM:
        # A refused credential is its own status and never goes through the
        # classification: it has a human cause, and a screen says so.
        return Outcome(AUTH_FAILED, None, fetch_detail(out, hidden))
    cut = cut_off(rc, out)
    if cut is not None:
        return Outcome(ERROR, UNREACHABLE, joined(fetch_detail(out, hidden), not_whole(cut)),
                       message_level=True, retr_number=cut)
    stuck = message_level(rc, out)
    detail = joined(ended_by_signal(rc), fetch_detail(out, hidden))
    if LIST_REFUSED.search(out):
        detail = joined(detail, LIST_REFUSED_SAID)
    return Outcome(ERROR, cause_of(rc, out, stuck), detail,
                   held=held(rc, out), store_held=store_held(rc, out), message_level=stuck,
                   retr_number=retr_number(out),
                   scanner_answered=scanned(out), delivered=filed(out) > 0, oversized=over)


def without_answer(result, why):
    """`result`, a run whose delivery filter ended without an answer, by what the filter's
    own check then said: None when a message can be filed, and so this one ended the filter,
    which the bounded retry counts; otherwise why none can, which holds collection as the
    store does."""
    if why is None:
        said = "a message of the filter's own goes through, so it is this message that ends it"
        return replace(result, cause=STUCK_MESSAGE, message_level=True,
                       detail=joined(result.detail, said))
    return replace(result, cause=STORE, store_held=True, detail=joined(result.detail, why))


def joined(*clauses):
    """A detail of several clauses, cut to what the row holds; None for nothing."""
    return "; ".join(c for c in clauses if c)[:DETAIL_MAX] or None


def timed_out(seconds, killed=False, out=""):
    """Our own timeout stopped mpop, or killed it when it did not stop. Only a stopped mpop saved what it delivered.

    None of the child's output is kept: on this path - a connection closed inside a
    message body - it has no bound. It is read for the message the run was not enough for
    (`unfinished`), whose failure this is then, and for whether anything was filed.
    """
    ended = ("mpop killed" if killed else
             "mpop stopped, and the next run continues after what it delivered")
    number = unfinished(out)
    return Outcome(ERROR, TIMEOUT,
                   joined(f"timed out after {int(seconds)} s; {ended}", not_whole(number)),
                   message_level=number is not None, retr_number=number,
                   scanner_answered=scanned(out), delivered=filed(out) > 0,
                   oversized=oversized(out))


def read_test(rc, out, hidden=()):
    """What one password check was: THREE statuses, not four.

    `no_new_mail` describes mail and a check is about a login, so the check never
    writes it - nor any of the fetch's columns, nor a cause.
    """
    if rc == EX_OK:
        return Outcome(OK, None, None)
    return Outcome(AUTH_FAILED if rc == EX_NOPERM else ERROR, None, test_detail(out, hidden))
