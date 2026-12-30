"""One mpop configuration per external mailbox, rendered from the row and nothing else.

⛔ THE RENDERED FILE NEVER CARRIES THE PROVIDER'S SECRET. It names a
command - `passwordeval` - which mpop runs and reads on a pipe, so the secret is never
in a file, never in `argv` and never in the process table. No code path here writes one.

⛔ THE TRANSPORT HAS NO SWITCH. The two transport lines of TEMPLATE are
literal constants, and a unit test reads every line of this package to prove no other
one carries the lowercase token but PIN_LINE. A slot in either of them would be the
switch that rule exists to keep out; a server that speaks plain text is reached by
swapping the BINARY (`--mpop`), which changes what runs and nothing about what the file
says. PIN_LINE changes only what is trusted, never whether TLS is spoken: a pinned
server is accepted by its certificate's fingerprint in place of the trust store.

⛔ THE HOST AND THE LOGIN LINES ARE MPOP'S STATE KEY. mpop files what it
has already retrieved under (host, login), so one character's difference there reads to
it as a mailbox it has never seen and its whole retained window is fetched again - a
window's worth of duplicates in the archive and in the ledger. Whatever a later column
adds to the file is rendered somewhere else; those two lines do not move.

⛔ THE LOGIN AND THE ADDRESS BECOME A DIRECTIVE. Whichever is in force is
written as the `user` line as it stands, so a line break there is a second directive in
a file mpop obeys as the mail owner. One rule - `check_field` - refuses whitespace and
control characters in both, and in the host beside them, so the three cannot drift
apart. The store holds the same rule (`schema/0001_initial.sql`), and this is the half
that holds for a row written any other way.

The row arrives as `Mailbox`, unpacked by name: a query that lost a column raises here,
on the first mailbox of the first run, rather than rendering a word the delivery filter
refuses one message at a time and a whole process away from the cause.

An IMAP row has no configuration file: the runner is its client. It shares this
module's delivery arguments, so the filter is told the same things by either protocol.
"""

import os
import re
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

from maildivvy.lib.fetchpaths import state_dir
from maildivvy.lib.fetchpaths import BINDIR as DEFAULT_BINDIR
from maildivvy.lib.fetchpaths import STATE_DIR as DEFAULT_STATE_DIR

# Whitespace, the C0 controls and DEL. Everything else a provider may want to be told.
FIELD = re.compile(r"^[^\s\x00-\x1f\x7f]+\Z")

CONFIG = "mpoprc"  # the rendered configuration, in the mailbox's state directory
DEFAULT_HOLD_BOUND = 3600  # seconds; the hold's bound, and the delivery filter's default


class RenderError(Exception):
    """A row that must not become a configuration file. The message names the column."""


POP3, IMAP = "pop3", "imap"  # `external_mailbox.protocol`
# The largest message collected over POP3, in bytes: the most the units that run a
# fetch can hold, whatever is in it. mpop passes a larger one by, records nothing of it and
# leaves it at the provider. ⛔ Not the 50 MiB of IMAP: one between the two is filed, withheld
# as unscanned, as it always was. ⛔ And not more: past the unit's limit the kernel ended the
# filter while the delivery agent read from it, and the agent filed the part it had as whole.
POP3_CAP = 256 * 1024 * 1024


class Mailbox(NamedTuple):
    """One external mailbox as the runner selects it, in the order QUERY names.

    A new column is appended, never inserted: `window`, `target`, `threshold`,
    `held_since`, `keep`, `pin` and the IMAP three each arrived that way.
    Unpacking is by name, so nothing shifts, and no field has a default, so a row that
    lost a column fails to unpack instead of shifting the ones after it.
    """

    id: int
    pop3_login: str | None
    address: str
    pop3_host: str
    pop3_port: int
    label: str
    window: int | None
    target: str
    threshold: object
    held_since: datetime | None
    keep: bool
    pin: str | None
    protocol: str
    imap_uidvalidity: int | None  # the INBOX's mark, both or neither
    imap_last_uid: int | None


# ⛔ Two of these lines are constants and must stay constants. Every other slot is a
# name, a number, a path or a label.
TEMPLATE = (
    "account {account}",
    "host {host}",
    "port {port}",
    "tls on",
    "tls_starttls off",
    "auth on",
    "user {user}",
    'passwordeval "{bindir}/maildivvy-credential {id}"',
    "keep {keep}",
    "only_new on",
    "skipsize {skipsize}",
    "uidls_file {state}/uidls",
    'delivery mda "{delivery}"',
)
# ⛔ The one further line that names TLS, rendered only for a pinned server. The
# fingerprint is held to PIN before it is written, so it can carry no second directive.
PIN_LINE = "tls_fingerprint {pin}"
PIN = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}\Z")


def check_field(value, column):
    """The one rule the login, the address and the host are held to."""
    if not isinstance(value, str) or not FIELD.match(value):
        raise RenderError(
            f"{column} {value!r} holds whitespace or a control character, or is empty; "
            "it would become a directive of its own in the file mpop obeys")
    return value


def account_name(mailbox_id):
    """mpop's name for this account. It is not part of mpop's state key."""
    return f"em{mailbox_id}"


def login_of(mailbox):
    """The login presented to the provider: the stored one, else the address as typed."""
    return mailbox.pop3_login or mailbox.address


def keep_of(mailbox):
    """The provider-side window as mpop's duration, or `on` when nothing is deleted.

    mpop's clock starts at its FIRST SIGHTING of the message, not at the message's Date
    header, so a message already three weeks old when first seen is deleted
    three weeks later than a reader of "from its date" would expect. A mailbox kept at
    the provider renders `on`, mpop's "never delete"; its window stays on the
    row for when that is switched off.
    """
    if mailbox.keep:
        return "on"
    if mailbox.window is None:
        # `keep on` would be mpop's reading of a missing window and deletes nothing.
        # The column is NOT NULL, so a None here is a query that lost it.
        raise RenderError(
            f"external mailbox {mailbox.id} has no delete_window_days; the column is "
            "NOT NULL, so this is a query that lost it")
    return f"{int(mailbox.window)}d"


def delivery_argv(mailbox, bindir, hold_bound=DEFAULT_HOLD_BOUND, retrieval=False):
    """The delivery filter's command line for one mailbox, and the only way the filter is told.

    The domain's threshold is rendered here and nowhere else: the filter
    holds no database connection, and this is the one invocation of it in the tree, for
    mpop's delivery line and for the IMAP run alike. `--held-since` is the other
    half of the antivirus hold: the runner records when a hold began and renders
    it back, so that past the bound the filter delivers the message marked *unavailable*
    instead of holding it for ever.

    `retrieval`: the filter reads a message mpop is still writing, so a pipe that never
    reached it is said, and recorded. The IMAP run hands it a message it
    already holds whole, and passes no such flag; it adds `--bytes`, each message's own
    size, so that one cut by the run being killed is not filed (`imap_collect.deliver`).
    """
    if mailbox.threshold is None:
        raise RenderError(
            f"domain {mailbox.label} has no spam_threshold; the column is NOT NULL, so "
            "this is a query that lost it")
    argv = [f"{bindir}/maildivvy-deliver", *(["--retrieval"] if retrieval else []),
            "--domain", mailbox.label, "--spam-threshold", f"{float(mailbox.threshold):.2f}"]
    if mailbox.held_since is not None:
        argv += ["--held-since", mailbox.held_since.isoformat(),
                 "--hold-bound-seconds", str(int(hold_bound))]
    return argv


def delivery_command(mailbox, bindir, hold_bound=DEFAULT_HOLD_BOUND):
    """What mpop pipes each retrieved message into.

    ⛔ `exec`: mpop runs this line through `sh -c`, and dash forks for it. A shell left
    waiting would hold the retrieval pipe's write end and hide from the filter that
    mpop abandoned the message it is reading (`lib/retrieval.py`).
    """
    return " ".join(["exec", *delivery_argv(mailbox, bindir, hold_bound, retrieval=True)])


def pin_of(mailbox):
    """The pinned POP3 certificate's fingerprint, or None for the trust store."""
    if mailbox.pin is None:
        return None
    if not isinstance(mailbox.pin, str) or not PIN.match(mailbox.pin):
        raise RenderError(
            f"pop3_cert_fingerprint {mailbox.pin!r} is not a SHA-256 fingerprint in upper "
            "case hex with colons; it would become a directive of its own in the file mpop "
            "obeys")
    return mailbox.pin


def render(mailbox, state_root=DEFAULT_STATE_DIR, bindir=DEFAULT_BINDIR,
           hold_bound=DEFAULT_HOLD_BOUND):
    """The mpoprc text for one external mailbox."""
    check_field(mailbox.address, "address")
    user = check_field(login_of(mailbox), "pop3_login")
    host = check_field(mailbox.pop3_host, "pop3_host")
    pin = pin_of(mailbox)
    lines = TEMPLATE + ((PIN_LINE,) if pin else ())
    return "\n".join(lines).format(
        account=account_name(mailbox.id), host=host, port=int(mailbox.pop3_port),
        user=user, bindir=bindir, id=mailbox.id, keep=keep_of(mailbox),
        state=state_dir(state_root, mailbox.id),
        skipsize=POP3_CAP + 1,  # mpop skips a message of this size too
        delivery=delivery_command(mailbox, bindir, hold_bound), pin=pin) + "\n"


def write_config(text, state):
    """Write the mpoprc into the mailbox's state directory, 0600 at creation.

    ⛔ The mode is given to `open(O_CREAT)`, never set afterwards: a file
    that is world-readable for a moment has been world-readable. The file holds no
    secret, but it names the command that prints one, and the same rule covers the
    trace and the listing session's copy of the state file, which do.
    """
    state = Path(state)
    os.makedirs(state, mode=0o700, exist_ok=True)  # the mode at creation here too
    path = state / CONFIG
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w") as out:
        out.write(text)
    return path
