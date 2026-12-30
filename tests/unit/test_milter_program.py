"""The milter program's shape, and the probe that proves the daemon answers.

pymilter is the distribution's `python3-milter` and is not installed here, so the
daemon module is read rather than imported: what most of these tests hold is the shape the
library's own failure modes demand (``, ``). What it hands
the antivirus is driven over a stand-in for the library. The class itself is driven against
the real library on the test VM.

The probe is a libmilter negotiation against the socket. It is what install step 14
runs before it binds anything, so it is exercised here against a server
that answers and against three that do not.
"""

import ast
import importlib
import socket
import struct
import sys
import tracemalloc
import threading
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

from maildivvy.lib import scan
from maildivvy.milter import decision, probe

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src" / "maildivvy" / "milter"
DAEMON = PACKAGE / "daemon.py"
PROGRAM = ROOT / "bin" / "maildivvy-milter"


def daemon_tree():
    return ast.parse(DAEMON.read_text(), filename=str(DAEMON))


def class_of(name):
    for node in daemon_tree().body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{name} is not in {DAEMON}")


def method_of(klass, name):
    for node in klass.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{klass.name} has no {name}")


def decorators(node):
    return [ast.unparse(d) for d in node.decorator_list]


# --- the file name the library will not tolerate ------------------------------

def test_nothing_the_program_can_import_is_named_after_the_library_it_imports():
    # ⛔ pymilter imports a lowercase C extension `milter` from inside its own package.
    # A module of that name anywhere the program's sys.path reaches shadows it and the
    # daemon dies at every start - and under Postfix's fail-closed default that refuses
    # every submission on the machine.
    reachable = [ROOT / "bin", ROOT / "src", PACKAGE]
    for directory in reachable:
        assert not (directory / "milter.py").exists(), directory
    # the package directory itself is `maildivvy/milter/`, which is never a top-level
    # name, and the program is not named after the library either
    assert PROGRAM.name == "maildivvy-milter"
    assert (PACKAGE / "__init__.py").exists()


def test_the_program_puts_only_its_own_library_on_the_path():
    text = PROGRAM.read_text()
    assert "sys.dont_write_bytecode = True" in text
    assert "from maildivvy.milter.run import main" in text


# --- the decision outside the class, the collection undecorated ---------------

def test_the_whole_decision_is_a_plain_function_that_no_class_holds():
    # pymilter's TestCtx rebuilds the milter and discards a hand-bound instance, so a
    # suite driving the class tests the harness
    from maildivvy.milter import decision
    for name in ("decide", "decide_scan"):
        assert callable(getattr(decision, name))
    for node in ast.walk(daemon_tree()):
        if isinstance(node, ast.ClassDef):
            assert not any(isinstance(child, ast.FunctionDef) and child.name in ("decide", "decide_scan")
                           for child in node.body), node.name


def test_header_collection_is_an_undecorated_method_the_decorated_one_delegates_to():
    # ⚠️ `@Milter.noreply` reads `self._protocol`, which exists only once the harness
    # has bound the instance: a hand-built object raises AttributeError on the
    # decorated method. So the logic lives in a plain one.
    binding = class_of("SenderBinding")
    assert decorators(method_of(binding, "note_header")) == []
    assert decorators(method_of(binding, "header")) == ["Milter.noreply"]
    assert "note_header" in ast.unparse(method_of(binding, "header"))


def test_the_login_is_read_at_mail_from_and_the_collection_is_reset_there():
    # one connection carries several messages, and the From headers of one must not
    # leak into the next
    envfrom = ast.unparse(method_of(class_of("SenderBinding"), "envfrom"))
    assert "{auth_authen}" in envfrom
    assert "getsymval" in envfrom
    for reset in ("self.from_headers = []", "self.message = bytearray()"):
        assert reset in envfrom, reset


# --- the probe: the proof the daemon answers, before anything is bound --------------

@pytest.fixture
def daemon(monkeypatch):
    """The daemon module over a stand-in for the library: no harness, so no decorator."""
    library = types.ModuleType("Milter")
    library.Base, library.noreply = object, lambda method: method
    library.CONTINUE, library.REJECT, library.TEMPFAIL = "continue", "reject", "tempfail"
    monkeypatch.setitem(sys.modules, "Milter", library)
    yield importlib.import_module("maildivvy.milter.daemon")
    del sys.modules["maildivvy.milter.daemon"]


def test_the_antivirus_is_handed_the_bytes_that_are_sent_and_the_milter_keeps_none(daemon, monkeypatch):
    """A MIME boundary with a byte that is no UTF-8 reaches the antivirus as it is in the
    body, or its parts are not told apart. pymilter hands a header over decoded, its bad bytes
    as surrogates (`Milter.Base.header_bytes`)."""
    content_type = b'multipart/mixed; boundary="=_\xff_1"'
    message = daemon.SenderBinding()
    message.note_header("Content-Type", content_type.decode("utf-8", "surrogateescape"))
    message.note_header("Subject", "\u0434\u0430")
    message.note_header("X-Raw", b"\xfe")                 # or as bytes, in another library version
    monkeypatch.setattr(daemon, "decide", lambda *asked: decision.GO)
    message.eoh()
    message.body(b"--=_\xff_1\r\n")
    message.body(b"a part")
    scanned = []
    monkeypatch.setattr(daemon.scan, "scan_virus", lambda body, path: scanned.append(
        (bytes(body), bytes(message.message))) or scan.Verdict(scan.CLEAN))
    assert message.eom() == "continue"
    # and up to 50 MiB are not held while the scan runs, nor after it for as long as the client stays
    assert scanned == [(b"Content-Type: " + content_type + b"\r\nSubject: \xd0\xb4\xd0\xb0\r\nX-Raw: \xfe\r\n"
                        b"\r\n--=_\xff_1\r\na part", b"")]
    message.body(b"a message given up half way")
    message.abort()
    assert not message.message


def test_a_message_is_held_once_while_it_arrives_and_while_it_is_scanned(daemon, monkeypatch):
    """Every submission in flight shares the unit's memory limit, and a body's pieces beside
    the whole joined from them were the message three times over."""
    piece, pieces = b"x" * 65535, 128
    monkeypatch.setattr(daemon.scan, "scan_virus", lambda body, path: scan.Verdict(scan.CLEAN))
    monkeypatch.setattr(daemon, "decide", lambda *asked: decision.GO)
    message = daemon.SenderBinding()
    tracemalloc.start()
    try:
        message.eoh()
        for _ in range(pieces):
            message.body(piece)
        assert message.eom() == "continue"
        assert tracemalloc.get_traced_memory()[1] < 1.3 * len(piece) * pieces
    finally:
        tracemalloc.stop()


def test_every_message_of_a_connection_is_judged_by_when_the_connection_began(daemon, monkeypatch):
    asked = []

    def decide(login, from_headers, lookup, began):
        asked.append(began)
        return decision.GO

    monkeypatch.setattr(daemon, "decide", decide)
    before = datetime.now(timezone.utc)
    connection = daemon.SenderBinding()
    connection.getsymval = lambda name: "ivan@alpha"
    after = datetime.now(timezone.utc)
    for _ in range(2):
        connection.envfrom("<send@provider.test>")
        connection.eoh()
    assert asked[0] == asked[1] and before <= asked[0] <= after


class Server:
    """A unix socket that answers one negotiation, as libmilter does."""

    def __init__(self, path, answer=b"", close_early=False):
        self.path = str(path)
        self.answer = answer
        self.close_early = close_early
        self.asked = []
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(self.path)
        self.socket.listen(1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        connection, _ = self.socket.accept()
        with connection:
            head = connection.recv(4)
            if len(head) == 4:
                self.asked.append(head + connection.recv(struct.unpack("!I", head)[0]))
            if not self.close_early:
                connection.sendall(self.answer)

    def stop(self):
        self.socket.close()
        self.thread.join(timeout=5)


def negotiation(version=6, actions=0, protocol=0):
    body = b"O" + struct.pack("!III", version, actions, protocol)
    return struct.pack("!I", len(body)) + body


@pytest.fixture
def path(tmp_path):
    return tmp_path / "milter.sock"


def test_the_probe_negotiates_and_reads_back_what_the_daemon_offered(path):
    server = Server(path, answer=negotiation(version=6, actions=15, protocol=255))
    try:
        answered = probe.negotiate(path, timeout=5)
    finally:
        server.stop()
    assert (answered.version, answered.actions, answered.protocol) == (6, 15, 255)
    # what the probe sent is one OPTNEG packet of the version the product speaks
    [asked] = server.asked
    assert asked[4:5] == b"O"
    assert struct.unpack("!I", asked[:4])[0] == len(asked) - 4
    assert struct.unpack("!III", asked[5:17])[0] == probe.PROTOCOL_VERSION


def test_a_socket_nothing_listens_on_is_a_failure_that_names_the_path(path):
    with pytest.raises(probe.NoAnswer, match=str(path)):
        probe.negotiate(path, timeout=5)


def test_a_daemon_that_accepts_and_says_nothing_is_not_an_answer(path):
    # ⛔ the positive control's opposite: `systemctl is-active` reads `active` for a
    # process that binds and then cannot answer, which is the failure this probe exists
    # for
    server = Server(path, close_early=True)
    try:
        with pytest.raises(probe.NoAnswer):
            probe.negotiate(path, timeout=5)
    finally:
        server.stop()


def test_an_answer_that_is_not_a_negotiation_is_refused(path):
    server = Server(path, answer=struct.pack("!I", 5) + b"Xabcd")
    try:
        with pytest.raises(probe.NoAnswer, match="did not negotiate"):
            probe.negotiate(path, timeout=5)
    finally:
        server.stop()
