"""What a client and a provider say beside the mail itself (`hostile_corpus.py`): the names
typed at the sign-in, a refusal's words, a greeting, a message's identifier, a folder's name.

The provider's words go through the runner on the real database, from a program in mpop's
place and from the stub IMAP server. What the ban makes of the login names is
`test_ban_publication.py`'s.
"""

import re

import pytest

import hostile_corpus as corpus
from maildivvy.fetch import imap, runner, snapshot, state
from maildivvy.lib import store
from test_fetch_imap import certificate, connect, provider, rescript, trusted  # noqa: F401 - fixtures
from test_fetch_imap import HOST, PASSWORD, USER
from test_fetch_runner import stand_in_mpop

UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@pytest.fixture
def boxes(database):
    """Three external mailboxes with a domain each, by the domain's label: two over POP3 and
    one over IMAP; `refused` and `imap` are the ones whose provider says something."""
    ids = {}
    for label in ("refused", "imap", "last"):
        ids[label] = database.value(
            "INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host, "
            "credential, state) VALUES (%s, %s, 'pop.example.org', 'smtp.example.org', %s, "
            "'active') RETURNING id", (f"{label}@example.org", f"{label}@example.org", PASSWORD))
        database.sql("INSERT INTO domain (label, archive_password_hash, external_mailbox_id) "
                     "VALUES (%s, %s, %s)", (label, "{SHA512-CRYPT}$6$x$" + "x" * 86, ids[label]))
    return ids


def detail_of(database, box):
    (status, detail), = database.sql("SELECT last_fetch_status, last_fetch_detail "
                                     "FROM external_mailbox_run WHERE external_mailbox_id = %s", (box,))
    return status, detail


def test_a_refusal_in_any_words_is_on_its_own_row_and_the_next_mailbox_is_collected(
        database, boxes, tmp_path, capfd):
    words = tmp_path / "words"
    mpop = stand_in_mpop(tmp_path, b'case "$3" in *%d) printf "mpop: server message: -ERR " >&2;'
                                   b' cat %s >&2; echo >&2; exit 77;; esac\n'
                         % (boxes["refused"], str(words).encode()))
    for why, said in corpus.REFUSALS.items():
        words.write_bytes(said)
        code = runner.main(["--etc", str(database.etc), "--state-dir", str(tmp_path / "state"),
                            "--mpop", mpop])
        status, detail = detail_of(database, boxes["refused"])
        assert code != 0 and status == "auth_failed", why
        assert detail.startswith("mpop: server message: -ERR"), why
        assert len(detail) <= 500 and "\n" not in detail and "\0" not in detail, why
        assert detail_of(database, boxes["last"])[0] == "ok", why
        assert "another line" not in capfd.readouterr().err, why


@pytest.mark.parametrize("why", corpus.REFUSALS)
def test_an_imap_servers_refusal_is_one_line_of_words(provider, trusted, why):  # noqa: F811
    rescript(provider, faults=[{"command": "AUTHENTICATE", "action": "no", "charset": "latin-1",
                                "text": corpus.REFUSALS[why].decode("latin-1")}])
    with connect(provider) as session:
        with pytest.raises(imap.AuthFailed) as refused:
            session.login(USER, PASSWORD)
    said = str(refused.value)
    assert not UNPRINTABLE.search(said) and len(said) <= imap.ANSWER_MAX + 50


@pytest.mark.parametrize("why", corpus.GREETINGS)
def test_a_greeting_is_a_session_or_an_unreachable_server_and_nothing_else(provider, trusted, why):  # noqa: F811
    greeting, usable = corpus.GREETINGS[why]
    rescript(provider, faults=[{"command": "GREETING", "action": "says", "text": greeting.decode("latin-1")}])
    if usable:
        with connect(provider) as session:
            session.login(USER, PASSWORD)
        return
    with pytest.raises(imap.Unreachable, match=f"{HOST}:{provider.port}: ") as refused:
        connect(provider)
    assert not UNPRINTABLE.search(str(refused.value))


@pytest.mark.parametrize("before", ["", " ", "  "], ids=["", "a-space", "two-spaces"])
def test_an_identifier_is_the_same_in_the_listing_and_in_mpops_file(tmp_path, before):
    """Read as two different ones, a message mpop holds is counted as new, and it is the one
    skipped in place of the message the mailbox is stopped on. mpop drops the spaces a server
    puts before an identifier."""
    host, user = "pop.example.org", "user"
    said = "".join(f"<-- {number} {before}{uidl}\n" for number, uidl in enumerate(corpus.UIDLS.values(), 1))
    pairs = state.parse_listing(f"--> UIDL\n<-- +OK\n{said}<-- .\n")
    assert pairs == list(enumerate(corpus.UIDLS.values(), 1))
    state.path_of(tmp_path).write_text(f"# mpop's comment\n#\n {len(corpus.UIDLS)} {host} {user}\n" + "".join(
        f"{uidl} 1798042562\n" for uidl in corpus.UIDLS.values()))
    assert state.known(tmp_path, host, user) == set(corpus.UIDLS.values())
    assert state.choose_stuck(pairs, state.known(tmp_path, host, user), 1)[0] is None


def test_a_folder_of_any_name_is_inside_the_snapshot_or_left_out_with_a_reason(tmp_path):
    home = tmp_path / "home"
    for why, name in corpus.FOLDERS.items():
        for delimiter in (b'"/"', b'"."', b"NIL"):
            folder = imap.listed((b"() %s {%d}" % (delimiter, len(name)), name))
            path, left_out = snapshot.path_of(folder)
            assert (path is None) != (left_out is None), why
            if path is not None:
                maildir = store.maildir(home, path)
                assert maildir.parent == home / "Maildir" and maildir.name.startswith("."), why
                maildir.mkdir(parents=True, exist_ok=True)


def test_no_name_typed_at_the_sign_in_is_an_error_or_a_line_of_the_log(browser, capfd, caplog):
    for why, name in corpus.LOGINS.items():
        answer = browser.sign_in(name, "wrong")
        assert answer.status_code in (200, 401, 403, 429), why
        assert browser.cookie() is None, why
    said = capfd.readouterr().err + caplog.text
    assert corpus.NAMED not in said and "Traceback" not in said
