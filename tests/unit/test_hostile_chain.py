"""The hostile corpus (`hostile_corpus.py`) through every program that reads a message.

Each message is put to the filter as mpop and as the IMAP client hand it over, and the
filter's own code marks it, writes its report and files it; the pass records it on the
real database and links it; the interface lists it; the import reads the same bytes from a
directory. A failure names the message and the stage.

Three programs are stood in for. The scanners answer by the two test strings the corpus
carries. Dovecot's delivery agent is a file written where the agent would. Dovecot itself
is `Dovecot`, which reads a header out of the file by `headers.value`: that reading was
compared with doveadm 2.4.2's over this corpus, as filed by either way in, and over 1,500
generated header blocks, and gave the same record for each (2026-12-23).
"""

import datetime
import io
import re
import subprocess
import time

import pytest

import hostile_corpus as corpus
from admin_pages import keeps_the_designs_rules, main_part
from eml_corpus import virtual_size
from maildivvy.deliver import filter as deliver, marks
from maildivvy.fanout import pass_
from maildivvy.health import data, helper, scanners
from maildivvy.importer import run as importing, source
from maildivvy.lib import doveadm, headers, scan, store
from maildivvy.senthook import hook
from test_import_incoming import Room

READER = "corpus.reader"
HASH = "{SHA512-CRYPT}$6$x$" + "x" * 86
# seconds for the whole corpus through the filter and the pass, both ways: about 7 here
BOUND = 90
# mpop 1.4.23 puts one header of its own above the message and ends every line in an LF
RECEIVED = (b"Received: from pop.example.org (pop.example.org [192.0.2.7])\n"
            b"\tby mail.example.org (mpop-1.4.23) with POP3\n\tfor <archive>; Wed, 23 Dec 2026 18:08:53 +0200\n")


def by_mpop(raw):
    """The bytes mpop hands the filter for a message the provider holds as `raw`."""
    lines = raw.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    return RECEIVED + b"".join(line.rstrip(b"\r") + b"\n" for line in lines)


def by_imap(raw):
    """The IMAP client hands over the literal as it came."""
    return raw


WAYS = {"mpop": by_mpop, "imap": by_imap}


class Dovecot:
    """Every domain archive under one store: a UID for each file in the order it was filed,
    and doveadm's answers about them, read from the files."""

    def __init__(self, root, monkeypatch):
        self.root, self.uids = root, {}
        monkeypatch.setattr(deliver, "run_lda", self.agent)
        monkeypatch.setattr(deliver, "store_failure", lambda *a, **k: None)
        monkeypatch.setattr(doveadm, "fetch", self.fetch)
        monkeypatch.setattr(doveadm, "create_folder", lambda login, folder: self.box(login, folder))
        monkeypatch.setattr(doveadm, "mailbox_status", self.status)

    def box(self, login, folder=pass_.INBOX):
        account, _, domain = login.partition("@")
        made = store.maildir(store.home(domain, account, self.root), folder)
        for part in ("cur", "new", "tmp"):
            (made / part).mkdir(parents=True, exist_ok=True)
        return made

    def agent(self, lda, login, body, folder=None, envelope_sender=None):
        number = len(self.uids) + 1
        base = f"17000{number:05d}.M{number}P1.host,S={len(body)}"
        (self.box(login, folder or pass_.INBOX) / "new" / base).write_bytes(body)
        self.numbered(login, folder or pass_.INBOX)
        return subprocess.CompletedProcess([lda], 0, b"", b"")

    def numbered(self, login, folder):
        """`{uid: path}` of one folder, a file without a UID given the next."""
        box = self.box(login, folder)
        for path in sorted([*(box / "new").iterdir(), *(box / "cur").iterdir()], key=lambda p: p.name):
            self.uids.setdefault((login, folder, store.base_name(path)), len(self.uids) + 1)
        return {self.uids[login, folder, store.base_name(path)]: path
                for part in ("new", "cur") for path in (box / part).iterdir()}

    def status(self, login, folder, *fields):
        held = self.numbered(login, folder)
        return {"uidvalidity": "111", "uidnext": str(max(held, default=0) + 1)}

    def fetch(self, login, folder, fields, *search, root=None, exists=False):
        assert search[0] == "uid", search
        held = self.numbered(login, folder)
        wanted = set()
        for part in search[1].split(","):
            first, colon, last = part.partition(":")
            top = max(held, default=0) if last == "*" else int(last or first)
            wanted.update(uid for uid in held if int(first) <= uid <= top)
        return [self.record(uid, held[uid], fields) for uid in sorted(wanted)]

    @staticmethod
    def record(uid, path, fields):
        with open(path, "rb") as file:
            section = headers.section(file)
        known = {"uid": str(uid), "storageid": store.base_name(path),
                 "size.virtual": str(virtual_size(path.read_bytes()))}
        return {field: known.get(field) or headers.value(section, field.removeprefix("hdr."))
                for field in fields}


def scanned(monkeypatch):
    """The two scanners, answering by the strings the corpus carries, encoded or not."""
    encoded_virus = corpus.base64.b64encode(corpus.VIRUS)

    def virus(body, **_):
        if corpus.VIRUS in body or encoded_virus in body:
            return scan.Verdict(scan.INFECTED, "stream: Eicar-Test-Signature FOUND")
        return scan.Verdict(scan.CLEAN, "stream: OK")

    def spam(body, **_):
        if corpus.SPAM in body or corpus.ENCODED_SPAM in body:
            return scan.Score(15.0, "reject")
        return scan.Score(1.5, "no action")

    monkeypatch.setattr(deliver.scan, "scan_virus", virus)
    monkeypatch.setattr(deliver.scan, "scan_spam", spam)


class Chain:
    """Two domains, `mpop` and `imap`, one person each, and the corpus filed into both."""

    def __init__(self, database, root, monkeypatch):
        self.database, self.root = database, root
        self.dovecot = Dovecot(root, monkeypatch)
        self.monkeypatch = monkeypatch
        scanned(monkeypatch)
        # the bounds are the machine's, in seconds and megabytes a unit test does not have
        monkeypatch.setattr(marks, "PARSE_BOUND", 0.5)
        monkeypatch.setattr(marks, "PARSE_MEMORY", 32 << 20)
        database.sql("INSERT INTO account (login, password_hash) VALUES (%s, %s)", (READER, HASH))
        self.domains = {label: self.domain(label) for label in WAYS}
        self.sent = corpus.messages()
        self.filed = {}   # (label, base name) -> the message

    def domain(self, label):
        made = self.database.value("INSERT INTO domain (label, archive_password_hash) VALUES "
                                   "(%s, %s) RETURNING id", (label, HASH))
        self.database.sql("INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM account "
                          "WHERE login = %s", (made, READER))
        for account in (READER, store.ARCHIVE):
            self.dovecot.box(f"{account}@{label}")
        return made

    def file(self, label, sent, raw):
        """One message through the filter, as the delivery command: its exit code."""
        before = set(self.dovecot.uids)
        self.monkeypatch.setattr(deliver.sys, "stdin", io.TextIOWrapper(io.BytesIO(raw)))
        code = deliver.main(["--domain", label, "--spam-threshold", "8.00"])
        for _, folder, base in [key for key in self.dovecot.uids if key not in before]:
            if folder == store.QUARANTINE or sent.end != corpus.WITHHELD:
                self.filed[label, base] = sent
        return code

    def tick(self, *labels):
        """The pass over these domains, as the pipeline's role."""
        conn = self.database.connect("pipeline")
        try:
            for label in labels:
                pass_.fan_out(conn, pass_.Domain(self.domains[label], label, True),
                              pass_.parse_args(["--store-root", str(self.root)]))
        finally:
            conn.close()

    def rows(self, label):
        """`{the message's name: its row, as `corpus.wrong` reads one}`."""
        found = {}
        for base, *row in self.database.sql(
                "SELECT m.archive_base, m.id, m.state, m.subject, m.sender, m.message_id_header, "
                "m.message_date, m.is_spam, (SELECT count(*) FROM message r WHERE r.report_of = m.id), "
                "(SELECT count(*) FROM delivery d WHERE d.message_id = m.id) "
                "FROM message m WHERE m.domain_id = %s", (self.domains[label],)):
            sent = self.filed.get((label, base))
            if sent is not None:
                names = ("id", "state", "subject", "sender", "message_id", "date", "spam", "reports", "links")
                found[sent.name] = dict(zip(names, row), declined=self.declined(label, base))
                date = found[sent.name]["date"]
                found[sent.name]["date"] = date and date.astimezone(datetime.timezone.utc).isoformat()
        return found

    def declined(self, label, base):
        login = f"{store.ARCHIVE}@{label}"
        path = next(path for folder in (pass_.INBOX, store.QUARANTINE)
                    for path in self.dovecot.numbered(login, folder).values() if store.base_name(path) == base)
        with open(path, "rb") as file:
            section = headers.section(file)
        return headers.first_line(headers.value(section, marks.MARK_DETAIL_HEADER)) or None


@pytest.fixture
def chain(database, tmp_path, monkeypatch):
    return Chain(database, tmp_path / "store", monkeypatch)


# --- the messages (every one, one stage after another) ---------------------------------------------


def test_every_message_ends_as_it_must_by_either_way_in(chain, capsys, monkeypatch):
    """One run of all of it: the filter, the pass, a person's mailbox, and what the pass
    wrote as health reads it. Nothing any of them says holds back the message after it."""
    began = time.monotonic()
    refused = [(way, sent.name, code) for way, hand in WAYS.items() for sent in chain.sent
               if (code := chain.file(way, sent, hand(sent.raw)))]
    assert refused == [], f"the filter refused: {refused}\n{capsys.readouterr().err[-2000:]}"
    capsys.readouterr()
    chain.tick(*WAYS)
    said = capsys.readouterr().err

    failures = []
    for way in WAYS:
        rows = chain.rows(way)
        failures += [f"{way}, {sent.name}: {problem}"
                     for sent in chain.sent for problem in corpus.wrong(sent, rows.get(sent.name))]
        # each is the person's, but the withheld, whose report is
        failures += [f"{way}, {sent.name}: linked to {rows[sent.name]['links']}" for sent in chain.sent
                     if sent.name in rows and rows[sent.name]["links"] != (sent.end != corpus.WITHHELD)]
        held = store.mailbox_files(store.home(way, READER, chain.root))
        assert len(list(held)) == len(chain.sent), way
    assert failures == [], "\n".join(failures)
    assert data.judge_skipped(said.split("\n"), 24).state == "PASS", said
    assert "without its subject" not in said
    assert time.monotonic() - began < BOUND


def test_no_withheld_message_writes_a_line_of_its_report(chain):
    """The report quotes a stranger's Subject, sender and file names, and the pass reads the
    report's own headers."""
    for sent in chain.sent:
        if sent.end != corpus.WITHHELD:
            continue
        assert chain.file("imap", sent, sent.raw) == 0, sent.name
        report = max(chain.dovecot.numbered(f"{store.ARCHIVE}@imap", pass_.INBOX).items())[1].read_bytes()
        head, _, body = report.partition(b"\r\n\r\n")
        assert [line.partition(b":")[0].decode() for line in head.split(b"\r\n")] == [
            "From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type",
            "X-Maildivvy-Withheld-Id", "X-Maildivvy-Report-Reason"], sent.name
        assert not re.search(rb"[^\n\r\x20-\x7e\x80-\xff]", report), sent.name
        assert body.count(b"\r\nThe message it replaces:\r\n") == 1 and len(body) < 20_000, sent.name


def test_the_interface_lists_every_message_and_searches_among_them(chain, browser):
    """The archive's listing, the withheld and a search by a piece of each subject."""
    for sent in chain.sent:
        chain.file("imap", sent, sent.raw)
    chain.tick("imap")
    listing = f"/domains/{chain.domains['imap']}/archive/listing"
    status, page = main_part(browser, listing)
    assert status == 200 and len(page) < 500_000
    keeps_the_designs_rules(browser.get(listing).get_data(as_text=True).split("</head>", 1)[1], listing, 1)
    assert "<script>" not in page and "{{ 7*7 }}" in page
    for name, row in chain.rows("imap").items():
        assert f'<code class="message-id">{row["id"]}</code>' in page, name
        piece = (row["subject"] or row["sender"] or "")[:60]
        found = browser.get(listing, query_string={"q": piece})
        assert found.status_code == 200, (name, piece)
        assert f'<code class="message-id">{row["id"]}</code>' in found.get_data(as_text=True), (name, piece)
    status, page = main_part(browser, "/withheld")
    assert status == 200
    for sent in chain.sent:
        if sent.end == corpus.WITHHELD:
            assert f'/withheld/{chain.rows("imap")[sent.name]["id"]}/release' in page, sent.name


def test_the_import_reads_each_as_the_pass_does(chain, tmp_path, monkeypatch):
    """The same bytes out of a directory: refused in words, or imported and then recorded by
    the pass under the Message-ID the import knew it by."""
    chain.domains["old"] = chain.domain("old")
    corpus.write(tmp_path / "old")
    monkeypatch.setattr(importing, "POLL", 0)
    monkeypatch.setattr(importing, "Reserve", lambda root: Room())
    Room.short = None
    paths = importing.Paths(store_root=chain.root, backup_paused=tmp_path / "paused.json",
                            upgrade_paused=tmp_path / "upgrade-paused.json", writers=tmp_path)
    args = importing.parse_args(["incoming", "--domain", "old", "--source", str(tmp_path / "old"),
                                 "--etc", str(chain.database.etc)])
    lines, conn = [], chain.database.connect("pipeline")
    out = type("Out", (), {"write": lambda self, text: lines.append(text), "flush": lambda self: None})()
    try:
        code, stopped = importing.run(conn, args, paths, out, sleep=lambda seconds: chain.tick("old"))
    finally:
        conn.close()
    assert not stopped, (code, stopped)
    results = {}
    for line in "".join(lines).splitlines():
        if not line.startswith("#"):
            path, _, status, _ = line.split("\t")
            results.setdefault(status, set()).add(path.partition("-")[2])
    # no header section, or one whose first line is none: `source.header_section`
    no_headers = {"blank-line-first", "empty", "folded-first-line", "mbox-line", "byte-order-mark",
                  "no-colon", "nul-in-a-name"}
    assert results.pop(source.IMPORTED) == {m.name for m in chain.sent} - no_headers - {"message-id-of-another"}
    assert results == {source.REFUSED: no_headers, source.DUPLICATE: {"message-id-of-another"}}
    stored = dict(chain.database.sql("SELECT message_id_header, count(*) FROM message WHERE domain_id = %s "
                                     "GROUP BY 1", (chain.domains["old"],)))
    for sent in chain.sent:
        if sent.name not in no_headers and sent.message_id:
            assert stored.get(sent.message_id) == 1, sent.name


def test_the_sent_hook_reads_each_as_the_pass_does():
    """A client's own copy of any of them, as Dovecot hands it over."""
    for sent in corpus.messages():
        read = hook.read_message(sent.raw)
        given = {"uid": "1", **{field: headers.value(headers.section(io.BytesIO(sent.raw)), field[4:])
                                for field in pass_.FIELDS if field.startswith("hdr.")}}
        recorded = pass_.read(given)
        assert read == (recorded.message_id, recorded.subject, recorded.sender, recorded.date), sent.name


# --- health, over what they left ---------------------------------------------------------------------


def test_no_message_id_reads_as_the_spam_scanners_own_error():
    """rspamd logs the Message-ID of each message it judges."""
    judged = [line for sent in corpus.messages() if sent.message_id and len(sent.message_id) < 600
              for line in [f"2026-12-23 10:00:00 #12(normal) <abc>; task; rspamd_message_parse: loaded message; "
                           f"id: {sent.message_id}; queue-id: <undef>; size: 99"]]
    lines = [f"2026-12-23 09:00:00 #1(main) lua; rspamd 4.1.4 {scanners.STARTED}", *judged]
    assert scanners.config_errors(lines, {"name": "rspamd", "started_at": "2026-12-23T09:00:00Z"}) == []


def test_no_message_stops_the_search_check(monkeypatch):
    """It reads the newest messages for a word to search for, and any sender's is among them."""
    monkeypatch.setattr(helper, "LETTER_SECONDS", 0.5)
    for sent in corpus.messages():
        if len(sent.raw) <= helper.LETTER_BYTES:
            found = helper.letter_word(sent.raw.decode("utf-8", "replace"))
            assert found is None or len(found) == 2, sent.name
