"""A header's value as every program reads it (`lib/headers.py`): no control characters.

PostgreSQL holds no NUL in a text, and the driver refuses a string holding one before the
server is asked. The pass takes that refusal for the message's own fault, so one such
byte in a subject would leave a message in the archive with no row, for nobody. Dovecot
hands the pass U+FFFD for a NUL; the Sent hook and the import read the file themselves.
So the readers turn a NUL into U+FFFD and remove the other C0 control characters but the
tab, once, where the pass, the Sent hook and the import's key for a message already seen
all read.
"""

import datetime
import time
import tracemalloc

import pytest

from maildivvy.fanout import pass_
from maildivvy.importer import source
from maildivvy.lib import doveadm, headers
from maildivvy.senthook import hook

HASH = "{SHA512-CRYPT}$6$x$" + "x" * 86
# what a hostile or a broken sender puts in a header: a NUL, a bell, an escape sequence
SUBJECT = "Your\x00 invoice\x07 \x1b[31mis\tready\x1f"
MESSAGE_ID = "<in\x00voice\x01-7@example.org>"
SENDER = "Billing\x00 <Bill\x00ing@Example.org>"


def test_no_value_read_carries_a_nul_or_a_control_character_but_the_tab():
    assert headers.first_occurrence(SUBJECT) == "Your\ufffd invoice [31mis\tready"
    assert headers.first_occurrence(MESSAGE_ID) == "<in\ufffdvoice-7@example.org>"
    assert headers.sender_of(SENDER) == "bill\ufffding@example.org"
    assert headers.first_occurrence("\x01\x02\x1f") == ""
    # our own fields are read the same: the first line, and none of them in it
    assert headers.first_line("yes\x01\nno") == "yes"
    assert headers.ours_or_none("\x08none\x1b") is None
    assert headers.ours_or_none("W-1\x00") == "W-1\ufffd"
    assert headers.date_of("Tue, 15 Mar 2016 09:00:00\x01 +0300") == datetime.datetime(
        2016, 3, 15, 6, 0, tzinfo=datetime.timezone.utc)
    for value in (SUBJECT, MESSAGE_ID, "a\rb\x0bc\x0cd"):
        assert not any(ord(c) < 0x20 and c != "\t" for c in headers.first_occurrence(value))


@pytest.mark.parametrize("header, read", [
    # Python holds both of these in their own zone, and the first in no other
    ("Fri, 31 Dec 9999 23:59:59 -1200", None),
    ("Fri, 01 Jan 9999 00:00:00 +0000", None),
    ("Fri, 01 Jan 9999 05:00:00 +1200", datetime.datetime(9998, 12, 31, 17, 0,
                                                          tzinfo=datetime.timezone.utc)),
    ("Fri, 31 Dec 0100 23:59:59 +0000", datetime.datetime(100, 12, 31, 23, 59, 59,
                                                          tzinfo=datetime.timezone.utc)),
    # PostgreSQL refuses an offset of 16 hours or more, whatever the moment, and Python
    # reads one up to a day: one message in twenty of an old public corpus had such a zone
    ("Sat, 22 Jun 2002 22:01:13 -1900", datetime.datetime(2002, 6, 23, 17, 1, 13,
                                                          tzinfo=datetime.timezone.utc)),
    ("Mon, 22 Jul 2002 22:39:16 +1600", datetime.datetime(2002, 7, 22, 6, 39, 16,
                                                          tzinfo=datetime.timezone.utc)),
])
def test_a_date_read_is_one_the_database_gives_back(database, header, read):
    date = headers.date_of(header)
    assert date == read
    # in a zone on either side of UTC, as a session's own moves what it is given
    for zone in ("Etc/GMT+12", "Pacific/Kiritimati"):
        database.sql("SELECT set_config('TimeZone', %s, false)", (zone,))
        assert database.value("SELECT %s::timestamptz", (date,)) == read


def test_a_continuation_line_is_told_from_a_second_occurrence_before_anything_is_removed():
    """What tells them apart is the line's first character as it came."""
    assert headers.first_occurrence("one\x01\n two\r\n\tthree\x1b") == "one two three"
    # a line beginning with a control character is no continuation: the second
    # occurrence, dropped
    assert headers.first_occurrence("ours\n\x00 theirs") == "ours"
    # and a line holding nothing but control characters adds nothing
    assert headers.first_occurrence("one\n \x07\x01\n two") == "one two"


def test_what_a_screen_shows_of_a_message_is_bounded_whoever_records_it():
    """A sender's 40 MB subject was a 40 MB row, and a page of the listing 200 of them."""
    long = ("Subject: " + "s" * 500_000 + " t\r\nFrom: <" + "a" * 500_000 + "@example.org>\r\n\r\n").encode()
    section = headers.section(long.splitlines(keepends=True))
    recorded = pass_.read({"uid": "1", **{f"hdr.{name}": headers.value(section, name)
                                          for name in ("subject", "from")}})
    sent = hook.read_message(long)
    assert recorded.subject == sent.subject == "s" * 998
    assert recorded.sender is None and sent.sender is None
    # the control: the longest of each that is kept whole
    address = "a" * 64 + "@" + "b" * 251 + ".org"
    assert len(address) == 320 and headers.sender_of(f"<{address}>") == address
    assert headers.subject_of("s" * 998) == "s" * 998 and headers.subject_of(" \t") is None


@pytest.mark.parametrize("member", ["a,", "a@example.net,"])
def test_a_from_that_takes_minutes_to_parse_is_read_as_no_address_at_once(member):
    """The library reads a group's rest again for each member: 100 KB took four seconds and a
    megabyte six minutes, in the one process every domain's mail goes through."""
    began = time.process_time()
    assert headers.sender_of("g:" + member * (200_000 // len(member))) is None
    assert time.process_time() - began < 1
    # never cut: what is left of a cut one could be somebody else's address
    whole = "x" * (headers.SENDER_READ - 17) + " <bill@example.org"
    assert len(whole) == headers.SENDER_READ + 1 and headers.sender_of(whole + ".net>") is None
    # the control: the longest that is read
    name = "n" * (headers.SENDER_READ - 19)
    assert headers.sender_of(f"{name} <bill@example.org>") == "bill@example.org"
    assert len(f"{name} <bill@example.org>") == headers.SENDER_READ


# a Subject as it comes, and as it is kept: the migration that read the old rows is held to
# the same list (test_schema_restructured.py)
ENCODED = [
    ("=?UTF-8?B?0J/RgNC40LLQtdGC?=", "Привет"),
    ("=?koi8-r?Q?=F0=D2=C9=D7=C5=D4?=, Anna", "Привет, Anna"),
    ("[spam] =?windows-1251?B?z/Do4uXy?=", "[spam] Привет"),
    ("=?utf-8?Q?caf=C3=A9_au_lait?=", "café au lait"),
    # what mailers send though the RFC says otherwise: no space between or around words, no
    # padding, a space inside, a raw "=", smart quotes under Latin-1's name
    ("=?utf-8?B?0J/RgA?==?utf-8?B?0LjQstC10YI=?=!", "Привет!"),
    ("=?utf-8?B?0J/RgNC4 0LLQtdGC?=", "Привет"), ("=?utf-8?Q?1=2?=", "1=2"),
    ("=?iso-8859-1?Q?It=92s?=", "It\u2019s"),
    # nothing in it, or only spaces, is no subject
    ("=?UTF-8?B??=", None), ("=?utf-8?q?_=0A?=", None),
    # and what is no encoded word, or none that can be read, stays as it came
    ("=?utf-8?X?a?=", "=?utf-8?X?a?="), ("a =? b ?= c", "a =? b ?= c"),
    ("=?utf-8?Q?cut", "=?utf-8?Q?cut"), ("=?idna?Q?xn--a?=", "=?idna?Q?xn--a?="),
    ("=?x-a?Q?a?=  =?x-a?Q?b?=", "=?x-a?Q?a?=  =?x-a?Q?b?="),
    # read once: what a word holds is text, though it looks like a word
    ("=?utf-8?Q?=3D=3Futf-8=3FQ=3Fa=3F=3D?=", "=?utf-8?Q?a?="),
]


@pytest.mark.parametrize("raw, read", ENCODED)
def test_a_subject_is_stored_as_the_characters_its_encoded_words_stand_for(raw, read):
    assert headers.subject_of(raw) == read
    # by whichever program records it: the pass and the Sent hook read one header alike
    assert pass_.read({"uid": "1", "hdr.subject": raw}).subject == read
    assert hook.read_message(f"Subject: {raw}\r\n\r\n".encode()).subject == read


def test_a_long_subject_in_many_words_is_kept_to_its_length_in_characters():
    """The bound is on what is stored: cut before it was read, a Subject in Cyrillic kept a
    sixth of it and ended in half a word."""
    text = "Щ" * 1200
    words = "\r\n ".join(f"=?utf-8?Q?{'=D0=A9' * 10}?=" for _ in range(120))
    assert headers.subject_of(words.replace("\r\n", "\n")) == text[:998]


@pytest.mark.parametrize("line, name, text", [
    # each measured on Dovecot 2.4.2, `doveadm fetch hdr.<name>`
    (b"Subject : s", "subject", "s"), (b"SUBJECT\t :\ts", "subject", "s"),
    (b"Subject\0 more: s", "subject", "s"), (b"Sub\0ject: s", "subject", ""),
    (b"X-Note: a\rSubject: s", "subject", ""), (b": s", "subject", ""),
    (b"Subject: \xe2\x82 \xf0\x9f\x98 \xed\xa0\x80 \xc0", "subject",
     "\ufffd\ufffd \ufffd\ufffd\ufffd \ufffd\ufffd\ufffd \ufffd"),
])
def test_a_field_is_named_and_decoded_as_dovecot_does_it(line, name, text):
    assert headers.value(headers.section([b"From: a@example.org\r\n", line + b"\r\n"]), name) == text


def test_the_pass_the_sent_hook_and_the_import_read_one_message_id_from_one_header():
    """The import passes over a file whose Message-ID the ledger holds, and the row it is
    held against was written by the pass or by the Sent hook. The pass reads the header
    through Dovecot, which hands it U+FFFD for a NUL; the other two read the file."""
    raw = (b"Message-ID: " + MESSAGE_ID.encode() + b"\r\nSubject: " + SUBJECT.encode()
           + b"\r\nFrom: " + SENDER.encode() + b"\r\n\r\na body\r\n")
    imported = source.first_value(source.header_section(raw), "message-id")
    from_dovecot = MESSAGE_ID.replace("\x00", "\ufffd")
    recorded = pass_.read({"uid": "1", "hdr.message-id": from_dovecot}).message_id
    sent = hook.read_message(raw)
    assert imported == recorded == sent.message_id == "<in\ufffdvoice-7@example.org>"
    assert sent.subject == "Your\ufffd invoice [31mis\tready"
    assert sent.sender == "bill\ufffding@example.org"


@pytest.mark.parametrize("line", [b"b:c\r\n", b" y\r\n", b" \xff\r\n"],
                         ids=["fields of a letter", "a fold at each letter", "none of it UTF-8"])
def test_a_header_of_very_short_lines_is_read_in_a_few_times_its_size(line):
    """Each line was an object, up to 40 times its size: the Sent hook ran out of memory at
    30 MiB of them, and the message got no name in the archive."""
    size = 512 * 1024
    raw = b"Message-ID: <m@example.org>\r\nSubject: s\r\n" + line * (size // len(line)) + b"\r\nbody\r\n"
    tracemalloc.start()
    try:
        read = hook.read_message(raw)
        held = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert read.message_id == "<m@example.org>" and read.subject.startswith("s")
    assert held < 8 * size, f"{held / size:.1f} times the header"


@pytest.mark.parametrize("before", [-200, -20, 0], ids=["whole", "cut", "past it"])
def test_the_pass_and_the_sent_hook_read_as_far_into_one_message(monkeypatch, tmp_path, before):
    """One bound for both, in the bytes of the file: the hook is handed the message with CR LF
    ends, which its file does not have."""
    ident = b"Message-ID: <far-down@example.org>\n"
    lines = b"X-Note: a\n" * 1000
    file = tmp_path / "message"
    file.write_bytes(lines + b"X-Long: " + b"x" * (headers.READ_AT_MOST - len(lines) - 9 + before) + b"\n"
                     + ident + b"\nbody\n")
    monkeypatch.setattr(doveadm, "message_file", lambda *a, **k: file)
    record = doveadm.from_file("archive@example", "INBOX", pass_.FIELDS, 1, most=pass_.HEADERS_AT_ONCE)
    recorded = pass_.read(record).message_id
    assert recorded == {-200: "<far-down@example.org>", -20: "<far-dow", 0: None}[before]
    assert hook.read_message(file.read_bytes().replace(b"\n", b"\r\n")).message_id == recorded


def test_a_message_with_a_nul_in_its_headers_is_recorded_without_it(database):
    """On the unit tier's real database, as the pipeline and as the Sent hook. The control
    is the refusal itself: the same statement with the value as it came is refused by the
    driver, with no SQLSTATE, which the pass takes for the message's own fault."""
    domain = database.value("INSERT INTO domain (label, archive_password_hash) VALUES "
                            "('example', %s) RETURNING id", (HASH,))
    record = {"uid": "3", "storageid": "1757.M3.host", "hdr.subject": SUBJECT,
              "hdr.message-id": MESSAGE_ID, "hdr.from": SENDER,
              headers.WITHHELD_FIELD: "W-1\x00\nnone"}
    conn = database.connect("pipeline")
    try:
        with conn.cursor() as cur:
            with pytest.raises(ValueError) as refused:
                cur.execute("INSERT INTO message (domain_id, subject) VALUES (%s, %s)",
                            (domain, SUBJECT))
            assert not hasattr(refused.value, "pgcode") and pass_.its_own_fault(refused.value)
            pass_.record_message(cur, pass_.Domain(domain, "example", True), "Quarantine",
                                 pass_.read(record))
        conn.commit()
    finally:
        conn.close()
    outgoing = hook.read_message(b"Message-ID: <sent\x00-1@example.org>\r\nSubject: "
                                 + SUBJECT.encode() + b"\r\nFrom: " + SENDER.encode()
                                 + b"\r\n\r\na body\r\n")
    conn = database.connect("senthook")
    try:
        with conn.cursor() as cur:
            cur.execute(hook.RECORD, (domain, outgoing.message_id, outgoing.date,
                                      outgoing.sender, outgoing.subject))
        conn.commit()
    finally:
        conn.close()
    assert database.sql("SELECT archive_base, state, subject, message_id_header, sender, "
                        "withheld_id FROM message ORDER BY id") == [
        ("1757.M3.host", "withheld", "Your\ufffd invoice [31mis\tready", "<in\ufffdvoice-7@example.org>",
         "bill\ufffding@example.org", "W-1\ufffd"),
        (None, "sent", "Your\ufffd invoice [31mis\tready", "<sent\ufffd-1@example.org>",
         "bill\ufffding@example.org", None)]
