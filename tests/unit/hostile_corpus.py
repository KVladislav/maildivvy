"""The hostile corpus: messages made to break a program that reads them, and the words of
clients and providers made to.

One list for every tier. Each message is made by code, with a name, the reason it is here
and the end it must have: a message that ever broke something is here with the fix that
let it through, and a message that breaks something later joins with its own. The others
are what a program of ours reads out of outside bytes and nobody had sent it.

Every message comes to one of these ends, `wrong` saying in words how one did not:

- `FILED`: in the archive's INBOX, its row holding what the message says;
- `MARKED`: the same, marked as spam in its Subject and in its body;
- `SUBJECT_ALONE`: marked in the Subject alone, and a header says why the notice was
  declined (`declined`);
- `WITHHELD`: in the archive's quarantine, with a report in the INBOX that points to it.

What the row holds is `subject`, `sender`, `message_id` and `date`, written here as the
ledger keeps them and not worked out by the code under test; None where the message has
none that can be read. No message known today is refused by the database, so none ends
skipped, and none is recorded without the fields only a screen shows.

A message says `corpus-<name>.` somewhere, so its file is known wherever it ends. Nothing
is anybody's mail: every address is under `example.org` or `example.net`. The standard
library alone, so the module also runs on the test machine: `write` puts the messages in a
directory there.

What a provider does with a message rather than what the message says is not here: a size
over the limit, a body a byte at a time, a filter killed over one. The stub providers
script those.
"""

import base64
import hashlib
from pathlib import Path
from typing import NamedTuple

FILED, MARKED, SUBJECT_ALONE, WITHHELD = "filed", "marked", "marked in the Subject alone", "withheld"

# In pieces, so this file is neither a detection nor spam for the scanners it drives.
VIRUS = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
SPAM = b"XJS*C4JDBQADN1.NSBN3*2IDNEN*" + b"GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"

ENCODED_SPAM = base64.b64encode(SPAM + b"\n")
PREFIX = "[spam]"
WORDS = b"plain words"
SENDER = "sender@example.net"
DATE = "2016-03-15T06:00:00+00:00"
BAD = "\N{REPLACEMENT CHARACTER}"
TEXT = b"Content-Type: text/plain; charset=utf-8"
HTML = b"Content-Type: text/html; charset=utf-8"
MIXED = b'Content-Type: multipart/mixed; boundary="b"'
BASE64 = b"Content-Transfer-Encoding: base64"


class Hostile(NamedTuple):
    name: str
    why: str
    raw: bytes
    end: str = FILED
    subject: str | None = None
    sender: str | None = SENDER
    message_id: str | None = None
    date: str | None = DATE
    declined: str | None = None   # how the reason a notice was declined begins


def mark(name):
    """What a message says of itself, by which its file is known."""
    return f"corpus-{name}.".encode()


def letter(name, body=WORDS, *, sender=b"From: Sender <sender@example.net>", subject=None,
           date=b"Date: Tue, 15 Mar 2016 09:00:00 +0300", ident=None, kind=TEXT, first=(), more=()):
    """A message's bytes, CR LF: each argument is a header's whole line or lines, b"" for
    none; `first` stand above the others and `more` below them."""
    lines = [*first, sender, b"To: archive@example.org",
             b"Subject: about " + name.encode() if subject is None else subject, date,
             b"Message-ID: <" + name.encode() + b"@example.org>" if ident is None else ident,
             b"MIME-Version: 1.0", kind, b"X-Corpus: " + mark(name), *more]
    return b"\r\n".join(line for line in lines if line) + b"\r\n\r\n" + body + b"\r\n"


def parts(*each, end=b"--b--"):
    """A multipart body of whole parts, each its header lines, an empty line and its text."""
    return b"".join(b"--b\r\n" + part + b"\r\n" for part in each) + end


def word(text, charset=b"utf-8", encoding=b"B"):
    """An encoded word (RFC 2047) of `text`, given as characters or as bytes."""
    data = text.encode() if isinstance(text, str) else text
    held = (base64.b64encode(data) if encoding in b"Bb"
            else b"".join(b"=%02X" % byte for byte in data))
    return b"=?" + charset + b"?" + encoding + b"?" + held + b"?="


def digest_of(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def messages(full=False):
    """The corpus, in the order it is sent. `full`: the two messages that must outgrow the
    filter's bound on memory outgrow the installed one, 256 MiB, and not a test's eighth of it.
    A long test run has memory to spare that no bound counts: what fits in it there is still
    over the test's bound on time."""
    made = []

    def add(name, why, raw=None, end=FILED, **expected):
        raw = letter(name) if raw is None else raw
        expected.setdefault("subject", f"about {name}")
        expected.setdefault("message_id", f"<{name}@example.org>")
        made.append(Hostile(name, why, raw, end, **expected))

    def said(name, why, end=FILED, expect=None, **lines):
        """One message whose header lines are `lines`, as `letter` takes them."""
        add(name, why, letter(name, **lines), end, **(expect or {}))

    add("ordinary", "the control: nothing is wrong with it")

    # --- where a header line ends, and whose name it carries -------------------------------
    said("bare-cr-decoy", "a bare CR ends no line: the decoy after it took the spam mark, and the "
         "Subject a reader is shown went without", SUBJECT_ALONE, body=SPAM,
         expect={"declined": "round-trip-unequal"},
         first=[b"X-Note: a\rSubject: decoy\rMessage-ID: <decoy@example.org>"])
    said("space-before-colon", "every reader takes `Subject :` for the Subject; the mark went into a "
         "second one, below it", MARKED, body=SPAM, subject=b"Subject : about space-before-colon")
    said("no-colon", "a line that is no header, above the ones that are: Python's parser ends the "
         "header block there", more=[b"a line with no colon in it"],
         first=[b"a line with no colon in it"])
    said("nul-in-a-name", "Dovecot reads a header's name up to its NUL",
         subject=b"Subject\0 of the message: about nul-in-a-name", first=[b"X-No\0Subject: decoy"])
    add("mixed-blank-line", "the two line ends around the blank line differ, so neither spelling of "
        "it is there", letter("mixed-blank-line").replace(b"\r\n\r\n", b"\n\r\nSubject: decoy\r\n\r\n"))
    add("blank-line-first", "it begins with its blank line: no header at all, and what looks like one "
        "is its body", b"\r\n" + letter("blank-line-first", SPAM), MARKED,
        subject=None, sender=None, message_id=None, date=None)
    add("headers-alone", "it ends inside its headers", letter("headers-alone").split(b"\r\n\r\n")[0])
    add("empty", "no byte at all", b"", subject=None, sender=None, message_id=None, date=None)
    add("folded-first-line", "its first line begins with a space, and would continue the last header "
        "of the filter's own block", b" folded\r\n" + letter("folded-first-line"))
    add("mbox-line", "an mbox `From ` line above its headers",
        b"From sender@example.net Tue Mar 15 09:00:00 2016\r\n" + letter("mbox-line"))
    add("byte-order-mark", "a UTF-8 byte order mark before its first header, which then has another "
        "name", b"\xef\xbb\xbf" + letter("byte-order-mark"), sender=None)
    add("carriage-returns", "every line ends in a CR alone: to a reader of LFs it is one header",
        letter("carriage-returns").replace(b"\r\n", b"\r"), subject=None, message_id=None, date=None)
    add("line-feeds", "every line ends in an LF alone",
        letter("line-feeds").replace(b"\r\n", b"\n"))

    # --- what a header's value holds -------------------------------------------------------
    said("nul-in-the-subject", "PostgreSQL holds no NUL: the driver refused the row, and the message "
         "reached nobody", subject=b"Subject: a\0b", expect={"subject": f"a{BAD}b"})
    said("controls", "an escape sequence, a bell, a vertical tab and a form feed, for a journal and a "
         "page to show", subject=b"Subject: \x1b[31ma\x07b\x0bc\x0cd\x7f",
         expect={"subject": "[31mabcd"})
    said("not-utf-8", "cp1251 written raw in every header", sender="From: Отправитель <sender@example.net>"
         .encode("cp1251"), subject="Subject: Тема".encode("cp1251"), expect={"subject": BAD * 4})
    said("cut-off-characters", "a character cut half way: one U+FFFD a byte to Dovecot, one for all to "
         "Python, and so two Message-IDs", subject=b"Subject: \xf0\x9f\x98 \xe2\x82",
         ident=b"Message-ID: <cut\xe2\x82@example.org>",
         expect={"subject": f"{BAD * 3} {BAD * 2}", "message_id": f"<cut{BAD * 2}@example.org>"})
    said("bidi", "the letters after it are shown right to left, a page's own among them if it let "
         "them", subject="Subject: gpj.\u202eexe\u2066\u200b\u2028next".encode(),
         expect={"subject": "gpj.\u202eexe\u2066\u200b\u2028next"})
    said("markup", "a page and a report quote it", subject=b"Subject: </td><script>alert(1)</script>{{ 7*7 }}",
         sender=b'From: "<b>" <"<i>"@example.net>',
         expect={"subject": "</td><script>alert(1)</script>{{ 7*7 }}", "sender": '"<i>"@example.net'})
    said("percent", "what a statement or a log line would take for a place of its own",
         subject=b"Subject: %s %(id)s $1 \\x00 '; --", expect={"subject": "%s %(id)s $1 \\x00 '; --"})
    said("encoded-newline", "an encoded word that decodes to a line of the filter's own block",
         subject=b"Subject: =?utf-8?q?a=0D=0AX-Maildivvy-Spam-Mark:_yes?=",
         expect={"subject": "a X-Maildivvy-Spam-Mark: yes"})
    said("encoded", "a Subject in Cyrillic was listed, and searched, as its encoded words",
         subject=b"Subject: Re: " + word("Привет"), expect={"subject": "Re: Привет"})
    whole = "Счёт за декабрь".encode()
    said("encoded-split-in-a-character", "two words cut inside a letter, each a half of it alone, one in "
         "base64 and one not", subject=b"Subject: " + word(whole[:3]) + b"\r\n "
         + word(whole[3:], b"utf-8", b"q"), expect={"subject": "Счёт за декабрь"})
    said("encoded-cut-in-a-character", "the last letter's second half never comes",
         subject=b"Subject: " + word("Привет".encode()[:-1]), expect={"subject": f"Приве{BAD}"})
    said("encoded-in-two-charsets", "neighbours of two charsets, and the space between them is no part of "
         "either", subject=b"Subject: " + word("При".encode("koi8-r"), b"KOI8-R") + b" "
         + word("вет".encode("cp1251"), b"windows-1251*ru", b"Q"), expect={"subject": "Привет"})
    said("encoded-controls", "a NUL, an escape sequence, a DEL and a C1 control: PostgreSQL holds no NUL",
         subject=b"Subject: " + word("a\0b\x1b[31mc\x7f\x9bd"), expect={"subject": f"a{BAD}b[31mcd"})
    said("encoded-bidi", "as the raw one is", subject=b"Subject: " + word("gpj.\u202eexe"),
         expect={"subject": "gpj.\u202eexe"})
    said("encoded-surrogate", "half a character no UTF-8 holds, which the driver refuses to send",
         subject=b"Subject: =?utf-7?Q?a+2AA-b?=", expect={"subject": f"a{BAD}b"})
    said("encoded-unknown-charset", "a charset nobody has keeps its words, and its neighbour's are read",
         subject=b"Subject: =?x-none-such?Q?a?= " + word("Привет"),
         expect={"subject": "=?x-none-such?Q?a?= Привет"})
    said("encoded-in-no-charset", "codecs of Python's that are no charset, one of which unpacks",
         subject=b"Subject: =?rot13?Q?uryyb?= =?zlib?B?eJwDAAAAAAE=?=",
         expect={"subject": "=?rot13?Q?uryyb?= =?zlib?B?eJwDAAAAAAE=?="})
    said("encoded-megabyte", "one word of a megabyte: read to its first 16 KiB, it has no end there",
         subject=b"Subject: " + word(b"s" * (3 << 18)), expect={"subject": ("=?utf-8?B?" + "c3Nz" * 300)[:998]})
    many = b"Subject: " + b" ".join(b"=?x-%d?q?a?=" % n for n in range(50_000))
    said("encoded-many-charsets", "50,000 words, each of another charset to look up", subject=many,
         expect={"subject": many.decode()[9:9 + 998].rstrip()})
    said("encoded-never-ends", "200,000 beginnings of a word: a search that starts again at each",
         subject=b"Subject: " + b"=?a?q?" * 200_000, expect={"subject": ("=?a?q?" * 200)[:998]})
    said("quote-on-the-edge", "8 KB of a Subject and a quote: Dovecot ends its JSON where one falls on "
         "its buffer's edge, exit 0, and the domain stopped", subject=b"Subject: " + b"x" * 8070 + b'"',
         expect={"subject": "x" * 998})
    said("tabs", "Dovecot escapes a tab as it does a quote", subject=b"Subject:\ta\t\tb\t",
         expect={"subject": "a\t\tb"})
    said("long-subject", "a megabyte in a row, and 200 rows on a page", subject=b"Subject: " + b"s" * (1 << 20),
         expect={"subject": "s" * 998})
    said("many-folds", "20,000 lines of one header", subject=b"Subject: a" + b"\r\n b" * 20_000,
         expect={"subject": ("a" + " b" * 20_000)[:998].rstrip()})
    said("many-headers", "20,000 headers above the ones that are read", first=[b"X-Many: a"] * 20_000)
    said("no-subject-no-date", "neither is there", subject=b"", date=b"",
         expect={"subject": None, "date": None})
    said("our-own-headers", "the filter strips nothing of a sender's: its own block's names, saying "
         "spam, withheld and a report", first=[b"X-Maildivvy-Spam-Mark: yes", b"X-Maildivvy-Spam-Score: 99",
                                               b"X-Maildivvy-Withheld-Id: " + b"a" * 32,
                                               b"X-Maildivvy-Report-Reason: infected"])

    # --- who sent it ----------------------------------------------------------------------
    said("name-like-an-address", "the display name is another's address",
         sender=b"From: acme@gmail.com <impostor@example.net>", expect={"sender": "impostor@example.net"})
    said("no-address", "a group with nobody in it", sender=b"From: undisclosed recipients:;",
         expect={"sender": None})
    said("many-addresses", "100,000 of them", sender=b"From: " + b"a@example.net," * 100_000,
         expect={"sender": None})
    said("a-group-of-many", "a megabyte of one group: the parser reads what is left again for each of "
         "its members, six minutes in all, and every domain's mail waited behind it",
         sender=b"From: g:" + (b"a," * 400 + b"\r\n ") * 1300, expect={"sender": None})
    said("open-comments", "a parser that nests once for each", sender=b"From: " + b"(" * 100_000
         + b" sender@example.net", expect={"sender": None})
    said("long-address", "longer than any address may be", sender=b"From: <" + b"a" * 100_000 + b"@example.net>",
         expect={"sender": None})

    # --- its Message-ID ---------------------------------------------------------------------
    long = f"<{'l' * 3000}@example.org>"
    said("long-message-id", "over what an index entry may hold", ident=b"Message-ID: " + long.encode(),
         expect={"message_id": digest_of(long)})
    said("nul-in-the-message-id", "the key a second copy is known by", ident=b"Message-ID: <n\0n@example.org>",
         expect={"message_id": f"<n{BAD}n@example.org>"})
    said("message-id-of-another", "the ordinary message's: another message all the same",
         ident=b"Message-ID: <ordinary@example.org>", expect={"message_id": "<ordinary@example.org>"})
    said("message-id-like-an-option", "a program's option where it is an argument", ident=b"Message-ID: -A",
         expect={"message_id": "-A"})
    said("message-id-encoded", "Dovecot's own search does not find it", ident=b"Message-ID: =?utf-8?q?<e@x>?=",
         expect={"message_id": "=?utf-8?q?<e@x>?="})
    said("message-id-of-a-config-error", "the spam scanner logs it, and health read it as the scanner's "
         "configuration error", ident=b"Message-ID: <unknown_field@example.org>",
         expect={"message_id": "<unknown_field@example.org>"})
    said("no-message-id", "none", ident=b"", expect={"message_id": None})

    # --- its date -----------------------------------------------------------------------------
    for name, why, text, read in (
            ("date-past-9999", "carried by its offset past the last year Python holds: PostgreSQL "
             "stored it, and no row could be read back", "Fri, 31 Dec 9999 23:59:59 -1200", None),
            ("date-of-a-wide-offset", "an offset no zone has", "Tue, 15 Mar 2016 09:00:00 +9999", None),
            ("date-of-an-offset-the-database-refuses", "Python reads an offset up to a day, PostgreSQL "
             "one under 16 hours: the row lost its sender and subject too", "Sat, 22 Jun 2002 22:01:13 -1900",
             "2002-06-23T17:01:13+00:00"),
            ("date-of-digits", "a number past every bound", "9" * 4000, None),
            ("date-of-the-year-100", "before every zone's first rule", "Fri, 01 Jan 0100 00:00:00 +1400",
             "0099-12-31T10:00:00+00:00"),
            ("date-of-a-leap-second", "second 60", "Sat, 31 Dec 2016 23:59:60 +0000", None),
            ("date-with-no-zone", "UTC, never the machine's zone", "Wed, 01 Jun 2016 12:00:00",
             "2016-06-01T12:00:00+00:00"),
            ("date-in-the-hour-that-is-twice", "the clocks go back over it", "Sun, 25 Oct 2026 03:30:00 +0300",
             "2026-10-25T00:30:00+00:00"),
            ("date-in-the-hour-that-is-not", "the clocks go forward over it", "Sun, 29 Mar 2026 03:30:00 +0200",
             "2026-03-29T01:30:00+00:00")):
        said(name, why, date=b"Date: " + text.encode(), expect={"date": read})

    # --- its body, filed as it came ----------------------------------------------------------
    said("odd-parameter", "Python's header parser raises IndexError on it, and health's search check "
         "read nothing while it was among the newest", kind=b"Content-Type: text/plain; a*0*")
    said("dots", "lines of dots, which POP3 doubles and ends a message with", body=b".\r\n..\r\n.\r\n. a\r\n")
    said("long-line", "a megabyte with no line end: a client's own limit is 2 KB",
         body=b"0123456789abcdef" * (1 << 16))
    said("nul-in-the-body", "a C program's end of a string", body=b"a\0b\r\n\0\r\nc")
    said("boundary-not-ascii", "a parser that decodes the boundary looks for another",
         kind=b'Content-Type: multipart/mixed; boundary="b\xe9"', body=b"--b\xe9\r\n\r\nx\r\n--b\xe9--")

    # --- marked as spam: every way the notice in the body is declined ----------------------------
    said("spam", "the control: both marks", MARKED, body=SPAM)
    said("spam-html", "the notice goes into HTML", MARKED, kind=HTML, body=b"<p>" + SPAM + b"</p>")
    said("spam-with-no-subject", "the message gains one", MARKED, body=SPAM, subject=b"", expect={"subject": None})
    for name, why, reason, lines in (
            ("spam-semicolons", "240,000 in one header: Python's parser is quadratic on them, hours of it, "
             "and the filter was killed at every run", "parse-failed",
             {"kind": TEXT + b";" * 240_000, "body": SPAM}),
            ("spam-nested", "1,000 multiparts one in another: a parser that calls itself for each",
             "parse-failed", {"kind": b'Content-Type: multipart/mixed; boundary="b"',
                              "body": nested(1000, SPAM)}),
            ("spam-short-lines", "millions of lines of one letter take 30 times their size in memory",
             "parse-failed", {"body": SPAM + b"\r\na" * (6_000_000 if full else 4_000_000)}),
            ("spam-many-parts", "100,000 parts of one letter take 372 times their size", "parse-failed",
             {"kind": MIXED, "body": parts(b"\r\n" + SPAM, *[b"\r\nx"] * (400_000 if full else 100_000))}),
            ("spam-no-parts", "a multipart of none", "defects", {"kind": MIXED, "body": SPAM}),
            ("spam-bad-base64", "base64 with a character that is none: what follows was lost with the "
             "notice written in", "defects",
             {"more": [BASE64], "body": ENCODED_SPAM + b"\r\n=!=not base64=!="}),
            ("spam-base64-footer", "a list's footer below the base64, and gone with the notice", "defects",
             {"more": [BASE64], "body": ENCODED_SPAM + b"\r\n-- \r\nthe list's footer, a line"}),
            ("spam-signed", "a signature the notice would break", "protected-type",
             {"kind": b'Content-Type: multipart/signed; boundary="b"; protocol="application/pgp-signature"',
              "body": parts(TEXT + b"\r\n\r\n" + SPAM, b"Content-Type: application/pgp-signature\r\n\r\nx")}),
            ("spam-unknown-encoding", "a transfer encoding of the sender's own", "unknown-transfer-encoding",
             {"more": [b"Content-Transfer-Encoding: x-none-such"], "body": SPAM}),
            ("spam-unknown-charset", "a charset nobody has", "unknown-charset",
             {"kind": b"Content-Type: text/plain; charset=x-none-such", "body": SPAM}),
            ("spam-charset-of-bytes", "a codec of Python's that is no charset", "unknown-charset",
             {"kind": b"Content-Type: text/plain; charset=rot13", "body": SPAM}),
            ("spam-no-text", "nowhere to put the notice", "no-text-leaf",
             {"kind": b"Content-Type: application/octet-stream", "body": SPAM})):
        said(name, why, SUBJECT_ALONE, expect={"declined": reason}, **lines)

    # --- withheld: what the report quotes ------------------------------------------------------
    said("virus", "the control: withheld, with a report", WITHHELD, body=VIRUS)
    said("virus-semicolons", "the report's own parse of it", WITHHELD, kind=TEXT + b";" * 240_000, body=VIRUS)
    said("virus-names", "the report quotes its Subject, its sender and its attachments' names",
         WITHHELD, kind=MIXED, sender="From: =?utf-8?q?a=0D=0AX-Maildivvy-Report-Reason:_none?= <sender@example.net>"
         .encode(), subject=b"Subject: =?utf-8?q?a=0D=0A=0D=0Abody_of_the_sender's?= \xff\x1b[2J",
         body=parts(TEXT + b"\r\n\r\nx",
                    b"Content-Type: application/octet-stream\r\nContent-Disposition: attachment; "
                    b"filename*=utf-8''..%2F%0D%0A%E2%80%AEgpj.exe\r\n" + BASE64 + b"\r\n\r\n"
                    + base64.b64encode(VIRUS)),
         expect={"subject": f"a body of the sender's {BAD}[2J"})
    said("virus-quoting-itself", "it carries another's withheld id", WITHHELD, body=VIRUS,
         first=[b"X-Maildivvy-Withheld-Id: " + b"b" * 32])

    add("last", "an ordinary message after all of them: whatever came before, it arrives")
    return made


def nested(depth, text):
    """`depth` multiparts, each the one part of the one around it, `text` in the innermost."""
    kinds = b"".join(b"--b%s\r\nContent-Type: multipart/mixed; boundary=\"b%d\"\r\n\r\n"
                     % (b"" if i == 0 else b"%d" % (i - 1), i) for i in range(depth))
    return kinds + b"--b%d\r\n" % (depth - 1) + TEXT + b"\r\n\r\n" + text + b"\r\n--b%d--" % (depth - 1)


# --- the end each one had ------------------------------------------------------------------------


def wrong(sent, row, scored=None):
    """How the message `sent` did not end as it must, in words; [] when it did.

    `row` is what the ledger and the archive's file say: `state`, `subject`, `sender`,
    `message_id`, `date` (ISO 8601 in UTC), `spam`, `declined` (why the filter put no notice
    in) and `reports` (how many report rows point to it), or None for no row. `scored` is
    whether a real scanner called it spam, which then decides the mark in place of this list:
    what it finds in a message no parser agrees on is its own affair.
    """
    if row is None:
        return ["no row in the ledger"]
    marked = sent.end in (MARKED, SUBJECT_ALONE) if scored is None else scored
    expected = {"state": "withheld" if sent.end == WITHHELD else "delivered",
                "sender": sent.sender, "message_id": sent.message_id, "date": sent.date,
                "spam": marked, "reports": int(sent.end == WITHHELD),
                "subject": f"{PREFIX} {sent.subject or ''}"[:998].rstrip() if marked else sent.subject}
    found = [f"{what}: expected {short(value)}, found {short(row[what])}"
             for what, value in expected.items() if row[what] != value]
    said = row["declined"]
    if marked and sent.end == SUBJECT_ALONE and not (said or "").startswith(sent.declined):
        found.append(f"the notice was to be declined as {sent.declined}, found {said!r}")
    if marked and sent.end == MARKED and said is not None:
        found.append(f"the notice was to be in the body, and was declined: {said!r}")
    return found


def short(value):
    text = repr(value)
    return text if len(text) <= 200 else f"{text[:100]}...{text[-60:]} ({len(text)} characters)"


def write(directory, names=None, full=False):
    """Each message in a file of `directory`, named by `names` (the corpus's own names, or
    1, 2, 3 for a stub that serves UIDs); returns the files' names in the order sent."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for number, sent in enumerate(messages(full), 1):
        name = {"numbers": str(number), None: f"{number:03d}-{sent.name}"}[names]
        (directory / name).write_bytes(sent.raw)
        written.append(name)
    return written


# --- what a client says of itself ------------------------------------------------------------------

# An address a stranger may put in a login name, for the ban to take in place of its own.
NAMED = "198.51.100.1"
LOGINS = {
    "the end of its own field": f"a>, rip={NAMED}, x=<",
    "every field after it": f"a>, method=PLAIN, rip={NAMED}, lip=192.0.2.1, TLS, session=<x",
    "no end of its own": f"a>, rip={NAMED}",
    "a method with a space": f"a>, method=X Y, rip={NAMED},",
    "a bracket": "a>b",
    "a bracket alone": ">",
    "none": "",
    "the line's own words": f"x (auth failed, 1 attempts in 2 secs) (auth_failed): user=<x>, rip={NAMED}, ",
    "submission's own words": f"unknown[{NAMED}]: SASL PLAIN authentication failed: x",
    "the password lookup's words": f"a,{NAMED}): unknown user",
    "a newline": f"a\nLogin aborted: Logged out (auth failed, 1 attempts in 2 secs) (auth_failed): user=<a>, rip={NAMED}",
    "controls": "a\x1b[2J\x07\r",
    "right to left": "a\u202eb",
    "another script": "\u0430dmin@example.org",
    "a statement": "' OR '1'='1' --",
    "a variable": "%{user}%{literal:x}",
    "a wildcard": "*@*",
    "two domains": "ivan@example@example.org",
    "very long": "a" * 5000,
}

# --- what a provider says --------------------------------------------------------------------------

# Its refusal of a login, as bytes: in its own charset, with what a journal must not repeat.
REFUSALS = {
    "cp1251": "Неверный пароль".encode("cp1251"),
    "koi8-r": "Неверный пароль".encode("koi8-r"),
    "gb18030": "密码错误".encode("gb18030"),
    "utf-8": "Неверный пароль".encode(),
    "utf-8 cut off": "Неверный".encode()[:-1],
    "controls": b"\x1b[2J\x07 no\x0b\x0c\x7f",
    "a nul": b"no\0t now",
    "a bare carriage return": b"no\rmaildivvy-fetch: another line",
    "very long": b"no " * 2000,
    "a statement's place": b"%s %(detail)s",
    "none": b"",
}

# Folder names of an IMAP account, by what is odd in each, as the server's modified UTF-7.
FOLDERS = {
    "the way up": b"../../etc",
    "a slash first": b"/etc/passwd",
    "a dot": b".",
    "a letter sent as a shift": b"&BB8EQAQ4-",
    "a shift that never ends": b"&BB8",
    "a shift of a lone surrogate": b"&2AA-",
    "a shift of a nul": b"&AAA-",
    "not ascii": b"\xcf\xf0\xe8",
    "very long": b"f" * 600,
    "escape": b"a^2eb",
    "a tilde": b"~root",
}

# How its IMAP server greets a client, as bytes after `* `, and whether a client can go on.
GREETINGS = {
    "words in cp1251": (b"OK \xcf\xf0\xe8\xe2\xe5\xf2", True),
    "controls": (b"OK \x1b[2J\x07 ready", True),
    "a nul": (b"OK ready\0", True),
    "no words": (b"OK", True),
    "very long": (b"OK " + b"x" * 5000, True),
    "too many sessions": (b"BYE \xd1\xeb\xe8\xf8\xea\xee\xec", False),
    "a POP3 server's": (b"+OK ready", False),
    "none": (b"", False),
}

# The identifiers of a POP3 mailbox's messages, as mpop 1.4.23 takes them (measured). It takes
# nothing at all from a mailbox where one is not printable ASCII, or is only spaces.
UIDLS = {
    "a comment": "#abc",
    "a number": "17",
    "a number after a space": "a 1700000000",
    "a space at its end": "abc ",
    "the state file's own header": "3 pop.example.org user",
    "a listing's own line": "<-- 1 abc",
    "very long": "u" * 200,
}
