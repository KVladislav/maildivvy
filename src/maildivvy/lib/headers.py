"""Reading a header's value, and the fields of the verdict block, for every program.

The delivery filter writes the block (`deliver/marks.py`), the pass reads it back
through Dovecot, and the pass and the Sent hook both turn a message's own headers into
a ledger row. Each reads through this module, so no two of them can come to disagree
about one message: the names of our own fields, how the first occurrence of a header is
told from a folded line, and what the sender and the date of a message are.

⛔ OF OUR OWN FIELDS ONLY THE FIRST LINE IS READ: the filter prepends its
block and strips nothing, so a sender's own copy of any of those names is still in the
message, below ours. doveadm hands a field back with its newlines inside it,
so both occurrences arrive in one string.
"""

import binascii
import codecs
import datetime
import email.utils
import io
import re
from encodings import normalize_encoding
from encodings.aliases import aliases

# The verdict block's fields that are read back, written by the filter into every
# message it files (`deliver/marks.py`).
SPAM_MARK_HEADER = "X-Maildivvy-Spam-Mark"
SPAM_SCORE_HEADER = "X-Maildivvy-Spam-Score"
WITHHELD_HEADER = "X-Maildivvy-Withheld-Id"
REASON_HEADER = "X-Maildivvy-Report-Reason"
# ⛔ What the filter's own block says in both fields when the message is not a report,
# or not withheld. A field the pass reads is trusted in its
# first occurrence, which is ours only if we wrote one; left out, the first occurrence
# was the sender's, and a sender's reason made clean mail a report.
NONE = "none"


def field(header):
    """A header as doveadm's fetch asks for it: `hdr.` and one lowercase word."""
    return f"hdr.{header.lower()}"


MARK_FIELD = field(SPAM_MARK_HEADER)
SCORE_FIELD = field(SPAM_SCORE_HEADER)
WITHHELD_FIELD = field(WITHHELD_HEADER)
REASON_FIELD = field(REASON_HEADER)


# ⛔ NO VALUE READ HERE CARRIES A NUL OR ANOTHER C0 CONTROL CHARACTER BUT THE TAB.
# PostgreSQL holds no NUL in a text, and the driver refuses a string holding one before
# the server is asked, with an error that has no SQLSTATE: one such byte in a subject made
# a message unrecordable for whoever read it raw, the Sent hook and the command that
# records a message by hand alike. A NUL becomes U+FFFD, which is what Dovecot hands the
# pass for one (measured on 2.4.2), so a program that reads the file itself, the Sent
# hook or the import looking for a Message-ID the ledger holds, reads what the pass
# stored. No header's meaning is in any other control character, and those are removed.
CONTROLS = {code: None for code in range(0x20) if code != 0x09} | {0x00: "\ufffd"}


# ⛔ How much of a message's header section is read, by the pass and the Sent hook alike: its
# writer makes it as long as they like, and what is read of it is held. One number
# for both, so that a field past it is past it for each. The import reads less (`HEAD_LIMIT`).
READ_AT_MOST = 16 * 1024 * 1024


def lines_of(lines):
    """The lines of a message's header section, without their ends, one at a time: every line
    before the first empty one. `lines` is any of the message's lines, a file open for
    reading too."""
    for line in lines:
        line = line.removesuffix(b"\n").removesuffix(b"\r")
        if not line:
            return
        yield line


def section(lines):
    """`lines_of` as a list, to be read more than once. ⚠️ Each line is an object, many times
    its own size when they are short: a long section is read by one `values`."""
    return list(lines_of(lines))


def name_of(line):
    """The name of the field a header line begins, lower-cased, as Dovecot reads it: spaces
    before the colon are no part of it, nor is a NUL or what follows one. b"" for a line
    that begins none: a folded line, or one with no colon.

    ⛔ Every program that looks for a field asks this, of lines ended by a line feed alone.
    A name matched another way is another field: `Subject : x` is the Subject a reader is
    shown, and what follows a bare CR is no field at all.
    """
    given, colon, _ = line.partition(b":")
    if not colon or line[:1] in (b" ", b"\t"):
        return b""
    return given.rstrip(b" \t").split(b"\0")[0].lower()


# Dovecot writes one U+FFFD for each byte that is not UTF-8; Python's own "replace" writes
# one for a whole cut-off character, and a Message-ID holding one was then two values.
BYTE_BY_BYTE = "maildivvy-byte-by-byte"
codecs.register_error(BYTE_BY_BYTE, lambda err: ("\ufffd" * (err.end - err.start), err.end))


def values(lines, names):
    """Headers as Dovecot's `hdr.<name>` hands each back, `{name: value}`, read in one pass of a
    section's lines: the lines of every occurrence, folded ones with the whitespace they begin
    with; "" for none. ⛔ Nothing is held but what the named fields say."""
    found, inside = {name.lower().encode(): bytearray() for name in names}, None
    for line in lines:
        if line[:1] not in (b" ", b"\t"):
            inside = found.get(name_of(line))
            line = line.partition(b":")[2].lstrip(b" \t")
        if inside is not None:
            inside += line
            inside += b"\n"
    return {name: found[name.lower().encode()][:-1].decode("utf-8", BYTE_BY_BYTE) for name in names}


def value(lines, name):
    """One header of a section, as `values` reads it."""
    return values(lines, (name,))[name]


def first_occurrence(value):
    """The first occurrence of a header, unfolded, without its control characters
    (`CONTROLS`); every later one is dropped.

    doveadm hands a field back with its newlines inside it, so both a
    folded value's continuation lines and a second occurrence of the name arrive in one
    string. A continuation line begins with whitespace and a second occurrence does
    not, which is what tells them apart: read of the lines as they came, before any
    character is removed from one. ⛔ One line at a time: a value folded at every character is
    millions of them.
    """
    value, unfolded, at = value or "", io.StringIO(), 0
    while at <= len(value):
        end = value.find("\n", at)
        line = value[at:end if end >= 0 else None]
        if at and not line[:1].isspace():
            break
        if part := line.translate(CONTROLS).strip():
            unfolded.write(f" {part}" if unfolded.tell() else part)
        at = end + 1 if end >= 0 else len(value) + 1
    return unfolded.getvalue()


def first_line(value):
    """The first line of one of OUR OWN headers, without its control
    characters (`CONTROLS`). Never the sender's second."""
    return (value or "").split("\n")[0].translate(CONTROLS).strip()


def ours_or_none(value):
    """The withheld id or the reason, where the filter's `none` means there is nothing.

    The filter writes both into every message it files with its block, so
    that a sender's copy is never the first occurrence.
    """
    value = first_line(value)
    return None if value in ("", NONE) else value


# ⛔ WHAT A SCREEN SHOWS OF A MESSAGE HAS A LENGTH. Nothing before the ledger bounds a header:
# a sender's 40 MB subject was a 40 MB row, and the archive's listing reads 200 rows to
# draw one page, in the interface's own memory. RFC 5322 allows a line 998 characters, and
# RFC 5321 an address 64 + 1 + 255.
SUBJECT_MAX = 998
SENDER_MAX = 320


# As much of a Subject as is read for its encoded words: `SUBJECT_MAX` characters of four
# bytes each, three characters to a byte, in words of 75. A sender's megabyte costs no more.
SUBJECT_READ = 16 * 1024

# ⛔ The longest From that is parsed. The library reads what is left of a group again for each
# of its members: a megabyte is six minutes, and every domain's mail is recorded by one
# process, one message after another. This much is a tenth of a second at worst.
SENDER_READ = 16 * 1024

# An encoded word (RFC 2047): its charset, a language nobody needs (RFC 2231), how its bytes
# are written, and those. ⛔ Nothing in it matches a "?", so a search that fails has read to
# the next one and no further: a megabyte of beginnings is read once, not once for each.
WORD = re.compile(r"=\?([!-)+->@-~]{1,40})(?:\*[!->@-~]{0,40})?\?([BbQq])\?([ ->@-~]*)\?=")

# ⛔ THE CHARSETS A WORD MAY NAME ARE A CLOSED LIST, never whatever `codecs.lookup` finds:
# Python's codecs hold a decompressor, an escape language and a quadratic one (punycode)
# beside the charsets, and it keeps every name it did not find for as long as the program runs.
NO_CHARSET = {"base64_codec", "bz2_codec", "hex_codec", "mbcs", "quopri_codec", "rot_13",
              "uu_codec", "zlib_codec"}
CHARSETS = {name: codec for name, codec in
            [*aliases.items(), *((codec, codec) for codec in aliases.values()), ("koi8_u", "koi8_u")]
            if codec not in NO_CHARSET}
# Names mail gives to the wider charset that holds the named one: "iso-8859-1" with
# Windows's quotation marks in it is the common case.
WIDER = {"latin_1": "cp1252", "gb2312": "gb18030", "euc_kr": "cp949", "shift_jis": "cp932"}

# What a decoded word may hold and one line of a page or a terminal may not, beside
# `CONTROLS`: a DEL, a C1 control (U+009B begins an escape sequence as ESC [ does), and half
# a surrogate pair, which UTF-8 has no bytes for and the driver refuses to send.
UNSHOWN = (CONTROLS | dict.fromkeys(range(0x7F, 0xA0))
           | dict.fromkeys(range(0xD800, 0xE000), "\ufffd"))


def codec_of(charset):
    """Python's codec for a charset as mail names it, or None for one that is not known."""
    codec = CHARSETS.get(normalize_encoding(charset).lower())
    return WIDER.get(codec, codec)


def decoded(text):
    """`text` with each encoded word as the characters it stands for (RFC 2047).

    Whitespace between two words is no part of either. The bytes of neighbours in one charset
    are joined before they are read, because mailers cut a letter in two between them. A
    byte that is nothing in its charset is a U+FFFD. A word in no charset known here, or
    whose base64 is none, stays as it came.
    """
    runs, end = [], 0           # (codec, bytes), or (None, text) for what is no word
    for word in WORD.finditer(text):
        charset, encoding, written = word.groups()
        codec = codec_of(charset)
        if codec is None:
            continue
        try:
            held = (binascii.a2b_base64(written + "==") if encoding in "Bb"
                    else binascii.a2b_qp(written, header=True))
        except binascii.Error:
            continue
        between = text[end:word.start()]
        if between.strip() or not runs:
            runs.append((None, between))
        if runs[-1][0] == codec:
            held = runs.pop()[1] + held
        runs.append((codec, held))
        end = word.end()
    runs.append((None, text[end:]))
    return "".join(held if codec is None else held.decode(codec, BYTE_BY_BYTE)
                   for codec, held in runs)


def subject_of(value):
    """The subject as the ledger holds it, or None: its encoded words read, on one line, its
    first `SUBJECT_MAX` characters.

    ⛔ WHAT A WORD DECODES TO IS THE SENDER'S, line ends and a NUL among it: the characters
    `first_occurrence` removed are removed again here, after the words are read.
    """
    text = first_occurrence(value)[:SUBJECT_READ]
    try:
        text = decoded(text)
    except Exception:  # noqa: BLE001 - reading is total: the words as they came
        pass
    text = re.sub(r"[\r\n]+", " ", text).translate(UNSHOWN)
    return text.strip()[:SUBJECT_MAX].rstrip() or None


def sender_of(value):
    """The parsed address of the From header, lower-cased and never folded.

    In `From: acme@gmail.com <impostor@example.net>` the display name looks like the
    address, and the first address-shaped token is the display name. The
    library is asked first, because it reads quoting and comments properly; where it
    finds no address at all - which is what a display name holding an `@` makes of the
    field - the angle-addr is taken instead, because that is the address a reader sees.
    ⚠️ `email.message`'s own header parser answers `acme@gmail.com` for that field: the
    display name, which is precisely the value this rule exists to keep out of the
    ledger.

    A From that parses to no address at all stores nothing, and that is not an error:
    nothing that delivers reads this column. One longer than any
    address may be is none. ⛔ So is a From over `SENDER_READ`, which is never cut to it: what
    is left could be another address.
    """
    value = first_occurrence(value)
    if len(value) > SENDER_READ:
        return None
    try:
        address = email.utils.parseaddr(value)[1]
    except Exception:  # noqa: BLE001 - reading is total
        address = ""
    if "@" not in address:
        start, end = value.find("<"), value.find(">", value.find("<") + 1)
        address = value[start + 1:end] if start != -1 and end != -1 else ""
    return address.lower() if "@" in address and len(address) <= SENDER_MAX else None


def date_of(value):
    """The moment of the message's own date, in UTC, or None for one that has none or will
    not parse.

    ⚠️ Every exception: the standard library's parser documents TypeError and ValueError,
    and raises OverflowError for an offset or a year it cannot hold.

    ⛔ A date with no zone, or with `-0000`, is UTC: the parser hands it back
    naive, and a naive value written to a timestamptz is read in the database's own zone,
    which is the machine's.

    ⛔ In UTC, never in the zone it came with: PostgreSQL refuses an offset of 16
    hours or more, and Python reads one up to a day. Old mail holds many (`-1900`), and
    such a row was written without its sender and subject too.

    ⛔ A date in the year 9999 is none, once in UTC: an offset carries its last hours past
    the last year Python holds. PostgreSQL stores such a moment, and no program of ours can
    read the row back.
    """
    try:
        date = email.utils.parsedate_to_datetime(first_occurrence(value))
        if not date.tzinfo:
            date = date.replace(tzinfo=datetime.timezone.utc)
        date = date.astimezone(datetime.timezone.utc)
    except Exception:  # noqa: BLE001 - its failures are not a closed list
        return None
    return date if date.year < datetime.MAXYEAR else None
