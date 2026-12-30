"""The migrations that change rows already there, on a database as the
release before them left it: what each kind of row is afterwards, and what stops them.
"""

import pytest

import hostile_corpus as corpus
from maildivvy.fanout import linking
from maildivvy.lib import headers, schema
from maildivvy.lib.schema import SchemaError
from maildivvy.senthook import hook
from test_headers import ENCODED

HASH = "{SHA512-CRYPT}$6$x$" + "x" * 86
RELEASED = "0013"   # the last migration a release before 0015 carries


@pytest.fixture
def before(cluster, tmp_path):
    made = cluster.database_at(tmp_path / "etc", RELEASED)
    yield made
    made.close()
    cluster.drop(made.name)


def migrate(database):
    conn = database.connect("owner")
    try:
        return schema.apply(conn)
    finally:
        conn.close()


@pytest.fixture
def domain(before):
    return before.value("INSERT INTO domain (label, archive_password_hash) VALUES ('alpha', %s) "
                        "RETURNING id", (HASH,))


def message(database, domain, **columns):
    names = ["domain_id", *columns]
    return database.value(f"INSERT INTO message ({', '.join(names)}) "
                          f"VALUES ({', '.join(['%s'] * len(names))}) RETURNING id",
                          (domain, *columns.values()))


# --- 0015: the message table --------------------------------------------------------------

def test_a_row_with_no_archive_file_becomes_a_sent_one_and_every_other_keeps_its_state(before, domain):
    rows = {
        "sent": message(before, domain, message_id_header="<sent@alpha>"),
        "sent, imported": message(before, domain, imported_at="2026-11-01"),
        "incoming": message(before, domain, archive_uid=1, archive_base="b1", spam_score=1.5),
        "incoming, its file gone at a renumbering": message(before, domain, archive_base="b2"),
        "incoming, unscored": message(before, domain, archive_uid=3, archive_base="b3"),
        "withheld": message(before, domain, archive_uid=1, archive_base="q1", state="withheld"),
        "released": message(before, domain, archive_uid=2, archive_base="q2", state="released"),
        "scored, its file gone before it was named": message(before, domain, spam_score=0.1),
        "spam, its file gone before it was named": message(before, domain, is_spam=True),
        "withheld, its file gone before it was named": message(before, domain, state="withheld"),
    }
    report = message(before, domain, report_of=rows["withheld"])
    assert "0015" in migrate(before)
    states = dict(before.sql("SELECT id, state FROM message"))
    assert {name: states[row] for name, row in rows.items()} == {
        name: name.split(",")[0] if name.startswith(("sent", "withheld", "released")) else "delivered"
        for name in rows}
    assert states[report] == "delivered"
    assert before.sql("SELECT archive_base FROM message WHERE archive_base IS NOT NULL ORDER BY 1") == [
        ("b1",), ("b2",), ("b3",), ("q1",), ("q2",)]
    assert before.sql("SELECT attname FROM pg_attribute WHERE attrelid = 'message'::regclass "
                      "AND attname = 'archive_uid'") == []
    assert before.sql("SELECT indexname FROM pg_indexes WHERE indexname IN "
                      "('message_archive_uid_idx', 'message_unnamed_idx')") == []


def test_the_migration_is_refused_while_a_row_has_a_number_and_no_name(before, domain):
    message(before, domain, archive_uid=1)
    message(before, domain, archive_uid=2)
    message(before, domain, archive_uid=1, state="withheld")
    message(before, domain)   # a sent one waits for nothing
    versions = before.sql("SELECT version FROM schema_version ORDER BY version")
    with pytest.raises(SchemaError, match=r"0015_.* failed, and nothing was applied: archive messages the pass "
                                          r"has not named yet: alpha INBOX \(2\), alpha Quarantine \(1\)"):
        migrate(before)
    assert before.sql("SELECT version FROM schema_version ORDER BY version") == versions
    before.sql("UPDATE message SET archive_base = 'b' || id WHERE archive_uid IS NOT NULL")
    assert "0015" in migrate(before)   # the control: named, it goes through


def test_an_incoming_row_whose_file_is_gone_hides_no_sent_copy_of_the_same_message(before, domain):
    incoming = message(before, domain, message_id_header="<redirected@elsewhere>", spam_score=2)
    sent = message(before, domain, message_id_header="<known@alpha>")
    mailbox = before.value(
        "WITH a AS (INSERT INTO account (login, password_hash) VALUES ('ivan', %s) RETURNING id) "
        "INSERT INTO mailbox (account_id, domain_id) SELECT id, %s FROM a RETURNING id",
        (HASH, domain))
    before.sql("INSERT INTO delivery (message_id, mailbox_id, state) SELECT unnest(%s), %s, 'linked'",
               ([incoming, sent], mailbox))
    migrate(before)
    conn = before.connect("senthook")
    try:
        with conn.cursor() as cur:
            cur.execute(hook.RECORDED, (domain, "<redirected@elsewhere>", mailbox))
            assert cur.fetchone() is None
            cur.execute(hook.RECORDED, (domain, "<known@alpha>", mailbox))   # the control
            assert cur.fetchone() == (sent,)
            cur.execute(hook.RECORD, (domain, "<redirected@elsewhere>", None, None, None))
            made = cur.fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    assert before.value("SELECT state FROM message WHERE id = %s", (made,)) == "sent"


def test_a_range_of_history_never_takes_a_sent_message_nor_one_whose_file_was_never_named(before, domain):
    message(before, domain, received_at="2026-10-05 00:00Z")
    message(before, domain, received_at="2026-10-05 00:00Z", spam_score=1)
    taken = message(before, domain, received_at="2026-10-05 00:00Z", archive_uid=1, archive_base="b1")
    account = before.value("INSERT INTO account (login, password_hash) VALUES ('ivan', %s) "
                           "RETURNING id", (HASH,))
    mailbox = before.value("INSERT INTO mailbox (account_id, domain_id) VALUES (%s, %s) RETURNING id",
                           (account, domain))
    migrate(before)
    conn = before.connect("pipeline")
    try:
        with conn.cursor() as cur:
            assert linking.select_for(cur, mailbox, domain, "2026-10-05", "2026-10-05") == [
                (taken, "b1", "delivered")]
            assert linking.count_for(cur, mailbox, domain, "2026-10-05", "2026-10-05") == 1
    finally:
        conn.close()


# --- 0016: the external mailbox ------------------------------------------------------------

SETTINGS = {
    "address": "Ivan.P@example.org", "address_canonical": "ivan.p@example.org",
    "pop3_login": "ivan", "credential": "secret", "pop3_host": "imap.example.org",
    "pop3_port": 993, "smtp_host": "smtp.example.org", "smtp_port": 465,
    "delete_window_days": 30, "state": "active", "state_changed_at": "2026-10-01 10:00+00",
    "state_changed_by": "olga", "comment": "the front desk", "smtp_login": "ivan-smtp",
    "keep_at_provider": True, "pop3_cert_fingerprint": ":".join(["AB", "01"] * 16),
    "smtp_cert_fingerprint": ":".join(["CD", "02"] * 16), "protocol": "imap"}
NEW_RUN = {
    "last_fetch_at": None, "last_fetch_status": None, "last_fetch_cause": None,
    "last_fetch_detail": None, "last_test_at": None, "last_test_status": None,
    "last_test_detail": None, "stuck_since": None, "stuck_runs": 0, "skip_streak": 0,
    "frozen_since": None, "last_listing_at": None, "last_skip_at": None, "last_skip_uidl": None,
    "held_since": None, "imap_uidvalidity": None, "imap_last_uid": None, "oversize_skipped": None}
FETCHED = {"last_fetch_at": "2026-11-02 10:00+00", "last_fetch_status": "error",
           "last_fetch_cause": "stuck_message", "last_fetch_detail": "RETR 7 refused",
           "last_test_at": "2026-11-01 10:00+00", "last_test_status": "ok",
           "last_test_detail": "accepted", "imap_uidvalidity": 7, "imap_last_uid": 41}
# what the pipeline had written on a mailbox, by the state it was in
RUNS = {
    "new": {},
    "stuck": {**FETCHED, "stuck_since": "2026-11-02 09:10+00", "stuck_runs": 5,
              "last_listing_at": "2026-11-02 09:20+00"},
    "frozen": {**FETCHED, "stuck_since": "2026-11-02 08:10+00", "stuck_runs": 9, "skip_streak": 1,
               "frozen_since": "2026-11-02 09:15+00", "last_skip_at": "2026-11-02 07:00+00",
               "last_skip_uidl": "7/40",
               "oversize_skipped": '{"uid": 3, "uidvalidity": 7, "size": 60000000, '
                                   '"at": "2026-10-20T12:00:00+00:00"}'},
    "held": {**FETCHED, "last_fetch_cause": "transient", "held_since": "2026-11-02 09:50+00"},
}
NO_SNAPSHOT = dict.fromkeys(("status", "asked_at", "started_at", "finished_at", "detail",
                             "paused_since", "refused", "left_out", "gone"))
BEGUN = {"asked_at": "2026-11-01 10:00+00", "started_at": "2026-11-01 10:10+00",
         "detail": "3 of 9 folders taken", "refused": 2, "left_out": 1}
# the old row's snapshot columns, and the row the new table has for them (None: no row)
SNAPSHOTS = {
    "never asked": ({}, None),
    "asked": ({"requested_at": "2026-11-03 10:00+00"},
              {**NO_SNAPSHOT, "status": "asked", "asked_at": "2026-11-03 10:00+00"}),
    "asked again after a discard": ({"requested_at": "2026-11-03 10:00+00",
                                     "finished_at": "2026-11-02 10:00+00"},
                                    {**NO_SNAPSHOT, "status": "asked",
                                     "asked_at": "2026-11-03 10:00+00"}),
    "discarded": ({"requested_at": "2026-11-01 10:00+00", "finished_at": "2026-11-02 10:00+00"}, None),
    **{status: ({"requested_at": BEGUN["asked_at"], "status": status, **more,
                 **{name: value for name, value in BEGUN.items() if name != "asked_at"}},
                {**NO_SNAPSHOT, **BEGUN, "status": status, **more})
       for status, more in {"pending": {}, "running": {},
                            "paused": {"paused_since": "2026-11-01 12:00+00"},
                            "done": {"finished_at": "2026-11-02 10:00+00"},
                            "failed": {"finished_at": "2026-11-02 11:00+00"}}.items()},
    # folders gone were named and not counted: the count comes from the names
    **{f"done, gone: {names}": (
        {"requested_at": BEGUN["asked_at"], "status": "done", "detail": detail},
        {**NO_SNAPSHOT, "status": "done", "asked_at": BEGUN["asked_at"], "detail": detail, "gone": gone})
       for names, gone, after in (("Lists", 1, ""), ("Lists, Old/1999", 2, "; 3 message(s) the provider "
                                  "refused to send, not copied, asked for again 6 of 6 times"))
       for detail in [f"10 of 10 folders taken, 148 messages, 4571906 bytes; gone at the provider during "
                      f"the snapshot: {names}{after}"]},
}


def inserted(database, table, columns):
    return database.value(
        f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join(['%s'] * len(columns))}) "
        "RETURNING id", tuple(columns.values()))


def as_text(database, table, key, row, names):
    """The row's columns as PostgreSQL writes them, or None when there is none."""
    got = database.sql(f"SELECT {', '.join(f'{name}::text' for name in names)} FROM {table} "
                       f"WHERE {key} = %s", (row,))
    return dict(zip(names, got[0])) if got else None


def test_every_value_of_an_external_mailbox_is_carried_to_the_table_it_belongs_to(before):
    """Each kind of run beside each kind of snapshot: the row as it was, read column by
    column before the migration and after it."""
    made = {}
    for run, state in RUNS.items():
        for asked, (old, _) in SNAPSHOTS.items():
            address = f"{len(made)}@example.org"
            made[run, asked] = inserted(before, "external_mailbox", {
                **SETTINGS, "address": address, "address_canonical": address, **state,
                **{f"snapshot_{name}": value for name, value in old.items()}})
    plain = inserted(before, "external_mailbox", {   # every column it can leave out left out
        "address": "p@example.org", "address_canonical": "p@example.org",
        "pop3_host": "pop.example.org", "smtp_host": "smtp.example.org"})
    settings, runs = ["id", *SETTINGS], list(NEW_RUN)
    was = {row: (as_text(before, "external_mailbox", "id", row, settings),
                 as_text(before, "external_mailbox", "id", row, runs))
           for row in [*made.values(), plain]}
    assert "0016" in migrate(before)
    for row, (setting, run) in was.items():
        assert as_text(before, "external_mailbox", "id", row, settings) == setting
        assert as_text(before, "external_mailbox_run", "external_mailbox_id", row, runs) == run
    for (_, asked), row in made.items():
        wanted = SNAPSHOTS[asked][1]
        kept = as_text(before, "external_mailbox_snapshot", "external_mailbox_id", row,
                       list(NO_SNAPSHOT))
        if wanted is None:
            assert kept is None, asked
        else:
            assert before.sql("SELECT " + ", ".join(f"{name} IS NOT DISTINCT FROM %s" for name in wanted)
                              + " FROM external_mailbox_snapshot WHERE external_mailbox_id = %s",
                              (*wanted.values(), row)) == [(True,) * len(wanted)], (asked, kept)
    columns = {name for name, in before.sql(
        "SELECT attname FROM pg_attribute WHERE attrelid = 'external_mailbox'::regclass "
        "AND attnum > 0 AND NOT attisdropped")}
    assert columns == {"id", *SETTINGS}


def test_a_mailbox_added_after_the_migration_has_its_run_row_and_a_deleted_one_leaves_none(before):
    migrate(before)
    conn = before.connect("admin")
    try:
        with conn.cursor() as cur:   # the interface, which may write no run row itself
            cur.execute("INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host) "
                        "VALUES ('a@example.org', 'a@example.org', 'pop.example.org', "
                        "'smtp.example.org') RETURNING id")
            row = cur.fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    assert before.sql(f"SELECT {', '.join(NEW_RUN)} FROM external_mailbox_run "
                      "WHERE external_mailbox_id = %s", (row,)) == [tuple(NEW_RUN.values())]
    before.sql("INSERT INTO external_mailbox_snapshot (external_mailbox_id) VALUES (%s)", (row,))
    conn = before.connect("pipeline")
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM external_mailbox WHERE id = %s", (row,))
        conn.commit()
    finally:
        conn.close()
    assert before.sql("SELECT 1 FROM external_mailbox_run UNION ALL "
                      "SELECT 1 FROM external_mailbox_snapshot") == []


# --- 0017: a check of a password that is gone -----------------------------------------------

def test_a_check_left_on_a_mailbox_whose_password_was_cleared_goes_and_every_other_stays(before):
    ids = {}
    for name, secret in (("cleared", None), ("stored", "secret")):
        ids[name] = before.value(
            "INSERT INTO external_mailbox (address, address_canonical, pop3_host, smtp_host, "
            "credential, last_test_at, last_test_status, last_test_detail, last_fetch_status) "
            "VALUES (%s, %s, 'pop.example.org', 'smtp.example.org', %s, now(), 'ok', 'said', 'ok') "
            "RETURNING id", (f"{name}@example.org", f"{name}@example.org", secret))
    assert "0017" in migrate(before)
    assert dict((row, rest) for row, *rest in before.sql(
        "SELECT external_mailbox_id, last_test_at IS NULL, last_test_status, last_test_detail, "
        "last_fetch_status FROM external_mailbox_run")) == {
            ids["cleared"]: [True, None, None, "ok"], ids["stored"]: [False, "ok", "said", "ok"]}


# --- 0019: the subjects kept as their encoded words -----------------------------------------

# what PostgreSQL cannot read, and the program can: a letter whose second half never came, a
# NUL, and a charset it does not have
LEFT = {"encoded-cut-in-a-character", "encoded-controls", "encoded-surrogate"}


def test_a_subject_kept_as_its_encoded_words_is_kept_as_the_programs_read_it_now(before, domain):
    """Each Subject the programs are tested with, stored as the release before stored it."""
    came = {raw: read for raw, read in ENCODED}
    for sent in corpus.messages():
        raw = headers.first_occurrence(headers.value(headers.section(sent.raw.split(b"\n")), "subject"))
        if "=?" in raw:
            came[raw] = raw if sent.name in LEFT else sent.subject
    assert len(came) > len(ENCODED) + len(LEFT)
    # no word in it: as it was, though longer than a subject is kept now
    came |= {"plain =? words": "plain =? words", "s" * 2000: "s" * 2000}
    rows = {message(before, domain, subject=raw): read for raw, read in came.items()}
    none = message(before, domain)
    assert "0019" in migrate(before)
    assert dict(before.sql("SELECT id, subject FROM message")) == rows | {none: None}
    assert before.sql("SELECT proname FROM pg_proc WHERE proname IN "
                      "('subject_read', 'in_charset', 'word_bytes')") == []
