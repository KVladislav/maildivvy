"""What the interface's role may write, the request rows nobody may insert, and the
ledger's one row per archive file, on the unit tier's database.

Each refusal is tried as the role the programs connect as, with the control beside it:
what a screen or the pipeline writes still goes through.
"""

import pytest

from maildivvy.fanout import ledger

HASH = "{SHA512-CRYPT}$6$x$" + "x" * 86


def refused(database, conn, statement, parameters=(), error="InsufficientPrivilege"):
    """Run one statement on `conn`, which must refuse it with `error`; then roll back."""
    with pytest.raises(getattr(database.psycopg2.errors, error)), conn.cursor() as cursor:
        cursor.execute(statement, parameters)
    conn.rollback()


def run(conn, statement, parameters=()):
    with conn.cursor() as cursor:
        cursor.execute(statement, parameters)
        rows = cursor.fetchall() if cursor.description else []
    conn.commit()
    return rows


@pytest.fixture
def admin(database):
    conn = database.connect("admin")
    yield conn
    conn.close()


@pytest.fixture
def pipeline(database):
    conn = database.connect("pipeline")
    yield conn
    conn.close()


# --- the queue: asked for, never given a state; `gone` is the pipeline's own --------------------

def test_the_interface_asks_for_a_request_and_cannot_give_it_a_state_or_a_result(database, admin):
    asked = run(admin, "INSERT INTO request (kind, target, payload, asked_by, break_glass) "
                       "VALUES ('refetch', 'a@example.org', '{}', 'ivan', false) RETURNING state")
    assert asked == [("queued",)]   # the control: what every screen writes
    for column, value in (("state", "failed"), ("result", "done"), ("created_at", "2020-01-01"),
                          ("finished_at", "2020-01-01")):
        refused(database, admin, f"INSERT INTO request (kind, asked_by, {column}) "
                                 "VALUES ('refetch', 'ivan', %s)", (value,))


def test_no_role_inserts_a_request_carrying_a_list_of_directories_to_remove(database, admin, pipeline):
    gone = '{"gone": [["_snapshots", "7"]]}'
    refused(database, admin, "INSERT INTO request (kind, payload, asked_by) "
                             "VALUES ('delete_mailbox', %s, 'ivan')", (gone,), "RaiseException")
    # not the owner either, nor a scene set as the superuser: an inserted list is never the pipeline's
    with pytest.raises(database.psycopg2.errors.RaiseException):
        database.sql("INSERT INTO request (kind, payload, asked_by, state) "
                     "VALUES ('delete_mailbox', %s, 'ivan', 'failed')", (gone,))
    database.conn.rollback()
    # the control: the pipeline writes the list on a row it runs, by UPDATE (`LEAVE`)
    request_id = run(admin, "INSERT INTO request (kind, target, payload, asked_by) "
                            "VALUES ('delete_mailbox', 'ivan@alpha', '{}', 'ivan') RETURNING id")[0][0]
    run(pipeline, "UPDATE request SET payload = payload || jsonb_build_object('gone', %s::jsonb) "
                  "WHERE id = %s", ('[["alpha", "ivan"]]', request_id))
    assert database.value("SELECT payload -> 'gone' FROM request WHERE id = %s", (request_id,)) \
        == [["alpha", "ivan"]]


# --- the journal and the sessions ------------------------------------------------------------------

def test_the_interface_writes_a_journal_row_but_never_its_moment(database, admin):
    run(admin, "INSERT INTO audit (actor, action, target, detail, break_glass, request_id) "
               "VALUES ('ivan', 'refetch', 'a@example.org', '{}', false, NULL)")
    refused(database, admin, "INSERT INTO audit (at, actor, action) VALUES ('2020-01-01', 'ivan', 'refetch')")


def test_the_interface_opens_a_session_and_moves_its_last_seen_time_and_nothing_else(database, admin):
    run(admin, "INSERT INTO session (token_hash, account_id, break_glass) VALUES ('probe', NULL, true)")
    run(admin, "UPDATE session SET last_seen_at = now() WHERE token_hash = 'probe'")
    refused(database, admin, "UPDATE session SET created_at = now() + interval '1 day' "
                             "WHERE token_hash = 'probe'")
    refused(database, admin, "INSERT INTO session (token_hash, break_glass, created_at) "
                             "VALUES ('probe-2', true, now() + interval '1 day')")


def test_the_interface_sets_an_archives_password_and_cannot_read_what_is_stored(database, admin):
    run(admin, "INSERT INTO domain (label, archive_password_hash) VALUES ('beta', %s)", (HASH,))
    run(admin, "UPDATE domain SET archive_password_hash = %s WHERE label = 'beta'", (HASH,))
    refused(database, admin, "SELECT archive_password_hash FROM domain")
    refused(database, admin, "SELECT * FROM domain")
    run(admin, "SELECT id, label, external_mailbox_id, spam_threshold, spam_reaches_people, "
               "outbound_unscanned, created_at FROM domain")


# --- an external mailbox: deactivated, never activated or readdressed, by the interface -----------

@pytest.fixture
def mailbox(database):
    return database.value(
        "INSERT INTO external_mailbox (address, address_canonical, pop3_login, pop3_host, pop3_port, "
        "smtp_host, smtp_port, delete_window_days, state) VALUES ('a@example.org', 'a@example.org', "
        "'a', 'pop.example.org', 995, 'smtp.example.org', 465, 7, 'active') RETURNING id")


def test_the_interface_deactivates_an_external_mailbox_and_cannot_activate_or_readdress_it(
        database, admin, pipeline, mailbox):
    for column in ("address", "address_canonical"):
        refused(database, admin, f"UPDATE external_mailbox SET {column} = 'b@example.org' WHERE id = %s",
                (mailbox,))
    # the control: the screen's own statement
    run(admin, "UPDATE external_mailbox SET state = 'deactivated', state_changed_at = now(), "
               "state_changed_by = 'ivan' WHERE id = %s", (mailbox,))
    refused(database, admin, "UPDATE external_mailbox SET state = 'active' WHERE id = %s", (mailbox,),
            "RaiseException")
    # a save that leaves the state as it is passes; activation is the pipeline's request
    run(admin, "UPDATE external_mailbox SET state = state, comment = 'x' WHERE id = %s", (mailbox,))
    run(pipeline, "UPDATE external_mailbox SET state = 'active' WHERE id = %s", (mailbox,))
    assert database.value("SELECT state FROM external_mailbox WHERE id = %s", (mailbox,)) == "active"


def test_a_run_row_and_a_snapshot_have_one_writer_each_and_the_interface_asks_and_resumes(
        database, admin, pipeline, mailbox):
    one = (mailbox,)
    for statement in (
            "INSERT INTO external_mailbox_run (external_mailbox_id) VALUES (%s)",
            "UPDATE external_mailbox_run SET stuck_runs = 0 WHERE external_mailbox_id = %s",
            "DELETE FROM external_mailbox_run WHERE external_mailbox_id = %s",
            "INSERT INTO external_mailbox_snapshot (external_mailbox_id, status) VALUES (%s, 'done')",
            "UPDATE external_mailbox_snapshot SET status = 'asked' WHERE external_mailbox_id = %s",
            "DELETE FROM external_mailbox_snapshot WHERE external_mailbox_id = %s"):
        refused(database, admin, statement, one)
    for statement in ("INSERT INTO external_mailbox_snapshot (external_mailbox_id) VALUES (%s)",
                      "INSERT INTO external_mailbox_run (external_mailbox_id) VALUES (%s)",
                      "DELETE FROM external_mailbox_run WHERE external_mailbox_id = %s"):
        refused(database, pipeline, statement, one)
    # the controls: a Resume, an ask, a slice's write and a discard
    run(admin, "UPDATE external_mailbox_run SET frozen_since = NULL, skip_streak = 0 "
               "WHERE external_mailbox_id = %s", one)
    asked = run(admin, "INSERT INTO external_mailbox_snapshot (external_mailbox_id) VALUES (%s) "
                       "RETURNING status, asked_at = now()", one)
    assert asked == [("asked", True)]
    run(pipeline, "UPDATE external_mailbox_snapshot SET status = 'running' "
                  "WHERE external_mailbox_id = %s", one)
    assert run(pipeline, "DELETE FROM external_mailbox_snapshot WHERE external_mailbox_id = %s "
                         "RETURNING status", one) == [("running",)]


@pytest.mark.parametrize("change, named", [
    ("GRANT INSERT (state) ON request TO maildivvy_admin", "maildivvy_admin can INSERT request.state"),
    ("REVOKE INSERT (payload) ON request FROM maildivvy_admin", "maildivvy_admin cannot INSERT request.payload"),
    ("GRANT UPDATE ON session TO maildivvy_admin", "maildivvy_admin can UPDATE session.created_at"),
    ("GRANT UPDATE (address_canonical) ON external_mailbox TO maildivvy_admin",
     "maildivvy_admin can UPDATE external_mailbox.address_canonical"),
    ("ALTER TABLE external_mailbox DISABLE TRIGGER external_mailbox_the_interface_only_deactivates",
     "external_mailbox_the_interface_only_deactivates is missing or disabled"),
    ("GRANT UPDATE (stuck_runs) ON external_mailbox_run TO maildivvy_admin",
     "maildivvy_admin can UPDATE external_mailbox_run.stuck_runs"),
    ("REVOKE UPDATE (frozen_since) ON external_mailbox_run FROM maildivvy_admin",
     "maildivvy_admin cannot UPDATE external_mailbox_run.frozen_since"),
    ("GRANT INSERT (status) ON external_mailbox_snapshot TO maildivvy_admin",
     "maildivvy_admin can INSERT external_mailbox_snapshot.status"),
    ("GRANT INSERT ON external_mailbox_snapshot TO maildivvy_pipeline",
     "maildivvy_pipeline can INSERT external_mailbox_snapshot.external_mailbox_id"),
    ("REVOKE UPDATE ON external_mailbox_run FROM maildivvy_pipeline",
     "maildivvy_pipeline cannot UPDATE external_mailbox_run"),
    ("GRANT DELETE ON external_mailbox_run TO maildivvy_pipeline",
     "maildivvy_pipeline can DELETE external_mailbox_run"),
    ("REVOKE SELECT (state) ON message FROM maildivvy_senthook", "maildivvy_senthook must read"),
    ("REVOKE SELECT (message_id_header) ON message FROM maildivvy_senthook", "maildivvy_senthook must read"),
    ("REVOKE SELECT ON external_mailbox_snapshot FROM maildivvy_health",
     "maildivvy_health cannot SELECT external_mailbox_snapshot"),
    ("ALTER TABLE external_mailbox DISABLE TRIGGER external_mailbox_has_a_run_row",
     "external_mailbox_has_a_run_row is missing or disabled"),
    ("ALTER FUNCTION external_mailbox_clear_mark_on_server_change() SECURITY INVOKER",
     "external_mailbox_clear_mark_on_server_change must be SECURITY DEFINER"),
    ("GRANT SELECT ON domain TO maildivvy_admin",
     "maildivvy_admin can SELECT domain.archive_password_hash"),
    ("REVOKE SELECT (label) ON domain FROM maildivvy_admin",
     "maildivvy_admin cannot SELECT domain.label"),
    ("DROP TRIGGER external_mailbox_clear_check_with_credential ON external_mailbox",
     "external_mailbox_clear_check_with_credential is missing or disabled"),
    ("ALTER TABLE account DISABLE TRIGGER account_change_ends_its_sessions",
     "account_change_ends_its_sessions is missing or disabled"),
    ("ALTER FUNCTION account_change_ends_its_sessions() SECURITY INVOKER",
     "account_change_ends_its_sessions must be SECURITY DEFINER"),
    ("ALTER FUNCTION external_mailbox_has_a_run_row() RESET search_path",
     "external_mailbox_has_a_run_row must SET search_path"),
])
def test_the_grant_check_reads_the_interfaces_narrow_writes_back(database, change, named):
    assert database.value("SELECT check_grants()") is True   # the control
    database.sql(change)
    with pytest.raises(database.psycopg2.errors.RaiseException, match=named):
        database.sql("SELECT check_grants()")
    database.conn.rollback()


# --- the ledger: one row per archive file --------------------------------------------------------

@pytest.fixture
def domain(database):
    return database.value("INSERT INTO domain (label, archive_password_hash) VALUES ('alpha', %s) "
                          "RETURNING id", (HASH,))


def test_an_archive_base_name_is_one_row_per_domain_and_the_window_looks_it_up(
        database, pipeline, domain):
    record = ("INSERT INTO message (domain_id, archive_base, state) "
              "VALUES (%s, %s, %s) RETURNING id")
    inbox = run(pipeline, record, (domain, "1757.M3.host,S=1,W=1", "delivered"))[0][0]
    held = run(pipeline, record, (domain, "1757.M9.host,S=1,W=1", "withheld"))[0][0]
    run(pipeline, record, (domain, None, "sent"))   # the Sent hook's rows hold none
    run(pipeline, record, (domain, None, "sent"))
    refused(database, pipeline, record, (domain, "1757.M3.host,S=1,W=1", "withheld"),
            "UniqueViolation")
    for wrong in ("1757.M3.host:2,S", "../1757.M3.host", ""):
        refused(database, pipeline, record, (domain, wrong, "delivered"), "CheckViolation")
    refused(database, pipeline, record, (domain, "b", "archived"), "CheckViolation")
    found = run(pipeline, ledger.MESSAGES_BY_BASE, ("alpha", ["1757.M9.host,S=1,W=1", "nothing"]))
    assert found == [(held, "1757.M9.host,S=1,W=1")] and inbox != held
