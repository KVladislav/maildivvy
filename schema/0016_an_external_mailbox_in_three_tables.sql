-- 0016: an external mailbox is three tables: what it is, what its runs left, its snapshot.
--
-- `external_mailbox` held 45 columns with three writers. It keeps the 19 that are settings
-- (the address, the servers, the logins, the pins, the password, the window, whether it is
-- enabled), and the interface writes those. The other 26 go:
--
-- 1. `external_mailbox_run`: what the pipeline's fetches and password checks leave, the
--    bounded retry, the hold and the IMAP mark. One row for each mailbox, always: made by a
--    trigger with the mailbox, removed with it by the key. So every reader joins and every
--    UPDATE finds its row. The interface clears two of its columns (Resume) and writes no
--    other.
-- 2. `external_mailbox_snapshot`: a row exists exactly while a snapshot is asked for or
--    kept. The interface asks by inserting it, naming the mailbox and nothing else; the
--    pipeline takes it from there, and a discard deletes it. Until now a request was a
--    moment later than the moment the last snapshot ended.
--
-- Only `external_mailbox` is still granted column by column, because of the password. The
-- two new tables are read whole by the interface, health and the pipeline.
--
-- ⛔ THE MARK AND THE SERVER IT BELONGS TO ARE TWO ROWS NOW. A new server, login or
-- protocol clears the mark by the trigger below, as before. Whoever SETS a mark must first
-- lock the settings row (`FOR SHARE`) and look at it again: a mark set from a reading that a
-- save has overtaken would name another server's messages.
--
-- rollback: every value is copied before its column is dropped, and nothing of the old
-- table is lost but the moments of a snapshot that was discarded; the way back is the
-- backup the upgrade takes before it changes anything.

CREATE TABLE external_mailbox_run (
    external_mailbox_id bigint PRIMARY KEY REFERENCES external_mailbox (id) ON DELETE CASCADE,
    last_fetch_at       timestamptz,
    last_fetch_status   text CHECK (last_fetch_status IN ('ok', 'no_new_mail', 'auth_failed', 'error')),
    -- the runner's own decisions first, then what it reads of the delivery, then of the provider
    last_fetch_cause    text CHECK (last_fetch_cause IN
                            ('unrecorded', 'timeout', 'mark', 'stuck_message', 'store', 'unreachable',
                             'transient')),
    last_fetch_detail   text,
    last_test_at        timestamptz,
    last_test_status    text CHECK (last_test_status IN ('ok', 'auth_failed', 'error')),
    last_test_detail    text,
    stuck_since         timestamptz,
    stuck_runs          integer NOT NULL DEFAULT 0 CHECK (stuck_runs >= 0),
    skip_streak         integer NOT NULL DEFAULT 0 CHECK (skip_streak >= 0),
    frozen_since        timestamptz,
    last_listing_at     timestamptz,
    last_skip_at        timestamptz,
    last_skip_uidl      text,
    held_since          timestamptz,
    -- RFC 9051 numbers both in 32 bits; a last UID of 0 is an INBOX that was empty
    imap_uidvalidity    bigint CHECK (imap_uidvalidity BETWEEN 0 AND 4294967295),
    imap_last_uid       bigint CHECK (imap_last_uid BETWEEN 0 AND 4294967295),
    oversize_skipped    jsonb CHECK (oversize_skipped IS NULL OR (jsonb_typeof(oversize_skipped) = 'object'
                            AND oversize_skipped ?& ARRAY['uid', 'uidvalidity', 'size', 'at'])),
    -- A UID means nothing without the UIDVALIDITY it was given under (RFC 9051 §2.3.1.1).
    CONSTRAINT external_mailbox_run_imap_mark_whole
        CHECK ((imap_uidvalidity IS NULL) = (imap_last_uid IS NULL))
);

COMMENT ON TABLE external_mailbox_run IS
$$What the fetches and password checks of an external mailbox left: one row each, always.
Written by the pipeline; the interface clears frozen_since and skip_streak.$$;
COMMENT ON COLUMN external_mailbox_run.last_fetch_cause IS
$$Why the last fetch was an error, from a closed list the fetch runner writes, so no
screen classifies an error from its wording.$$;
COMMENT ON COLUMN external_mailbox_run.held_since IS
$$The start of a hold while the antivirus is unreachable; written by the fetch runner.$$;
COMMENT ON COLUMN external_mailbox_run.imap_uidvalidity IS
$$The INBOX's UIDVALIDITY when the mark was set; with imap_last_uid, both or neither. Only
activation sets it; a run that finds none, or another, collects nothing (cause mark).$$;
COMMENT ON COLUMN external_mailbox_run.imap_last_uid IS
$$The last INBOX UID collected, or passed, under imap_uidvalidity: the next run takes the
UIDs above it. Advanced after each message the delivery filter filed.$$;
COMMENT ON COLUMN external_mailbox_run.oversize_skipped IS
$$The last message passed over the size cap and not downloaded: uid (over POP3 its UIDL),
uidvalidity (null over POP3), size, at. The message is still at the provider. A POP3 run
adds named: the identifiers already named that the provider still offers.$$;

CREATE TABLE external_mailbox_snapshot (
    external_mailbox_id bigint PRIMARY KEY REFERENCES external_mailbox (id) ON DELETE CASCADE,
    status       text NOT NULL DEFAULT 'asked'
                     CHECK (status IN ('asked', 'pending', 'running', 'paused', 'done', 'failed')),
    asked_at     timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz,
    detail       text,
    paused_since timestamptz,
    refused      integer CHECK (refused >= 0),
    left_out     integer CHECK (left_out >= 0),
    gone         integer CHECK (gone >= 0)
);

COMMENT ON TABLE external_mailbox_snapshot IS
$$A snapshot of every folder of an IMAP mailbox: a row exists exactly while one is asked for
or kept. The interface inserts it to ask, the pipeline writes the rest, a discard deletes it.$$;
COMMENT ON COLUMN external_mailbox_snapshot.status IS
$$asked: no slice has begun it. Then where the last slice left it. Its progress is in the
snapshot's own manifest, beside its files.$$;
COMMENT ON COLUMN external_mailbox_snapshot.detail IS
$$What the last slice said: why it paused or failed, or what it left out.$$;
COMMENT ON COLUMN external_mailbox_snapshot.paused_since IS
$$When the snapshot was first left paused by a slice, kept while every slice since has left
it paused, NULL once one leaves it otherwise. Health warns of one paused for over a day.$$;
COMMENT ON COLUMN external_mailbox_snapshot.refused IS
$$How many messages the provider refused to send that the snapshot does not hold, after
every slice that asked for them again. Health warns of a done snapshot missing any.$$;
COMMENT ON COLUMN external_mailbox_snapshot.left_out IS
$$How many folders at the provider the snapshot leaves out: a name that cannot be a folder
in the store, or one EXAMINE refused. Health warns of a done snapshot that left any out.$$;
COMMENT ON COLUMN external_mailbox_snapshot.gone IS
$$How many folders the provider no longer had, or no longer showed, before the snapshot took
them whole. Health warns of a done snapshot with any: only a person knows they were deleted.$$;

INSERT INTO external_mailbox_run
       (external_mailbox_id, last_fetch_at, last_fetch_status, last_fetch_cause, last_fetch_detail,
        last_test_at, last_test_status, last_test_detail, stuck_since, stuck_runs, skip_streak,
        frozen_since, last_listing_at, last_skip_at, last_skip_uidl, held_since, imap_uidvalidity,
        imap_last_uid, oversize_skipped)
SELECT id, last_fetch_at, last_fetch_status, last_fetch_cause, last_fetch_detail,
       last_test_at, last_test_status, last_test_detail, stuck_since, stuck_runs, skip_streak,
       frozen_since, last_listing_at, last_skip_at, last_skip_uidl, held_since, imap_uidvalidity,
       imap_last_uid, oversize_skipped
  FROM external_mailbox;

-- One under way or ended, as it stands. The folders gone were named in the detail and counted
-- nowhere, and one fault of the provider's was enough to lose them: a done snapshot is read by
-- no slice again, so its count is taken from the names. A name with a comma counts for two;
-- what matters is that it is not none.
INSERT INTO external_mailbox_snapshot
       (external_mailbox_id, status, asked_at, started_at, finished_at, detail, paused_since,
        refused, left_out, gone)
SELECT id, snapshot_status, coalesce(snapshot_requested_at, snapshot_started_at, now()),
       snapshot_started_at, snapshot_finished_at, snapshot_detail, snapshot_paused_since,
       snapshot_refused, snapshot_left_out,
       CASE WHEN snapshot_detail LIKE '%gone at the provider during the snapshot: %' THEN
           greatest(1, cardinality(string_to_array(substring(snapshot_detail
               FROM 'gone at the provider during the snapshot: ([^;]*)'), ', '))) END
  FROM external_mailbox WHERE snapshot_status IS NOT NULL;
-- and one asked for since the last one ended, which no slice has begun
INSERT INTO external_mailbox_snapshot (external_mailbox_id, asked_at)
SELECT id, snapshot_requested_at
  FROM external_mailbox
 WHERE snapshot_status IS NULL
   AND snapshot_requested_at > coalesce(snapshot_finished_at, '-infinity');

-- The mark's trigger writes another table now, which the interface's role may not: it runs
-- as the owner, as the session functions do, with pg_temp named last.
DROP TRIGGER external_mailbox_clear_mark_on_server_change ON external_mailbox;
CREATE OR REPLACE FUNCTION external_mailbox_clear_mark_on_server_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    UPDATE public.external_mailbox_run SET imap_uidvalidity = NULL, imap_last_uid = NULL
     WHERE external_mailbox_id = NEW.id AND imap_uidvalidity IS NOT NULL;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION external_mailbox_clear_mark_on_server_change() FROM PUBLIC;
-- IS DISTINCT FROM: a NULL login is compared, and a save of the same values clears nothing
CREATE TRIGGER external_mailbox_clear_mark_on_server_change
    AFTER UPDATE ON external_mailbox
    FOR EACH ROW
    WHEN (NEW.protocol IS DISTINCT FROM OLD.protocol
          OR NEW.pop3_host IS DISTINCT FROM OLD.pop3_host
          OR NEW.pop3_login IS DISTINCT FROM OLD.pop3_login)
    EXECUTE FUNCTION external_mailbox_clear_mark_on_server_change();

CREATE FUNCTION external_mailbox_has_a_run_row() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    INSERT INTO public.external_mailbox_run (external_mailbox_id) VALUES (NEW.id);
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION external_mailbox_has_a_run_row() FROM PUBLIC;
CREATE TRIGGER external_mailbox_has_a_run_row
    AFTER INSERT ON external_mailbox
    FOR EACH ROW EXECUTE FUNCTION external_mailbox_has_a_run_row();

-- No role but the owner inserts or deletes a run row. The interface inserts a snapshot by
-- the mailbox's id alone, so what it asks for is always `asked`, now.
GRANT SELECT ON external_mailbox_run, external_mailbox_snapshot
    TO maildivvy_pipeline, maildivvy_admin, maildivvy_health;
GRANT UPDATE ON external_mailbox_run TO maildivvy_pipeline;
GRANT UPDATE, DELETE ON external_mailbox_snapshot TO maildivvy_pipeline;
GRANT UPDATE (frozen_since, skip_streak) ON external_mailbox_run TO maildivvy_admin;
GRANT INSERT (external_mailbox_id) ON external_mailbox_snapshot TO maildivvy_admin;

ALTER TABLE external_mailbox
    DROP CONSTRAINT external_mailbox_imap_mark_whole,
    DROP COLUMN last_fetch_at RESTRICT,
    DROP COLUMN last_fetch_status RESTRICT,
    DROP COLUMN last_fetch_cause RESTRICT,
    DROP COLUMN last_fetch_detail RESTRICT,
    DROP COLUMN last_test_at RESTRICT,
    DROP COLUMN last_test_status RESTRICT,
    DROP COLUMN last_test_detail RESTRICT,
    DROP COLUMN stuck_since RESTRICT,
    DROP COLUMN stuck_runs RESTRICT,
    DROP COLUMN skip_streak RESTRICT,
    DROP COLUMN frozen_since RESTRICT,
    DROP COLUMN last_listing_at RESTRICT,
    DROP COLUMN last_skip_at RESTRICT,
    DROP COLUMN last_skip_uidl RESTRICT,
    DROP COLUMN held_since RESTRICT,
    DROP COLUMN imap_uidvalidity RESTRICT,
    DROP COLUMN imap_last_uid RESTRICT,
    DROP COLUMN oversize_skipped RESTRICT,
    DROP COLUMN snapshot_requested_at RESTRICT,
    DROP COLUMN snapshot_started_at RESTRICT,
    DROP COLUMN snapshot_finished_at RESTRICT,
    DROP COLUMN snapshot_status RESTRICT,
    DROP COLUMN snapshot_detail RESTRICT,
    DROP COLUMN snapshot_paused_since RESTRICT,
    DROP COLUMN snapshot_refused RESTRICT,
    DROP COLUMN snapshot_left_out RESTRICT;

COMMENT ON TABLE external_mailbox IS
$$A provider mailbox in front of a domain: its settings, the password among them.$$;
