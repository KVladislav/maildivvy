-- check_grants(): every grant the schema relies on, read back from the catalog.
--
-- The applier (schema.py) makes this function again after the migrations, in their
-- transaction, and calls it on every run. A migration that adds, moves or takes away a
-- grant, a column of external_mailbox or domain, or a function run as the owner changes
-- this file in the same commit. The copies in the migrations up to 0011 are what a release
-- carried, and never change.

CREATE OR REPLACE FUNCTION check_grants() RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    wrong text[] := '{}';
    col text;
    who text;
    act text;
    rel record;
    views jsonb := '{"maildivvy_dovecot": ["mailbox_opens"],
                     "maildivvy_postfix": ["postfix_sender_login", "postfix_sasl_password", "postfix_generic",
                                           "postfix_transport", "postfix_relayhost", "postfix_tls_policy"],
                     "maildivvy_milter": ["milter_sender"]}';
    definers text[] := ARRAY['end_session', 'expire_sessions', 'external_mailbox_has_a_run_row',
                             'external_mailbox_clear_mark_on_server_change',
                             'external_mailbox_clear_check_with_credential',
                             'account_change_ends_its_sessions'];
    may boolean;
BEGIN
    -- every column external_mailbox has now: the interface and health read all but the
    -- credential; the pipeline reads it all
    FOR col IN SELECT attname FROM pg_attribute
               WHERE attrelid = 'external_mailbox'::regclass AND attnum > 0 AND NOT attisdropped LOOP
        FOREACH who IN ARRAY ARRAY['maildivvy_admin', 'maildivvy_health'] LOOP
            IF has_column_privilege(who, 'external_mailbox', col, 'SELECT') <> (col <> 'credential') THEN
                wrong := wrong || format('%s %s SELECT external_mailbox.%s', who,
                                         CASE WHEN col = 'credential' THEN 'can' ELSE 'cannot' END, col);
            END IF;
        END LOOP;
        IF NOT has_column_privilege('maildivvy_pipeline', 'external_mailbox', col, 'SELECT') THEN
            wrong := wrong || format('maildivvy_pipeline cannot SELECT external_mailbox.%s', col);
        END IF;
    END LOOP;
    -- what its runs left and its snapshot hold no secret, and are read whole; a run
    -- row is made and removed by the owner's trigger and key alone, a snapshot asked for by
    -- the interface and by nobody else
    FOREACH col IN ARRAY ARRAY['external_mailbox_run', 'external_mailbox_snapshot'] LOOP
        FOREACH who IN ARRAY ARRAY['maildivvy_admin', 'maildivvy_health', 'maildivvy_pipeline'] LOOP
            IF NOT has_table_privilege(who, col, 'SELECT') THEN
                wrong := wrong || format('%s cannot SELECT %s', who, col);
            END IF;
        END LOOP;
        IF NOT has_table_privilege('maildivvy_pipeline', col, 'UPDATE') THEN
            wrong := wrong || format('maildivvy_pipeline cannot UPDATE %s', col);
        END IF;
        may := col = 'external_mailbox_snapshot';
        IF has_table_privilege('maildivvy_pipeline', col, 'DELETE') <> may THEN
            wrong := wrong || format('maildivvy_pipeline %s DELETE %s',
                                     CASE WHEN may THEN 'cannot' ELSE 'can' END, col);
        END IF;
    END LOOP;
    FOR rel IN SELECT c.oid, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = 'public' AND c.relkind IN ('r', 'v') ORDER BY c.relname LOOP
        -- the interface deletes nothing; health writes nothing
        IF has_table_privilege('maildivvy_admin', rel.oid, 'DELETE, TRUNCATE') THEN
            wrong := wrong || format('maildivvy_admin DELETE %s', rel.relname);
        END IF;
        FOREACH act IN ARRAY ARRAY['INSERT', 'UPDATE', 'DELETE'] LOOP
            IF has_table_privilege('maildivvy_health', rel.oid, act)
                    OR (act <> 'DELETE' AND has_any_column_privilege('maildivvy_health', rel.oid, act)) THEN
                wrong := wrong || format('maildivvy_health %s %s', act, rel.relname);
            END IF;
        END LOOP;
        -- the daemons and the milter: their own views, and no table or other view
        FOR who IN SELECT jsonb_object_keys(views) LOOP
            may := (views -> who) ? rel.relname;
            IF has_any_column_privilege(who, rel.oid, 'SELECT') <> may THEN
                wrong := wrong || format('%s %s %s', who, CASE WHEN may THEN 'cannot read' ELSE 'reads' END,
                                         rel.relname);
            END IF;
            IF has_any_column_privilege(who, rel.oid, 'INSERT, UPDATE, REFERENCES')
                    OR has_table_privilege(who, rel.oid, 'DELETE, TRUNCATE, TRIGGER') THEN
                wrong := wrong || format('%s writes %s', who, rel.relname);
            END IF;
        END LOOP;
    END LOOP;
    -- the queue and the journal: the interface reads them and never changes either
    FOREACH col IN ARRAY ARRAY['request', 'audit'] LOOP
        IF NOT has_table_privilege('maildivvy_admin', col, 'SELECT') THEN
            wrong := wrong || format('maildivvy_admin cannot SELECT %s', col);
        END IF;
        IF has_table_privilege('maildivvy_admin', col, 'UPDATE') THEN
            wrong := wrong || format('maildivvy_admin UPDATE %s', col);
        END IF;
    END LOOP;
    IF NOT has_table_privilege('maildivvy_pipeline', 'mailbox_receives', 'SELECT') THEN
        wrong := wrong || 'maildivvy_pipeline cannot SELECT mailbox_receives'::text;
    END IF;
    -- the only removal the interface has: two functions of the owner's, over session
    -- rows alone, executable by the interface and by nobody else; and
    -- the trigger functions that write a row for whoever may not: an external mailbox's run
    -- row, when the mailbox is added or its server or password changed, and the sessions
    -- that end with an account's change.
    -- ⛔ the definer functions pin search_path with pg_temp LAST, or a caller's temporary
    -- schema shadows public and the function runs the caller's code as the owner
    FOREACH who IN ARRAY definers LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_proc p
                        WHERE p.proname = who AND p.prosecdef
                          AND p.proowner = 'maildivvy_owner'::regrole) THEN
            wrong := wrong || format('%s must be SECURITY DEFINER, owned by maildivvy_owner', who);
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_proc p
                        WHERE p.proname = who
                          AND 'search_path=pg_catalog, public, pg_temp' = ANY (p.proconfig)) THEN
            wrong := wrong || format('%s must SET search_path = pg_catalog, public, pg_temp', who);
        END IF;
    END LOOP;
    -- ⛔ and no caller may make such a temporary table at all
    IF has_database_privilege('public', current_database(), 'TEMP') THEN
        wrong := wrong || 'TEMPORARY on the database must be revoked from PUBLIC'::text;
    END IF;
    FOREACH act IN ARRAY ARRAY['end_session(text)', 'expire_sessions()'] LOOP
        IF NOT has_function_privilege('maildivvy_admin', act, 'EXECUTE') THEN
            wrong := wrong || format('maildivvy_admin cannot EXECUTE %s', act);
        END IF;
        FOREACH who IN ARRAY ARRAY['public', 'maildivvy_pipeline', 'maildivvy_senthook',
                                   'maildivvy_health', 'maildivvy_milter', 'maildivvy_dovecot',
                                   'maildivvy_postfix'] LOOP
            IF has_function_privilege(who, act, 'EXECUTE') THEN
                wrong := wrong || format('%s can EXECUTE %s', who, act);
            END IF;
        END LOOP;
    END LOOP;
    -- The narrowed grants. The interface writes settings, not a domain's label
    -- or a person's login; neither the pipeline nor health reads a password hash; the Sent
    -- hook has a role that only names a message.
    IF has_column_privilege('maildivvy_admin', 'domain', 'label', 'UPDATE') THEN
        wrong := wrong || 'maildivvy_admin can UPDATE domain.label'::text;
    END IF;
    IF has_column_privilege('maildivvy_admin', 'account', 'login', 'UPDATE') THEN
        wrong := wrong || 'maildivvy_admin can UPDATE account.login'::text;
    END IF;
    -- Health reads what its checks read and nothing of the mail
    FOREACH col IN ARRAY ARRAY['message', 'delivery', 'mailbox', 'audit', 'pass_cursor', 'session',
                               'break_glass'] LOOP
        IF has_any_column_privilege('maildivvy_health', col, 'SELECT') THEN
            wrong := wrong || format('maildivvy_health reads %s', col);
        END IF;
    END LOOP;
    IF has_column_privilege('maildivvy_health', 'account', 'comment', 'SELECT') THEN
        wrong := wrong || 'maildivvy_health can SELECT account.comment'::text;
    END IF;
    IF NOT (has_table_privilege('maildivvy_health', 'request', 'SELECT')
            AND has_table_privilege('maildivvy_health', 'schema_version', 'SELECT')
            AND has_column_privilege('maildivvy_health', 'domain', 'label', 'SELECT')
            AND has_column_privilege('maildivvy_health', 'domain', 'external_mailbox_id', 'SELECT')) THEN
        wrong := wrong || 'maildivvy_health must read request, schema_version, domain.label and domain.external_mailbox_id'::text;
    END IF;
    FOREACH who IN ARRAY ARRAY['maildivvy_pipeline', 'maildivvy_health'] LOOP
        IF has_column_privilege(who, 'account', 'password_hash', 'SELECT') THEN
            wrong := wrong || format('%s can SELECT account.password_hash', who);
        END IF;
        IF has_column_privilege(who, 'domain', 'archive_password_hash', 'SELECT') THEN
            wrong := wrong || format('%s can SELECT domain.archive_password_hash', who);
        END IF;
    END LOOP;
    -- the interface sets an archive's password and never reads its hash; every other column
    -- of a domain is a screen's
    FOR col IN SELECT attname FROM pg_attribute
               WHERE attrelid = 'domain'::regclass AND attnum > 0 AND NOT attisdropped LOOP
        may := col <> 'archive_password_hash';
        IF has_column_privilege('maildivvy_admin', 'domain', col, 'SELECT') <> may THEN
            wrong := wrong || format('maildivvy_admin %s SELECT domain.%s',
                                     CASE WHEN may THEN 'cannot' ELSE 'can' END, col);
        END IF;
    END LOOP;
    IF NOT (has_column_privilege('maildivvy_senthook', 'domain', 'label', 'SELECT')
            AND has_column_privilege('maildivvy_senthook', 'account', 'login', 'SELECT')
            AND has_column_privilege('maildivvy_senthook', 'mailbox', 'id', 'SELECT')
            AND has_table_privilege('maildivvy_senthook', 'message', 'INSERT')
            AND has_column_privilege('maildivvy_senthook', 'message', 'id', 'SELECT')
            AND has_column_privilege('maildivvy_senthook', 'message', 'domain_id', 'SELECT')
            AND has_column_privilege('maildivvy_senthook', 'message', 'message_id_header', 'SELECT')
            AND has_column_privilege('maildivvy_senthook', 'message', 'state', 'SELECT')
            AND has_table_privilege('maildivvy_senthook', 'delivery', 'INSERT')
            AND has_column_privilege('maildivvy_senthook', 'delivery', 'message_id', 'SELECT')) THEN
        wrong := wrong || 'maildivvy_senthook must read domain/account/mailbox, find its own message and INSERT message and delivery'::text;
    END IF;
    IF has_any_column_privilege('maildivvy_senthook', 'external_mailbox'::regclass, 'SELECT, INSERT, UPDATE')
       OR has_column_privilege('maildivvy_senthook', 'account', 'password_hash', 'SELECT')
       OR has_table_privilege('maildivvy_senthook', 'account', 'DELETE')
       OR has_table_privilege('maildivvy_senthook', 'request', 'SELECT, INSERT')
       OR has_table_privilege('maildivvy_senthook', 'audit', 'INSERT') THEN
        wrong := wrong || 'maildivvy_senthook must not touch the credential, the hash, DELETE, or the queue and journal'::text;
    END IF;

    -- The columns a role writes, and no other of the table. The interface's are what its
    -- screens write: an external mailbox's settings and its switch, but its address
    -- only on the row it adds; the two columns a Resume clears, and no counter;
    -- the mailbox a snapshot is asked for. The pipeline writes no setting but the switch.
    FOR rel IN SELECT * FROM (VALUES
                   ('maildivvy_admin', 'external_mailbox', 'INSERT',
                    ARRAY['address', 'address_canonical', 'protocol', 'pop3_login', 'smtp_login', 'credential',
                          'pop3_host', 'pop3_port', 'smtp_host', 'smtp_port', 'pop3_cert_fingerprint',
                          'smtp_cert_fingerprint', 'delete_window_days', 'keep_at_provider', 'comment']),
                   ('maildivvy_admin', 'external_mailbox', 'UPDATE',
                    ARRAY['protocol', 'pop3_login', 'smtp_login', 'credential',
                          'pop3_host', 'pop3_port', 'smtp_host', 'smtp_port', 'pop3_cert_fingerprint',
                          'smtp_cert_fingerprint', 'delete_window_days', 'keep_at_provider', 'comment',
                          'state', 'state_changed_at', 'state_changed_by']),
                   ('maildivvy_admin', 'external_mailbox_run', 'INSERT', '{}'),
                   ('maildivvy_admin', 'external_mailbox_run', 'UPDATE', ARRAY['frozen_since', 'skip_streak']),
                   ('maildivvy_admin', 'external_mailbox_snapshot', 'INSERT', ARRAY['external_mailbox_id']),
                   ('maildivvy_admin', 'external_mailbox_snapshot', 'UPDATE', '{}'),
                   ('maildivvy_admin', 'request', 'INSERT',
                    ARRAY['kind', 'target', 'payload', 'asked_by', 'break_glass']),
                   ('maildivvy_admin', 'audit', 'INSERT',
                    ARRAY['actor', 'action', 'target', 'detail', 'break_glass', 'request_id']),
                   ('maildivvy_admin', 'session', 'INSERT', ARRAY['token_hash', 'account_id', 'break_glass']),
                   ('maildivvy_admin', 'session', 'UPDATE', ARRAY['last_seen_at']),
                   ('maildivvy_pipeline', 'external_mailbox', 'INSERT', '{}'),
                   ('maildivvy_pipeline', 'external_mailbox', 'UPDATE',
                    ARRAY['state', 'state_changed_at', 'state_changed_by']),
                   ('maildivvy_pipeline', 'external_mailbox_run', 'INSERT', '{}'),
                   ('maildivvy_pipeline', 'external_mailbox_snapshot', 'INSERT', '{}')
               ) AS w (who, tbl, act, cols) LOOP
        FOR col IN SELECT attname FROM pg_attribute
                   WHERE attrelid = rel.tbl::regclass AND attnum > 0 AND NOT attisdropped LOOP
            may := col = ANY (rel.cols);
            IF has_column_privilege(rel.who, rel.tbl, col, rel.act) <> may THEN
                wrong := wrong || format('%s %s %s %s.%s', rel.who,
                                         CASE WHEN may THEN 'cannot' ELSE 'can' END, rel.act, rel.tbl, col);
            END IF;
        END LOOP;
    END LOOP;
    FOREACH col IN ARRAY ARRAY['external_mailbox_the_interface_only_deactivates',
                               'external_mailbox_has_a_run_row',
                               'external_mailbox_clear_mark_on_server_change',
                               'external_mailbox_clear_check_with_credential',
                               'account_change_ends_its_sessions',
                               'request_is_never_inserted_with_gone'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = col AND tgenabled <> 'D') THEN
            wrong := wrong || format('trigger %s is missing or disabled', col);
        END IF;
    END LOOP;

    IF cardinality(wrong) > 0 THEN
        RAISE EXCEPTION 'the grants the schema relies on do not hold: %', array_to_string(wrong, '; ')
            USING HINT = 'grant or revoke in the migration that changed them; on external_mailbox, column by column';
    END IF;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION check_grants() FROM PUBLIC;
