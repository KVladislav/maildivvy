-- 0017: an account's change ends its interface sessions for good, a password cleared takes
-- what the provider said of it along, and the interface reads no archive's password hash.
--
-- 1. A session ends with what let it in. The interface's per-request read asks whether the
--    account is active and an administrator, but the row stayed: an administrator blocked and
--    unblocked within the session's fifteen idle minutes, or whose flag was taken and given
--    back, had their old sessions again, a copied cookie's with them. The rows now go with the
--    change, whoever makes it. A sign-in locks the account's row FOR SHARE until its session
--    is committed, so one that is under way when the change is made is waited for, and its
--    session goes too.
--
-- 2. A check's answer goes with the password it was about. A new host or pin clears an
--    external mailbox's password and left `last_test_*` as it was, so a mailbox
--    with no password stored went on reading "accepted", in green. The interface cannot tell:
--    it may not read whether a password is there.
--
-- 3. The interface sets an archive's password and no screen reads its hash, which it could
--    read with the rest of the row. A person's it does read: the sign-in checks it.
--
-- Each function writes a table its caller may not: it runs as the owner, as the two session
-- functions do, with pg_temp named last.

CREATE FUNCTION account_change_ends_its_sessions() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    DELETE FROM public.session WHERE account_id = NEW.id;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION account_change_ends_its_sessions() FROM PUBLIC;
CREATE TRIGGER account_change_ends_its_sessions
    AFTER UPDATE ON account
    FOR EACH ROW
    WHEN (NEW.state IS DISTINCT FROM OLD.state
          OR NEW.is_admin IS DISTINCT FROM OLD.is_admin
          OR NEW.password_hash IS DISTINCT FROM OLD.password_hash)
    EXECUTE FUNCTION account_change_ends_its_sessions();

CREATE FUNCTION external_mailbox_clear_check_with_credential() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    UPDATE public.external_mailbox_run
       SET last_test_at = NULL, last_test_status = NULL, last_test_detail = NULL
     WHERE external_mailbox_id = NEW.id;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION external_mailbox_clear_check_with_credential() FROM PUBLIC;
-- AFTER, so that it sees the NULL the BEFORE trigger on the hosts and pins puts there
CREATE TRIGGER external_mailbox_clear_check_with_credential
    AFTER UPDATE ON external_mailbox
    FOR EACH ROW
    WHEN (OLD.credential IS NOT NULL AND NEW.credential IS NULL)
    EXECUTE FUNCTION external_mailbox_clear_check_with_credential();

-- the mailboxes whose password was cleared before this
UPDATE external_mailbox_run run
   SET last_test_at = NULL, last_test_status = NULL, last_test_detail = NULL
  FROM external_mailbox e
 WHERE e.id = run.external_mailbox_id AND e.credential IS NULL AND run.last_test_at IS NOT NULL;

-- column by column, as for the other roles: a column added to the table is granted by
-- the migration that adds it, and check_grants() names one that is not
REVOKE SELECT ON domain FROM maildivvy_admin;
GRANT SELECT (id, label, external_mailbox_id, spam_threshold, spam_reaches_people,
              outbound_unscanned, created_at)
    ON domain TO maildivvy_admin;
