-- 0014: a person's open mail sessions end when they are blocked or given a new password,
-- and a domain archive's when its password is replaced; two indexes nothing reads go.
--
-- Dovecot asks for a password and a person's state at the login alone, so a client logged
-- in before the change stayed in its mailbox for as long as it liked. The interface queues a
-- `close_sessions` in the act's own transaction and the pass asks Dovecot to end them. The
-- interface inserts it as it inserts every kind: no grant changes.
--
-- No query looks a journal row up by its request: the journal's join goes the other way, by
-- the request's key. `session` holds a few dozen rows, read whole at expiry, and an index
-- on the column every page writes keeps each of those writes from being a HOT update.

ALTER TABLE request
    DROP CONSTRAINT request_kind_check,
    ADD CONSTRAINT request_kind_check CHECK (kind IN (
        'create_domain', 'create_mailbox', 'connect', 'top_up', 'deliver_one', 'release',
        'delete_account', 'delete_mailbox', 'delete_external_mailbox', 'delete_domain',
        'transfer', 'refetch', 'test_credential', 'activate_external_mailbox',
        'discard_snapshot', 'carry_uid_list', 'close_sessions'));

DROP INDEX audit_request_idx;
DROP INDEX session_last_seen_idx;
