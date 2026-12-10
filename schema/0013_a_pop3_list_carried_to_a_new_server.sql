-- 0013: a POP3 mailbox's list of collected messages carried to its new server (`0101`).
--
-- mpop keeps one list per host and login, so a new host or login starts from an empty
-- one and the next fetch delivers the provider's whole mailbox again. When the person
-- says it is the same mailbox at a new server name, the interface queues a
-- `carry_uid_list`; the provider drainer moves the list under the fetch's lock, and the
-- runner collects nothing of that mailbox while one is queued or running. The interface
-- inserts it as it inserts every kind, and the pipeline reads `request` already: no grant
-- changes.
--
-- previous release: its drainer fails the kind as unknown, and its runner does not wait
-- for it, so a mailbox whose carry was queued when the machine went back collects anew.

ALTER TABLE request
    DROP CONSTRAINT request_kind_check,
    ADD CONSTRAINT request_kind_check CHECK (kind IN (
        'create_domain', 'create_mailbox', 'connect', 'top_up', 'deliver_one', 'release',
        'delete_account', 'delete_mailbox', 'delete_external_mailbox', 'delete_domain',
        'transfer', 'refetch', 'test_credential', 'activate_external_mailbox',
        'discard_snapshot', 'carry_uid_list'));
