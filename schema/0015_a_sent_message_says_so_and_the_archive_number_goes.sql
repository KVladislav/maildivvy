-- 0015: a sent message says so in its state, and the archive number leaves the ledger.
--
-- 1. `message.state` gains 'sent': a message a person of the domain sent, whose archive
--    file is in the archive's `Sent/<account>`. The Sent hook and the import's `sent` write
--    it. Until now such a row was told from an incoming one by having no archive number,
--    which an incoming row whose file was removed by hand has none of either: the next
--    message sent with that Message-ID was then taken for recorded, and got no row.
-- 2. `message.archive_uid` goes, with both its indexes. The file's base name
--    (`archive_base`) names the message; the number was a cache of it that every renumbered
--    folder had written again, row by row. Where the pass has read to stays in
--    `pass_cursor`.
--
-- The rows there are: a `delivered` one with no number, no base name and nothing only an
-- incoming message has (a score, the spam verdict, a withheld message it reports) becomes
-- 'sent'. An incoming one whose file was removed by hand before it was named, and which had
-- none of those, cannot be told from it; it was read as a sent one until now too.
--
-- ⛔ Refused while a row has a number and no base name. The pass names those on its next
-- run, by the number, and without the number nothing could.
--
-- rollback: the number is not in the database afterwards; the way back is the backup the
-- upgrade takes before it changes anything.

DO $$
DECLARE
    unnamed text;
BEGIN
    SELECT string_agg(format('%s %s (%s)', label, folder, n), ', ' ORDER BY label, folder)
      INTO unnamed
      FROM (SELECT d.label, CASE WHEN m.state = 'delivered' THEN 'INBOX' ELSE 'Quarantine' END AS folder,
                   count(*) AS n
              FROM message m JOIN domain d ON d.id = m.domain_id
             WHERE m.archive_uid IS NOT NULL AND m.archive_base IS NULL
             GROUP BY 1, 2) AS waiting;
    IF unnamed IS NOT NULL THEN
        RAISE EXCEPTION 'archive messages the pass has not named yet: %', unnamed
            USING HINT = 'the pass names them on its next run (systemctl start maildivvy-pass.service; '
                         'journalctl -u maildivvy-pass says why it did not); run the installer again after that';
    END IF;
END $$;

ALTER TABLE message DROP CONSTRAINT message_state_check;
ALTER TABLE message ADD CONSTRAINT message_state_check
    CHECK (state IN ('delivered', 'withheld', 'released', 'sent'));

UPDATE message SET state = 'sent'
 WHERE state = 'delivered' AND archive_uid IS NULL AND archive_base IS NULL
   AND spam_score IS NULL AND NOT is_spam AND report_of IS NULL;

GRANT SELECT (state) ON message TO maildivvy_senthook;

DROP INDEX message_archive_uid_idx, message_unnamed_idx;
ALTER TABLE message DROP COLUMN archive_uid RESTRICT;

COMMENT ON COLUMN message.state IS
$$delivered: the file is in the archive's INBOX. withheld, released: in its quarantine.
sent: in its Sent/<account>, recorded by the Sent hook or the import.$$;
COMMENT ON COLUMN message.archive_base IS
$$The archive file's base name (Dovecot's storage id), the message's durable key; NULL for a
sent message, whose bytes an imported incoming one may share under the same name, and for
one whose file was removed by hand before it was named.$$;
