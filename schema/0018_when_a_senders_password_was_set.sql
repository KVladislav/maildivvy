-- 0018: the milter reads when a person's password was set, beside the address they may send as.
--
-- Postfix asks for the password once, at AUTH, and keeps the session for as long as the client
-- goes on talking: one signed in before a new password went on sending as that person. The
-- milter now refuses a message on a connection older than the password (`account.password_set_at`,
-- 0001 and 0004), and the client signs in again.
--
-- The column joins the end of the view, whose grant covers it: the milter's role still reads
-- this one view and no table.

CREATE OR REPLACE VIEW milter_sender AS
    SELECT a.login || '@' || d.label AS login,
           e.address                 AS sender,
           d.outbound_unscanned,
           a.password_set_at
    FROM mailbox m
    JOIN account a ON a.id = m.account_id
    JOIN domain d ON d.id = m.domain_id
    JOIN external_mailbox e ON e.id = d.external_mailbox_id
    WHERE a.state = 'active' AND e.state = 'active';
