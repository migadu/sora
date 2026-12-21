-- Only a mailbox created for recovery records the exact original name.
-- NULL means an ordinary mailbox. The empty string is a real legacy name.
-- No default or backfill, so existing rows are left alone.
ALTER TABLE mailboxes ADD COLUMN recovery_source text;
