-- No live mailbox has a name with an empty, "." or ".." hierarchy level ("", "x/",
-- "/lead", "x//y") or with a TAB, CR or LF. It is the rule of helpers.MailboxNameValid,
-- which IMAP CREATE and RENAME, the User API, Sieve fileinto :create, the importer and
-- the db layer apply since v1.1.0; the constraint holds it against every other writer
-- too, manual SQL included. No mail client can open a mailbox with such a name.
--
-- A soft-deleted mailbox (deleted_at set) is exempt: it is on its way out, and one
-- deleted before the rule keeps its name until it is purged.
--
-- The constraint is NOT VALID: PostgreSQL checks every row written from now on and
-- does not read the table, so adding it takes a short lock and no scan.
--
-- Operator steps
-- 1. Before the upgrade, repair the mailboxes that break the rule. This lists them
--    (it reads the whole mailboxes table once; a replica will do):
--
--      SELECT account_id, id, quote_literal(name) FROM mailboxes
--      WHERE deleted_at IS NULL AND (name ~ '(^|/)(\.\.?)?(/|$)' OR name ~ '[\t\r\n]');
--
--    Rename each one (IMAP RENAME, or an UPDATE of mailboxes.name and of the owner's
--    row in subscriptions). A mailbox left with such a name can still be read, renamed
--    and deleted after the upgrade, but every other write to its row is refused with
--    SQLSTATE 23514: deliveries and APPENDs into it fail until it is renamed.
-- 2. Optional, at any time afterwards and outside a migration: have PostgreSQL confirm
--    that no row is left. This reads the whole table once under a lock that does not
--    block reads or writes, and fails if a row still breaks the rule:
--
--      ALTER TABLE mailboxes VALIDATE CONSTRAINT mailboxes_name_valid;
--
-- Re-runnable: a constraint of this name that is already there is kept as it is.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'mailboxes_name_valid' AND conrelid = 'mailboxes'::regclass
    ) THEN
        ALTER TABLE mailboxes ADD CONSTRAINT mailboxes_name_valid CHECK (
            deleted_at IS NOT NULL
            OR (name !~ '(^|/)(\.\.?)?(/|$)' AND name !~ '[\t\r\n]')
        ) NOT VALID;
    END IF;
END
$$;
