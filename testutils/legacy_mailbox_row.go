package testutils

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/migadu/sora/helpers"
)

// InsertLegacyMailboxRow inserts a top-level mailbox row named name as it is and
// returns its id. It is how a test gets a mailbox whose name no mailbox can have
// today ("", "x/", "x//y"): rows that IMAP CREATE, RENAME and Sieve fileinto :create
// made before v1.1.0, and that an upgraded database may still hold.
//
// The mailboxes_name_valid constraint (migration 000004) refuses such a row, as it
// refuses every later write to one. An upgraded database has them because the
// constraint is NOT VALID: rows from before it are not checked. The helper makes the
// same state: in one transaction it takes the constraint off, inserts the row and
// puts the constraint back as it was defined, NOT VALID. The table is locked
// meanwhile, so no other session ever sees it without the constraint.
func InsertLegacyMailboxRow(t testing.TB, pool *pgxpool.Pool, accountID int64, name string) int64 {
	t.Helper()
	ctx := context.Background()
	const constraint = "mailboxes_name_valid"
	var id int64
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE mailboxes IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		var def string
		err := tx.QueryRow(ctx, `
			SELECT pg_get_constraintdef(oid) FROM pg_constraint
			WHERE conname = $1 AND conrelid = 'mailboxes'::regclass`, constraint).Scan(&def)
		hasConstraint := err == nil
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		if hasConstraint {
			if _, err := tx.Exec(ctx, `ALTER TABLE mailboxes DROP CONSTRAINT `+constraint); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO mailboxes (account_id, name, uid_validity, subscribed, path)
			VALUES ($1, $2, $3, TRUE, '')
			RETURNING id`, accountID, name, time.Now().Unix()).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mailboxes SET path = $1 WHERE id = $2`,
			helpers.GetMailboxPath("", id), id); err != nil {
			return err
		}
		if hasConstraint {
			def = strings.TrimSuffix(strings.TrimSpace(def), "NOT VALID")
			if _, err := tx.Exec(ctx, `ALTER TABLE mailboxes ADD CONSTRAINT `+constraint+` `+def+` NOT VALID`); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("insert legacy mailbox row %q: %v", name, err)
	}
	return id
}
