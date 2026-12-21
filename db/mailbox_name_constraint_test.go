package db

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/migadu/sora/helpers"
	"github.com/stretchr/testify/require"
)

// The mailboxes_name_valid constraint (migration 000004) and helpers.MailboxNameValid
// are one rule written twice. Every name the Go check refuses must be refused by the
// database, so that no writer can store it, and every name it accepts must be
// accepted, so that the constraint never fails a write the server allows.
func TestMailboxNameConstraintAgreesWithMailboxNameValid(t *testing.T) {
	db, accountID, _, _, _ := setupRestoreTestDatabase(t)
	defer db.Close()
	ctx := context.Background()

	names := []string{
		"", "/", "//", "x/", "/lead", "x//y", "x/y/", "x/y//",
		".", "..", "x/.", "x/..", "./x", "../x", "x/./y", "x/../y",
		"a\tb", "a\rb", "a\nb", "\n", "x/\t",
		"x", "x/y", "x/y/z", "Lists/sora", "INBOX/Ms/ Parmis/Sina Pet Co",
		"...", "x/...", ".x", "x.", "..x", "x..", "a.b/..c", "x/.y/z.", "a b", " ", "x/ /y",
		`back\slash`, "ünïcödé/日本語", "a%b_c",
	}
	insert := func(name string, deleted bool) error {
		tx, err := db.GetWritePool().Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, `
			INSERT INTO mailboxes (account_id, name, uid_validity, path, deleted_at)
			VALUES ($1, $2, 1, '', CASE WHEN $3 THEN now() END)`, accountID, name, deleted)
		return err
	}
	refused := func(err error) bool {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == "mailboxes_name_valid" {
			return true
		}
		require.NoError(t, err)
		return false
	}
	for _, name := range names {
		if got, want := refused(insert(name, false)), !helpers.MailboxNameValid(name); got != want {
			t.Errorf("name %q: refused by the constraint = %v, by helpers.MailboxNameValid = %v", name, got, want)
		}
		// A soft-deleted mailbox is exempt.
		if refused(insert(name, true)) {
			t.Errorf("name %q: the constraint refused a soft-deleted mailbox", name)
		}
	}
}

// The constraint also holds against a rename by plain SQL, and against bringing a
// soft-deleted mailbox with such a name back.
func TestMailboxNameConstraintRefusesUpdates(t *testing.T) {
	db, accountID, _, inboxID, _ := setupRestoreTestDatabase(t)
	defer db.Close()
	ctx := context.Background()

	isRefused := func(err error) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == "mailboxes_name_valid"
	}

	_, err := db.GetWritePool().Exec(ctx, `UPDATE mailboxes SET name = 'x//y' WHERE id = $1`, inboxID)
	if !isRefused(err) {
		t.Errorf("UPDATE to an invalid name: err = %v, want a mailboxes_name_valid violation", err)
	}

	var id int64
	require.NoError(t, db.GetWritePool().QueryRow(ctx, `
		INSERT INTO mailboxes (account_id, name, uid_validity, path, deleted_at)
		VALUES ($1, 'gone/', 1, '', now()) RETURNING id`, accountID).Scan(&id))
	_, err = db.GetWritePool().Exec(ctx, `UPDATE mailboxes SET deleted_at = NULL WHERE id = $1`, id)
	if !isRefused(err) {
		t.Errorf("undeleting a mailbox with an invalid name: err = %v, want a mailboxes_name_valid violation", err)
	}
	// Renamed in the same statement, it comes back.
	_, err = db.GetWritePool().Exec(ctx, `UPDATE mailboxes SET deleted_at = NULL, name = 'gone' WHERE id = $1`, id)
	require.NoError(t, err)
}
