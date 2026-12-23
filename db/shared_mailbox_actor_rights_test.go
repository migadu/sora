package db

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/consts"
	"github.com/stretchr/testify/require"
)

// Renaming or deleting a shared mailbox takes the 'x' right of the user who does it (RFC
// 4314 section 4), as the write transaction sees it: a right revoked by a commit that a
// replica has not replayed yet must not count.
func TestSharedMailboxRenameAndDeleteCheckTheActorsRight(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}
	d := setupTestDatabase(t)
	defer d.Close()
	ctx := context.Background()
	suffix := time.Now().UnixNano()

	inTx := func(t *testing.T, fn func(tx pgx.Tx) error) error {
		t.Helper()
		tx, err := d.GetWritePool().Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	account := func(name string) (id int64, email string) {
		email = fmt.Sprintf("%s-%d@example.com", name, suffix)
		require.NoError(t, inTx(t, func(tx pgx.Tx) (err error) {
			id, err = d.CreateAccount(ctx, tx, CreateAccountRequest{Email: email, Password: "password", IsPrimary: true, HashType: "bcrypt"})
			return err
		}))
		return id, email
	}
	ownerID, _ := account("owner")
	granteeID, grantee := account("grantee")
	strangerID, _ := account("stranger")

	// shared makes a shared mailbox to which the grantee has rights and the owner is subscribed.
	shared := func(t *testing.T, name, rights string) (id int64) {
		require.NoError(t, inTx(t, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `
				INSERT INTO mailboxes (account_id, name, uid_validity, path, is_shared, owner_domain)
				VALUES ($1, $2, 1, '', TRUE, 'example.com') RETURNING id`, ownerID, name).Scan(&id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE mailboxes SET path = $2 WHERE id = $1`, id, fmt.Sprintf("%016x", id)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO mailbox_acls (mailbox_id, account_id, identifier, rights, created_at, updated_at)
				VALUES ($1, $2, $3, $4, now(), now())`, id, granteeID, grantee, rights); err != nil {
				return err
			}
			return d.Subscribe(ctx, tx, ownerID, name)
		}))
		return id
	}
	rename := func(actorID, id int64, name string) func(tx pgx.Tx) error {
		return func(tx pgx.Tx) error {
			_, err := d.RenameMailboxReturningNames(ctx, tx, id, ownerID, actorID, name, nil)
			return err
		}
	}
	softDelete := func(actorID, id int64) func(tx pgx.Tx) error {
		return func(tx pgx.Tx) error { return d.SoftDeleteMailbox(ctx, tx, id, actorID) }
	}
	revoked := func(id int64, fn func(tx pgx.Tx) error) func(tx pgx.Tx) error {
		return func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `DELETE FROM mailbox_acls WHERE mailbox_id = $1`, id); err != nil {
				return err
			}
			return fn(tx)
		}
	}
	subscribed := func(t *testing.T, name string) (is bool) {
		require.NoError(t, d.GetWritePool().QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM subscriptions WHERE account_id = $1 AND mailbox_name = $2)`, ownerID, name).Scan(&is))
		return is
	}

	t.Run("without the right", func(t *testing.T) {
		id := shared(t, "Shared/NoRight", "lrswiktea") // all but 'x'
		require.ErrorIs(t, inTx(t, rename(granteeID, id, "Shared/Taken")), consts.ErrNotPermitted)
		require.ErrorIs(t, inTx(t, rename(strangerID, id, "Shared/Taken")), consts.ErrNotPermitted)
		require.ErrorIs(t, inTx(t, softDelete(granteeID, id)), consts.ErrNotPermitted)
		require.ErrorIs(t, inTx(t, softDelete(strangerID, id)), consts.ErrNotPermitted)
	})
	t.Run("right revoked, not yet seen by a replica", func(t *testing.T) {
		id := shared(t, "Shared/Revoked", "lrx")
		require.ErrorIs(t, inTx(t, revoked(id, rename(granteeID, id, "Shared/Taken"))), consts.ErrNotPermitted)
		require.ErrorIs(t, inTx(t, revoked(id, softDelete(granteeID, id))), consts.ErrNotPermitted)
	})
	t.Run("with the right", func(t *testing.T) {
		id := shared(t, "Shared/Before", "lrx") // 'a' is not needed
		require.NoError(t, inTx(t, rename(granteeID, id, "Shared/After")))
		require.True(t, subscribed(t, "Shared/After"), "the owner's subscription must follow the grantee's rename")
		require.False(t, subscribed(t, "Shared/Before"))
		require.NoError(t, inTx(t, softDelete(granteeID, id)))
	})
	t.Run("owner", func(t *testing.T) {
		id := shared(t, "Shared/Owned", "lr")
		require.NoError(t, inTx(t, rename(ownerID, id, "Shared/Owned2")))
		require.NoError(t, inTx(t, softDelete(ownerID, id)))
	})
}
