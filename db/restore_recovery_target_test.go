package db

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/stretchr/testify/require"
)

// Recovery must keep messages accessible to their owner without giving new
// readers access or treating distinct source mailboxes as one.
func TestRestoreMessages_RecoveryTargets(t *testing.T) {
	for _, tc := range []string{"shared collision", "namespace root", "distinct sources", "live legacy row"} {
		t.Run(tc, func(t *testing.T) {
			d, owner, email, inbox, sent := setupRestoreTestDatabase(t)
			prefix := "Shared/"
			if tc == "namespace root" {
				prefix = "Recovered/"
			}
			cfg := config.SharedMailboxesConfig{Enabled: true, NamespacePrefix: prefix, DefaultRights: "lrswipkxte"}
			require.NoError(t, cfg.Validate())
			ctx := context.WithValue(context.Background(), consts.ConfigContextKey, &config.Config{SharedMailboxes: cfg})
			pool := d.GetWritePool()
			source, sourceName := inbox, "INBOX"
			if tc == "live legacy row" {
				sourceName = "Legacy"
				source = createPurgeTestMailbox(t, d, owner, sourceName)
			}
			id := insertTestMessage(t, d, owner, source, sourceName, "private", "<secret@example.com>")
			expungeMessage(t, d, source, 1)
			ids := []int64{id}
			recorded := ""
			var grantee int64
			switch tc {
			case "shared collision":
				recorded = "Shared//Team"
				_, peer, peerEmail, _, _ := setupRestoreTestDatabase(t)
				grantee = peer
				require.NoError(t, d.CreateMailboxForUser(ctx, owner, "Shared/Recovered/Team"))
				require.NoError(t, d.GrantMailboxAccessByIdentifier(ctx, owner, peerEmail, "Shared/Recovered/Team", "lr"))
			case "distinct sources":
				// Different bodies with the same Message-ID in two former mailboxes.
				other := insertTestMessage(t, d, owner, sent, "Sent", "different contents", "<other@example.com>")
				expungeMessage(t, d, sent, 1)
				_, err := pool.Exec(ctx, "UPDATE messages SET mailbox_id=NULL, mailbox_path='.',message_id='<secret@example.com>' WHERE id=$1", other)
				require.NoError(t, err)
				ids = append(ids, other)
			case "live legacy row":
				// Simulate a pre-upgrade live row. Restore the original constraint
				// in the same transaction, while ALTER TABLE keeps the table locked.
				require.NoError(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
					var def string
					require.NoError(t, tx.QueryRow(ctx, "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='mailboxes_name_valid' AND conrelid='mailboxes'::regclass").Scan(&def))
					_, err := tx.Exec(ctx, "ALTER TABLE mailboxes DROP CONSTRAINT mailboxes_name_valid")
					require.NoError(t, err)
					_, err = tx.Exec(ctx, "UPDATE mailboxes SET name='' WHERE id=$1", source)
					require.NoError(t, err)
					def = strings.TrimSuffix(def, "NOT VALID")
					_, err = tx.Exec(ctx, "ALTER TABLE mailboxes ADD CONSTRAINT mailboxes_name_valid "+def+" NOT VALID")
					return err
				}))
				ids = append(ids, insertTestMessage(t, d, owner, sent, "Sent", "ordinary", "<ordinary@example.com>"))
				expungeMessage(t, d, sent, 1)
			}
			if tc != "live legacy row" {
				_, err := pool.Exec(ctx, "UPDATE messages SET mailbox_id=NULL,mailbox_path=$1 WHERE id=$2", recorded, id)
				require.NoError(t, err)
			}
			var n int64
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				var err error
				n, err = d.RestoreMessages(ctx, tx, RestoreMessagesParams{Email: email, MessageIDs: ids})
				return err
			})
			require.NoError(t, err)
			require.Equal(t, int64(len(ids)), n)
			var dest string
			var mailboxID int64
			require.NoError(t, pool.QueryRow(ctx, `
				SELECT b.id, b.name FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id
				WHERE m.account_id=$1 AND m.subject='private' AND m.expunged_at IS NULL AND b.deleted_at IS NULL`, owner).Scan(&mailboxID, &dest))
			require.False(t, cfg.IsNamespaceRoot(dest), "IMAP cannot select %q", dest)
			if grantee != 0 {
				allowed, err := d.CheckMailboxPermission(ctx, mailboxID, grantee, ACLRightRead)
				require.NoError(t, err)
				require.False(t, allowed, "another mailbox's grantee can read the recovered message in %q", dest)
			}
		})
	}
}

// Each call restores one message in its own transaction, just as consecutive
// chunks or separate runs of messages restore do.
func TestRestoreMessages_RecoveryAcrossChunks(t *testing.T) {
	d, owner, email, inbox, _ := setupRestoreTestDatabase(t)
	_, _, peer, _, _ := setupRestoreTestDatabase(t)
	shared := config.SharedMailboxesConfig{Enabled: true, NamespacePrefix: "Shared/"}
	ctx := context.WithValue(context.Background(), consts.ConfigContextKey, &config.Config{SharedMailboxes: shared})
	pool := d.GetWritePool()
	var uid imap.UID
	restore := func(recorded, subject string) string {
		t.Helper()
		id := insertTestMessage(t, d, owner, inbox, "INBOX", subject, "<"+subject+"@example.com>")
		uid++
		expungeMessage(t, d, inbox, uid)
		_, err := pool.Exec(ctx, "UPDATE messages SET mailbox_id = NULL, mailbox_path = $1 WHERE id = $2", recorded, id)
		require.NoError(t, err)
		require.NoError(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			n, err := d.RestoreMessages(ctx, tx, RestoreMessagesParams{Email: email, MessageIDs: []int64{id}})
			require.NoError(t, err)
			require.Equal(t, int64(1), n)
			return nil
		}))
		var name string
		require.NoError(t, pool.QueryRow(ctx, `
			SELECT b.name FROM messages m JOIN mailboxes b ON m.mailbox_id = b.id
			WHERE m.account_id = $1 AND m.subject = $2 AND m.expunged_at IS NULL
		`, owner, subject).Scan(&name))
		return name
	}

	first := restore("Shared//Team", "first")
	require.Equal(t, "Shared/Recovered/Team", first)
	require.Equal(t, first, restore("Shared//Team", "second"))
	require.NoError(t, d.GrantMailboxAccessByIdentifier(ctx, owner, peer, first, "lr"))
	next := restore("Shared//Team", "third")
	require.NotEqual(t, first, next)
	require.Equal(t, next, restore("Shared//Team", "fourth"))

	// A later chunk for a deleted, ordinary mailbox must not merge with
	// the folder created for a different name in an earlier chunk.
	recovered := restore("", "legacy")
	require.NotEqual(t, recovered, restore("Recovered", "ordinary"))
}

// A grant can be in flight while the first lookup still sees only the owner.
// The restore must recheck after waiting for the grant's mailbox lock.
func TestRestoreMessages_RecoveryWaitsForGrant(t *testing.T) {
	d, owner, email, inbox, _ := setupRestoreTestDatabase(t)
	_, peer, address, _, _ := setupRestoreTestDatabase(t)
	shared := config.SharedMailboxesConfig{Enabled: true, NamespacePrefix: "Shared/"}
	ctx := context.WithValue(context.Background(), consts.ConfigContextKey, &config.Config{SharedMailboxes: shared})
	pool := d.GetWritePool()
	const source = "Shared//Team"
	var first restoreTarget
	require.NoError(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		first, err = recoveryMailbox(ctx, tx, owner, shared, source)
		return err
	}))
	msg := insertTestMessage(t, d, owner, inbox, "INBOX", "private", "<wait@example.com>")
	expungeMessage(t, d, inbox, 1)
	_, err := pool.Exec(ctx, "UPDATE messages SET mailbox_id = NULL, mailbox_path = $1 WHERE id = $2", source, msg)
	require.NoError(t, err)

	grant, _, err := d.beginACLWrite(ctx, first.id)
	require.NoError(t, err)
	defer grant.Rollback(ctx)
	_, err = grant.Exec(ctx, `
		INSERT INTO mailbox_acls (mailbox_id, account_id, identifier, rights)
		VALUES ($1, $2, $3, 'lr')
	`, first.id, peer, address)
	require.NoError(t, err)
	restore := func(tx pgx.Tx) error {
		_, err := d.RestoreMessages(ctx, tx, RestoreMessagesParams{Email: email, MessageIDs: []int64{msg}})
		return err
	}
	done := make(chan error, 1)
	go func() { done <- pgx.BeginFunc(ctx, pool, restore) }()
	waitForBlockedOn(t, d, int(grant.Conn().PgConn().PID()))
	require.NoError(t, grant.Commit(ctx))
	require.ErrorContains(t, <-done, "changed during restore")
	requireNotRestored(t, d, msg)

	require.NoError(t, pgx.BeginFunc(ctx, pool, restore))
	var target int64
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT mailbox_id FROM messages WHERE account_id = $1 AND subject = 'private' AND expunged_at IS NULL
	`, owner).Scan(&target))
	require.NotEqual(t, first.id, target)
}
