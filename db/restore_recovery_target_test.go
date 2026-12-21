package db

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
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
					_, err = tx.Exec(ctx, "ALTER TABLE mailboxes ADD CONSTRAINT mailboxes_name_valid "+def)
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
