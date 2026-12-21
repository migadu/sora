package db

import (
	"context"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Messages deleted with a mailbox whose name no mailbox can have ("", "x/", "x//y":
// names made before v1.1.0) still record that name. Restoring them recreated the
// mailbox under it: a mailbox no client can open, and one the name rule had since
// stopped every other path from making. They are restored into the valid name that
// stands for it (helpers.MailboxNameRepaired), below its parents.
func TestRestoreMessages_DoesNotRecreateInvalidMailboxName(t *testing.T) {
	cases := []struct {
		recorded string
		want     []string // the mailbox restored into, last, after its recreated parents
	}{
		{"", []string{"Recovered"}},
		{"x/", []string{"x", "x/Recovered"}},
		{"/lead", []string{"Recovered", "Recovered/lead"}},
		{"x//y", []string{"x", "x/Recovered", "x/Recovered/y"}},
	}
	for _, tc := range cases {
		t.Run("recorded name "+tc.recorded, func(t *testing.T) {
			db, accountID, testEmail, inboxID, _ := setupRestoreTestDatabase(t)
			defer db.Close()
			ctx := context.Background()

			msgID := insertTestMessage(t, db, accountID, inboxID, "INBOX", "Test Message", "<invalid-name@example.com>")
			var uid imap.UID
			require.NoError(t, db.GetReadPool().QueryRow(ctx, "SELECT uid FROM messages WHERE id = $1", msgID).Scan(&uid))
			expungeMessage(t, db, inboxID, uid)

			// The mailbox the message was in is gone, and it had the invalid name.
			tx, err := db.GetWritePool().Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			require.NoError(t, db.DeleteMailbox(ctx, tx, inboxID, accountID))
			require.NoError(t, tx.Commit(ctx))
			_, err = db.GetWritePool().Exec(ctx, "UPDATE messages SET mailbox_path = $1 WHERE id = $2", tc.recorded, msgID)
			require.NoError(t, err)

			tx2, err := db.GetWritePool().Begin(ctx)
			require.NoError(t, err)
			defer tx2.Rollback(ctx)
			restored, err := db.RestoreMessages(ctx, tx2, RestoreMessagesParams{Email: testEmail, MessageIDs: []int64{msgID}})
			require.NoError(t, err)
			assert.Equal(t, int64(1), restored)
			require.NoError(t, tx2.Commit(ctx))

			rows, err := db.GetReadPool().Query(ctx, "SELECT name FROM mailboxes WHERE account_id = $1 AND deleted_at IS NULL", accountID)
			require.NoError(t, err)
			var names []string
			for rows.Next() {
				var name string
				require.NoError(t, rows.Scan(&name))
				names = append(names, name)
				assert.True(t, helpers.MailboxNameValid(name), "the account has a mailbox with the invalid name %q", name)
			}
			require.NoError(t, rows.Err())
			for _, want := range tc.want {
				assert.Contains(t, names, want)
			}

			// The message is in the last of them, linked below its parents.
			target := tc.want[len(tc.want)-1]
			var mailboxName, path string
			require.NoError(t, db.GetReadPool().QueryRow(ctx, `
				SELECT mb.name, mb.path FROM messages m JOIN mailboxes mb ON mb.id = m.mailbox_id
				WHERE m.account_id = $1 AND m.expunged_at IS NULL AND m.mailbox_path = mb.name
				  AND m.content_hash = (SELECT content_hash FROM messages WHERE id = $2)`, accountID, msgID).Scan(&mailboxName, &path))
			assert.Equal(t, target, mailboxName)
			assert.Len(t, path, 16*len(tc.want), "the restored mailbox is not linked below its parents")
		})
	}
}
