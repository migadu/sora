package db

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// A mailbox whose messages were all deleted still holds their rows until the cleaner
// purges them, and a UID is unique in a mailbox across those rows too. An import with
// preserved UIDs took such a mailbox for empty: it replaced UIDVALIDITY and asked for
// a Dovecot UID that an expunged row has, so the message was refused with a UID
// conflict. That is the state after "import, delete everything over IMAP, import
// again from another source".
//
// A mailbox with any message row is not empty. With a different UIDVALIDITY it keeps
// its own, and the message gets the next free UID, as in a mailbox with live messages.
func TestPreservedUIDTreatsExpungedRowsAsMessages(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}
	for _, mode := range []string{"single-import", "batch-import", "append"} {
		t.Run(mode, func(t *testing.T) {
			d, accountID, mailboxID := setupMessageTestDatabase(t)
			defer d.Close()
			ctx := context.Background()

			options := func(n int) *InsertMessageOptions {
				return &InsertMessageOptions{
					AccountID: accountID, MailboxID: mailboxID, MailboxName: "INBOX",
					S3Domain: "example.com", S3Localpart: "preserved-expunged",
					ContentHash: fmt.Sprintf("preserved-expunged-%s-%d", mode, n),
					MessageID:   fmt.Sprintf("<preserved-expunged-%d@example.com>", n),
					Size:        100,
				}
			}
			for n := 1; n <= 3; n++ {
				tx, err := d.GetWritePool().Begin(ctx)
				require.NoError(t, err)
				_, uid, err := d.InsertMessageFromImporter(ctx, tx, options(n))
				require.NoError(t, err)
				require.Equal(t, int64(n), uid)
				require.NoError(t, tx.Commit(ctx))
			}
			_, err := d.GetWritePool().Exec(ctx, `
				UPDATE messages SET expunged_at = now(), expunged_modseq = nextval('messages_modseq')
				WHERE mailbox_id = $1`, mailboxID)
			require.NoError(t, err)

			var validity uint32
			require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id = $1", mailboxID).Scan(&validity))

			// The import brings a message that the other server numbered 2.
			o := options(4)
			preservedUID, preservedValidity := uint32(2), validity^1
			o.PreservedUID, o.PreservedUIDValidity = &preservedUID, &preservedValidity

			tx, err := d.GetWritePool().Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			var uid int64
			switch mode {
			case "single-import":
				_, uid, err = d.InsertMessageFromImporter(ctx, tx, o)
			case "batch-import":
				var uids []int64
				_, uids, _, err = d.InsertMessagesBatch(ctx, tx, []*InsertMessageOptions{o}, nil)
				if err == nil {
					require.Len(t, uids, 1)
					uid = uids[0]
				}
			case "append":
				_, uid, err = d.InsertMessage(ctx, tx, o, PendingUpload{
					AccountID: accountID, ContentHash: o.ContentHash, InstanceID: "test", Size: o.Size,
				})
			}
			require.NoError(t, err, "the message was not stored")
			require.NoError(t, tx.Commit(ctx))
			require.Equal(t, int64(4), uid, "the message did not get the next free UID")

			var after uint32
			require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id = $1", mailboxID).Scan(&after))
			require.Equal(t, validity, after, "UIDVALIDITY was replaced in a mailbox that still has message rows")
		})
	}
}
