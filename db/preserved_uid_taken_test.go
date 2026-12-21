package db

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// The mailbox already has the import's UIDVALIDITY, and a message brings a preserved
// UID that a row of the mailbox has: a message delivered or imported before, or a
// deleted one the cleaner has not purged yet ("import, delete everything over IMAP,
// import again"). The message was refused with a UID conflict and not imported.
//
// It is stored under the next free UID instead, as a new message is, and
// PreservedUID is cleared so the caller can tell.
func TestPreservedUIDTakenGetsNextFreeUID(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}
	for _, state := range []string{"expunged", "live"} {
		for _, mode := range []string{"single-import", "batch-import", "append"} {
			t.Run(state+"/"+mode, func(t *testing.T) {
				d, accountID, mailboxID := setupMessageTestDatabase(t)
				defer d.Close()
				ctx := context.Background()

				var validity uint32
				require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id = $1", mailboxID).Scan(&validity))

				options := func(n int) *InsertMessageOptions {
					return &InsertMessageOptions{
						AccountID: accountID, MailboxID: mailboxID, MailboxName: "INBOX",
						S3Domain: "example.com", S3Localpart: "preserved-taken",
						ContentHash: fmt.Sprintf("preserved-taken-%s-%s-%d", state, mode, n),
						MessageID:   fmt.Sprintf("<preserved-taken-%d@example.com>", n),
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
				if state == "expunged" {
					_, err := d.GetWritePool().Exec(ctx, `
						UPDATE messages SET expunged_at = now(), expunged_modseq = nextval('messages_modseq')
						WHERE mailbox_id = $1`, mailboxID)
					require.NoError(t, err)
				}

				// Another message that the other server numbered 2, under the same UIDVALIDITY.
				o := options(4)
				preservedUID, preservedValidity := uint32(2), validity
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
				require.Nil(t, o.PreservedUID, "the caller is not told that the UID was not kept")

				var after uint32
				var highest int64
				require.NoError(t, d.GetWritePool().QueryRow(ctx,
					"SELECT uid_validity, highest_uid FROM mailboxes WHERE id = $1", mailboxID).Scan(&after, &highest))
				require.Equal(t, validity, after, "UIDVALIDITY changed")
				require.Equal(t, int64(4), highest)
			})
		}
	}
}

// One batch can bring a taken UID, free ones, and the same UID twice. Each free UID is
// kept by one message; every other message gets a UID above all of them, so none takes
// a UID that a later message of the batch is to keep.
func TestPreservedUIDTakenInBatchKeepsTheFreeOnes(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}
	d, accountID, mailboxID := setupMessageTestDatabase(t)
	defer d.Close()
	ctx := context.Background()

	var validity uint32
	require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id = $1", mailboxID).Scan(&validity))

	options := func(n int, preserved uint32) *InsertMessageOptions {
		o := &InsertMessageOptions{
			AccountID: accountID, MailboxID: mailboxID, MailboxName: "INBOX",
			S3Domain: "example.com", S3Localpart: "preserved-taken-batch",
			ContentHash: fmt.Sprintf("preserved-taken-batch-%d", n),
			MessageID:   fmt.Sprintf("<preserved-taken-batch-%d@example.com>", n),
			Size:        100,
		}
		if preserved > 0 {
			v := validity
			o.PreservedUID, o.PreservedUIDValidity = &preserved, &v
		}
		return o
	}
	for n := 1; n <= 3; n++ {
		tx, err := d.GetWritePool().Begin(ctx)
		require.NoError(t, err)
		_, _, err = d.InsertMessageFromImporter(ctx, tx, options(n, 0))
		require.NoError(t, err)
		require.NoError(t, tx.Commit(ctx))
	}

	batch := []*InsertMessageOptions{
		options(4, 2), // taken by the mailbox
		options(5, 4), // free
		options(6, 9), // free
		options(7, 9), // taken by the message before it
		options(8, 0), // never had one
	}
	tx, err := d.GetWritePool().Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	_, uids, _, err := d.InsertMessagesBatch(ctx, tx, batch, nil)
	require.NoError(t, err, "the batch was not stored")
	require.NoError(t, tx.Commit(ctx))

	require.Equal(t, []int64{10, 4, 9, 11, 12}, uids)
	require.Nil(t, batch[0].PreservedUID)
	require.NotNil(t, batch[1].PreservedUID)
	require.NotNil(t, batch[2].PreservedUID)
	require.Nil(t, batch[3].PreservedUID)

	var highest int64
	require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT highest_uid FROM mailboxes WHERE id = $1", mailboxID).Scan(&highest))
	require.Equal(t, int64(12), highest)
}

// The message that holds the UID is the message being imported again: a second run
// of the same import. It is skipped as already there, and is not reported as a
// message that lost its UID.
func TestPreservedUIDTakenByTheSameMessageIsADuplicate(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}
	for _, mode := range []string{"single-import", "batch-import", "append"} {
		t.Run(mode, func(t *testing.T) {
			d, accountID, mailboxID := setupMessageTestDatabase(t)
			defer d.Close()
			ctx := context.Background()

			var validity uint32
			require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id = $1", mailboxID).Scan(&validity))

			insert := func() (*InsertMessageOptions, int, error) {
				preservedUID, preservedValidity := uint32(7), validity
				o := &InsertMessageOptions{
					AccountID: accountID, MailboxID: mailboxID, MailboxName: "INBOX",
					S3Domain: "example.com", S3Localpart: "preserved-same",
					ContentHash: "preserved-same-" + mode, MessageID: "<preserved-same@example.com>",
					Size: 100, PreservedUID: &preservedUID, PreservedUIDValidity: &preservedValidity,
				}
				tx, err := d.GetWritePool().Begin(ctx)
				require.NoError(t, err)
				defer tx.Rollback(ctx)
				stored := 1
				switch mode {
				case "single-import":
					_, _, err = d.InsertMessageFromImporter(ctx, tx, o)
				case "batch-import":
					var ids []int64
					ids, _, _, err = d.InsertMessagesBatch(ctx, tx, []*InsertMessageOptions{o}, nil)
					stored = len(ids)
				case "append":
					_, _, err = d.InsertMessage(ctx, tx, o, PendingUpload{
						AccountID: accountID, ContentHash: o.ContentHash, InstanceID: "test", Size: o.Size,
					})
				}
				if err != nil {
					return o, 0, err
				}
				return o, stored, tx.Commit(ctx)
			}

			_, stored, err := insert()
			require.NoError(t, err)
			require.Equal(t, 1, stored)

			o, stored, err := insert()
			if mode == "batch-import" {
				require.NoError(t, err)
				require.Zero(t, stored, "the duplicate was stored")
			} else {
				require.Error(t, err, "the duplicate was stored")
			}
			require.NotNil(t, o.PreservedUID, "a skipped duplicate was reported as stored under a new UID")

			var rows int
			var highest int64
			require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT count(*) FROM messages WHERE mailbox_id = $1", mailboxID).Scan(&rows))
			require.NoError(t, d.GetWritePool().QueryRow(ctx, "SELECT highest_uid FROM mailboxes WHERE id = $1", mailboxID).Scan(&highest))
			require.Equal(t, 1, rows)
			require.Equal(t, int64(7), highest, "a skipped duplicate used up a UID")
		})
	}
}
