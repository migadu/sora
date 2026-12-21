package db

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An insert may find the destination empty while its first writer is still
// uncommitted. Once that writer commits, its row and UIDVALIDITY must win.
func TestPreservedUIDWaitsForFirstWriter(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"single-import", "batch-import", "append"} {
		t.Run(mode, func(t *testing.T) {
			d, accountID, mailboxID := setupMessageTestDatabase(t)
			defer d.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			pool := d.GetWritePool()
			var original uint32
			require.NoError(t, pool.QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id=$1", mailboxID).Scan(&original))
			options := func(name string) *InsertMessageOptions {
				return &InsertMessageOptions{AccountID: accountID, MailboxID: mailboxID, MailboxName: "INBOX", S3Domain: "example.com", S3Localpart: "first-writer", Size: 100, ContentHash: "first-writer-" + name, MessageID: name + "@example.com"}
			}
			first, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer first.Rollback(ctx)
			_, uid, err := d.InsertMessageFromImporter(ctx, first, options("first"))
			require.NoError(t, err)
			require.Equal(t, int64(1), uid)

			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			writerPID, workerPID := int(first.Conn().PgConn().PID()), int(tx.Conn().PgConn().PID())
			o := options("second")
			wanted, other := uint32(1), original^1
			o.PreservedUID, o.PreservedUIDValidity = &wanted, &other
			done := make(chan error, 1)
			go func() {
				defer tx.Rollback(ctx)
				var err error
				switch mode {
				case "single-import":
					_, _, err = d.InsertMessageFromImporter(ctx, tx, o)
				case "batch-import":
					_, _, _, err = d.InsertMessagesBatch(ctx, tx, []*InsertMessageOptions{o}, nil)
				case "append":
					_, _, err = d.InsertMessage(ctx, tx, o, PendingUpload{AccountID: accountID, ContentHash: o.ContentHash, InstanceID: "test", Size: o.Size})
				}
				if err == nil {
					err = tx.Commit(ctx)
				}
				done <- err
			}()
			requireBlockedBy(t, ctx, d, workerPID, writerPID, done, "preserved UID insert")
			require.NoError(t, first.Commit(ctx))
			require.NoError(t, <-done)
			var after uint32
			var high int64
			require.NoError(t, pool.QueryRow(ctx, "SELECT uid_validity, highest_uid FROM mailboxes WHERE id=$1", mailboxID).Scan(&after, &high))
			require.Equal(t, original, after, "the import replaced UIDVALIDITY after the first delivery committed")
			require.Equal(t, int64(2), high)
		})
	}
}
