package db

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/consts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The writer resolved the destination before DELETE. It must check the very
// same row again after waiting for DELETE, even if the name is already reused.
func TestMailboxWriteWaitsForDelete(t *testing.T) {
	d, account, email, inbox, _ := setupRestoreTestDatabase(t)
	source := insertTestMessage(t, d, account, inbox, "INBOX", "source", "<source@example.com>")
	pool := d.GetWritePool()

	for _, op := range []string{"append", "import", "batch", "preserved", "copy", "move", "restore", "rollback"} {
		t.Run(op, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			dest := createPurgeTestMailbox(t, d, account, op)
			var expunged int64
			if op == "restore" {
				expunged = insertTestMessage(t, d, account, dest, op, "restore", "<restore@example.com>")
				expungeMessage(t, d, dest, 1)
			}

			del, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer del.Rollback(context.Background())
			require.NoError(t, d.SoftDeleteMailbox(ctx, del, dest, account))
			pid := del.Conn().PgConn().PID()

			var assigned []int64
			write := func(tx pgx.Tx) error {
				opts := &InsertMessageOptions{
					AccountID: account, MailboxID: dest, MailboxName: op, MessageID: "<delivery@example.com>",
					ContentHash: "hash-" + op, S3Domain: "example.com", S3Localpart: "test", Size: 512,
				}
				upload := PendingUpload{AccountID: account, ContentHash: opts.ContentHash, InstanceID: "test", Size: opts.Size}
				uids := []imap.UID{1}
				uid := uint32(42)
				switch op {
				case "append":
					_, _, err := d.InsertMessage(ctx, tx, opts, upload)
					return err
				case "import":
					opts.PreservedUID = &uid
					_, _, err := d.InsertMessageFromImporter(ctx, tx, opts)
					return err
				case "batch":
					_, _, _, err := d.InsertMessagesBatch(ctx, tx, []*InsertMessageOptions{opts}, []PendingUpload{upload})
					return err
				case "preserved":
					opts.PreservedUID = &uid
					_, _, _, err := d.InsertMessagesFromImporterBatch(ctx, tx, []*InsertMessageOptions{opts})
					return err
				case "rollback":
					// A rolled-back delete leaves a live destination. A mixed
					// batch keeps its imported UID and allocates above it.
					next := *opts
					next.MessageID, next.ContentHash = "<next@example.com>", "hash-next"
					opts.PreservedUID = &uid
					_, got, _, err := d.InsertMessagesFromImporterBatch(ctx, tx, []*InsertMessageOptions{opts, &next})
					assigned = got
					return err
				case "copy":
					_, _, err := d.CopyMessages(ctx, tx, &uids, inbox, dest, account, "example.com", "test", "test", nil, nil)
					return err
				case "move":
					_, err := d.MoveMessages(ctx, tx, &uids, inbox, dest, account, "example.com", "test", "test", nil, nil)
					return err
				case "restore":
					_, err := d.RestoreMessages(ctx, tx, RestoreMessagesParams{Email: email, MessageIDs: []int64{expunged}})
					return err
				}
				panic(op)
			}

			done := make(chan error, 1)
			go func() { done <- pgx.BeginFunc(ctx, pool, write) }()
			waitForBlockedOn(t, d, int(pid))
			if op == "rollback" {
				require.NoError(t, del.Rollback(ctx))
				require.NoError(t, <-done)
				require.Equal(t, []int64{42, 43}, assigned)
				return
			}
			require.NoError(t, d.CreateMailbox(ctx, del, account, op, nil))
			require.NoError(t, del.Commit(ctx))
			assert.ErrorIs(t, <-done, consts.ErrMailboxNotFound)

			var live int
			require.NoError(t, pool.QueryRow(ctx, `
				SELECT count(*) FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
				WHERE b.account_id = $1 AND b.name = $2 AND m.expunged_at IS NULL`,
				account, op).Scan(&live))
			assert.Zero(t, live, "no delivery to the deleted mailbox or its replacement")
			if op == "move" {
				var intact bool
				require.NoError(t, pool.QueryRow(ctx, `
					SELECT expunged_at IS NULL FROM messages WHERE id = $1`, source).Scan(&intact))
				assert.True(t, intact, "a failed move must keep its source")
			}
		})
	}
}

// Batch deduplication can finish before allocating any UIDs. The copy left
// behind for the cleaner must not count as a successful delivery.
func TestDuplicateBatchAfterMailboxDelete(t *testing.T) {
	d, account, _, _, _ := setupRestoreTestDatabase(t)
	ctx := context.Background()
	dest := createPurgeTestMailbox(t, d, account, "Work")
	opts := &InsertMessageOptions{
		AccountID: account, MailboxID: dest, MailboxName: "Work", MessageID: "<batch@example.com>",
		ContentHash: "batch", S3Domain: "example.com", S3Localpart: "test", Size: 512,
	}
	upload := PendingUpload{AccountID: account, ContentHash: opts.ContentHash, InstanceID: "test", Size: opts.Size}
	deliver := func(tx pgx.Tx) error {
		_, _, _, err := d.InsertMessagesBatch(ctx, tx, []*InsertMessageOptions{opts}, []PendingUpload{upload})
		return err
	}
	pool := d.GetWritePool()
	require.NoError(t, pgx.BeginFunc(ctx, pool, deliver))
	require.NoError(t, pgx.BeginFunc(ctx, pool, deliver))
	require.NoError(t, d.DeleteMailboxForUser(ctx, account, "Work"))
	require.ErrorIs(t, pgx.BeginFunc(ctx, pool, deliver), consts.ErrMailboxNotFound)
}
