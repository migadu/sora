//go:build integration

package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/stretchr/testify/require"
)

// Make the importer wait behind a writer that has already locked the mailbox.
// Its decision to replace UIDVALIDITY must reflect what that writer committed.
func TestImportUIDSyncWaitsForMailboxWriter(t *testing.T) {
	rdb := setupTestDatabase(t)
	defer rdb.Close()
	email := "mailboxsync@example.com"
	createTestAccount(t, rdb, email, "testpassword123")
	d := rdb.GetOperationalDatabase()
	pool := d.GetWritePool()

	for _, op := range []string{"delete", "append", "rollback"} {
		t.Run(op, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			dir := t.TempDir()
			imp, err := NewImporter(ctx, dir, email, 1, rdb, nil, ImporterOptions{PreserveUIDs: true, TestMode: true})
			require.NoError(t, err)
			defer imp.Close()
			require.NoError(t, imp.lookupAccount())
			account := imp.user.AccountID()
			mb, err := imp.getOrCreateMailbox(ctx, account, op)
			require.NoError(t, err)
			var original uint32
			require.NoError(t, pool.QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id=$1", mb.ID).Scan(&original))
			list := &DovecotUIDList{UIDValidity: original ^ 1, NextUID: 99}
			imp.dovecotUIDLists[filepath.Join(dir, "."+op)] = list

			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			if op == "append" {
				opts := &db.InsertMessageOptions{
					AccountID: account, MailboxID: mb.ID, MailboxName: op, MessageID: "<append@example.com>",
					ContentHash: "append", S3Domain: "example.com", S3Localpart: "mailboxsync", Size: 512,
				}
				_, _, err := d.InsertMessage(ctx, tx, opts, db.PendingUpload{
					AccountID: account, ContentHash: opts.ContentHash, InstanceID: "test", Size: opts.Size,
				})
				require.NoError(t, err)
			} else {
				require.NoError(t, d.SoftDeleteMailbox(ctx, tx, mb.ID, account))
			}

			pid := tx.Conn().PgConn().PID()
			done := make(chan error, 1)
			go func() { done <- imp.syncMailboxState() }()
			require.Eventually(t, func() bool {
				var waiting bool
				err := pool.QueryRow(ctx, `
					SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))
				`, pid).Scan(&waiting)
				return err == nil && waiting
			}, 5*time.Second, 10*time.Millisecond)
			if op == "rollback" {
				require.NoError(t, tx.Rollback(ctx))
			} else {
				require.NoError(t, tx.Commit(ctx))
			}
			syncErr := <-done
			var validity uint32
			var high int64
			var deleted bool
			require.NoError(t, pool.QueryRow(ctx, `
				SELECT uid_validity, highest_uid, deleted_at IS NOT NULL FROM mailboxes WHERE id=$1
			`, mb.ID).Scan(&validity, &high, &deleted))
			require.Equal(t, op == "delete", deleted)
			switch op {
			case "delete":
				require.Equal(t, original, validity)
				require.Zero(t, high)
				require.ErrorIs(t, syncErr, consts.ErrMailboxNotFound)
			case "append":
				require.NoError(t, syncErr)
				require.Equal(t, original, validity)
				require.Equal(t, int64(1), high)
			case "rollback":
				require.NoError(t, syncErr)
				require.Equal(t, list.UIDValidity, validity)
				require.Equal(t, int64(98), high)
			}
		})
	}
}
