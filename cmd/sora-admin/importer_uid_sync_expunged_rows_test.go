//go:build integration

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/stretchr/testify/require"
)

// A mailbox whose messages were all deleted still holds their rows until the cleaner
// purges them. The UID synchronization before an import took it for empty and set
// highest_uid to Dovecot's next UID minus one, below UIDs those rows have. Every
// delivery into the mailbox then asked for a UID that is taken and failed with a UID
// conflict, and went on failing: the failed delivery rolls back, so highest_uid does
// not move past the rows.
//
// The mailbox is not empty: it keeps its UIDVALIDITY and its highest UID, and the
// next delivery gets the next free UID.
func TestImportUIDSyncLeavesMailboxWithExpungedRows(t *testing.T) {
	rdb := setupTestDatabase(t)
	defer rdb.Close()
	email := fmt.Sprintf("uidsyncexpunged-%d@example.com", time.Now().UnixNano())
	createTestAccount(t, rdb, email, "testpassword123")
	d := rdb.GetOperationalDatabase()
	pool := d.GetWritePool()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dir := t.TempDir()
	imp, err := NewImporter(ctx, dir, email, 1, rdb, nil, ImporterOptions{PreserveUIDs: true, TestMode: true})
	require.NoError(t, err)
	defer imp.Close()
	require.NoError(t, imp.lookupAccount())
	account := imp.user.AccountID()
	mb, err := imp.getOrCreateMailbox(ctx, account, "Old")
	require.NoError(t, err)

	deliver := func(n int) (int64, error) {
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		hash := fmt.Sprintf("uidsyncexpunged-%d-%d", mb.ID, n)
		opts := &db.InsertMessageOptions{
			AccountID: account, MailboxID: mb.ID, MailboxName: "Old", MessageID: fmt.Sprintf("<uidsync%d@example.com>", n),
			ContentHash: hash, S3Domain: "example.com", S3Localpart: "uidsyncexpunged", Size: 512,
		}
		_, uid, err := d.InsertMessage(ctx, tx, opts, db.PendingUpload{
			AccountID: account, ContentHash: hash, InstanceID: "test", Size: opts.Size,
		})
		if err != nil {
			return 0, err
		}
		return uid, tx.Commit(ctx)
	}
	for n := 1; n <= 3; n++ {
		uid, err := deliver(n)
		require.NoError(t, err)
		require.Equal(t, int64(n), uid)
	}
	// The user deletes everything; the rows wait for the cleaner.
	_, err = pool.Exec(ctx, `
		UPDATE messages SET expunged_at = now(), expunged_modseq = nextval('messages_modseq')
		WHERE mailbox_id = $1`, mb.ID)
	require.NoError(t, err)

	var original uint32
	require.NoError(t, pool.QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id = $1", mb.ID).Scan(&original))
	imp.dovecotUIDLists[filepath.Join(dir, ".Old")] = &DovecotUIDList{UIDValidity: original ^ 1, NextUID: 2}
	require.NoError(t, imp.syncMailboxState())

	var validity uint32
	var high int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT uid_validity, highest_uid FROM mailboxes WHERE id = $1", mb.ID).Scan(&validity, &high))
	require.Equal(t, original, validity, "UIDVALIDITY was replaced in a mailbox that still has message rows")
	require.Equal(t, int64(3), high, "highest_uid was set below UIDs the mailbox has used")

	uid, err := deliver(4)
	require.NoError(t, err, "delivery into the mailbox failed after the UID synchronization")
	require.Equal(t, int64(4), uid)
}
