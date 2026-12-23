package db

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/migadu/go-imap"
)

// restoreExpunged inserts a message, expunges it, runs between, and restores the message.
// It returns the message's account and content hash.
func restoreExpunged(t *testing.T, d *Database, between func(exec func(sql string, args ...any), account int64, hash string)) (int64, string) {
	t.Helper()
	ctx := context.Background()
	unique := time.Now().UnixNano()
	email := fmt.Sprintf("restore-pending-%d@example.com", unique)
	hash := fmt.Sprintf("%064x", unique)

	tx, err := d.GetWritePool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	accountID, err := d.CreateAccount(ctx, tx, CreateAccountRequest{
		Email: email, Password: "password", IsPrimary: true, HashType: "bcrypt",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CreateDefaultMailboxes(ctx, tx, accountID); err != nil {
		t.Fatal(err)
	}
	var inboxID int64
	if err := tx.QueryRow(ctx, `SELECT id FROM mailboxes WHERE account_id = $1 AND name = 'INBOX'`, accountID).Scan(&inboxID); err != nil {
		t.Fatal(err)
	}
	msgID, uid, err := d.InsertMessage(ctx, tx, &InsertMessageOptions{
		AccountID: accountID, MailboxID: inboxID, MailboxName: "INBOX",
		S3Domain: "example.com", S3Localpart: "restore", ContentHash: hash,
		MessageID:    fmt.Sprintf("restore-pending-%d@example.com", unique),
		InternalDate: time.Now(), Size: 128, Subject: "Restore", PlaintextBody: "searchable text",
	}, PendingUpload{InstanceID: "original-node", ContentHash: hash, Size: 128, AccountID: accountID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExpungeMessageUIDs(ctx, tx, inboxID, imap.UID(uid)); err != nil {
		t.Fatal(err)
	}
	between(func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}, accountID, hash)
	restored, err := d.RestoreMessages(ctx, tx, RestoreMessagesParams{Email: email, MessageIDs: []int64{msgID}})
	if err != nil {
		t.Fatal(err)
	}
	if restored != 1 {
		t.Fatalf("restored %d messages, want 1", restored)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return accountID, hash
}

// A restored message whose body is not uploaded needs a pending upload: without one,
// readers take the body for lost and CleanupFailedUploads deletes the message again.
func TestRestoreMessagesStagesMissingUpload(t *testing.T) {
	if testing.Short() {
		t.Skip("database test")
	}
	d := setupTestDatabase(t)
	defer d.Close()

	// Far in the future, so that no uploader of another test was seen later.
	lastSeen := fmt.Sprintf("last-seen-uploader-%d", time.Now().UnixNano())
	heartbeat := func(exec func(string, ...any)) {
		exec(`INSERT INTO instance_heartbeats (instance_id, last_seen) VALUES ($1, now() + interval '1 day')`, lastSeen)
	}
	const dropPending = `DELETE FROM pending_uploads WHERE content_hash = $1 AND account_id = $2`

	for _, tc := range []struct {
		name    string
		between func(exec func(string, ...any), account int64, hash string)
		want    string // the instance of the pending upload, "" for none
	}{
		{"missing, goes to the uploader seen last", func(exec func(string, ...any), account int64, hash string) {
			heartbeat(exec)
			exec(dropPending, hash, account)
		}, lastSeen},
		{"present, stays with its own uploader", func(func(string, ...any), int64, string) {}, "original-node"},
		{"uploaded, needs none", func(exec func(string, ...any), account int64, hash string) {
			exec(dropPending, hash, account)
			exec(`UPDATE messages SET uploaded = TRUE WHERE content_hash = $1 AND account_id = $2`, hash, account)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account, hash := restoreExpunged(t, d, tc.between)
			var instance string
			var size int64
			err := d.GetWritePool().QueryRow(context.Background(), `
				SELECT COALESCE(max(instance_id), ''), COALESCE(max(size), 0) FROM pending_uploads
				WHERE content_hash = $1 AND account_id = $2`, hash, account).Scan(&instance, &size)
			if err != nil {
				t.Fatal(err)
			}
			if instance != tc.want {
				t.Errorf("pending upload belongs to %q, want %q", instance, tc.want)
			}
			if tc.want != "" && size != 128 {
				t.Errorf("pending upload has size %d, want the message's 128", size)
			}
		})
	}
	if _, err := d.GetWritePool().Exec(context.Background(), `DELETE FROM instance_heartbeats WHERE instance_id = $1`, lastSeen); err != nil {
		t.Error(err)
	}
}

// The sweep of orphaned search data must leave an expunged message's alone for as long as
// the message can be restored: a restore does not recreate it.
func TestRestoredMessageKeepsItsSearchData(t *testing.T) {
	if testing.Short() {
		t.Skip("database test")
	}
	d := setupTestDatabase(t)
	defer d.Close()
	ctx := context.Background()

	account, hash := restoreExpunged(t, d, func(exec func(string, ...any), account int64, hash string) {})
	count := func() (n int) {
		t.Helper()
		if err := d.GetWritePool().QueryRow(ctx,
			`SELECT count(*) FROM messages_fts_v2 WHERE content_hash = $1 AND account_id = $2`, hash, account).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 1 {
		t.Fatal("the restored message has no search data")
	}

	// Expunged again: the sweep is handed the pair and must refuse it.
	tx, err := d.GetWritePool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE messages SET expunged_at = now() WHERE content_hash = $1 AND account_id = $2`, hash, account); err != nil {
		t.Fatal(err)
	}
	if n, err := d.DeleteMessagesFTSByKeyBatch(ctx, tx, []FTSKey{{ContentHash: hash, AccountID: account}}); err != nil || n != 0 {
		t.Errorf("the sweep deleted %d rows of a restorable message, %v", n, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if count() != 1 {
		t.Error("the search data of a restorable message is gone")
	}
}
