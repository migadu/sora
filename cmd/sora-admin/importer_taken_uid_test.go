//go:build integration

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// takenUIDMaildir writes a Maildir whose INBOX holds the named messages and a
// dovecot-uidlist with the given header and UIDs. A message with UID 0 is not listed.
func takenUIDMaildir(t *testing.T, email, tag string, validity uint32, nextUID int, uids map[string]int) string {
	t.Helper()
	maildir := filepath.Join(t.TempDir(), "Maildir")
	for _, dir := range []string{"cur", "new", "tmp"} {
		require.NoError(t, os.MkdirAll(filepath.Join(maildir, dir), 0755))
	}
	var list strings.Builder
	fmt.Fprintf(&list, "3 V%d N%d\n", validity, nextUID)
	for name, uid := range uids {
		content := fmt.Sprintf("From: sender@example.com\r\nTo: %s\r\nSubject: %s %s\r\nMessage-ID: <%s-%s@example.com>\r\n\r\nBody %s %s\r\n",
			email, tag, name, tag, name, tag, name)
		require.NoError(t, os.WriteFile(filepath.Join(maildir, "cur", name+".eml:2,S"), []byte(content), 0644))
		if uid > 0 {
			fmt.Fprintf(&list, "%d :%s.eml\n", uid, name)
		}
	}
	require.NoError(t, os.WriteFile(filepath.Join(maildir, "dovecot-uidlist"), []byte(list.String()), 0644))
	return maildir
}

// inboxUIDs returns the UID of each live INBOX message by the last word of its subject.
func inboxUIDs(t *testing.T, rdb *resilient.ResilientDatabase, accountID int64) map[string]int64 {
	t.Helper()
	rows, err := rdb.GetOperationalDatabase().GetWritePool().Query(context.Background(), `
		SELECT m.subject, m.uid FROM messages m JOIN mailboxes mb ON mb.id = m.mailbox_id
		WHERE m.account_id = $1 AND mb.name = 'INBOX' AND m.expunged_at IS NULL`, accountID)
	require.NoError(t, err)
	defer rows.Close()
	uids := make(map[string]int64)
	for rows.Next() {
		var subject string
		var uid int64
		require.NoError(t, rows.Scan(&subject, &uid))
		fields := strings.Fields(subject)
		uids[fields[len(fields)-1]] = uid
	}
	require.NoError(t, rows.Err())
	return uids
}

// A second import brings UIDs the mailbox already has, under the UIDVALIDITY the first
// import gave it. Those messages were refused as failed with "preserved UID already in
// use", and with --batch-transaction took their whole batch with them.
//
// They are imported under the next free UID, and the summary counts them.
func TestImportTakenPreservedUIDGetsNewUID(t *testing.T) {
	if os.Getenv("SKIP_DB_TESTS") == "true" {
		t.Skip("Skipping database tests")
	}
	const validity = 424242

	for _, batchTx := range []bool{false, true} {
		mode := map[bool]string{false: "batch", true: "batch-transaction"}[batchTx]
		run := func(t *testing.T, rdb *resilient.ResilientDatabase, maildir, email string) (*Importer, string) {
			t.Helper()
			imp, err := NewImporter(context.Background(), maildir, email, 1, rdb, nil, ImporterOptions{
				TestMode: true, PreserveUIDs: true, BatchTransactionMode: batchTx,
			})
			require.NoError(t, err)
			t.Cleanup(func() { imp.Close() })
			out, err := runCapturingStdout(t, imp.Run)
			assert.NoError(t, err, "the import did not complete:\n%s", out)
			return imp, out
		}
		account := func(t *testing.T, rdb *resilient.ResilientDatabase, email string) int64 {
			t.Helper()
			address, err := server.NewAddress(email)
			require.NoError(t, err)
			id, err := rdb.GetAccountIDByAddressWithRetry(context.Background(), address.FullAddress())
			require.NoError(t, err)
			return id
		}

		// Import, delete everything over IMAP, import again from another source: the
		// deleted rows hold UIDs 1 to 3 until the cleaner purges them.
		t.Run(mode+"/over deleted messages", func(t *testing.T) {
			rdb := setupTestDatabase(t)
			defer rdb.Close()
			email := fmt.Sprintf("taken-uid-deleted-%d@example.com", time.Now().UnixNano())
			createTestAccount(t, rdb, email, "testpassword123")

			first, firstOut := run(t, rdb, takenUIDMaildir(t, email, "first", validity, 4, map[string]int{"a": 1, "b": 2, "c": 3}), email)
			require.Equal(t, int64(3), first.importedMessages)
			require.NotContains(t, firstOut, "new UID", "every message kept its UID")
			accountID := account(t, rdb, email)
			require.Equal(t, map[string]int64{"a": 1, "b": 2, "c": 3}, inboxUIDs(t, rdb, accountID))

			_, err := rdb.GetOperationalDatabase().GetWritePool().Exec(context.Background(), `
				UPDATE messages SET expunged_at = now(), expunged_modseq = nextval('messages_modseq')
				WHERE account_id = $1`, accountID)
			require.NoError(t, err)

			second, out := run(t, rdb, takenUIDMaildir(t, email, "second", validity, 4, map[string]int{"x": 1, "y": 2, "z": 3}), email)
			assert.Equal(t, int64(3), second.importedMessages)
			assert.Zero(t, second.failedMessages)
			assert.Contains(t, out, "Imported with a new UID: 3")

			uids := inboxUIDs(t, rdb, accountID)
			require.Len(t, uids, 3, "not every message was imported")
			var got []int64
			for _, uid := range uids {
				got = append(got, uid)
			}
			assert.ElementsMatch(t, []int64{4, 5, 6}, got)
		})

		// Sora delivered a message after the first pass, which took UID 3; so did
		// Dovecot. The final pass brings Dovecot's 3, 4 and 5 and a file the uidlist
		// does not name. 4 and 5 keep their UIDs; the other two go above them.
		t.Run(mode+"/over a delivered message", func(t *testing.T) {
			rdb := setupTestDatabase(t)
			defer rdb.Close()
			email := fmt.Sprintf("taken-uid-delivered-%d@example.com", time.Now().UnixNano())
			createTestAccount(t, rdb, email, "testpassword123")

			run(t, rdb, takenUIDMaildir(t, email, "first", validity, 3, map[string]int{"a": 1, "b": 2}), email)
			accountID := account(t, rdb, email)

			ctx := context.Background()
			d := rdb.GetOperationalDatabase()
			mb, err := rdb.GetMailboxByNameWithRetry(ctx, accountID, "INBOX")
			require.NoError(t, err)
			tx, err := d.GetWritePool().Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			hash := fmt.Sprintf("taken-uid-delivered-%d", accountID)
			_, uid, err := d.InsertMessage(ctx, tx, &db.InsertMessageOptions{
				AccountID: accountID, MailboxID: mb.ID, MailboxName: "INBOX", Subject: "delivered",
				MessageID: "<taken-uid-delivered@example.com>", ContentHash: hash,
				S3Domain: "example.com", S3Localpart: "taken-uid", Size: 512,
			}, db.PendingUpload{AccountID: accountID, ContentHash: hash, InstanceID: "test", Size: 512})
			require.NoError(t, err)
			require.NoError(t, tx.Commit(ctx))
			require.Equal(t, int64(3), uid)

			second, out := run(t, rdb, takenUIDMaildir(t, email, "second", validity, 6,
				map[string]int{"c": 3, "d": 4, "e": 5, "unlisted": 0}), email)
			assert.Equal(t, int64(4), second.importedMessages)
			assert.Zero(t, second.failedMessages)
			assert.Contains(t, out, "Imported with a new UID: 1", "only the message whose UID was taken lost its UID")

			uids := inboxUIDs(t, rdb, accountID)
			require.Len(t, uids, 7, "not every message was imported")
			assert.Equal(t, int64(3), uids["delivered"])
			assert.Equal(t, int64(4), uids["d"], "a free preserved UID was not kept")
			assert.Equal(t, int64(5), uids["e"], "a free preserved UID was not kept")
			assert.ElementsMatch(t, []int64{6, 7}, []int64{uids["c"], uids["unlisted"]})
		})
	}
}

// In batch transaction mode a dedup skip does not roll back the transaction.
// An exact duplicate must not reserve a fresh UID or report a collision.
func TestImportPreservedUIDRerunDoesNotAdvanceUIDNext(t *testing.T) {
	if os.Getenv("SKIP_DB_TESTS") == "true" {
		t.Skip("Skipping database tests")
	}
	rdb := setupTestDatabase(t)
	defer rdb.Close()
	ctx := context.Background()
	email := fmt.Sprintf("uid-rerun-%d@example.com", time.Now().UnixNano())
	createTestAccount(t, rdb, email, "testpassword123")
	for pass := 1; pass <= 2; pass++ {
		maildir := takenUIDMaildir(t, email, "same", 424242, 3, map[string]int{"a": 1, "b": 2})
		imp, err := NewImporter(ctx, maildir, email, 1, rdb, nil, ImporterOptions{
			TestMode: true, PreserveUIDs: true, BatchTransactionMode: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { imp.Close() })
		require.NoError(t, imp.Run())
		if pass == 2 {
			require.Equal(t, int64(2), imp.skippedMessages)
			require.Zero(t, imp.importedMessages)
			require.Zero(t, imp.newUIDMessages)
		}
		var highest int64
		require.NoError(t, rdb.GetOperationalDatabase().GetWritePool().QueryRow(ctx,
			"SELECT highest_uid FROM mailboxes WHERE account_id = $1 AND name = 'INBOX'", imp.user.AccountID()).Scan(&highest))
		require.Equal(t, int64(2), highest, "pass %d consumed UIDs for duplicate messages", pass)
	}
}
