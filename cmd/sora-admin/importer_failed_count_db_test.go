//go:build integration

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With --batch-transaction a batch is stored or rolled back as a whole. A preserved UID
// the mailbox already uses used to abort the PostgreSQL transaction and with it the
// whole batch (#546). The message now gets the next free UID, so the batch is stored:
// each message is counted once, as imported. What an aborted batch counts is covered
// by TestBatchTxAbortCounts.
func TestImportBatchTransactionCountsEachMessageOnce(t *testing.T) {
	if os.Getenv("SKIP_DB_TESTS") == "true" {
		t.Skip("Skipping database tests")
	}

	rdb := setupTestDatabase(t)
	defer rdb.Close()

	ctx := context.Background()
	email := fmt.Sprintf("batch-tx-count-%d@example.com", time.Now().UnixNano())
	createTestAccount(t, rdb, email, "testpassword123")

	maildirPath := filepath.Join(t.TempDir(), "Maildir")
	for _, dir := range []string{"cur", "new", "tmp"} {
		require.NoError(t, os.MkdirAll(filepath.Join(maildirPath, dir), 0755))
	}
	// The uidlist gives both files UID 10: the second cannot keep it.
	require.NoError(t, os.WriteFile(filepath.Join(maildirPath, "dovecot-uidlist"),
		[]byte("3 V5555555555 N11\n10 :a.eml\n10 :b.eml\n"), 0644))
	for _, name := range []string{"a", "b"} {
		content := fmt.Sprintf("From: sender@example.com\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: <%s@example.com>\r\n\r\nBody %s\r\n", email, name, name, name)
		require.NoError(t, os.WriteFile(filepath.Join(maildirPath, "cur", name+".eml:2,S"), []byte(content), 0644))
	}

	importer, err := NewImporter(ctx, maildirPath, email, 1, rdb, nil, ImporterOptions{
		TestMode:             true,
		PreserveUIDs:         true,
		BatchTransactionMode: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { importer.Close() })

	require.NoError(t, importer.Run())
	assert.Equal(t, int64(2), importer.importedMessages)
	assert.Zero(t, importer.failedMessages)
	assert.Zero(t, importer.skippedMessages)
	assert.Empty(t, importer.failedPaths)
	assert.Equal(t, int64(1), importer.newUIDMessages, "one message could not keep its UID")

	address, err := server.NewAddress(email)
	require.NoError(t, err)
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, address.FullAddress())
	require.NoError(t, err)
	rows, err := rdb.GetOperationalDatabase().ReadPool.Query(ctx,
		`SELECT uid FROM messages WHERE account_id = $1 ORDER BY uid`, accountID)
	require.NoError(t, err)
	uids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	require.NoError(t, err)
	assert.Equal(t, []int64{10, 11}, uids, "one message keeps UID 10, the other gets the next free UID")
}
