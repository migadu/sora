//go:build integration

package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A failed completion mark counts the message as failed. The summary's
// count of imports with a new UID must remain a subset of successful imports.
func TestNewUIDCountAfterSQLiteMarkFailure(t *testing.T) {
	rdb := setupTestDatabase(t)
	defer rdb.Close()
	email := fmt.Sprintf("uid-mark-%d@example.com", time.Now().UnixNano())
	createTestAccount(t, rdb, email, "testpassword123")
	makeImport := func(tag string) *Importer {
		maildir := takenUIDMaildir(t, email, tag, 424242, 2, map[string]int{"a": 1})
		imp, err := NewImporter(context.Background(), maildir, email, 1, rdb, nil, ImporterOptions{TestMode: true, PreserveUIDs: true})
		require.NoError(t, err)
		t.Cleanup(func() { imp.Close() })
		return imp
	}
	first := makeImport("first")
	require.NoError(t, first.Run())
	require.Equal(t, int64(1), first.importedMessages)
	second := makeImport("second")
	installSQLiteMarkFailureTrigger(t, second)
	out, err := runCapturingStdout(t, second.Run)
	require.ErrorContains(t, err, "1 failed messages")
	require.Equal(t, int64(1), second.failedMessages)
	require.Zero(t, second.importedMessages)
	require.Zero(t, second.newUIDMessages, out)
	require.NotContains(t, out, "Imported with a new UID")
}
