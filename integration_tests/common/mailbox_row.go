//go:build integration

package common

import (
	"testing"

	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/testutils"
)

// InsertMailboxRow inserts a top-level mailbox row named name as it is, without the
// name check db.CreateMailbox applies and past the mailboxes_name_valid constraint
// (testutils.InsertLegacyMailboxRow), and returns its id. It is how a test gets a
// mailbox whose name no mailbox can have today ("", "x/", "x//y"): rows that IMAP
// CREATE, RENAME and Sieve fileinto :create made before they checked the name.
func InsertMailboxRow(t *testing.T, rdb *resilient.ResilientDatabase, accountID int64, name string) int64 {
	t.Helper()
	return testutils.InsertLegacyMailboxRow(t, rdb.GetDatabase().GetWritePool(), accountID, name)
}
