//go:build integration

package common

import (
	"context"
	"testing"
	"time"

	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/resilient"
)

// InsertMailboxRow inserts a top-level mailbox row named name as it is, without the
// name check db.CreateMailbox applies, and returns its id. It is how a test gets a
// mailbox whose name no mailbox can have today ("", "x/", "x//y"): rows that IMAP
// CREATE, RENAME and Sieve fileinto :create made before they checked the name.
func InsertMailboxRow(t *testing.T, rdb *resilient.ResilientDatabase, accountID int64, name string) int64 {
	t.Helper()
	ctx := context.Background()
	pool := rdb.GetDatabase().GetWritePool()
	var id int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO mailboxes (account_id, name, uid_validity, subscribed, path)
		VALUES ($1, $2, $3, TRUE, '')
		RETURNING id`, accountID, name, time.Now().Unix()).Scan(&id); err != nil {
		t.Fatalf("insert mailbox row %q: %v", name, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mailboxes SET path = $1 WHERE id = $2`,
		helpers.GetMailboxPath("", id), id); err != nil {
		t.Fatalf("set the path of mailbox row %q: %v", name, err)
	}
	return id
}
