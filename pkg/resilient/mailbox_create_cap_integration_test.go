//go:build integration

package resilient_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func liveMailboxCount(t *testing.T, rdb *resilient.ResilientDatabase, accountID int64) int {
	t.Helper()
	var n int
	require.NoError(t, rdb.QueryRowWithRetry(context.Background(),
		"SELECT COUNT(*) FROM mailboxes WHERE account_id = $1 AND deleted_at IS NULL", accountID).Scan(&n))
	return n
}

// TestGetOrCreateMailboxByNameCappedWithRetry: the get-or-create behind a Sieve
// fileinto :create at delivery creates a mailbox only while the account has fewer
// than the cap. Through the built-in default script any sender picks the name (the
// recipient's +detail), so without the cap every distinct detail added a mailbox.
// A mailbox that already exists is still found at or over the cap.
func TestGetOrCreateMailboxByNameCappedWithRetry(t *testing.T) {
	rdb := common.SetupTestDatabase(t)
	ctx := context.Background()

	account := common.CreateTestAccount(t, rdb)
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	require.NoError(t, err)

	limit := liveMailboxCount(t, rdb, accountID) + 1 // the account is one below the cap

	created, err := rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, "first", limit)
	require.NoError(t, err, "one below the cap, the mailbox must be created")
	assert.Equal(t, "first", created.Name)
	assert.Equal(t, limit, liveMailboxCount(t, rdb, accountID))

	for _, name := range []string{"second", "third", "nested/child"} {
		_, err := rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, name, limit)
		assert.ErrorIs(t, err, consts.ErrMailboxLimitReached, "at the cap, %q must not be created", name)
	}
	assert.Equal(t, limit, liveMailboxCount(t, rdb, accountID), "nothing may be created at the cap")
	for _, name := range []string{"second", "third", "nested", "nested/child"} {
		_, err := rdb.GetMailboxByNameWithRetry(ctx, accountID, name)
		assert.ErrorIs(t, err, consts.ErrMailboxNotFound, "%q must not exist", name)
	}

	// An existing mailbox is used at the cap, in any case spelling.
	again, err := rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, "FIRST", limit)
	require.NoError(t, err, "an existing mailbox must be found at the cap")
	assert.Equal(t, created.ID, again.ID)

	// And over it (the cap lowered below the current count).
	again, err = rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, "first", 1)
	require.NoError(t, err, "an existing mailbox must be found over the cap")
	assert.Equal(t, created.ID, again.ID)

	// The uncapped get-or-create (importer) is not limited.
	_, err = rdb.GetOrCreateMailboxByNameWithRetry(ctx, accountID, "imported")
	require.NoError(t, err)
}

// A nested name whose parents are missing creates several mailboxes; it is created
// only when all of them fit below the cap, so the cap is never exceeded.
func TestGetOrCreateMailboxByNameCappedWithRetry_NestedNeverExceeds(t *testing.T) {
	rdb := common.SetupTestDatabase(t)
	ctx := context.Background()

	account := common.CreateTestAccount(t, rdb)
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	require.NoError(t, err)

	limit := liveMailboxCount(t, rdb, accountID) + 2
	_, err = rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, "a/b/c", limit)
	assert.ErrorIs(t, err, consts.ErrMailboxLimitReached, "three new mailboxes do not fit in two")
	_, err = rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, "a/b", limit)
	require.NoError(t, err, "two new mailboxes fit in two")
	assert.Equal(t, limit, liveMailboxCount(t, rdb, accountID))

	// Existing parents, in any case spelling, are not counted again.
	_, err = rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, "A/B/c", limit+1)
	require.NoError(t, err, "with a and a/b in place, a/b/c needs one more")
	assert.Equal(t, limit+1, liveMailboxCount(t, rdb, accountID))
}

// Concurrent deliveries of distinct names never take the account past the cap:
// the count and the insert are serialised per account.
func TestGetOrCreateMailboxByNameCappedWithRetry_Concurrent(t *testing.T) {
	rdb := common.SetupTestDatabase(t)
	ctx := context.Background()

	account := common.CreateTestAccount(t, rdb)
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	require.NoError(t, err)

	const room = 5
	limit := liveMailboxCount(t, rdb, accountID) + room

	const workers = 20
	var (
		wg               sync.WaitGroup
		mu               sync.Mutex
		createdN, capped int
		others           []error
	)
	start := make(chan struct{})
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, fmt.Sprintf("concurrent-%d", i), limit)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				createdN++
			case errors.Is(err, consts.ErrMailboxLimitReached):
				capped++
			default:
				others = append(others, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	require.Empty(t, others, "no call may fail for another reason")
	assert.Equal(t, room, createdN, "exactly the room below the cap is created")
	assert.Equal(t, workers-room, capped)
	assert.Equal(t, limit, liveMailboxCount(t, rdb, accountID), "the cap must never be exceeded")
}
