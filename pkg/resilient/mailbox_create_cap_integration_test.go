//go:build integration

package resilient_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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

// An account already at the cap is refused without the per-account create lock, so
// deliveries for new +details do not queue on it, each holding a write connection.
// Here another transaction holds that lock throughout: the capped calls must still
// come back at once with ErrMailboxLimitReached, for a flat name and for a nested
// one whose missing levels do not fit. A create that fits still takes the lock.
func TestGetOrCreateMailboxByNameCappedWithRetry_RefusesAtCapWithoutLock(t *testing.T) {
	rdb := common.SetupTestDatabase(t)
	ctx := context.Background()

	account := common.CreateTestAccount(t, rdb)
	accountID, err := rdb.GetAccountIDByAddressWithRetry(ctx, account.Email)
	require.NoError(t, err)
	live := liveMailboxCount(t, rdb, accountID)

	holder, err := rdb.BeginTxWithRetry(ctx, pgx.TxOptions{})
	require.NoError(t, err)
	defer holder.Rollback(context.Background())
	_, err = holder.Exec(ctx, "SELECT pg_advisory_xact_lock($1::int4, hashint8($2::int8))",
		consts.SoraMailboxCreateLimitLockClassID, accountID)
	require.NoError(t, err)

	refusedPromptly := func(name string, limit int) {
		t.Helper()
		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		started := time.Now()
		_, err := rdb.GetOrCreateMailboxByNameCappedWithRetry(callCtx, accountID, name, limit)
		assert.ErrorIs(t, err, consts.ErrMailboxLimitReached, "%q with a cap of %d", name, limit)
		assert.Less(t, time.Since(started), 2*time.Second, "%q must not wait for the create lock", name)
	}
	refusedPromptly("at-cap", live)         // at the cap
	refusedPromptly("over-cap", live-1)     // over it
	refusedPromptly("nested/child", live+1) // two missing levels, room for one

	// An existing mailbox is found at the cap without the lock too.
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	inbox, err := rdb.GetOrCreateMailboxByNameCappedWithRetry(callCtx, accountID, consts.MailboxInbox, live)
	require.NoError(t, err)
	assert.Equal(t, consts.MailboxInbox, inbox.Name)

	// Below the cap the create waits for the lock, and goes ahead once it is free.
	done := make(chan error, 1)
	go func() {
		_, err := rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, "fits", live+1)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a create below the cap returned while the lock was held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	require.NoError(t, holder.Rollback(ctx))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the create below the cap did not finish after the lock was released")
	}
	assert.Equal(t, live+1, liveMailboxCount(t, rdb, accountID))
}
