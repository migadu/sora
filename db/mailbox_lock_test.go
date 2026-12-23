package db

import (
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// TestLockMailboxMetricCardinalityIsBounded ensures LockMailbox does not add a
// metric series per mailbox: every series created here is retained by the
// process registry for its entire lifetime.
func TestLockMailboxMetricCardinalityIsBounded(t *testing.T) {
	db := &Database{}

	// Deltas, not absolutes: the histogram is a package global shared with the
	// other tests in this binary.
	before := testutil.CollectAndCount(mailboxLockWaitDuration)

	const mailboxes = 1000
	for id := int64(1); id <= mailboxes; id++ {
		unlock := db.LockMailbox(id)
		unlock()
	}

	after := testutil.CollectAndCount(mailboxLockWaitDuration)
	if delta := after - before; delta > 1 {
		t.Fatalf("LockMailbox over %d mailboxes added %d metric series (before=%d, after=%d); series count must not scale with the number of mailboxes",
			mailboxes, delta, before, after)
	}
}

// TestLockMailboxKeepsNoUnusedLocks ensures the lock table does not grow with the
// number of mailboxes: a lock goes with its last user, and not before.
func TestLockMailboxKeepsNoUnusedLocks(t *testing.T) {
	db := &Database{}

	unlockFirst := db.LockMailbox(7)
	second := make(chan func())
	go func() { second <- db.LockMailbox(7) }()
	waitForLockUsers(t, db, 7, 2)

	unlockFirst()
	unlockSecond := <-second
	if got := lockUsers(db, 7); got != 1 {
		t.Fatalf("mailbox 7 has %d lock users while its second holder holds it, want 1", got)
	}
	unlockSecond()

	for id := int64(1); id <= 1000; id++ {
		db.LockMailbox(id)()
	}
	if len(db.mailboxLocks) != 0 {
		t.Fatalf("%d locks are kept with no user", len(db.mailboxLocks))
	}
}

// TestLockMailboxDoesNotBlockOtherMailboxes ensures that a held lock, which an insert
// keeps while it waits to be retried, stalls its own mailbox only. The locks used to be a
// table of 1024, indexed by the mailbox ID modulo its size.
func TestLockMailboxDoesNotBlockOtherMailboxes(t *testing.T) {
	db := &Database{}
	defer db.LockMailbox(1)()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for id := int64(2); id <= 4096; id++ {
			db.LockMailbox(id)()
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("another mailbox waits for the lock of mailbox 1")
	}
}

func lockUsers(db *Database, mailboxID int64) int {
	db.mailboxLocksMu.Lock()
	defer db.mailboxLocksMu.Unlock()
	if lock := db.mailboxLocks[mailboxID]; lock != nil {
		return lock.users
	}
	return 0
}

func waitForLockUsers(t *testing.T, db *Database, mailboxID int64, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for lockUsers(db, mailboxID) != want {
		if time.Now().After(deadline) {
			t.Fatalf("mailbox %d has %d lock users, want %d", mailboxID, lockUsers(db, mailboxID), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestLockMailboxSerializesSameMailbox ensures the per-mailbox exclusion the
// lock exists for, also while its table entry comes and goes.
func TestLockMailboxSerializesSameMailbox(t *testing.T) {
	db := &Database{}

	const goroutines = 8
	const increments = 500

	var wg sync.WaitGroup
	counter := 0
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < increments; j++ {
				unlock := db.LockMailbox(42)
				counter++
				unlock()
			}
		}()
	}
	wg.Wait()

	if len(db.mailboxLocks) != 0 {
		t.Errorf("%d locks are kept with no user", len(db.mailboxLocks))
	}
	if counter != goroutines*increments {
		t.Fatalf("counter = %d, want %d: LockMailbox did not serialize access to the same mailbox", counter, goroutines*increments)
	}
}
