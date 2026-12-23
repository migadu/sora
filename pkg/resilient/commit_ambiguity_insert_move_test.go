//go:build integration

package resilient

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/db"
)

// insertWithoutMessageID stores a message that has no Message-ID, which is what makes a
// second attempt a second message: InsertMessage recognizes nothing about it.
func insertWithoutMessageID(rdb *ResilientDatabase, f copyFixture) (int64, int64, error) {
	hash := strings.Repeat("0", 32) + fmt.Sprintf("%032x", time.Now().UnixNano())
	var body imap.BodyStructure = &imap.BodyStructureSinglePart{Type: "text", Subtype: "plain"}
	return rdb.InsertMessageWithRetry(context.Background(), &db.InsertMessageOptions{
		AccountID: f.accountID, MailboxID: f.destID, MailboxName: "DEST",
		S3Domain: "example.com", S3Localpart: "user", ContentHash: hash,
		InternalDate: time.Now(), Size: 100, BodyStructure: &body,
	}, db.PendingUpload{InstanceID: "test-instance", ContentHash: hash, Size: 100, AccountID: f.accountID})
}

// An APPEND or a delivery whose COMMIT was applied, but whose acknowledgement was lost,
// was answered with an error. The client sent the message again, and without a
// Message-ID or a delivery hash to recognize it by, it was stored twice.
func TestInsertMessageIsReportedStoredWhenCommitAckLost(t *testing.T) {
	cfg := testDatabaseConfig()
	plain := newTestPool(t, cfg, nil)
	fixture := newCopyFixture(t, plain, 0)

	var armed, fired atomic.Bool
	rdb := newTestResilientDatabase(cfg, newFaultyPool(t, cfg, &armed, &fired))
	armed.Store(true)
	id, uid, err := insertWithoutMessageID(rdb, fixture)
	if !fired.Load() {
		t.Fatal("fault was never injected")
	}
	if err != nil {
		t.Fatalf("a message that was stored is reported as failed: %v", err)
	}

	var storedUID int64
	if err := plain.QueryRow(context.Background(), `SELECT uid FROM messages WHERE id = $1`, id).Scan(&storedUID); err != nil {
		t.Fatalf("look up the reported message: %v", err)
	}
	if uid != storedUID || uid == 0 {
		t.Errorf("reported UID %d, stored UID %d", uid, storedUID)
	}
}

// A MOVE whose COMMIT was applied, but whose acknowledgement was lost, was answered NO
// although the messages had moved: the client lost track of them without a COPYUID.
func TestMoveMessagesIsReportedDoneWhenCommitAckLost(t *testing.T) {
	for _, sameMailbox := range []bool{false, true} {
		t.Run(fmt.Sprintf("same mailbox %v", sameMailbox), func(t *testing.T) {
			const messageCount = 3
			cfg := testDatabaseConfig()
			plain := newTestPool(t, cfg, nil)
			fixture := newCopyFixture(t, plain, messageCount)
			dest := fixture.destID
			if sameMailbox {
				dest = fixture.srcID
			}

			var armed, fired atomic.Bool
			rdb := newTestResilientDatabase(cfg, newFaultyPool(t, cfg, &armed, &fired))
			uids := []imap.UID{1, 2, 3}
			armed.Store(true)
			moved, err := rdb.MoveMessagesWithRetry(context.Background(), &uids, fixture.srcID, dest,
				fixture.accountID, "example.com", "user", "test-instance", nil, nil, nil)
			if !fired.Load() {
				t.Fatal("fault was never injected")
			}
			if err != nil {
				t.Fatalf("a move that was applied is reported as failed: %v", err)
			}
			if len(moved) != messageCount {
				t.Errorf("move reports %d UIDs, want %d", len(moved), messageCount)
			}
			for source, uid := range moved {
				var live bool
				if err := plain.QueryRow(context.Background(),
					`SELECT expunged_at IS NULL FROM messages WHERE mailbox_id = $1 AND uid = $2`, dest, uid).Scan(&live); err != nil || !live {
					t.Errorf("UID %d was moved to %d, which is not there: live %v, %v", source, uid, live, err)
				}
			}
			if n := countLiveMessages(t, plain, dest); n != messageCount {
				t.Errorf("destination has %d messages, want %d", n, messageCount)
			}
		})
	}
}

// When the COMMIT never reached the server the write is gone, and saying it was done
// would lose the message: the client deletes its copy on OK.
func TestInsertAndMoveAreNotReportedDoneWhenCommitLost(t *testing.T) {
	const messageCount = 3
	cfg := testDatabaseConfig()
	plain := newTestPool(t, cfg, nil)
	fixture := newCopyFixture(t, plain, messageCount)

	var armed, fired atomic.Bool
	rdb := newTestResilientDatabase(cfg, newCommitFaultPool(t, cfg, &armed, &fired, true))

	armed.Store(true)
	if _, uid, err := insertWithoutMessageID(rdb, fixture); !errors.Is(err, ErrCommitOutcomeUnknown) || uid != 0 {
		t.Errorf("insert = UID %d, %v; want ErrCommitOutcomeUnknown", uid, err)
	}
	if !fired.Swap(false) {
		t.Fatal("fault was never injected into the insert")
	}

	uids := []imap.UID{1, 2, 3}
	armed.Store(true)
	if moved, err := rdb.MoveMessagesWithRetry(context.Background(), &uids, fixture.srcID, fixture.destID,
		fixture.accountID, "example.com", "user", "test-instance", nil, nil, nil); !errors.Is(err, ErrCommitOutcomeUnknown) || moved != nil {
		t.Errorf("move = %v, %v; want ErrCommitOutcomeUnknown", moved, err)
	}
	if !fired.Load() {
		t.Fatal("fault was never injected into the move")
	}

	if n := countLiveMessages(t, plain, fixture.srcID); n != messageCount {
		t.Errorf("source has %d messages, want all %d", n, messageCount)
	}
	if n := countLiveMessages(t, plain, fixture.destID); n != 0 {
		t.Errorf("destination has %d messages, want none", n)
	}
}
