//go:build integration

package resilient

import (
	"context"
	"errors"
	"fmt"
	"net"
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

// A sequence value is durable only once a later commit is flushed: after a crash,
// PostgreSQL can give the ids of a lost transaction to another one. The rows of that one
// are no proof that the lost one was applied. Saying so would lose the message.
func TestLostCommitIsNotProvenByRowsThatGotItsIDs(t *testing.T) {
	const messageCount = 3
	cfg := testDatabaseConfig()
	plain := newTestPool(t, cfg, nil)
	ctx := context.Background()

	uids := []imap.UID{1, 2, 3}
	for name, tc := range map[string]struct {
		rows  int
		write func(rdb *ResilientDatabase, f copyFixture) error
	}{
		"insert": {1, func(rdb *ResilientDatabase, f copyFixture) error {
			_, _, err := insertWithoutMessageID(rdb, f)
			return err
		}},
		"move": {messageCount, func(rdb *ResilientDatabase, f copyFixture) error {
			_, err := rdb.MoveMessagesWithRetry(ctx, &uids, f.srcID, f.destID, f.accountID,
				"example.com", "user", "test-instance", nil, nil, nil)
			return err
		}},
		"copy": {messageCount, func(rdb *ResilientDatabase, f copyFixture) error {
			_, rows, err := rdb.CopyMessagesWithRetry(ctx, &uids, f.srcID, f.destID, f.accountID,
				"example.com", "user", "test-instance", nil, nil, nil)
			if !errors.Is(err, ErrCommitOutcomeUnknown) {
				return err
			}
			if committed, err := rdb.CopiedMessagesCommittedWithRetry(ctx, rows); err != nil || committed {
				return err
			}
			return ErrCommitOutcomeUnknown
		}},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newCopyFixture(t, plain, messageCount)
			other := newCopyFixture(t, plain, 0)

			// What a crash right before the COMMIT leads to, with another account's
			// messages stored after the restart: they get the ids the lost write had.
			var reused int64
			reuseIDs := func() {
				tag, err := plain.Exec(ctx, `
					INSERT INTO messages (
						id, account_id, uid, s3_domain, s3_localpart, content_hash, uploaded,
						recipients_json, message_id, subject, sent_date, internal_date, size,
						body_structure, mailbox_id, mailbox_path, created_modseq)
					SELECT s.last_value - n, $1, n + 1, 'example.com', 'other', 'reused-' || n, TRUE,
						'[]'::jsonb, '<reused-' || n || '@example.com>', 'subject', NOW(), NOW(), 100,
						'\x00'::bytea, $2, 'DEST', nextval('messages_modseq')
					FROM messages_id_seq s, generate_series(0, $3::int - 1) n`,
					other.accountID, other.destID, tc.rows)
				if err != nil {
					t.Errorf("reuse the ids: %v", err)
				}
				reused = tag.RowsAffected()
			}

			var armed, fired atomic.Bool
			rdb := newTestResilientDatabase(cfg, newTestPool(t, cfg, func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := new(net.Dialer).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &commitFaultConn{Conn: conn, armed: &armed, fired: &fired, lose: true, afterLoss: reuseIDs}, nil
			}))
			armed.Store(true)
			err := tc.write(rdb, fixture)
			if !fired.Load() || reused != int64(tc.rows) {
				t.Fatalf("fault injected: %v, ids reused: %d of %d", fired.Load(), reused, tc.rows)
			}
			if !errors.Is(err, ErrCommitOutcomeUnknown) {
				t.Errorf("the lost %s returned %v, want ErrCommitOutcomeUnknown", name, err)
			}
			if n := countLiveMessages(t, plain, fixture.destID); n != 0 {
				t.Errorf("destination has %d messages, want none", n)
			}
			if n := countLiveMessages(t, plain, fixture.srcID); n != messageCount {
				t.Errorf("source has %d messages, want all %d", n, messageCount)
			}
		})
	}
}
