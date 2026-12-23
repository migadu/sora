package db

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/migadu/go-imap"
	"github.com/stretchr/testify/require"
)

// EXPUNGE uses the UIDs of the \Deleted messages only, so finding them must not number
// the mailbox, and UID EXPUNGE must read just the part of it its set spans. The answer is
// the \Deleted messages of the set, whatever the shape of the set.
func TestDeletedUIDsAreFoundWithoutNumberingTheMailbox(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}

	const messages = 2000
	database := setupTestDatabase(t)
	defer database.Close()
	ctx := context.Background()

	ts := time.Now().UnixNano()
	accountID := createTestAccount(t, database, fmt.Sprintf("expungecost_%d@example.com", ts), "password")
	mailboxID := seedDenseMailbox(t, database, accountID, fmt.Sprintf("ExpungeCost_%d", ts), messages)
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := database.GetWritePool().Exec(ctx, sql, args...)
		require.NoError(t, err)
	}
	// Every hundredth message is \Deleted; the last live one is 1999 and is not.
	exec(`UPDATE message_state ms SET flags = $2 FROM messages m
		WHERE m.id = ms.message_id AND m.mailbox_id = $1 AND m.uid % 100 = 0`, mailboxID, FlagDeleted)
	exec(`UPDATE messages SET expunged_at = now(), expunged_modseq = nextval('messages_modseq')
		WHERE mailbox_id = $1 AND uid = 2000`, mailboxID)
	exec("ANALYZE messages, message_state")

	tracer := &queryCapturingTracer{}
	pool := newCapturingPool(t, ctx, database.GetReadPool(), tracer)
	defer pool.Close()
	traced := &Database{WritePool: database.GetWritePool(), ReadPool: pool}

	find := func(t *testing.T, set *imap.UIDSet) ([]imap.UID, float64) {
		t.Helper()
		before := len(tracer.captured())
		uids, err := traced.GetDeletedMessageUIDs(ctx, mailboxID, set)
		require.NoError(t, err)
		var most float64
		for _, q := range tracer.captured()[before:] {
			require.NotContains(t, q.SQL, "ROW_NUMBER()")
			for _, rows := range explainRowsPerNode(t, ctx, database.GetReadPool(), q) {
				most = max(most, rows)
			}
		}
		return uids, most
	}

	var fragmented imap.UIDSet // more ranges than a statement takes parameters for
	for uid := imap.UID(1); uid < 80000; uid += 2 {
		fragmented.AddNum(uid)
	}
	fragmented.AddNum(300)

	const unbounded = messages * 4 // no bound on the rows read
	for _, tc := range []struct {
		name    string
		set     imap.UIDSet
		want    []imap.UID
		maxRows float64 // most rows any step of the plan may read
	}{
		{"one deleted message", imap.UIDSetNum(500), []imap.UID{500}, 10},
		{"a message that is not deleted", imap.UIDSetNum(501), nil, 10},
		{"a message already expunged", imap.UIDSetNum(2000), nil, 10},
		{"a range", imap.UIDSet{{Start: 1200, Stop: 1400}}, []imap.UID{1200, 1300, 1400}, unbounded},
		{"a gap between two UIDs", imap.UIDSetNum(100, 300), []imap.UID{100, 300}, unbounded},
		{"an empty set", imap.UIDSet{}, nil, 0},
		{"many ranges", fragmented, []imap.UID{300}, unbounded},
		{"up to the last message", imap.UIDSet{{Start: 1850, Stop: 0}}, []imap.UID{1900}, unbounded},
		{"only the last message, which is not deleted", imap.UIDSet{{Start: 0, Stop: 0}}, nil, unbounded},
		// "2500:*" names the last message too: "*" is below 2500 (RFC 9051 section 9, seq-range).
		{"from above the last message", imap.UIDSet{{Start: 2500, Stop: 0}}, nil, unbounded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, rows := find(t, &tc.set)
			require.Equal(t, tc.want, got)
			require.LessOrEqual(t, rows, tc.maxRows, "rows read by one step of the plan")
		})
	}

	t.Run("without a set", func(t *testing.T) {
		var want []imap.UID
		for uid := imap.UID(100); uid < messages; uid += 100 {
			want = append(want, uid)
		}
		got, _ := find(t, nil)
		require.Equal(t, want, got)
	})
}
