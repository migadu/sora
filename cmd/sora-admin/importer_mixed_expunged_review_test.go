//go:build integration

package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// A missing uidlist entry at the beginning of a batch must not let later
// messages reuse UIDs from a different UIDVALIDITY.
func TestImportMixedBatchOverExpungedUIDs(t *testing.T) {
	for _, collide := range []bool{false, true} {
		t.Run(fmt.Sprintf("collision=%t", collide), func(t *testing.T) {
			rdb := setupTestDatabase(t)
			defer rdb.Close()
			ctx := context.Background()
			email := fmt.Sprintf("mixed-uid-%d@example.com", time.Now().UnixNano())
			createTestAccount(t, rdb, email, "testpassword123")
			imp, err := NewImporter(ctx, t.TempDir(), email, 1, rdb, nil, ImporterOptions{PreserveUIDs: true, TestMode: true})
			require.NoError(t, err)
			defer imp.Close()
			require.NoError(t, imp.lookupAccount())
			mb, err := imp.getOrCreateMailbox(ctx, imp.user.AccountID(), "INBOX")
			require.NoError(t, err)
			pool := rdb.GetOperationalDatabase().GetWritePool()
			msg := func(name string, uid, validity uint32) uploadedMsg {
				metadata := &messageMetadata{messageID: name + "@example.com"}
				if uid != 0 {
					metadata.preservedUID = &uid
					metadata.preservedUIDValidity = &validity
				}
				return uploadedMsg{msg: msgInfo{mailbox: "INBOX", path: name, hash: fmt.Sprintf("mixed-%d-%s", mb.ID, name)}, metadata: metadata, content: []byte(name)}
			}
			const original, other = 100, 200
			require.NoError(t, imp.syncMailboxUIDs(mb.ID, "INBOX", &DovecotUIDList{UIDValidity: original, NextUID: 11}))
			ins, _, err := imp.insertBatchToDB(ctx, []uploadedMsg{msg("previous", 10, original)})
			require.NoError(t, err)
			require.Len(t, ins, 1)
			_, err = pool.Exec(ctx, "UPDATE messages SET expunged_at=now(), expunged_modseq=nextval('messages_modseq') WHERE mailbox_id=$1", mb.ID)
			require.NoError(t, err)
			require.NoError(t, imp.syncMailboxUIDs(mb.ID, "INBOX", &DovecotUIDList{UIDValidity: other, NextUID: 11}))
			batch := []uploadedMsg{msg("unlisted", 0, 0), msg("listed", 2, other)}
			want := []int64{11, 12}
			if collide {
				batch = append(batch, msg("collision", 10, other))
				want = append(want, 13)
			}
			ins, _, err = imp.insertBatchToDB(ctx, batch)
			require.NoError(t, err)
			require.Len(t, ins, len(batch))
			rows, err := pool.Query(ctx, "SELECT uid FROM messages WHERE mailbox_id=$1 AND expunged_at IS NULL ORDER BY id", mb.ID)
			require.NoError(t, err)
			got, err := pgx.CollectRows(rows, pgx.RowTo[int64])
			require.NoError(t, err)
			var after uint32
			require.NoError(t, pool.QueryRow(ctx, "SELECT uid_validity FROM mailboxes WHERE id=$1", mb.ID).Scan(&after))
			require.Equal(t, uint32(original), after)
			require.Equal(t, want, got, "every new UID must be above the old high-water mark")
		})
	}
}
