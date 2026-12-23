package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/migadu/go-imap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// COPY and MOVE store only the flags the user may set in the destination mailbox (RFC 4314
// section 4): \Seen needs the "s" right, \Deleted "t", all others "w". A move within one
// mailbox changes no message's flags, so it keeps them all.
func TestCopyMoveStoreOnlyFlagsTheUserMaySet(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}
	db, accountID, inboxID := setupSearchTestDatabase(t)
	defer db.Close()
	ctx := context.Background()
	archiveID := createTestMailbox(t, db, accountID, "Archive")

	const all = FlagSeen | FlagAnswered | FlagFlagged | FlagDeleted | FlagDraft
	keyword := []string{"Project"}
	var bs imap.BodyStructure = &imap.BodyStructureSinglePart{Type: "text", Subtype: "plain", Size: 100}
	base := time.Now().UnixNano()
	n := 0

	for _, tt := range []struct {
		name     string
		ctx      context.Context
		system   int
		keywords []string
	}{
		{"no rights given", ctx, all, keyword},
		{"all rights", WithDestinationRights(ctx, AllACLRights), all, keyword},
		{"lri", WithDestinationRights(ctx, "lri"), 0, []string{}},
		{"lris", WithDestinationRights(ctx, "lris"), FlagSeen, []string{}},
		{"lrit", WithDestinationRights(ctx, "lrit"), FlagDeleted, []string{}},
		{"lriw", WithDestinationRights(ctx, "lriw"), FlagAnswered | FlagFlagged | FlagDraft, keyword},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tx, err := db.GetWritePool().Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			insert := func() *[]imap.UID {
				n++
				hash := fmt.Sprintf("flagrights-%d-%d", base, n)
				_, uid, err := db.InsertMessage(ctx, tx, &InsertMessageOptions{
					AccountID: accountID, MailboxID: inboxID, MailboxName: "INBOX",
					S3Domain: "example.com", S3Localpart: "flagrights", ContentHash: hash,
					MessageID: fmt.Sprintf("<%s@example.com>", hash), InternalDate: time.Now(), SentDate: time.Now(),
					Size: 100, BodyStructure: &bs,
					Flags: []imap.Flag{imap.FlagSeen, imap.FlagAnswered, imap.FlagFlagged, imap.FlagDeleted, imap.FlagDraft, "Project"},
				}, PendingUpload{InstanceID: "test", ContentHash: hash, Size: 100, AccountID: accountID})
				require.NoError(t, err)
				return &[]imap.UID{imap.UID(uid)}
			}
			stored := func(mailboxID int64, uid imap.UID) (system int, keywords []string) {
				var raw []byte
				require.NoError(t, tx.QueryRow(ctx, `
					SELECT ms.flags, ms.custom_flags
					FROM messages m JOIN message_state ms ON ms.message_id = m.id
					WHERE m.mailbox_id = $1 AND m.uid = $2 AND m.expunged_at IS NULL`, mailboxID, uid).Scan(&system, &raw))
				require.NoError(t, json.Unmarshal(raw, &keywords))
				return system, keywords
			}

			src := insert()
			copied, _, err := db.CopyMessages(tt.ctx, tx, src, inboxID, archiveID, accountID, "example.com", "flagrights", "test", nil, nil)
			require.NoError(t, err)
			system, keywords := stored(archiveID, copied[(*src)[0]])
			assert.Equal(t, tt.system, system, "system flags of the copy")
			assert.Equal(t, tt.keywords, keywords, "keywords of the copy")
			system, keywords = stored(inboxID, (*src)[0])
			assert.Equal(t, all, system, "system flags of the copy's source")
			assert.Equal(t, keyword, keywords, "keywords of the copy's source")

			src = insert()
			moved, err := db.MoveMessages(tt.ctx, tx, src, inboxID, archiveID, accountID, "example.com", "flagrights", "test", nil, nil)
			require.NoError(t, err)
			system, keywords = stored(archiveID, moved[(*src)[0]])
			assert.Equal(t, tt.system, system, "system flags of the moved message")
			assert.Equal(t, tt.keywords, keywords, "keywords of the moved message")

			src = insert()
			same, err := db.MoveMessages(tt.ctx, tx, src, inboxID, inboxID, accountID, "example.com", "flagrights", "test", nil, nil)
			require.NoError(t, err)
			system, keywords = stored(inboxID, same[(*src)[0]])
			assert.Equal(t, all, system, "system flags of a message moved within its mailbox")
			assert.Equal(t, keyword, keywords, "keywords of a message moved within its mailbox")

			// The unseen count follows the flags that were stored.
			require.NoError(t, tx.Commit(ctx))
			summary, err := db.GetMailboxSummary(ctx, archiveID)
			require.NoError(t, err)
			var unseen int
			require.NoError(t, db.GetReadPool().QueryRow(ctx, `
				SELECT count(*) FROM messages m JOIN message_state ms ON ms.message_id = m.id
				WHERE m.mailbox_id = $1 AND m.expunged_at IS NULL AND ms.flags & $2 = 0`, archiveID, FlagSeen).Scan(&unseen))
			assert.Equal(t, unseen, summary.UnseenCount)
		})
	}
}
