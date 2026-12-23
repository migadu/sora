package db

import (
	"context"
	"strings"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/stretchr/testify/require"
)

// UID SEARCH, UID SORT and a multi-mailbox ESEARCH answer with UIDs. Numbering their
// results costs two more statements, one of which reads the UIDs of the whole mailbox.
func TestSearchWithoutSeqNumsDoesNotNumberTheMailbox(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration test in short mode")
	}

	database, accountID, mailboxID, uids := setupBatchFlagTestDatabase(t, 3)
	defer database.Close()
	ctx := context.Background()

	tx, err := database.GetWritePool().Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	_, err = database.AddMessageFlagsBatch(ctx, tx, uids[1:], mailboxID, []imap.Flag{imap.FlagFlagged})
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))

	tracer := &queryCapturingTracer{}
	pool := newCapturingPool(t, ctx, database.GetWritePool(), tracer)
	defer pool.Close()
	traced := &Database{WritePool: pool, ReadPool: pool}

	flagged := &imap.SearchCriteria{Flag: []imap.Flag{imap.FlagFlagged}}
	bySubject := []imap.SortCriterion{{Key: imap.SortKeySubject}}
	searches := map[string]func(withSeqNums ...bool) ([]SearchMessageResult, error){
		"search": func(withSeqNums ...bool) ([]SearchMessageResult, error) {
			return traced.SearchMessagesWithCriteria(ctx, mailboxID, accountID, flagged, 0, 3, withSeqNums...)
		},
		"sort": func(withSeqNums ...bool) ([]SearchMessageResult, error) {
			return traced.SearchMessagesSorted(ctx, mailboxID, accountID, flagged, bySubject, 0, 3, withSeqNums...)
		},
	}
	for name, search := range searches {
		t.Run(name, func(t *testing.T) {
			run := func(withSeqNums ...bool) (map[imap.UID]uint32, []imap.UID, int, int) {
				before := len(tracer.captured())
				results, err := search(withSeqNums...)
				require.NoError(t, err)
				statements := tracer.captured()[before:]
				numbering := 0
				for _, q := range statements {
					if strings.Contains(q.SQL, "ROW_NUMBER()") {
						numbering++
					}
				}
				seqs := make(map[imap.UID]uint32)
				var order []imap.UID
				for _, r := range results {
					seqs[r.UID] = r.Seq
					order = append(order, r.UID)
				}
				return seqs, order, len(statements), numbering
			}

			numbered, numberedOrder, numberedStatements, numbering := run()
			require.Equal(t, map[imap.UID]uint32{uids[1]: 2, uids[2]: 3}, numbered, "numbered by default")
			require.Equal(t, 1, numbering)

			plain, plainOrder, plainStatements, numbering := run(false)
			require.Equal(t, map[imap.UID]uint32{uids[1]: 0, uids[2]: 0}, plain)
			require.Equal(t, numberedOrder, plainOrder, "the same messages in the same order")
			require.Zero(t, numbering, "the mailbox was numbered for a caller that needs no sequence numbers")
			require.Equal(t, numberedStatements-2, plainStatements)
		})
	}
}
