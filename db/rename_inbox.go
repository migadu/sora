package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
)

// RenameInbox is the RENAME of an INBOX, which RFC 3501 section 6.3.5 defines as moving
// its messages into a new mailbox and leaving INBOX empty. It creates the new mailbox and
// moves the messages in the caller's transaction, so that a move that fails leaves no
// empty mailbox behind to refuse the client's next attempt with ALREADYEXISTS. It returns
// the new mailbox and the number of messages moved.
//
// INBOX is locked before its messages are listed, so one that is delivered meanwhile is
// either moved too or arrives in the emptied INBOX. It is also locked before the new
// mailbox is created: the new mailbox can be below INBOX, and its creation then takes a
// weaker lock on INBOX, which two renames could not both strengthen.
//
// announce, if not nil, is told the new mailbox's ID before anyone can see the mailbox,
// and returns the context to move the messages with (WithModSeqWindow).
func (d *Database) RenameInbox(ctx context.Context, tx pgx.Tx, inboxID, accountID int64, newName string, parentID *int64, instanceID string, announce func(ctx context.Context, newMailboxID int64) context.Context) (*CreatedMailbox, int, error) {
	if err := lockMailboxStats(ctx, tx, inboxID); err != nil {
		return nil, 0, err
	}
	created, err := d.CreateMailboxReturningState(ctx, tx, accountID, accountID, newName, parentID, "")
	if err != nil {
		return nil, 0, err
	}

	rows, err := tx.Query(ctx, `SELECT uid FROM messages WHERE mailbox_id = $1 AND expunged_at IS NULL ORDER BY uid`, inboxID)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list INBOX messages: %w", err)
	}
	uids, err := pgx.CollectRows(rows, pgx.RowTo[imap.UID])
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list INBOX messages: %w", err)
	}
	if len(uids) == 0 {
		return created, 0, nil
	}

	if announce != nil {
		ctx = announce(ctx, created.ID)
	}
	// Within one account the moved rows keep their S3 key, so there is no destination key
	// to give. A message another account owns is refused with ErrMoveSourceChanged, as no
	// body was made available for it.
	moved, err := d.MoveMessages(ctx, tx, &uids, inboxID, created.ID, accountID, "", "", instanceID, nil, nil)
	if err != nil {
		return nil, 0, err
	}
	return created, len(moved), nil
}
