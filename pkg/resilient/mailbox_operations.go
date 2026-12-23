package resilient

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/retry"
	"github.com/migadu/sora/server"
)

// --- Mailbox and Message Wrappers ---

func (rd *ResilientDatabase) GetMailboxByNameWithRetry(ctx context.Context, AccountID int64, name string) (*db.DBMailbox, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxByName(ctx, AccountID, name)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrMailboxNotFound)
	if err != nil {
		return nil, err
	}
	return result.(*db.DBMailbox), nil
}

// ResolveOrCreateMailboxPathWithRetry resolves every level of a mailbox path,
// creating missing ancestors in order so paths and inherited ACLs stay linked.
// The caller is responsible for authorizing creation before invoking this helper.
// Every level is the account's own: another owner's shared mailbox of the same name
// cannot be the parent of a mailbox of this account.
func (rd *ResilientDatabase) ResolveOrCreateMailboxPathWithRetry(ctx context.Context, accountID int64, name string) (*int64, error) {
	ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	parts := strings.Split(name, string(consts.MailboxDelimiter))
	var parentID *int64
	for i := 1; i <= len(parts); i++ {
		path := strings.Join(parts[:i], string(consts.MailboxDelimiter))
		id, err := rd.GetOwnedMailboxIDByNameWithRetry(ctx, accountID, path)
		if errors.Is(err, consts.ErrMailboxNotFound) {
			if err := rd.CreateMailboxWithRetry(ctx, accountID, path, parentID); err != nil && !errors.Is(err, consts.ErrDBUniqueViolation) {
				return nil, fmt.Errorf("create parent mailbox %q: %w", path, err)
			}
			// Re-fetch after a successful or concurrent creation, using the writer.
			id, err = rd.GetOwnedMailboxIDByNameWithRetry(ctx, accountID, path)
		}
		if err != nil {
			return nil, fmt.Errorf("resolve parent mailbox %q: %w", path, err)
		}
		parentID = &id
	}
	return parentID, nil
}

// GetOwnedMailboxIDByNameWithRetry returns the ID of the account's own mailbox of
// that name, never another owner's shared mailbox.
func (rd *ResilientDatabase) GetOwnedMailboxIDByNameWithRetry(ctx context.Context, accountID int64, name string) (int64, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetOwnedMailboxIDByName(ctx, accountID, name)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrMailboxNotFound)
	if err != nil {
		return 0, err
	}
	return result.(int64), nil
}

// MailboxNameIsBelowWithRetry reports whether name is below mbox in its owner's
// hierarchy, as the database resolves names. Which names are one mailbox is the
// database's call, LOWER(name) under its collation, which no Go case mapping
// matches (under ICU "İx" is not "ix", and "ας" is "ΑΣ"). lower() leaves the
// hierarchy delimiters alone, so of the leading parts of name only the one with as
// many levels as mbox's name can name mbox: that one is looked up, on the primary,
// and the mailbox found compared with mbox.
func (rd *ResilientDatabase) MailboxNameIsBelowWithRetry(ctx context.Context, name string, mbox *db.DBMailbox) (bool, error) {
	delim := string(consts.MailboxDelimiter)
	levels := strings.Count(mbox.Name, delim) + 1
	parts := strings.Split(name, delim)
	if len(parts) <= levels {
		return false, nil
	}
	ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	id, err := rd.GetOwnedMailboxIDByNameWithRetry(ctx, mbox.AccountID, strings.Join(parts[:levels], delim))
	switch {
	case err == nil:
		return id == mbox.ID, nil
	case errors.Is(err, consts.ErrMailboxNotFound):
		return false, nil
	default:
		return false, err
	}
}

// HasLiveDescendantsWithRetry reports whether any live mailbox sits below the given path.
func (rd *ResilientDatabase) HasLiveDescendantsWithRetry(ctx context.Context, accountID int64, path string) (bool, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).HasLiveDescendants(ctx, accountID, path)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return false, err
	}
	return result.(bool), nil
}

// IsMailboxSharedWithRetry reports whether a live mailbox is a shared one.
func (rd *ResilientDatabase) IsMailboxSharedWithRetry(ctx context.Context, mailboxID int64) (bool, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).IsMailboxShared(ctx, mailboxID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrMailboxNotFound)
	if err != nil {
		return false, err
	}
	return result.(bool), nil
}

// RenameCrossesSharedBoundaryWithRetry reports whether renaming mbox to newName would
// take it, or a live descendant, across the shared namespace boundary.
func (rd *ResilientDatabase) RenameCrossesSharedBoundaryWithRetry(ctx context.Context, shared config.SharedMailboxesConfig, mbox *db.DBMailbox, newName string) (bool, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).RenameCrossesSharedBoundary(ctx, shared, mbox, newName)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return false, err
	}
	return result.(bool), nil
}

// InsertMessageWithRetry stores a message. When the acknowledgement of its COMMIT is lost,
// the new row is looked for (resolveLostCommit): a message that was stored is reported
// as stored, so that the client or the MTA does not send it a second time.
func (rd *ResilientDatabase) InsertMessageWithRetry(ctx context.Context, options *db.InsertMessageOptions, upload db.PendingUpload) (messageID int64, uid int64, err error) {
	return rd.insertMessageWithRetry(ctx, options, upload, nil)
}

// InsertStoredMessageWithRetry admits a previously verified stored body and its
// message in one write transaction. Failure cannot leave a spool-less pending row
// between insertion and uploaded-state finalization. The caller's S3 claim context
// is checked while this transaction overlaps the original holder.
func (rd *ResilientDatabase) InsertStoredMessageWithRetry(ctx context.Context, options *db.InsertMessageOptions, upload db.PendingUpload, writtenKeys []string) (int64, int64, error) {
	return rd.insertMessageWithRetry(ctx, options, upload, &writtenKeys)
}

func (rd *ResilientDatabase) insertMessageWithRetry(ctx context.Context, options *db.InsertMessageOptions, upload db.PendingUpload, writtenKeys *[]string) (messageID int64, uid int64, err error) {
	// Lock the mailbox at the Go level to prevent connection pool starvation during mass concurrent inserts.
	unlock := rd.getOperationalDatabaseForOperation(ctx, true).LockMailbox(options.MailboxID)
	defer unlock()

	var insertedID, insertedUID int64
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		id, u, opErr := rd.getOperationalDatabaseForOperation(ctx, true).InsertMessage(ctx, tx, options, upload)
		if opErr == nil && writtenKeys != nil {
			opErr = rd.getOperationalDatabaseForOperation(ctx, true).CompleteS3Upload(ctx, tx, upload.ContentHash, upload.AccountID, *writtenKeys)
		}
		// Always return the result slice (including UID), even on error
		// This allows ErrMessageExists to return the existing UID
		if opErr != nil {
			return []int64{id, u}, opErr
		}
		insertedID, insertedUID = id, u
		return []int64{id, u}, nil
	}
	result, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	if errors.Is(err, ErrCommitOutcomeUnknown) {
		if err := rd.resolveLostCommit(ctx, "message insert", err, &db.InsertedRows{IDs: []int64{insertedID}, CreatedAt: options.InsertedAt}); err != nil {
			return 0, 0, err
		}
		return insertedID, insertedUID, nil
	}
	if err != nil {
		// Extract UID from result even when there's an error (for ErrMessageExists)
		if result != nil {
			if resSlice, ok := result.([]int64); ok {
				return resSlice[0], resSlice[1], err
			}
		}
		return 0, 0, err
	}
	resSlice := result.([]int64)
	return resSlice[0], resSlice[1], nil
}

func (rd *ResilientDatabase) InsertMessagesBatchWithRetry(ctx context.Context, options []*db.InsertMessageOptions, uploads []db.PendingUpload) ([]int64, []int64, []string, error) {
	if len(options) == 0 {
		return nil, nil, nil, nil
	}

	// Group by mailbox ID - we require all options to belong to the same mailbox
	mailboxID := options[0].MailboxID

	// Lock the mailbox at the Go level to prevent connection pool starvation during mass concurrent inserts.
	unlock := rd.getOperationalDatabaseForOperation(ctx, true).LockMailbox(mailboxID)
	defer unlock()

	type batchResult struct {
		rowIDs []int64
		uids   []int64
		hashes []string
	}

	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		rowIDs, uids, hashes, opErr := rd.getOperationalDatabaseForOperation(ctx, true).InsertMessagesBatch(ctx, tx, options, uploads)
		return batchResult{rowIDs: rowIDs, uids: uids, hashes: hashes}, opErr
	}

	result, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	if err != nil || result == nil {
		return nil, nil, nil, err
	}

	res := result.(batchResult)
	return res.rowIDs, res.uids, res.hashes, nil
}

func (rd *ResilientDatabase) GetMessagesByNumSetWithRetry(ctx context.Context, mailboxID int64, numSet imap.NumSet, includeBodyStructure ...bool) ([]db.Message, error) {
	var allMessages []db.Message
	err := rd.StreamMessagesByNumSetWithRetry(ctx, mailboxID, numSet, func(chunk []db.Message) error {
		allMessages = append(allMessages, chunk...)
		return nil
	}, includeBodyStructure...)
	if err != nil {
		return nil, err
	}
	if allMessages == nil {
		return []db.Message{}, nil
	}
	return allMessages, nil
}

// StreamMessagesByNumSetWithRetry streams messages in chunks, bounding and retrying
// each database read step (sequence-set resolution and per-chunk query + sequence
// hydration) independently. The consumer callback runs outside executeReadWithRetry
// and queryBreaker so slow S3 body downloads or client writes cannot exhaust a
// subsequent chunk's DB timeout, replay already-delivered chunks on retry, or trip
// the database circuit breaker on consumer errors.
func (rd *ResilientDatabase) StreamMessagesByNumSetWithRetry(ctx context.Context, mailboxID int64, numSet imap.NumSet, cb db.MessageStreamCallback, includeBodyStructure ...bool) error {
	fields := db.FetchFull
	if len(includeBodyStructure) > 0 && includeBodyStructure[0] {
		fields = db.FetchWithBodyStructure
	}
	return rd.StreamFetchWithRetry(ctx, mailboxID, numSet, cb, fields)
}

// StreamFetchWithRetry keeps the requested projection across chunk retries.
func (rd *ResilientDatabase) StreamFetchWithRetry(ctx context.Context, mailboxID int64, numSet imap.NumSet, cb db.MessageStreamCallback, fields db.FetchFields) error {
	runStep := func(ctx context.Context, step func(context.Context, *db.Database) error) error {
		return rd.runMessageStreamStep(ctx, readRetryConfig, func(stepCtx context.Context) error {
			return step(stepCtx, rd.getOperationalDatabaseForOperation(stepCtx, false))
		})
	}
	return db.StreamFetchWithRunner(ctx, runStep, mailboxID, numSet, cb, fields)
}

func (rd *ResilientDatabase) runMessageStreamStep(ctx context.Context, retryCfg retry.BackoffConfig, step func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := rd.executeReadWithRetry(ctx, retryCfg, timeoutSearch, func(stepCtx context.Context) (any, error) {
		return nil, step(stepCtx)
	})
	return err
}

func (rd *ResilientDatabase) GetMailboxSummaryWithRetry(ctx context.Context, mailboxID int64) (*db.MailboxSummary, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxSummary(ctx, mailboxID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	return result.(*db.MailboxSummary), nil
}

// InReadSnapshotWithRetry runs fn inside a single REPEATABLE READ READ ONLY transaction
// on the read pool (or write pool when consts.UseMasterDBKey is set on ctx), retrying
// the entire snapshot as a unit on transient database errors. Snapshot-aware read
// helpers called with snapCtx reuse the open transaction directly. The callback
// context is scoped to fn and must only be used with this ResilientDatabase.
func (rd *ResilientDatabase) InReadSnapshotWithRetry(ctx context.Context, fn func(ctx context.Context) error) error {
	op := func(opCtx context.Context) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(opCtx, false).InReadSnapshot(opCtx, fn)
	}
	_, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrMailboxNotFound)
	return err
}

// OptionalReadInSnapshot runs fn inside a PostgreSQL SAVEPOINT when ctx carries an
// active InReadSnapshot transaction. Statement errors that rolled back cleanly to the
// savepoint are returned as nonFatalErr so the caller can log/fall back on the still-
// healthy snapshot transaction; context cancellation/deadlines, savepoint failures,
// retryable transient errors, and database/connection failures are returned as fatalErr
// so InReadSnapshotWithRetry can retry or surface them through the query breaker.
func (rd *ResilientDatabase) OptionalReadInSnapshot(ctx context.Context, fn func(ctx context.Context) error) (nonFatalErr error, fatalErr error) {
	err := db.InReadSavepoint(ctx, fn)
	if err == nil {
		return nil, nil
	}
	if ctx.Err() != nil || errors.Is(err, db.ErrReadSnapshotAborted) || rd.isRetryableError(err) || isDatabaseFailure(err) {
		return nil, err
	}
	return err, nil
}

func (rd *ResilientDatabase) GetFirstUnseenSeqNumWithRetry(ctx context.Context, mailboxID int64) (uint32, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetFirstUnseenSeqNum(ctx, mailboxID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return 0, err
	}
	return result.(uint32), nil
}

func (rd *ResilientDatabase) GetMailboxSummariesBatchWithRetry(ctx context.Context, mailboxIDs []int64) (map[int64]*db.MailboxSummary, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxSummariesBatch(ctx, mailboxIDs)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return map[int64]*db.MailboxSummary{}, nil
	}
	return result.(map[int64]*db.MailboxSummary), nil
}

func (rd *ResilientDatabase) CountDeletedMessagesWithRetry(ctx context.Context, mailboxIDs []int64) (map[int64]db.DeletedMessages, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).CountDeletedMessages(ctx, mailboxIDs)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	return result.(map[int64]db.DeletedMessages), nil
}

func (rd *ResilientDatabase) GetMailboxesWithRetry(ctx context.Context, AccountID int64, subscribed bool) ([]*db.DBMailbox, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxes(ctx, AccountID, subscribed)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return []*db.DBMailbox{}, nil
	}
	return result.([]*db.DBMailbox), nil
}

func (rd *ResilientDatabase) GetMailboxesCountWithRetry(ctx context.Context, AccountID int64) (int, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxesCount(ctx, AccountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return 0, err
	}
	return result.(int), nil
}

func (rd *ResilientDatabase) GetAccountIDByAddressWithRetry(ctx context.Context, address string) (int64, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetAccountIDByAddress(ctx, address)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrUserNotFound)
	if err != nil {
		return 0, err
	}
	return result.(int64), nil
}

// GetActiveAccountIDByAddressWithRetry retrieves the account ID for a credential address
// with retry logic, ensuring the account is not deleted. This is the preferred method for
// LMTP/SMTP recipient validation.
func (rd *ResilientDatabase) GetActiveAccountIDByAddressWithRetry(ctx context.Context, address string) (int64, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetActiveAccountIDByAddress(ctx, address)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrUserNotFound)
	if err != nil {
		return 0, err
	}
	return result.(int64), nil
}

// CreateDefaultMailboxesWithRetry is EnsureDefaultMailboxesWithRetry for a caller that
// reads the mailboxes from the writer anyway, or not at all.
func (rd *ResilientDatabase) CreateDefaultMailboxesWithRetry(ctx context.Context, AccountID int64) error {
	_, err := rd.EnsureDefaultMailboxesWithRetry(ctx, AccountID)
	return err
}

// EnsureDefaultMailboxesWithRetry creates the account's default mailboxes unless the
// read pool already shows its INBOX. onWriter reports that the read pool did not: the
// mailboxes were then created (or found) on the writer, and a replica that has not
// replayed that yet does not have them, so a caller that goes on to read them must
// read from the writer.
func (rd *ResilientDatabase) EnsureDefaultMailboxesWithRetry(ctx context.Context, AccountID int64) (onWriter bool, err error) {
	// Every RCPT, login and API delivery calls this; for every account but a brand-new
	// one the mailboxes exist. Answer that from a single read before paying for a
	// write transaction (BEGIN + SET LOCAL + EXISTS + COMMIT on the write pool).
	if has, err := rd.getOperationalDatabaseForOperation(ctx, false).HasInbox(ctx, AccountID); err == nil && has {
		return false, nil
	}
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).CreateDefaultMailboxes(ctx, tx, AccountID)
	}
	if _, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op); err != nil {
		return false, err
	}
	return true, nil
}

func (rd *ResilientDatabase) PollMailboxStatsWithRetry(ctx context.Context, mailboxIDs []int64, sinceModSeq uint64) ([]db.MailboxStatsRow, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).PollMailboxStats(ctx, mailboxIDs, sinceModSeq)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, nil
	}
	return result.([]db.MailboxStatsRow), nil
}

func (rd *ResilientDatabase) GetMailboxNotifySnapshotWithRetry(ctx context.Context, accountID int64) ([]db.NotifyMailbox, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxNotifySnapshot(ctx, accountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, nil
	}
	return result.([]db.NotifyMailbox), nil
}

func (rd *ResilientDatabase) GetMailboxesStatsWithRetry(ctx context.Context, mailboxIDs []int64) ([]db.MailboxStatsRow, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxesStats(ctx, mailboxIDs)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, nil
	}
	return result.([]db.MailboxStatsRow), nil
}

func (rd *ResilientDatabase) PollMailboxWithRetry(ctx context.Context, mailboxID int64, sinceModSeq uint64) (*db.MailboxPoll, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).PollMailbox(ctx, mailboxID, sinceModSeq)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	return result.(*db.MailboxPoll), nil
}

func (rd *ResilientDatabase) GetMessagesByFlagWithRetry(ctx context.Context, mailboxID int64, flag imap.Flag) ([]db.Message, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMessagesByFlag(ctx, mailboxID, flag)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return []db.Message{}, nil
	}
	return result.([]db.Message), nil
}

func (rd *ResilientDatabase) GetDeletedMessageUIDsWithRetry(ctx context.Context, mailboxID int64, restrict *imap.UIDSet) ([]imap.UID, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetDeletedMessageUIDs(ctx, mailboxID, restrict)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return []imap.UID{}, nil
	}
	return result.([]imap.UID), nil
}

func (rd *ResilientDatabase) ExpungeMessageUIDsWithRetry(ctx context.Context, mailboxID int64, uids ...imap.UID) (int64, error) {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, true).ExpungeMessageUIDs(ctx, tx, mailboxID, uids...)
	}
	// Expunge can be a massive array operation. Give it administrative level timeouts (45s) instead of tight write timeouts (15s).
	result, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutAdmin, op)
	if err != nil {
		return 0, err
	}
	return result.(int64), nil
}

// RecomputeMailboxUnseenWithRetry recomputes and repairs the cached unseen_count
// for a single mailbox from the authoritative message_state. Used as a self-heal
// on the rare read path that observes a negative (underflowed) value.
func (rd *ResilientDatabase) RecomputeMailboxUnseenWithRetry(ctx context.Context, mailboxID int64) (int64, error) {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, true).RecomputeMailboxUnseen(ctx, tx, mailboxID)
	}
	result, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	if err != nil {
		return 0, err
	}
	return result.(int64), nil
}

// ReconcileNegativeMailboxStatsWithRetry repairs every mailbox whose cached
// unseen_count has underflowed below zero. Each mailbox is fixed in its own short
// transaction, so this method manages its own transactions rather than running
// inside one. Intended to be called periodically by the cleanup worker.
func (rd *ResilientDatabase) ReconcileNegativeMailboxStatsWithRetry(ctx context.Context) (int64, error) {
	return rd.getOperationalDatabaseForOperation(ctx, true).ReconcileNegativeMailboxStats(ctx)
}

// FindDriftedUnseenCountsWithRetry checks one batch of mailboxes for a cached unseen_count
// that differs from the live count (see db.FindDriftedUnseenCounts).
func (rd *ResilientDatabase) FindDriftedUnseenCountsWithRetry(ctx context.Context, accountID, afterMailboxID int64, limit int) (db.UnseenDriftBatch, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).FindDriftedUnseenCounts(ctx, accountID, afterMailboxID, limit)
	}
	result, err := rd.executeReadWithRetry(ctx, adminRetryConfig, timeoutAdmin, op)
	if err != nil {
		return db.UnseenDriftBatch{}, err
	}
	return result.(db.UnseenDriftBatch), nil
}

func (rd *ResilientDatabase) GetPrimaryEmailForAccountWithRetry(ctx context.Context, accountID int64) (server.Address, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetPrimaryEmailForAccount(ctx, accountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrUserNotFound)
	if err != nil {
		return server.Address{}, err
	}
	return result.(server.Address), nil
}

// ResolveAccountS3Owner retrieves the S3 domain and localpart for a given account.
// This is used for cross-account operations (shared mailboxes) to ensure
// messages and S3 objects are attributed to the mailbox owner, not the inserter.
func (rd *ResilientDatabase) ResolveAccountS3Owner(ctx context.Context, accountID int64) (domain, localpart string, err error) {
	ownerEmail, err := rd.GetPrimaryEmailForAccountWithRetry(ctx, accountID)
	if err != nil {
		return "", "", err
	}
	return ownerEmail.Domain(), ownerEmail.LocalPart(), nil
}

// --- Mailbox Management Wrappers ---

// CopyMessagesWithRetry copies messages and returns the source→destination UID map plus
// the identity of the newly inserted rows.
//
// The rows matter on exactly one error: ErrCommitOutcomeUnknown, where the COMMIT may or
// may not have applied. The wrapper discards the transaction's return value in that case,
// so the rows and UID map are captured by side effect into these local variables during the
// (single) transaction attempt — a commit failure is never retried, so the capture reflects
// the one attempt that reached commit. They are returned alongside the ambiguous error so
// the caller (server/imap/copy.go) can look for the rows and learn whether the copy landed. On any other error the transaction definitely did
// not commit, so nil is returned.
// Destination object preparation follows MOVE's one-transaction contract: acquire
// shared locks before S3 work, keep that transaction alive during the checks, and
// give the row writes their own timeout afterwards. No lock handover is needed. As
// for MOVE, a fresh complete-source preflight under account-rekey guards refuses
// an oversized cross-account command before destination locks or storage callbacks.
func (rd *ResilientDatabase) CopyMessagesWithRetry(ctx context.Context, uids *[]imap.UID, srcMailboxID, destMailboxID int64, destAccountID int64, destS3Domain string, destS3Localpart string, instanceID string, sourceHashes map[imap.UID]string, destObjects []string, ensureDestObject func(context.Context, string) error) (map[imap.UID]imap.UID, *db.InsertedRows, error) {
	if srcMailboxID == destMailboxID {
		return nil, nil, fmt.Errorf("source and destination mailboxes cannot be the same")
	}
	var capturedUIDMap map[imap.UID]imap.UID
	var capturedRows *db.InsertedRows
	op := func(opCtx context.Context, tx pgx.Tx) (any, error) {
		if err := rd.getOperationalDatabaseForOperation(opCtx, true).CheckCopyMoveBodyBudget(opCtx, tx, srcMailboxID, destMailboxID, destAccountID, uids, destObjects); err != nil {
			return nil, err
		}
		if len(destObjects) > 0 {
			if err := db.LockS3ObjectsSharedInTx(opCtx, tx, destAccountID, destObjects); err != nil {
				return nil, err
			}
			if err := rd.ensureDestObjects(ctx, tx, destObjects, ensureDestObject); err != nil {
				return nil, err
			}
			writeCtx, cancel := rd.withTimeout(ctx, timeoutWrite)
			defer cancel()
			opCtx = writeCtx
		}
		uidMap, rows, err := rd.getOperationalDatabaseForOperation(opCtx, true).CopyMessages(opCtx, tx, uids, srcMailboxID, destMailboxID, destAccountID, destS3Domain, destS3Localpart, instanceID, sourceHashes, destObjects)
		if err != nil {
			return nil, err
		}
		capturedUIDMap = uidMap
		capturedRows = rows
		return uidMap, nil
	}
	result, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op, db.ErrCrossAccountBodyLimit)
	if err != nil {
		if errors.Is(err, ErrCommitOutcomeUnknown) {
			// Hand back the in-flight capture so the caller can resolve the ambiguity.
			return capturedUIDMap, capturedRows, err
		}
		return nil, nil, err
	}
	return result.(map[imap.UID]imap.UID), capturedRows, nil
}

// CopiedMessagesCommittedWithRetry reports whether a copy whose COMMIT acknowledgement was
// lost actually landed, by looking for the rows it inserted. It returns true only when every
// one exists (the copy committed), so a caller that answers OK on true can never confirm a
// copy that rolled back, not even after a crash, when other rows can have got its ids
// (db.InsertedRows). No rows are treated as not committed.
// It asks the primary: a replica that lags would call a committed copy rolled back.
func (rd *ResilientDatabase) CopiedMessagesCommittedWithRetry(ctx context.Context, rows *db.InsertedRows) (bool, error) {
	if rows == nil || len(rows.IDs) == 0 {
		return false, nil
	}
	ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).CountInsertedRows(ctx, rows)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return false, err
	}
	return result.(int) == len(rows.IDs), nil
}

// resolveLostCommit settles a write that inserted rows and failed with commitErr, an
// ErrCommitOutcomeUnknown. It returns nil once the rows are found, which proves that the
// write committed. Otherwise it returns commitErr: the rows are not there,
// or could not be looked up, and the caller must not report the write as done.
func (rd *ResilientDatabase) resolveLostCommit(ctx context.Context, operation string, commitErr error, rows *db.InsertedRows) error {
	committed, err := rd.CopiedMessagesCommittedWithRetry(ctx, rows)
	var messages int
	if rows != nil {
		messages = len(rows.IDs)
	}
	switch {
	case err != nil:
		logger.Warn("Database: commit outcome unknown and the read-back failed", "component", "RESILIENT-FAILOVER",
			"operation", operation, "messages", messages, "error", err, "commit_error", commitErr)
		return commitErr
	case !committed:
		logger.Info("Database: commit acknowledgement lost, the write is not in the database", "component", "RESILIENT-FAILOVER",
			"operation", operation, "messages", messages)
		return commitErr
	default:
		logger.Warn("Database: commit acknowledgement lost, but the write did commit", "component", "RESILIENT-FAILOVER",
			"operation", operation, "messages", messages)
		return nil
	}
}

func (rd *ResilientDatabase) CreateMailboxWithRetry(ctx context.Context, AccountID int64, name string, parentID *int64) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).CreateMailbox(ctx, tx, AccountID, name, parentID)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op, consts.ErrDBUniqueViolation, consts.ErrMailboxInvalidName)
	return err
}

// CreateMailboxWithSpecialUseWithRetry creates a mailbox and assigns its RFC 6154
// special-use attribute in a single transaction (atomic CREATE ... USE). The name
// conflict (ErrDBUniqueViolation), invalid name (ErrMailboxInvalidName), and
// duplicate special-use (ErrMailboxSpecialUseInUse) outcomes are terminal, not retried.
func (rd *ResilientDatabase) CreateMailboxWithSpecialUseWithRetry(ctx context.Context, AccountID int64, name string, parentID *int64, specialUse string) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).CreateMailboxWithSpecialUse(ctx, tx, AccountID, name, parentID, specialUse)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op, consts.ErrDBUniqueViolation, consts.ErrMailboxInvalidName, consts.ErrMailboxSpecialUseInUse)
	return err
}

// mailboxPurgeBatchSize bounds how many message rows one hard-delete transaction
// rewrites. Every row is a non-HOT update that propagates into all ~30 indexes on
// messages, so cost is flatly proportional to the batch: ~0.16ms per row measured,
// i.e. well under a second per batch, which also caps how long the mailbox's row lock
// is held at a time.
const mailboxPurgeBatchSize = 1000

// DeleteMailboxWithRetry hard-deletes a mailbox — the deferred half of two-phase
// deletion, driven by the cleaner.
//
// The work is spread over bounded transactions (see db.PurgeMailboxStep) instead of one
// transaction sized by the mailbox. The single transaction was O(messages) against a
// fixed administrative deadline — 16s for 100k messages, 32s for 200k — so beyond roughly
// 280k messages it could never commit, and because it rolled back whole, that mailbox was
// retried every cycle forever with its messages and S3 objects never freed. Committed
// steps now stay committed, so each cycle makes progress even if it is interrupted.
func (rd *ResilientDatabase) DeleteMailboxWithRetry(ctx context.Context, mailboxID int64, AccountID int64) error {
	return rd.purgeMailboxChunked(ctx, mailboxID, AccountID, mailboxPurgeBatchSize)
}

func (rd *ResilientDatabase) purgeMailboxChunked(ctx context.Context, mailboxID int64, AccountID int64, batchSize int) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		var done bool
		op := func(ctx context.Context, tx pgx.Tx) (any, error) {
			stepDone, err := rd.getOperationalDatabaseForOperation(ctx, true).PurgeMailboxStep(ctx, tx, mailboxID, AccountID, batchSize)
			done = stepDone
			return nil, err
		}
		// Each step is bounded, so the normal write timeout is the right budget — the
		// administrative one existed only to accommodate the unbounded transaction.
		if _, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op, consts.ErrMailboxNotFound); err != nil {
			return err
		}
		if done {
			return nil
		}
		// A step that is not done always changed rows, so this loop cannot spin: it
		// terminates when the mailbox runs out of messages, or when ctx is cancelled.
	}
}

// SoftDeleteMailboxWithRetry marks a mailbox deleted for two-phase deletion (the IMAP
// DELETE path). Unlike DeleteMailboxWithRetry this is an O(1) single-row UPDATE, so it
// uses the normal write timeout — the heavy per-message expunge + row removal is
// deferred to the background cleaner (PurgeSoftDeletedMailboxes).
func (rd *ResilientDatabase) SoftDeleteMailboxWithRetry(ctx context.Context, mailboxID int64, AccountID int64) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).SoftDeleteMailbox(ctx, tx, mailboxID, AccountID)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	return err
}

func (rd *ResilientDatabase) RenameMailboxWithRetry(ctx context.Context, mailboxID int64, AccountID int64, newName string, newParentID *int64) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).RenameMailbox(ctx, tx, mailboxID, AccountID, newName, newParentID)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op, consts.ErrMailboxAlreadyExists, consts.ErrMailboxInvalidName)
	return err
}

func (rd *ResilientDatabase) SetMailboxSubscribedWithRetry(ctx context.Context, mailboxID int64, AccountID int64, subscribed bool) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).SetMailboxSubscribed(ctx, tx, mailboxID, AccountID, subscribed)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	return err
}

// SubscribeWithRetry records a name-based subscription (RFC 3501 §6.3.6),
// decoupled from mailbox existence.
func (rd *ResilientDatabase) SubscribeWithRetry(ctx context.Context, accountID int64, mailboxName string) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).Subscribe(ctx, tx, accountID, mailboxName)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	return err
}

// UnsubscribeWithRetry removes a name-based subscription (RFC 3501 §6.3.6).
func (rd *ResilientDatabase) UnsubscribeWithRetry(ctx context.Context, accountID int64, mailboxName string) error {
	op := func(ctx context.Context, tx pgx.Tx) (any, error) {
		return nil, rd.getOperationalDatabaseForOperation(ctx, true).Unsubscribe(ctx, tx, accountID, mailboxName)
	}
	_, err := rd.executeWriteInTxWithRetry(ctx, writeRetryConfig, timeoutWrite, op)
	return err
}

// GetSubscribedMailboxNamesWithRetry returns every subscribed name for the
// account, including names with no live mailbox.
func (rd *ResilientDatabase) GetSubscribedMailboxNamesWithRetry(ctx context.Context, accountID int64) ([]string, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetSubscribedMailboxNames(ctx, accountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, nil
	}
	return result.([]string), nil
}

// GetSubscribedMailboxNamesByKeyWithRetry returns every subscribed name for the
// account keyed by LOWER(mailbox_name) as the database computes it.
func (rd *ResilientDatabase) GetSubscribedMailboxNamesByKeyWithRetry(ctx context.Context, accountID int64) (map[string]string, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetSubscribedMailboxNamesByKey(ctx, accountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	names, _ := result.(map[string]string)
	return names, nil
}

// MailboxNameKeysWithRetry returns, in order, the key of each of names: LOWER(name)
// as the database computes it (db.MailboxNameKeys).
func (rd *ResilientDatabase) MailboxNameKeysWithRetry(ctx context.Context, names []string) ([]string, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).MailboxNameKeys(ctx, names)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	keys, _ := result.([]string)
	return keys, nil
}

// HasMailboxWithSpecialUseWithRetry reports whether the account already has a live
// mailbox carrying the given special-use attribute (RFC 6154 §5 uniqueness check).
func (rd *ResilientDatabase) HasMailboxWithSpecialUseWithRetry(ctx context.Context, accountID int64, attr string) (bool, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).HasMailboxWithSpecialUse(ctx, accountID, attr)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return false, err
	}
	return result.(bool), nil
}

// GetPersonalMailboxNameBySpecialUseWithRetry returns the name of the account's
// personal mailbox carrying the RFC 6154 special-use attribute attr, or
// consts.ErrMailboxNotFound if there is none.
func (rd *ResilientDatabase) GetPersonalMailboxNameBySpecialUseWithRetry(ctx context.Context, accountID int64, attr string) (string, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetPersonalMailboxNameBySpecialUse(ctx, accountID, attr)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrMailboxNotFound)
	if err != nil {
		return "", err
	}
	return result.(string), nil
}

func (rd *ResilientDatabase) CountMessagesGreaterThanUIDWithRetry(ctx context.Context, mailboxID int64, minUID imap.UID) (uint32, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).CountMessagesGreaterThanUID(ctx, mailboxID, minUID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return 0, err
	}
	return result.(uint32), nil
}

func (rd *ResilientDatabase) GetUniqueCustomFlagsForMailboxWithRetry(ctx context.Context, mailboxID int64) ([]string, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetUniqueCustomFlagsForMailbox(ctx, mailboxID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return []string{}, nil
	}
	return result.([]string), nil
}

// --- ACL (Access Control List) Wrappers ---

func (rd *ResilientDatabase) GrantMailboxAccessByIdentifierWithRetry(ctx context.Context, ownerAccountID int64, identifier string, mailboxName string, rights string) error {
	return rd.grantMailboxAccessWithRetry(ctx, func(writeCtx context.Context) error {
		return rd.getOperationalDatabaseForOperation(writeCtx, true).GrantMailboxAccessByIdentifier(writeCtx, ownerAccountID, identifier, mailboxName, rights)
	})
}

// SetMailboxACLWithRetry preserves the authorized mailbox ID across retries.
func (rd *ResilientDatabase) SetMailboxACLWithRetry(ctx context.Context, mailboxID, grantorAccountID int64, identifier string, mod db.ACLModification, rights string) error {
	return rd.grantMailboxAccessWithRetry(ctx, func(writeCtx context.Context) error {
		return rd.getOperationalDatabaseForOperation(writeCtx, true).SetMailboxACL(writeCtx, mailboxID, grantorAccountID, identifier, mod, rights)
	})
}

func (rd *ResilientDatabase) grantMailboxAccessWithRetry(ctx context.Context, grant func(context.Context) error) error {
	// The grant begins its own transaction, so don't use executeWriteInTxWithRetry.
	config := writeRetryConfig
	err := retry.WithRetryAdvanced(ctx, func() error {
		writeCtx, cancel := rd.withTimeout(ctx, timeoutWrite)
		defer cancel()

		opErr := grant(writeCtx)
		if opErr != nil {
			if !rd.isRetryableError(opErr) {
				return retry.Stop(opErr)
			}
			return opErr
		}
		return nil
	}, config)
	return err
}

func (rd *ResilientDatabase) RevokeMailboxAccessByIdentifierWithRetry(ctx context.Context, mailboxID int64, identifier string) error {
	config := writeRetryConfig
	err := retry.WithRetryAdvanced(ctx, func() error {
		writeCtx, cancel := rd.withTimeout(ctx, timeoutWrite)
		defer cancel()

		opErr := rd.getOperationalDatabaseForOperation(ctx, true).RevokeMailboxAccessByIdentifier(writeCtx, mailboxID, identifier)
		if opErr != nil {
			if !rd.isRetryableError(opErr) {
				return retry.Stop(opErr)
			}
			return opErr
		}
		return nil
	}, config)
	return err
}

func (rd *ResilientDatabase) MailboxACLGrantabilityWithRetry(ctx context.Context, mailboxID int64, identifier string) (db.ACLGrantability, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).MailboxACLGrantability(ctx, mailboxID, identifier)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return db.ACLGrantNone, err
	}
	return result.(db.ACLGrantability), nil
}

func (rd *ResilientDatabase) GetMailboxACLsWithRetry(ctx context.Context, mailboxID int64) ([]db.ACLEntry, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetMailboxACLs(ctx, mailboxID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return []db.ACLEntry{}, nil
	}
	return result.([]db.ACLEntry), nil
}

func (rd *ResilientDatabase) CheckMailboxPermissionWithRetry(ctx context.Context, mailboxID, accountID int64, right db.ACLRight) (bool, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).CheckMailboxPermission(ctx, mailboxID, accountID, right)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return false, err
	}
	return result.(bool), nil
}

// CheckMoveRightsWithRetry evaluates the three ACL rights MOVE needs in a single
// round trip (insert on destination; delete-msg + expunge on source).
func (rd *ResilientDatabase) CheckMoveRightsWithRetry(ctx context.Context, srcMailboxID, destMailboxID, accountID int64) (canInsertDest, canDeleteSrc, canExpungeSrc bool, err error) {
	op := func(ctx context.Context) (any, error) {
		ci, cd, ce, opErr := rd.getOperationalDatabaseForOperation(ctx, false).CheckMoveRights(ctx, srcMailboxID, destMailboxID, accountID)
		if opErr != nil {
			return nil, opErr
		}
		return [3]bool{ci, cd, ce}, nil
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op)
	if err != nil {
		return false, false, false, err
	}
	r := result.([3]bool)
	return r[0], r[1], r[2], nil
}

func (rd *ResilientDatabase) GetUserMailboxRightsWithRetry(ctx context.Context, mailboxID, accountID int64) (string, error) {
	op := func(ctx context.Context) (any, error) {
		return rd.getOperationalDatabaseForOperation(ctx, false).GetUserMailboxRights(ctx, mailboxID, accountID)
	}
	result, err := rd.executeReadWithRetry(ctx, readRetryConfig, timeoutRead, op, consts.ErrMailboxNotFound)
	if err != nil {
		return "", err
	}
	return result.(string), nil
}
