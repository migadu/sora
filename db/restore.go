package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
)

// DeletedMessage represents a deleted message with its original location
type DeletedMessage struct {
	ID           int64
	UID          int64
	ContentHash  string
	MailboxPath  string // effective mailbox name: the live mailbox's current name, or the stored string for an orphan
	MailboxID    *int64 // nil if mailbox was deleted
	Subject      string
	MessageID    string
	InternalDate time.Time
	ExpungedAt   time.Time
	Size         int
}

// ListDeletedMessagesParams defines the search criteria for deleted messages
type ListDeletedMessagesParams struct {
	Email       string
	MailboxPath *string
	Since       *time.Time
	Until       *time.Time
	Limit       int
}

// effectiveMailboxName is the SQL expression for "where this expunged message lived".
//
// While the mailbox still exists, its CURRENT name is the truth, so a rename does not
// have to rewrite messages.mailbox_path for every message it owns (that rewrite was a
// non-HOT update of every row, propagating into all 30 indexes on messages — seconds of
// work and gigabytes of WAL for a large mailbox, all while holding the mailboxes row
// lock that every delivery needs).
//
// The denormalized string is the fallback for orphans only: messages.mailbox_id is
// ON DELETE SET NULL, so once a mailbox is hard-deleted the string is the sole surviving
// record of where its messages were. DeleteMailbox stamps it (for live AND already-expunged
// rows) immediately before deleting the mailbox rows, which is the moment it starts to matter.
//
// The join deliberately does not filter on mb.deleted_at: a soft-deleted mailbox still
// names where the message lived, and its rows are hard-deleted (and stamped) by the purge.
const effectiveMailboxName = `COALESCE(mb.name, m.mailbox_path)`

// ListDeletedMessages returns messages that have been deleted (expunged)
// matching the given criteria. A message that has since been restored is live again,
// so the expunged row it was restored from is not listed.
func (d *Database) ListDeletedMessages(ctx context.Context, params ListDeletedMessagesParams) ([]DeletedMessage, error) {
	accountID, err := restoreAccountID(ctx, d.GetReadPool(), params.Email)
	if err != nil {
		return nil, err
	}

	// Build the query with optional filters
	query := `
		SELECT
			m.id,
			m.uid,
			m.content_hash,
			COALESCE(` + effectiveMailboxName + `, ''),
			m.mailbox_id,
			m.subject,
			m.message_id,
			m.internal_date,
			m.expunged_at,
			m.size
		FROM messages m
		LEFT JOIN mailboxes mb ON mb.id = m.mailbox_id
		WHERE m.account_id = $1
		  AND m.expunged_at IS NOT NULL
		  AND m.restored_at IS NULL
	`

	args := []any{accountID}
	argPos := 2

	if params.MailboxPath != nil {
		// Match the mailbox the row belongs to NOW, and case-insensitively: mailbox names
		// are case-insensitively unique (migration 000041) and the restore path resolves
		// them with LOWER(), so a byte-exact filter here only ever hid rows.
		query += fmt.Sprintf(" AND LOWER(%s) = LOWER($%d)", effectiveMailboxName, argPos)
		args = append(args, *params.MailboxPath)
		argPos++
	}

	if params.Since != nil {
		query += fmt.Sprintf(" AND m.expunged_at >= $%d", argPos)
		args = append(args, *params.Since)
		argPos++
	}

	if params.Until != nil {
		query += fmt.Sprintf(" AND m.expunged_at <= $%d", argPos)
		args = append(args, *params.Until)
		argPos++
	}

	query += " ORDER BY m.expunged_at DESC"

	if params.Limit > 0 {
		query += fmt.Sprintf(" LIMIT $%d", argPos)
		args = append(args, params.Limit)
	}

	rows, err := d.GetReadPool().Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list deleted messages: %w", err)
	}
	defer rows.Close()

	// Never nil: an empty result is the JSON array [], not null.
	messages := []DeletedMessage{}
	for rows.Next() {
		var msg DeletedMessage
		err := rows.Scan(
			&msg.ID,
			&msg.UID,
			&msg.ContentHash,
			&msg.MailboxPath,
			&msg.MailboxID,
			&msg.Subject,
			&msg.MessageID,
			&msg.InternalDate,
			&msg.ExpungedAt,
			&msg.Size,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan deleted message: %w", err)
		}
		msg.MessageID = headerMessageID(msg.MessageID)
		messages = append(messages, msg)
	}

	return messages, rows.Err()
}

// RestoreMessagesParams defines the criteria for restoring messages
type RestoreMessagesParams struct {
	Email       string
	MessageIDs  []int64    // Specific message IDs to restore
	MailboxPath *string    // Restore all messages from this mailbox
	Since       *time.Time // Restore messages deleted since this time
	Until       *time.Time // Restore messages deleted until this time
}

// rowQuerier is the subset of pgx.Tx / *pgxpool.Pool used by the restore helpers so
// the same account lookup and candidate query can run inside a transaction or on the
// read pool.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// rowsQuerier is the multi-row counterpart of rowQuerier.
type rowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// restoreAccountID resolves the live account behind an address for restore operations.
func restoreAccountID(ctx context.Context, q rowQuerier, email string) (int64, error) {
	var accountID int64
	err := q.QueryRow(ctx, `
		SELECT a.id
		FROM accounts a
		JOIN credentials c ON a.id = c.account_id
		WHERE LOWER(c.address) = LOWER($1::text) AND a.deleted_at IS NULL
		LIMIT 1
	`, email).Scan(&accountID)
	if err != nil {
		if err == pgx.ErrNoRows {
			return 0, fmt.Errorf("%w: %s", ErrAccountNotFound, email)
		}
		return 0, fmt.Errorf("failed to get account ID: %w", err)
	}
	return accountID, nil
}

// restoreFilters returns the FROM/WHERE shared by every restore query for params, and
// its arguments. Columns and aliases follow effectiveMailboxName (m, mb). An expunged row
// whose message has been restored (restored_at, see RestoreMessages) is no candidate.
func restoreFilters(accountID int64, params RestoreMessagesParams) (string, []any) {
	query := `
		FROM messages m
		LEFT JOIN mailboxes mb ON mb.id = m.mailbox_id
		WHERE m.account_id = $1
		  AND m.expunged_at IS NOT NULL
		  AND m.restored_at IS NULL
	`
	args := []any{accountID}
	argPos := 2

	if len(params.MessageIDs) > 0 {
		query += fmt.Sprintf(" AND m.id = ANY($%d::bigint[])", argPos)
		args = append(args, params.MessageIDs)
		argPos++
	} else {
		// If no specific message IDs, use other filters
		if params.MailboxPath != nil {
			// Effective name, case-insensitively — see ListDeletedMessages.
			query += fmt.Sprintf(" AND LOWER(%s) = LOWER($%d)", effectiveMailboxName, argPos)
			args = append(args, *params.MailboxPath)
			argPos++
		}

		if params.Since != nil {
			query += fmt.Sprintf(" AND m.expunged_at >= $%d", argPos)
			args = append(args, *params.Since)
			argPos++
		}

		if params.Until != nil {
			query += fmt.Sprintf(" AND m.expunged_at <= $%d", argPos)
			args = append(args, *params.Until)
			argPos++
		}
	}
	return query, args
}

// restoreCandidatesQuery builds the SELECT that identifies the expunged rows matching
// params (the same predicate for listing and for restoring). Rows are ordered by
// (effective mailbox name, internal_date, id) so restored messages receive new UIDs in
// arrival order per mailbox — deterministic regardless of physical row order or batching.
// Callers pass columns qualified with the m/mb aliases (see effectiveMailboxName).
//
// A criteria-based restore (mailbox / since / until) leaves out rows that can be routed
// nowhere — no live mailbox and no recorded mailbox_path — just as it skips candidates
// that were already restored or purged. Left in, such a row sorted last (NULL), took the
// final chunk down with it, and kept every real message in that chunk unrestorable on
// every re-run. See warnUnroutableCandidates. When the admin names the ids explicitly,
// the row stays in and RestoreMessages fails loudly on it.
func restoreCandidatesQuery(accountID int64, params RestoreMessagesParams, columns string) (string, []any) {
	filters, args := restoreFilters(accountID, params)
	query := `SELECT ` + columns + filters
	if len(params.MessageIDs) == 0 {
		query += " AND " + effectiveMailboxName + " IS NOT NULL"
	}
	query += " ORDER BY " + effectiveMailboxName + ", m.internal_date, m.id"
	return query, args
}

// maxUnroutableIDsLogged caps how many skipped ids one warning names.
const maxUnroutableIDsLogged = 50

// warnUnroutableCandidates logs, at WARN and by id, the rows a criteria-based restore
// matched but left out because they can be routed nowhere, so an operator can find them
// (they are listed with an empty mailbox) and decide what to do. No-op for id restores.
func warnUnroutableCandidates(ctx context.Context, q rowsQuerier, accountID int64, params RestoreMessagesParams) error {
	if len(params.MessageIDs) > 0 {
		return nil
	}
	filters, args := restoreFilters(accountID, params)
	rows, err := q.Query(ctx, `SELECT m.id`+filters+" AND "+effectiveMailboxName+" IS NULL ORDER BY m.id", args...)
	if err != nil {
		return fmt.Errorf("failed to query unroutable restore candidates: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return fmt.Errorf("failed to collect unroutable restore candidates: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	named := ids
	if len(named) > maxUnroutableIDsLogged {
		named = named[:maxUnroutableIDsLogged]
	}
	logger.Warn("Database: restore skipped messages with no mailbox and no recorded mailbox path; name them with explicit ids to see the error",
		"account_id", accountID, "count", len(ids), "message_ids", named)
	return nil
}

// GetRestorableMessageIDs returns the ids of the expunged messages that RestoreMessages
// would act on for params, in restore order. Callers use it to split a large restore
// into bounded transactions (see ResilientDatabase.RestoreMessagesWithRetry): the ids
// are then passed back through RestoreMessagesParams.MessageIDs chunk by chunk.
func (d *Database) GetRestorableMessageIDs(ctx context.Context, params RestoreMessagesParams) ([]int64, error) {
	pool := d.GetReadPoolWithContext(ctx)
	accountID, err := restoreAccountID(ctx, pool, params.Email)
	if err != nil {
		return nil, err
	}

	if err := warnUnroutableCandidates(ctx, pool, accountID, params); err != nil {
		return nil, err
	}

	query, args := restoreCandidatesQuery(accountID, params, "m.id")
	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query messages for restoration: %w", err)
	}
	defer rows.Close()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan message for restoration: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating messages for restoration: %w", err)
	}
	return ids, nil
}

// RestoreMessages restores deleted messages back to their original mailboxes
// It recreates mailboxes if they no longer exist.
//
// A message comes back as a new row, with a new UID, as a MOVE brings one: the expunged
// row stays as it is, the record that its UID was expunged and when, until the cleaner
// purges it with the other expunged rows. Every reader of that record (a session's
// poll, QRESYNC and UID FETCH VANISHED, the sequence view of a session not yet told of
// the expunge) keeps reporting the old UID's expunge to a client that has not seen it.
// restored_at marks the expunged row, so it is neither listed nor restored again.
//
// Every candidate is handled with a fixed number of statements inside the caller's
// transaction, so the caller must bound the batch (see RestoreMessagesWithRetry, which
// resolves the ids first and restores them in chunks, each in its own transaction).
// A candidate that has meanwhile been restored or purged is skipped, not an error, so
// a restore can always be re-run to pick up whatever is still expunged.
func (d *Database) RestoreMessages(ctx context.Context, tx pgx.Tx, params RestoreMessagesParams) (int64, error) {
	accountID, err := restoreAccountID(ctx, tx, params.Email)
	if err != nil {
		return 0, err
	}

	// Freeze candidate hashes before reading them. Rekey changes content_hash
	// under the exclusive account lock; a pre-lock snapshot cannot select one
	// hash and later admit a different, unlocked hash from the same source row.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1::int4, hashint8($2::int8))", consts.SoraContentRekeyLockClassID, accountID); err != nil {
		return 0, fmt.Errorf("failed to hold restore hashes against rekey: %w", err)
	}

	if err := warnUnroutableCandidates(ctx, tx, accountID, params); err != nil {
		return 0, err
	}

	query, args := restoreCandidatesQuery(accountID, params,
		"m.id, "+effectiveMailboxName+", m.message_id, m.delivery_hash, m.content_hash, COALESCE(m.mailbox_id, 0)")
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("failed to query messages for restoration: %w", err)
	}
	defer rows.Close()

	// Collect messages and their target mailboxes
	// An expunge from a recovery folder itself can return there. An older
	// mailbox that happened to have that name is a different source.
	type restoreSource struct {
		name string
		id   int64
	}
	type msgToRestore struct {
		id           int64
		source       restoreSource
		messageID    string
		deliveryHash *string // set by MTA delivery only; deduplicates headerless redeliveries per mailbox
		contentHash  string  // for the per-object lock shared with the cleaner
	}

	var messagesToRestore []msgToRestore
	sources := make(map[restoreSource]bool)

	for rows.Next() {
		var msg msgToRestore
		var mailboxName *string
		err := rows.Scan(&msg.id, &mailboxName, &msg.messageID, &msg.deliveryHash, &msg.contentHash, &msg.source.id)
		if err != nil {
			return 0, fmt.Errorf("failed to scan message for restoration: %w", err)
		}
		if mailboxName == nil {
			// The row has no mailbox (hard-deleted, mailbox_id nulled by the FK) AND no
			// recorded mailbox_path, so there is no sane target. Fail loudly (naming the
			// row) rather than guess.
			return 0, fmt.Errorf("message %d has no mailbox and no recorded mailbox path and cannot be restored", msg.id)
		}
		msg.source.name = *mailboxName
		messagesToRestore = append(messagesToRestore, msg)
		sources[msg.source] = true
	}

	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("error iterating messages for restoration: %w", err)
	}

	if len(messagesToRestore) == 0 {
		return 0, nil
	}

	// Ensure all required mailboxes exist, recreating any that were deleted. Shallow
	// names first, so a run's work is deterministic (map iteration is random);
	// restoreMailbox recreates missing ancestors itself, so correctness does not depend
	// on this order.
	ordered := make([]restoreSource, 0, len(sources))
	for source := range sources {
		ordered = append(ordered, source)
	}
	delim := string(consts.MailboxDelimiter)
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		di, dj := strings.Count(a.name, delim), strings.Count(b.name, delim)
		if di != dj {
			return di < dj
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.id < b.id
	})

	var shared config.SharedMailboxesConfig
	if cfg, ok := ctx.Value(consts.ConfigContextKey).(*config.Config); ok && cfg != nil {
		shared = cfg.SharedMailboxes
	}
	// Reserve ordinary names first. If both "" and "Recovered" were deleted,
	// the latter gets its original name and the former a separate destination.
	targets := make(map[restoreSource]restoreTarget)
	var recoveries []restoreSource
	for _, source := range ordered {
		if !helpers.MailboxNameValid(source.name) || shared.IsNamespaceRoot(source.name) {
			recoveries = append(recoveries, source)
			continue
		}
		target, err := restoreMailbox(ctx, tx, accountID, source.name, false, nil)
		if err != nil {
			return 0, err
		}
		if target.recovery && target.id != source.id {
			// A previous chunk claimed this name for another mailbox.
			recoveries = append(recoveries, source)
			continue
		}
		targets[source] = target
	}
	for _, source := range recoveries {
		target, err := recoveryMailbox(ctx, tx, accountID, shared, source.name)
		if err != nil {
			return 0, err
		}
		targets[source] = target
	}

	// Lock all target mailbox rows up-front in ascending id order before taking per-object
	// locks or touching messages / mailbox_stats. This preserves the global lock order
	// (mailboxes -> advisory / messages -> mailbox_stats) instead of locking mailboxes
	// ad-hoc via the per-message highest_uid UPDATE, and serializes reading each target
	// mailbox's keyword registry against concurrent STORE, APPEND, COPY, and MOVE writes.
	targetMailboxIDs := make([]int64, 0, len(targets))
	for _, target := range targets {
		targetMailboxIDs = append(targetMailboxIDs, target.id)
	}
	slices.Sort(targetMailboxIDs)
	targetMailboxIDs = slices.Compact(targetMailboxIDs)
	lock := "SELECT id FROM mailboxes WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE"
	if len(recoveries) > 0 {
		// ACL writers take FOR KEY SHARE (beginACLWrite). Wait for any
		// pending grant before checking the recovery destinations again.
		lock = "SELECT id FROM mailboxes WHERE id = ANY($1) ORDER BY id FOR UPDATE"
	}
	if _, err := tx.Exec(ctx, lock, targetMailboxIDs); err != nil {
		return 0, fmt.Errorf("failed to lock target mailboxes for restoration: %w", err)
	}
	for _, source := range recoveries {
		target := targets[source]
		ok, err := target.safeForRecovery(ctx, tx, source.name)
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, fmt.Errorf("recovery mailbox %q changed during restore, retry the restore", target.name)
		}
		logger.Warn("Database: restoring messages to a recovery mailbox",
			"account_id", accountID, "name", source.name, "restored_as", target.name)
	}

	canonicalByMailbox := make(map[int64]map[string]string, len(targetMailboxIDs))
	for _, mailboxID := range targetMailboxIDs {
		canonical, err := d.mailboxKeywordCanonicalMap(ctx, tx, mailboxID)
		if err != nil {
			return 0, fmt.Errorf("failed to read canonical keywords for mailbox %d: %w", mailboxID, err)
		}
		canonicalByMailbox[mailboxID] = canonical
	}

	// Restore each message as a new row in its target mailbox
	var restoredIDs []int64
	var skippedCount int64
	for _, msg := range messagesToRestore {
		target := targets[msg.source]
		targetMailboxID := target.id

		// Re-check the row under this transaction, and look for a live copy of the same
		// Message-ID or non-empty delivery_hash in the TARGET mailbox (headerless MTA
		// deliveries receive a fresh synthetic Message-ID per attempt and deduplicate on
		// delivery_hash). It is valid to have the same message in different mailboxes
		// (e.g. INBOX + Sent), but restoring never produces a second live copy inside one
		// mailbox — including a copy restored earlier in this run or in a previous chunk.
		// The row itself may have vanished since the candidate list was built (already
		// restored by a concurrent run, or purged by the cleaner); that is a skip, not an
		// error, so a restore is always safe to re-run.
		// Restoring claims immutable body bytes, so shared admission excludes
		// destructive cleanup while overlapping importers and other claimants.
		// An exclusive lock here would wait on an import's outer shared holder
		// while that import waits for our target mailbox on another connection.
		if err := LockS3ObjectsSharedInTx(ctx, tx, accountID, []string{msg.contentHash}); err != nil {
			return 0, fmt.Errorf("failed to admit object for message %d: %w", msg.id, err)
		}

		var restorable bool
		var alreadyExists bool
		var rawCustomFlags []byte
		err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM messages WHERE id = $1 AND expunged_at IS NOT NULL AND restored_at IS NULL),
			       EXISTS (
			           SELECT 1 FROM messages
			           WHERE account_id = $2 AND mailbox_id = $3 AND message_id = $4 AND expunged_at IS NULL
			       ) OR (
			           $5::text IS NOT NULL AND $5::text <> '' AND EXISTS (
			               SELECT 1 FROM messages
			               WHERE account_id = $2 AND mailbox_id = $3 AND delivery_hash IS NOT NULL AND delivery_hash = $5::text AND expunged_at IS NULL
			           )
			       ),
			       (SELECT custom_flags FROM message_state WHERE message_id = $1)
		`, msg.id, accountID, targetMailboxID, msg.messageID, msg.deliveryHash).Scan(&restorable, &alreadyExists, &rawCustomFlags)
		if err != nil {
			return 0, fmt.Errorf("failed to check restore preconditions for message %d: %w", msg.id, err)
		}

		if !restorable {
			logger.Info("Database: skipping message restoration: message already restored or removed", "id", msg.id, "mailbox", msg.source.name)
			skippedCount++
			continue
		}

		if alreadyExists {
			// A non-expunged copy already exists in the target mailbox, skip restoration
			logger.Info("Database: skipping message restoration: message already exists in target mailbox", "id", msg.id, "mailbox", msg.source.name)
			skippedCount++
			continue
		}

		// Fold custom keywords onto the target mailbox's canonical case (RFC 9051 §2.3.2),
		// sharing newly established canonical forms across the batch just as CopyMessages,
		// MoveMessages, and InsertMessagesBatch do.
		customFlagsJSON, err := canonicalizeRestoredCustomFlags(canonicalByMailbox[targetMailboxID], rawCustomFlags, msg.id)
		if err != nil {
			return 0, err
		}

		// Get next UID for the mailbox
		nextUID, err := reserveMailboxUIDs(ctx, tx, targetMailboxID, 1, 0)
		if err != nil {
			return 0, fmt.Errorf("failed to get next UID for mailbox: %w", err)
		}

		// The message appears in the mailbox again, so it is created anew: a new row with
		// a new UID and a new mod-sequence above HIGHESTMODSEQ (RFC 7162 §3.1: "When a
		// message is appended to a mailbox (via the IMAP APPEND command, COPY to the
		// mailbox, or using an external mechanism), the server generates a new modification
		// sequence that is higher than the highest modification sequence of all messages in
		// the mailbox and assigns it to the appended message"). The stats triggers count it
		// and raise the mailbox's highest_modseq, as for a COPY. Every column of the message
		// is carried, as COPY and MOVE carry them (TestCopyMoveCarryEveryMessageColumn), and
		// delivery_hash too: an MTA redelivery of the message is still a duplicate of it.
		//
		// The expunged row is only marked restored_at, in the same statement, and stays the
		// record of the old UID's expunge. Its state comes along without \Deleted
		// (FlagDeleted = 8, bit 3). A message whose state row is missing (its mailbox was
		// purged by an older build, whose FK cascade deleted it) comes back unread and
		// keyword-less: there is nothing left to recover.
		var restoredID int64
		err = tx.QueryRow(ctx, `
			WITH source AS (
				UPDATE messages SET restored_at = now()
				WHERE id = $1 AND expunged_at IS NOT NULL AND restored_at IS NULL
				RETURNING *
			),
			restored AS (
				INSERT INTO messages (
					account_id, content_hash, uploaded, message_id, in_reply_to, "references",
					subject, sent_date, sent_utc_offset, sent_date_unknown, internal_date, size,
					body_structure, recipients_json, s3_domain, s3_localpart,
					subject_sort, from_name_sort, from_email_sort, to_name_sort, to_email_sort, cc_email_sort, extra_addresses, header_presence, message_id_raw,
					delivery_hash, mailbox_id, mailbox_path, uid, created_modseq
				)
				SELECT
					account_id, content_hash, uploaded, message_id, in_reply_to, "references",
					subject, sent_date, sent_utc_offset, sent_date_unknown, internal_date, size,
					body_structure, recipients_json, s3_domain, s3_localpart,
					subject_sort, from_name_sort, from_email_sort, to_name_sort, to_email_sort, cc_email_sort, extra_addresses, header_presence, message_id_raw,
					delivery_hash, $2::bigint, $3::text, $4::bigint, nextval('messages_modseq')
				FROM source
				RETURNING id
			)
			INSERT INTO message_state (message_id, mailbox_id, flags, custom_flags, flags_changed_at, updated_modseq)
			SELECT r.id, $2::bigint, COALESCE(ms.flags & ~8, 0), $5::jsonb, now(), nextval('messages_modseq')
			FROM restored r
			LEFT JOIN message_state ms ON ms.message_id = $1
			RETURNING message_id
		`, msg.id, targetMailboxID, target.name, nextUID, customFlagsJSON).Scan(&restoredID)
		if errors.Is(err, pgx.ErrNoRows) {
			continue // restored or purged since the check above
		}
		if err != nil {
			return 0, fmt.Errorf("failed to restore message %d: %w", msg.id, err)
		}

		restoredIDs = append(restoredIDs, restoredID)
	}

	if err := stageMissingUploads(ctx, tx, restoredIDs); err != nil {
		return 0, err
	}

	if skippedCount > 0 {
		logger.Info("Database: skipped restoring messages that already exist in target mailboxes or were already restored or removed", "count", skippedCount)
	}

	return int64(len(restoredIDs)), nil
}

// stageMissingUploads gives each of the restored messages that is not uploaded a pending
// upload, if it has none. Without one, readers take the body for lost and
// the failed-upload cleanup settles the message after the grace period, deleting it unless
// S3 has the body. Upload rows outlive
// an expunge (dropFinishedPendingUpload), but sora-admin verify marks a message whose
// object S3 does not have as not uploaded without creating one.
//
// Nothing tells which node had the body, so the row goes to the uploader that was seen
// last. That one finishes the upload if it has the file or S3 has the object, and gives up
// after max_attempts otherwise. An instance that runs no uploader would never do either:
// the row would count as alive, and the body as on its way, for ever. So without a known
// uploader nothing is staged.
func stageMissingUploads(ctx context.Context, tx pgx.Tx, messageIDs []int64) error {
	if len(messageIDs) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO pending_uploads (instance_id, content_hash, size, created_at, account_id)
		SELECT DISTINCT ON (m.content_hash, m.account_id) u.instance_id, m.content_hash, m.size, now(), m.account_id
		FROM messages m
		CROSS JOIN (SELECT instance_id FROM instance_heartbeats ORDER BY last_seen DESC LIMIT 1) u
		WHERE m.id = ANY($1) AND m.uploaded = FALSE
		ON CONFLICT (content_hash, account_id) DO NOTHING`, messageIDs)
	if err != nil {
		return fmt.Errorf("failed to stage uploads of restored messages: %w", err)
	}
	return nil
}

// canonicalizeRestoredCustomFlags folds raw JSON-encoded custom_flags onto canonical
// (the target mailbox's fold-key -> canonical-case map, mutated in place so keywords
// new to the mailbox establish a single canonical case across the restore batch) and
// returns a valid JSON array ("[]" when empty).
func canonicalizeRestoredCustomFlags(canonical map[string]string, raw []byte, messageID int64) (string, error) {
	if len(raw) == 0 {
		return "[]", nil
	}
	var kws []string
	if err := json.Unmarshal(raw, &kws); err != nil {
		return "", fmt.Errorf("failed to unmarshal custom_flags for message %d: %w", messageID, err)
	}
	filtered := kws[:0]
	for _, kw := range kws {
		if kw == "" || strings.HasPrefix(kw, "\\") {
			continue
		}
		filtered = append(filtered, kw)
	}
	folded := foldKeywordsWithMap(canonical, filtered)
	if len(folded) == 0 {
		return "[]", nil
	}
	encoded, err := json.Marshal(folded)
	if err != nil {
		return "", fmt.Errorf("failed to marshal canonical custom_flags for message %d: %w", messageID, err)
	}
	return string(encoded), nil
}

type restoreTarget struct {
	id         int64
	name, path string
	recovery   bool
}

// A repaired name is only a suggestion. Its current owner may have created
// that folder for unrelated mail, or shared it since the previous chunk.
// Check the row that actually won the INSERT, including on a concurrent create.
func (target restoreTarget) safeForRecovery(ctx context.Context, tx pgx.Tx, source string) (bool, error) {
	var safe bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM mailboxes m
			WHERE m.id = $1 AND m.name = $2 AND m.deleted_at IS NULL AND m.recovery_source = $3
			  AND NOT EXISTS (
				SELECT 1 FROM mailbox_acls a
				WHERE a.mailbox_id = m.id AND a.account_id IS DISTINCT FROM m.account_id
			  )
		)
	`, target.id, target.name, source).Scan(&safe)
	if err != nil {
		return false, fmt.Errorf("failed to check recovery mailbox %q: %w", target.name, err)
	}
	return safe, nil
}

// recoveryMailbox keeps different original names separate even when their
// repaired spellings match. Later chunks can reuse the same owner-only folder.
// Namespace roots may be parents but never hold restored messages.
func recoveryMailbox(ctx context.Context, tx pgx.Tx, accountID int64, shared config.SharedMailboxesConfig, source string) (restoreTarget, error) {
	base := helpers.MailboxNameRepaired(source)
	if shared.IsNamespaceRoot(base) {
		base += string(consts.MailboxDelimiter) + helpers.RecoveredMailboxLevel
	}
	for n := 1; ; n++ {
		name := base
		if n > 1 {
			name = fmt.Sprintf("%s (%d)", base, n)
			if shared.IsNamespaceRoot(name) {
				continue
			}
		}
		target, err := restoreMailbox(ctx, tx, accountID, name, false, &source)
		if err != nil {
			return restoreTarget{}, err
		}
		ok, err := target.safeForRecovery(ctx, tx, source)
		if err != nil || ok {
			return target, err
		}
	}
}

// restoreMailbox returns the live mailbox called name, recreating it
// if it was deleted — linked under its parent, which is itself recreated first if it is
// gone too. A recreated "Parent/Child" used to land at the root: the name
// still showed the hierarchy in LIST, but the tree is path-based, so the parent lost
// \HasChildren, RENAME of the parent stopped carrying the child, and a later DELETE of
// the parent succeeded and stranded it.
//
// A name in the shared namespace of the [shared_mailboxes] config in ctx is recreated as
// a shared mailbox of the account. Recreated personal, it sat in the shared namespace
// where SETACL refuses to share it. The entries the deleted mailbox had went with it and
// are not restored. Nor does it copy a live shared parent's entries, as CREATE does for
// a new, empty mailbox (RFC 4314 section 4): a restore brings messages back, and the
// parent may grant users that the deleted mailbox no longer did. Each level recreated
// gets one entry, the owner's primary address with default_rights; an admin grants
// other users access again.
//
// asParent takes FOR KEY SHARE on an existing mailbox that is about to receive a
// recreated child — the same lock createMailbox takes — so the parent cannot be
// soft-deleted underneath the child (see SoftDeleteMailbox).
func restoreMailbox(ctx context.Context, tx pgx.Tx, accountID int64, name string, asParent bool, recoverySource *string) (restoreTarget, error) {
	lookup := `SELECT id, path, recovery_source IS NOT NULL FROM mailboxes WHERE account_id = $1 AND LOWER(name) = LOWER($2) AND deleted_at IS NULL`
	if asParent {
		lookup += ` FOR KEY SHARE`
	}
	target := restoreTarget{name: name}
	err := tx.QueryRow(ctx, lookup, accountID, name).Scan(&target.id, &target.path, &target.recovery)
	if err == nil {
		return target, nil
	}
	if err != pgx.ErrNoRows {
		return restoreTarget{}, fmt.Errorf("failed to check mailbox %s: %w", name, err)
	}

	// Gone: recreate its parent first, so this one can be linked under it.
	var parentPath string
	if i := strings.LastIndex(name, string(consts.MailboxDelimiter)); i > 0 {
		parent, err := restoreMailbox(ctx, tx, accountID, name[:i], true, nil)
		if err != nil {
			return restoreTarget{}, err
		}
		parentPath = parent.path
	}

	ownerDomain, err := newMailboxOwnerDomain(ctx, tx, accountID, name)
	if err != nil {
		return restoreTarget{}, err
	}
	isShared := ownerDomain != nil

	// Re-seed the RFC 6154 special-use attribute for a canonical top-level default name
	// (consistent with CreateDefaultMailboxes / migration 000045), but ONLY if the
	// attribute is not already held by another live mailbox — so a restore never
	// violates the (account_id, special_use) unique index nor duplicates special-use.
	// ON CONFLICT tolerates a concurrent recreate of the same name; its row is then
	// re-read below.
	err = tx.QueryRow(ctx, `
		INSERT INTO mailboxes (account_id, name, uid_validity, created_at, updated_at, path, special_use, is_shared, owner_domain, recovery_source)
		SELECT $1, $2, extract(epoch from now())::bigint, now(), now(), '',
			CASE WHEN canon.su IS NOT NULL
			          AND NOT EXISTS (SELECT 1 FROM mailboxes m2
			                          WHERE m2.account_id = $1 AND m2.special_use = canon.su AND m2.deleted_at IS NULL)
			     THEN canon.su END,
			$3::boolean, $4::text, $5::text
		FROM (SELECT CASE LOWER($2)
			WHEN 'sent'    THEN '\Sent'
			WHEN 'drafts'  THEN '\Drafts'
			WHEN 'archive' THEN '\Archive'
			WHEN 'junk'    THEN '\Junk'
			WHEN 'trash'   THEN '\Trash'
		END AS su) canon
		ON CONFLICT (account_id, LOWER(name)) WHERE deleted_at IS NULL DO NOTHING
		RETURNING id
	`, accountID, name, isShared, ownerDomain, recoverySource).Scan(&target.id)
	if err == pgx.ErrNoRows {
		// Concurrent recreate won the race; use its row as it is.
		err = tx.QueryRow(ctx, lookup, accountID, name).Scan(&target.id, &target.path, &target.recovery)
		if err != nil {
			return restoreTarget{}, fmt.Errorf("failed to create mailbox %s: %w", name, err)
		}
		return target, nil
	}
	if err != nil {
		return restoreTarget{}, fmt.Errorf("failed to create mailbox %s: %w", name, err)
	}

	// The path needs the id, so it is set once the row exists.
	target.recovery = recoverySource != nil
	target.path = helpers.GetMailboxPath(parentPath, target.id)
	if _, err := tx.Exec(ctx, `UPDATE mailboxes SET path = $1 WHERE id = $2`, target.path, target.id); err != nil {
		return restoreTarget{}, fmt.Errorf("failed to update path for mailbox %s: %w", name, err)
	}

	if isShared {
		// No sharedParentID, whatever the parent is: the owner's entry only.
		if err := grantNewSharedMailboxACL(ctx, tx, accountID, name, target.id, nil, *ownerDomain); err != nil {
			return restoreTarget{}, err
		}
		logger.Warn("Database: restore recreated a deleted shared mailbox with owner-only rights; grant other users access again",
			"account_id", accountID, "mailbox", name, "mailbox_id", target.id)
	}
	return target, nil
}
