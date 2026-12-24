package db

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/logger"
)

const BATCH_PURGE_SIZE = 1000

// Advisory lock ID for cleanup worker coordination
// Computed as: hash("sora_cleanup_worker") & 0x7FFFFFFF to ensure positive int32
const CLEANUP_ADVISORY_LOCK_ID = 1876543210

// UserScopedObjectForCleanup represents a user-specific object that is a candidate for cleanup.
type UserScopedObjectForCleanup struct {
	AccountID   int64
	ContentHash string
	S3Domain    string
	S3Localpart string
	// KeepObject is set by the re-check in ExecuteWithLockedS3Orphans when rows of
	// another account still point at the object: the account's expunged rows under the
	// key may go, the object may not.
	KeepObject bool
}

// AcquireCleanupLock attempts to acquire a transaction-scoped advisory lock for the cleanup worker.
// Returns true if lock was acquired, false if another instance holds it.
// The lock is automatically released when the transaction commits or rolls back.
// NOTE: Uses transaction-scoped lock (pg_advisory_xact_lock) to avoid connection pool issues.
func (d *Database) AcquireCleanupLock(ctx context.Context, tx pgx.Tx) (bool, error) {
	var acquired bool
	err := tx.QueryRow(ctx,
		"SELECT pg_try_advisory_xact_lock($1)",
		CLEANUP_ADVISORY_LOCK_ID).Scan(&acquired)
	if err != nil {
		return false, fmt.Errorf("failed to acquire cleanup advisory lock: %w", err)
	}
	return acquired, nil
}

// ReleaseCleanupLock is a no-op for transaction-scoped advisory locks.
// The lock is automatically released when the transaction commits or rolls back.
// Kept for API compatibility.
func (d *Database) ReleaseCleanupLock(ctx context.Context, tx pgx.Tx) error {
	// Transaction-scoped locks (pg_advisory_xact_lock) are automatically released
	// on COMMIT or ROLLBACK, so we don't need to explicitly unlock.
	return nil
}

// GetS3ObjectLockID returns the advisory lock of the stored bodies with this content hash.
// Every S3 delete holds it across its reference re-check and the delete (the cleaner and
// the account purge, sora-admin import rekey), and these claims take it before they make
// a row point at the object or write it: the uploader's write gate, restore,
// cross-account COPY/MOVE, and rekey's new object. Import admission and global
// reference retirement require the additional importer/cleaner protocol; this lock
// namespace alone does not establish those contracts. Body deletion stays paused by
// default until the complete protocol is deployed and all old work has drained.
//
// The account does not enter the lock. An object is <s3_domain>/<s3_localpart>/<hash>,
// keyed by the address a row's account had when the row was written, so rows of
// different accounts can point at one object: an address that moved to another account
// brings that account's new rows onto the keys of the mail stored under it. A lock per
// (account, hash) let a claim made for one account run alongside a delete made for
// another, which then removed the body under the new row (#557). Bodies stored under
// other keys with the same hash share the lock as well; that only serializes them.
// FNV-1a keeps it the same on every node.
func GetS3ObjectLockID(_ int64, contentHash string) int64 {
	h := fnv.New64a()
	h.Write([]byte(contentHash))
	return int64(h.Sum64())
}

// AcquireS3ObjectLock attempts to acquire a transaction-scoped advisory lock for a specific S3 object.
func (d *Database) AcquireS3ObjectLock(ctx context.Context, tx pgx.Tx, accountID int64, contentHash string) error {
	lockID := GetS3ObjectLockID(accountID, contentHash)
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockID)
	return err
}

// s3ObjectLockTimeout bounds opening the lock transaction and taking the per-object
// advisory locks in it, and separately the orphan re-check that follows. The locks
// themselves are never waited for.
const s3ObjectLockTimeout = 30 * time.Second

// ExecuteWithLockedS3Orphans is for lock-only inspection. Do not perform remote
// DELETE or row retirement in fn: use ExecuteWithS3BodyCleanup for durable fences.
// It runs fn with the subset of objects whose account no longer
// needs them (see filterS3Orphans), while holding their per-object advisory locks in one
// dedicated lock transaction. Such an object is an orphan, to be deleted with the
// account's expunged rows under its key, unless it carries KeepObject: rows of another
// account still point at it, and only the account's rows go.
//
// It is the lock the uploader's write gate takes and releases before an upload writes
// (GetS3ObjectLockID, see PassS3WriteGate), so holding it across the orphan re-check and
// the caller's S3 DELETE is what orders a delete confirmed before an upload's pending row
// existed ahead of that upload's write. Uploads that passed the gate earlier are kept out
// by the re-check itself: it refuses any body with a pending upload row, and an upload
// holds no lock while it writes. Restore takes the same lock, and a cross-account COPY
// or MOVE takes it in shared mode until its rows commit.
// The locks live in an AdvisoryLockTx: transaction-scoped, so
// they cannot outlive their backend whatever pooler sits between Sora and PostgreSQL,
// and held in a transaction that is otherwise idle and read-only, so the caller's S3
// round trip — and the retry backoff hiding inside it — pins one pooled connection but
// no write transaction, snapshot or xid.
//
// Locks are try-locks, and an object whose lock is held is left out of this cycle: a
// held lock means the body is being restored, copied or moved right now. Never waiting also means this cannot deadlock against another
// holder, whatever order the batch happens to be in.
//
// fn runs under a context that is cancelled if the locks are lost meanwhile (the
// backend died, a failover, a failed keepalive), so its S3 delete stops rather than
// landing after a fresh upload of the same body; a loss noticed only after fn returned
// is reported as an error.
func (d *Database) ExecuteWithLockedS3Orphans(ctx context.Context, objects []UserScopedObjectForCleanup, gracePeriod time.Duration, fn func(ctx context.Context, orphans []UserScopedObjectForCleanup) error) error {
	if len(objects) == 0 {
		return nil
	}

	lockCtx, cancel := context.WithTimeout(ctx, s3ObjectLockTimeout)
	defer cancel()

	locks, err := d.BeginAdvisoryLockTx(lockCtx)
	if err != nil {
		return fmt.Errorf("failed to lock S3 objects for cleanup: %w", err)
	}
	// Ends the transaction, and with it every lock, however fn returns.
	defer locks.Release()

	lockIDs := make([]int64, len(objects))
	for i, o := range objects {
		lockIDs[i] = GetS3ObjectLockID(o.AccountID, o.ContentHash)
	}
	acquired, err := locks.TryLockAll(lockCtx, lockIDs)
	if err != nil {
		return fmt.Errorf("failed to lock S3 objects for cleanup: %w", err)
	}

	// unnest preserves array order, so acquired[i] belongs to objects[i].
	locked := make([]UserScopedObjectForCleanup, 0, len(objects))
	for i, ok := range acquired {
		if ok {
			locked = append(locked, objects[i])
		}
	}

	// The re-check runs on the lock transaction itself: it reads the primary, and its
	// success is the proof that the locks are still held as fn starts. It gets its own
	// budget rather than what acquiring the locks left of lockCtx.
	filterCtx, cancelFilter := context.WithTimeout(ctx, s3ObjectLockTimeout)
	defer cancelFilter()
	var orphans []UserScopedObjectForCleanup
	if err := locks.run(filterCtx, func(ctx context.Context, tx pgx.Tx) error {
		var filterErr error
		orphans, filterErr = d.filterS3Orphans(ctx, tx, locked, gracePeriod)
		return filterErr
	}); err != nil {
		return err
	}

	guarded, done := locks.Guard(ctx)
	defer done()
	if err := fn(guarded, orphans); err != nil {
		return err
	}
	if err := locks.Err(); err != nil {
		return fmt.Errorf("S3 object locks were lost while the cleanup batch ran: %w", err)
	}
	return nil
}

// filterS3Orphans returns the objects whose account no longer needs them: the account
// has no active message of the hash and none expunged within the grace period, and no
// account has an upload of the hash pending (an upload writes the keys of its account's
// rows, which can be this one).
//
// Each comes back with KeepObject set when rows of another account, live or expunged,
// still point at its key. An object is keyed by the address a row's account had when the
// row was written, and addresses move between accounts, so the new owner's rows can carry
// the key of mail stored under the address before it moved (a cross-account COPY reuses
// that object). Those rows keep the object whatever their state: it goes with the last of
// them, when their own account's candidate is reaped, under that account's grace period.
// Rows of an account that is reaping the same key in this batch do not count, or two
// accounts done with one object would each keep it for the other and it would never go.
//
// It runs on the transaction that holds the locks, so it reads the primary — a lagging
// replica could report a body as unreferenced after a new message already claimed it.
func (d *Database) filterS3Orphans(ctx context.Context, tx pgx.Tx, objects []UserScopedObjectForCleanup, gracePeriod time.Duration) ([]UserScopedObjectForCleanup, error) {
	if len(objects) == 0 {
		return nil, nil
	}

	threshold := time.Now().Add(-gracePeriod).UTC()

	accountIDs := make([]int64, len(objects))
	s3Domains := make([]string, len(objects))
	s3Localparts := make([]string, len(objects))
	contentHashes := make([]string, len(objects))
	for i, o := range objects {
		accountIDs[i] = o.AccountID
		s3Domains[i] = o.S3Domain
		s3Localparts[i] = o.S3Localpart
		contentHashes[i] = o.ContentHash
	}

	// Simple protocol: on the lock transaction no portal, and so no snapshot, may
	// outlive this statement (see AdvisoryLockTx).
	rows, err := tx.Query(ctx, `
		WITH reapable AS (
			SELECT DISTINCT c.account_id, c.s3_domain, c.s3_localpart, c.content_hash
			FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[]) AS c(account_id, s3_domain, s3_localpart, content_hash)
			WHERE NOT EXISTS (
				SELECT 1 FROM messages m
				WHERE m.account_id = c.account_id
				  AND m.content_hash = c.content_hash
				  AND (m.expunged_at IS NULL OR m.expunged_at >= $5)
			)
			AND NOT EXISTS (
				SELECT 1 FROM pending_uploads pu
				WHERE pu.content_hash = c.content_hash
			)
            AND NOT EXISTS (SELECT 1 FROM s3_body_delete_intents di WHERE di.content_hash=c.content_hash)
		),
		reapers AS (
			SELECT s3_domain, s3_localpart, content_hash, array_agg(account_id) AS account_ids
			FROM reapable
			GROUP BY s3_domain, s3_localpart, content_hash
		)
		SELECT r.account_id, r.s3_domain, r.s3_localpart, r.content_hash,
		       EXISTS (
				SELECT 1 FROM messages m
				WHERE m.content_hash = r.content_hash
				  AND m.s3_domain = r.s3_domain
				  AND m.s3_localpart = r.s3_localpart
				  AND m.account_id <> ALL (k.account_ids)
		       ) AS keep_object
		FROM reapable r
		JOIN reapers k USING (s3_domain, s3_localpart, content_hash)
	`, accountIDs, s3Domains, s3Localparts, contentHashes, threshold)
	if err != nil {
		return nil, fmt.Errorf("failed to confirm S3 object orphans: %w", err)
	}

	type accountKey struct {
		accountID               int64
		domain, localpart, hash string
	}
	confirmed := make(map[accountKey]bool, len(objects))
	for rows.Next() {
		var key accountKey
		var keep bool
		if err := rows.Scan(&key.accountID, &key.domain, &key.localpart, &key.hash, &keep); err != nil {
			rows.Close()
			return nil, fmt.Errorf("failed to scan confirmed S3 object orphan: %w", err)
		}
		confirmed[key] = keep
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to confirm S3 object orphans: %w", err)
	}

	orphans := make([]UserScopedObjectForCleanup, 0, len(confirmed))
	for _, o := range objects {
		keep, ok := confirmed[accountKey{o.AccountID, o.S3Domain, o.S3Localpart, o.ContentHash}]
		if !ok {
			continue
		}
		o.KeepObject = keep
		orphans = append(orphans, o)
	}
	return orphans, nil
}

// ExpungeOldMessages marks messages older than the specified duration as expunged
// This enables automatic cleanup of old messages based on age restriction
//
// Each call is capped at BATCH_PURGE_SIZE messages so the transaction — and the set of
// mailbox rows it locks — stays bounded. A backlog larger than the cap must be drained
// by the caller over successive calls; a single unbounded statement can exceed the write
// deadline and roll back, making no progress on any cycle.
//
// It returns how many candidates the batch claimed, NOT how many rows the UPDATE
// changed. A concurrent EXPUNGE or MOVE can take a row out from under the batch, and a
// caller that read the resulting short batch as "the backlog is drained" would abandon
// its drain loop after one batch.
func (d *Database) ExpungeOldMessages(ctx context.Context, tx pgx.Tx, olderThan time.Duration) (int64, error) {
	threshold := time.Now().Add(-olderThan).UTC()

	rows, err := tx.Query(ctx, `
		SELECT id, mailbox_id FROM messages
		WHERE created_at < $1 AND expunged_at IS NULL
		ORDER BY created_at
		LIMIT $2
	`, threshold, BATCH_PURGE_SIZE)
	if err != nil {
		return 0, fmt.Errorf("failed to list old messages for expunge: %w", err)
	}

	var messageIDs []int64
	var candidateMailboxIDs []*int64
	mailboxSet := make(map[int64]struct{})
	for rows.Next() {
		var messageID int64
		var mailboxID *int64
		if err := rows.Scan(&messageID, &mailboxID); err != nil {
			rows.Close()
			return 0, fmt.Errorf("failed to scan old message for expunge: %w", err)
		}
		messageIDs = append(messageIDs, messageID)
		candidateMailboxIDs = append(candidateMailboxIDs, mailboxID)
		if mailboxID != nil {
			mailboxSet[*mailboxID] = struct{}{}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("failed to list old messages for expunge: %w", err)
	}

	if len(messageIDs) == 0 {
		return 0, nil
	}

	// Lock the affected mailbox rows (ascending id) before the batch expunge, so the
	// stats triggers serialize against concurrent STORE/EXPUNGE/MOVE on those
	// mailboxes (see lockMailboxStats) and unseen_count cannot drift. Acquiring the
	// mailbox rows first preserves the global lock order (mailbox row → message rows
	// → mailbox_stats via trigger), so this stays deadlock-free against every other
	// path.
	if len(mailboxSet) > 0 {
		mailboxIDs := make([]int64, 0, len(mailboxSet))
		for mailboxID := range mailboxSet {
			mailboxIDs = append(mailboxIDs, mailboxID)
		}
		sort.Slice(mailboxIDs, func(i, j int) bool { return mailboxIDs[i] < mailboxIDs[j] })

		if _, err := tx.Exec(ctx, `SELECT 1 FROM mailboxes WHERE id = ANY($1) ORDER BY id FOR UPDATE`, mailboxIDs); err != nil {
			return 0, fmt.Errorf("failed to lock mailboxes for age-based expunge: %w", err)
		}
	}

	// Expunge only the candidates still sitting in the mailbox that was locked above:
	// mailbox_id can change under us between the candidate SELECT and here (restore, or
	// the ON DELETE SET NULL of a mailbox removal), and expunging a relocated row would
	// run its stats trigger against a mailbox this transaction does not hold. Such a row
	// is left to the next batch, which locks its new mailbox; grabbing that mailbox now
	// would take locks out of ascending id order and could deadlock.
	if _, err := tx.Exec(ctx, `
		WITH targets AS MATERIALIZED (
			SELECT m.id FROM messages m
			JOIN unnest($1::bigint[], $2::bigint[]) AS c(id, mailbox_id) ON m.id = c.id
			WHERE m.expunged_at IS NULL AND m.mailbox_id IS NOT DISTINCT FROM c.mailbox_id
			`+lockMessageUpdatesInOrder+`
		)
		UPDATE messages m
		SET expunged_at = NOW(), expunged_modseq = nextval('messages_modseq')
		FROM targets
		WHERE m.id = targets.id
	`, messageIDs, candidateMailboxIDs); err != nil {
		return 0, fmt.Errorf("failed to expunge old messages: %w", err)
	}

	return int64(len(messageIDs)), nil
}

// GetUserScopedObjectsForCleanup identifies (AccountID, ContentHash) pairs where all messages
// for that user with that hash have been expunged for longer than the grace period. Rows of
// other accounts can still point at the object; the re-check under the object's lock
// (ExecuteWithLockedS3Orphans) decides whether it goes with the account's rows.
//
// Uses a bounded scan-window approach: each batch scans a fixed number of rows from
// idx_messages_cleanup_grouping. This ensures predictable execution time and avoids
// timeout errors when there are many expunged rows but few matching the NOT EXISTS criteria.
func (d *Database) GetUserScopedObjectsForCleanup(ctx context.Context, olderThan time.Duration, limit int) ([]UserScopedObjectForCleanup, error) {
	const scanWindowSize = 5000
	const maxBatches = 200                  // Upper bound: scan up to 1M groups total
	const maxRunDuration = 25 * time.Second // Wall-clock cap

	var allCandidates []UserScopedObjectForCleanup

	// Tuple cursor for pagination through the index
	var lastAccountID int64 = -1
	var lastDomain string = ""
	var lastLocalpart string = ""
	var lastHash string = ""

	runDeadline := time.Now().Add(maxRunDuration)
	threshold := time.Now().Add(-olderThan).UTC()

	for batch := 0; batch < maxBatches && len(allCandidates) < limit; batch++ {
		// Respect the per-run time cap
		if time.Now().After(runDeadline) {
			logger.Info("GetUserScopedObjectsForCleanup: reached time limit, returning partial results",
				"found", len(allCandidates), "requested", limit, "batches", batch)
			break
		}

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		query := `
			WITH RECURSIVE scan_window AS (
				(
					SELECT m.account_id, m.s3_domain, m.s3_localpart, m.content_hash
					FROM messages m
					WHERE m.uploaded = TRUE AND m.expunged_at IS NOT NULL
					  AND (m.account_id, m.s3_domain, m.s3_localpart, m.content_hash) > ($1, $2, $3, $4)
					ORDER BY m.account_id, m.s3_domain, m.s3_localpart, m.content_hash
					LIMIT 1
				)
				UNION ALL
				SELECT m.account_id, m.s3_domain, m.s3_localpart, m.content_hash
				FROM scan_window sw
				CROSS JOIN LATERAL (
					SELECT m2.account_id, m2.s3_domain, m2.s3_localpart, m2.content_hash
					FROM messages m2
					WHERE m2.uploaded = TRUE AND m2.expunged_at IS NOT NULL
					  AND (m2.account_id, m2.s3_domain, m2.s3_localpart, m2.content_hash) > (sw.account_id, sw.s3_domain, sw.s3_localpart, sw.content_hash)
					ORDER BY m2.account_id, m2.s3_domain, m2.s3_localpart, m2.content_hash
					LIMIT 1
				) m
			)
			SELECT 
				sw.account_id, sw.s3_domain, sw.s3_localpart, sw.content_hash,
				(active.found IS NULL AND recent.found IS NULL) as is_orphan
			FROM (SELECT * FROM scan_window LIMIT $5) sw
			LEFT JOIN LATERAL (
				SELECT 1 as found FROM messages m_active
				WHERE m_active.account_id = sw.account_id
				  AND m_active.content_hash = sw.content_hash
				  AND m_active.expunged_at IS NULL
				LIMIT 1
			) active ON true
			LEFT JOIN LATERAL (
				SELECT 1 as found FROM messages m_recent
				WHERE m_recent.account_id = sw.account_id
				  AND m_recent.content_hash = sw.content_hash
				  AND m_recent.expunged_at >= $6
				LIMIT 1
			) recent ON true
			ORDER BY sw.account_id, sw.s3_domain, sw.s3_localpart, sw.content_hash
		`

		rows, err := d.GetReadPool().Query(ctx, query, lastAccountID, lastDomain, lastLocalpart, lastHash, scanWindowSize, threshold)
		if err != nil {
			return nil, fmt.Errorf("failed to query user-scoped objects for cleanup: %w", err)
		}

		var batchCandidates []UserScopedObjectForCleanup
		var rowsProcessed int

		for rows.Next() {
			rowsProcessed++
			var candidate UserScopedObjectForCleanup
			var isOrphan bool
			if err := rows.Scan(&candidate.AccountID, &candidate.S3Domain, &candidate.S3Localpart, &candidate.ContentHash, &isOrphan); err != nil {
				rows.Close()
				return nil, fmt.Errorf("failed to scan user-scoped object for cleanup: %w", err)
			}

			// Update cursor
			lastAccountID = candidate.AccountID
			lastDomain = candidate.S3Domain
			lastLocalpart = candidate.S3Localpart
			lastHash = candidate.ContentHash

			if isOrphan {
				batchCandidates = append(batchCandidates, candidate)
			}
		}
		rows.Close()

		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("error iterating user-scoped objects: %w", err)
		}

		// If we processed fewer rows than scanWindowSize, we have reached the end
		if rowsProcessed == 0 {
			break
		}

		if len(batchCandidates) > 0 {
			remaining := limit - len(allCandidates)
			if len(batchCandidates) > remaining {
				batchCandidates = batchCandidates[:remaining]
			}
			allCandidates = append(allCandidates, batchCandidates...)
		}

		// Short sleep between batches to reduce DB pressure
		time.Sleep(10 * time.Millisecond)
	}

	return allCandidates, nil
}

// DeleteExpungedMessagesByS3KeyPartsBatch deletes all expunged message rows
// from the database that match the given batches of S3 key components.
// It does NOT delete from messages_fts_v2, which is handled by FTS sweeps.
func (d *Database) DeleteExpungedMessagesByS3KeyPartsBatch(ctx context.Context, tx pgx.Tx, candidates []UserScopedObjectForCleanup) (int64, error) {
	if len(candidates) == 0 {
		return 0, nil
	}

	accountIDs := make([]int64, len(candidates))
	s3Domains := make([]string, len(candidates))
	s3Localparts := make([]string, len(candidates))
	contentHashes := make([]string, len(candidates))

	for i, c := range candidates {
		accountIDs[i] = c.AccountID
		s3Domains[i] = c.S3Domain
		s3Localparts[i] = c.S3Localpart
		contentHashes[i] = c.ContentHash
	}

	tag, err := tx.Exec(ctx, `
		DELETE FROM messages m
		USING unnest($1::bigint[], $2::text[], $3::text[], $4::text[]) AS d(account_id, s3_domain, s3_localpart, content_hash)
		WHERE m.account_id = d.account_id
		  AND m.s3_domain = d.s3_domain
		  AND m.s3_localpart = d.s3_localpart
		  AND m.content_hash = d.content_hash
		  AND m.expunged_at IS NOT NULL
	`, accountIDs, s3Domains, s3Localparts, contentHashes)
	if err != nil {
		return 0, fmt.Errorf("failed to batch delete expunged messages: %w", err)
	}
	return tag.RowsAffected(), nil
}

// DeleteMessageByHashAndMailbox deletes message rows from the database that match
// the given AccountID, MailboxID, and ContentHash. This is a hard delete used
// by importer rollback compensation when updating its SQLite cache fails after commit.
// It returns the number of messages deleted.
func (d *Database) DeleteMessageByHashAndMailbox(ctx context.Context, tx pgx.Tx, accountID int64, mailboxID int64, contentHash string) (int64, error) {
	// Live rows are expunged first, under the mailbox lock, so that they leave
	// unseen_count (see notLiveInMailbox).
	const match = `m.account_id = $1 AND m.mailbox_id = $2 AND m.content_hash = $3`
	locked, err := lockLiveMessageMailboxes(ctx, tx, match, accountID, mailboxID, contentHash)
	if err != nil {
		return 0, fmt.Errorf("failed to delete message for re-import (account: %d, mailbox: %d, hash: %s): %w", accountID, mailboxID, contentHash, err)
	}
	deleted, err := hardDeleteMessages(ctx, tx, locked, match, accountID, mailboxID, contentHash)
	if err != nil {
		return 0, fmt.Errorf("failed to delete message for re-import (account: %d, mailbox: %d, hash: %s): %w", accountID, mailboxID, contentHash, err)
	}
	return deleted, nil
}

// livePendingUpload holds for a pending_uploads row pu that an upload can still come
// from (see failedUpload): one leased to an upload in flight, or one with
// attempts left ($2) whose owner instance was seen within the liveness threshold ($3),
// or never seen at all.
//
// GREATEST ignores NULLs in PostgreSQL, so it yields the most recent evidence that the
// owning instance existed, and NULL only when there is no evidence at all, which COALESCE
// counts as alive. That evidence is written with the database clock (heartbeats and leases
// both use now()), so the liveness cutoff is derived from now() too rather than from this
// node's clock. The heartbeat is read by a subquery correlated to pu.instance_id, not a
// join, so a re-check on a newer version of pu (deleted_pending) looks up the instance
// named on that version. It still reads the statement's heartbeat snapshot; the row
// version guard in deleted_pending protects a concurrent re-arm with newer evidence.
const livePendingUpload = `(pu.lease_until > now()
	OR (pu.attempts < $2
	    AND COALESCE(GREATEST((SELECT ih.last_seen FROM instance_heartbeats ih WHERE ih.instance_id = pu.instance_id),
	                          pu.last_attempt) > now() - $3::interval, TRUE)))`

// failedUpload holds for a message m that is not uploaded, was stored before the grace
// period ($1), and whose body no pending upload can deliver any more. Its arguments come
// from failedUploadArgs.
//
// Age alone must never be the criterion: the uploader deliberately does not count
// transient S3 errors toward maxAttempts (see server/uploader/worker.go), so during a
// prolonged outage perfectly deliverable messages stay old with their attempts untouched.
//
// Attempts alone are not a criterion either: a pending upload is leased only by the
// instance that created it (AcquireAndLeasePendingUploads filters on instance_id,
// because the body is a file on that node's local disk), so once that instance is
// decommissioned or renamed nothing increments its attempts ever again.
//
// What separates recoverable from lost is whether the node holding the bytes still
// exists, so an upload has failed only when none is leased to an upload in flight right
// now (lease_until in the future, see PassS3WriteGate), whatever its attempts and
// instance say, and every pending_uploads row for the message either
//   - has exhausted its attempts, or
//   - belongs to an instance that is provably gone (no heartbeat and no lease within
//     instanceLiveness — see the instance_heartbeats table), or
//   - does not exist at all (e.g. HardDeleteAccounts removed it).
//
// Uncertainty is never enough: an instance with no heartbeat row and no lease at all
// (a build predating instance_heartbeats, an instance not yet started) counts as
// alive, because over-reaping loses mail permanently while under-reaping costs disk.
//
// It does not say that the body is lost: S3 can have it all the same (see
// SettleFailedUpload).
const failedUpload = `m.uploaded = FALSE AND m.created_at < $1
	AND NOT EXISTS (
		SELECT 1 FROM pending_uploads pu
		WHERE pu.content_hash = m.content_hash AND pu.account_id = m.account_id
		  AND ` + livePendingUpload + `
	)`

// failedUploadArgs returns the arguments $1 to $3 of failedUpload.
func failedUploadArgs(gracePeriod time.Duration, maxAttempts int, instanceLiveness time.Duration) ([]any, error) {
	if maxAttempts <= 0 {
		return nil, fmt.Errorf("failed to cleanup failed uploads: max attempts must be positive, got %d", maxAttempts)
	}
	if instanceLiveness <= 0 {
		return nil, fmt.Errorf("failed to cleanup failed uploads: instance liveness threshold must be positive, got %s", instanceLiveness)
	}
	return []any{time.Now().Add(-gracePeriod).UTC(), maxAttempts, instanceLiveness}, nil
}

// ListFailedUploads lists the bodies of the messages whose upload has failed for good
// (failedUpload), each once per account and S3 key, in key order after the body after and
// at most limit of them. Each is a candidate for SettleFailedUpload.
//
// The messages are found first, in a MATERIALIZED step: they are few, and their partial
// index (uploaded = false) finds them. With the order and the limit in the same step the
// planner could walk the index on the S3 key instead, through every message there is.
func (d *Database) ListFailedUploads(ctx context.Context, gracePeriod time.Duration, maxAttempts int, instanceLiveness time.Duration, after UserScopedObjectForCleanup, limit int) ([]UserScopedObjectForCleanup, error) {
	args, err := failedUploadArgs(gracePeriod, maxAttempts, instanceLiveness)
	if err != nil {
		return nil, err
	}
	rows, err := d.GetReadPoolWithContext(ctx).Query(ctx, `
		WITH failed AS MATERIALIZED (
			SELECT m.account_id, m.s3_domain, m.s3_localpart, m.content_hash
			FROM messages m
			WHERE `+failedUpload+`
		)
		SELECT DISTINCT account_id, s3_domain, s3_localpart, content_hash
		FROM failed
		WHERE (account_id, s3_domain, s3_localpart, content_hash) > ($4, $5, $6, $7)
		ORDER BY account_id, s3_domain, s3_localpart, content_hash
		LIMIT $8
	`, append(args, after.AccountID, after.S3Domain, after.S3Localpart, after.ContentHash, limit)...)
	if err != nil {
		return nil, fmt.Errorf("failed to list failed uploads: %w", err)
	}
	objects, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (o UserScopedObjectForCleanup, err error) {
		err = row.Scan(&o.AccountID, &o.S3Domain, &o.S3Localpart, &o.ContentHash)
		return o, err
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list failed uploads: %w", err)
	}
	return objects, nil
}

// FailedUploadCleanup is what the cleanup of failed uploads did.
type FailedUploadCleanup struct {
	Reaped   int64 // messages deleted: their body is lost
	Repaired int   // bodies that S3 has after all: their messages are marked uploaded
	Skipped  int   // bodies left for a later cycle
}

// SettleFailedUpload decides what becomes of the messages of one body that
// ListFailedUploads listed. exists reports whether S3 has the body. If it does, the
// messages are marked uploaded (CompleteS3Upload); if it does not, they are deleted
// (reapFailedUpload); if exists fails, they are left for a later cycle.
//
// S3 can have the body of a failed upload: a PUT whose answer was lost counts as a failed
// attempt, and a COPY open while the upload of its source finished could be left without
// a pending upload (before 0dd697c0). Deleting such a message loses mail for good, and
// with it goes the body, once no other message uses it.
//
// The body's lock is held from the check to the commit, so exists still holds when it is
// acted on: no upload of the body passes its write gate meanwhile (PassS3WriteGate), no
// delivery or import adds a message with it, and no deleter removes it. The lock is not
// waited for: whoever holds it is working on the body, which is then left for a later
// cycle, as is a body with an open deletion intent, whose object may still go.
func (d *Database) SettleFailedUpload(ctx context.Context, object UserScopedObjectForCleanup, gracePeriod time.Duration, maxAttempts int, instanceLiveness time.Duration, exists func(context.Context) (bool, error)) (FailedUploadCleanup, error) {
	skipped := FailedUploadCleanup{Skipped: 1}
	args, err := failedUploadArgs(gracePeriod, maxAttempts, instanceLiveness)
	if err != nil {
		return skipped, err
	}

	lockCtx, cancel := context.WithTimeout(ctx, s3ObjectLockTimeout)
	defer cancel()
	lock, err := d.beginAdvisoryLockTx(lockCtx, pgx.ReadWrite)
	if err != nil {
		return skipped, err
	}
	defer lock.Release()
	acquired, err := lock.TryLock(lockCtx, GetS3ObjectLockID(object.AccountID, object.ContentHash))
	if err != nil || !acquired {
		return skipped, err
	}
	guarded, done := lock.Guard(ctx)
	defer done()
	if err := lock.CheckS3BodyClaims(guarded, []string{object.ContentHash}); err != nil {
		if errors.Is(err, ErrS3BodyQuarantined) {
			return skipped, nil
		}
		return skipped, err
	}

	key := ContentObject{S3Domain: object.S3Domain, S3Localpart: object.S3Localpart, ContentHash: object.ContentHash}.Key()
	present, err := exists(guarded)
	if err != nil {
		logger.Warn("Cleanup: Could not check S3 for the body of a failed upload, keeping its messages",
			"account_id", object.AccountID, "key", key, "error", err)
		return skipped, nil
	}

	var result FailedUploadCleanup
	if err := lock.run(guarded, func(ctx context.Context, tx pgx.Tx) error {
		if present {
			result.Repaired = 1
			return d.CompleteS3Upload(ctx, tx, object.ContentHash, object.AccountID, []string{key})
		}
		var err error
		result.Reaped, err = reapFailedUpload(ctx, tx, object, args)
		return err
	}); err != nil {
		return skipped, fmt.Errorf("failed to settle failed upload %s of account %d: %w", key, object.AccountID, err)
	}
	if err := lock.commit(guarded); err != nil {
		return skipped, fmt.Errorf("failed to commit failed upload %s of account %d: %w", key, object.AccountID, err)
	}
	if present {
		logger.Info("Cleanup: S3 has the body of a failed upload, marked its messages uploaded",
			"account_id", object.AccountID, "key", key)
	}
	return result, nil
}

// reapFailedUpload deletes the messages of object whose upload has failed for good
// (failedUpload, over args from failedUploadArgs), and then the account's pending upload
// of the body. The caller has made sure that S3 does not have the body.
func reapFailedUpload(ctx context.Context, tx pgx.Tx, object UserScopedObjectForCleanup, args []any) (int64, error) {
	const reapable = `m.account_id = $4 AND m.s3_domain = $5 AND m.s3_localpart = $6 AND m.content_hash = $7
		AND ` + failedUpload + `
	`
	args = append(args[:len(args):len(args)], object.AccountID, object.S3Domain, object.S3Localpart, object.ContentHash)

	// A reapable message may still be live in its mailbox. It is expunged first, under
	// the mailbox lock, so that it leaves unseen_count (see notLiveInMailbox). One that a
	// concurrent delivery makes recoverable in between stays expunged, not deleted.
	// Nothing makes a reapable message urgent, so the reaper locks only the mailboxes no
	// other transaction holds: waiting for a busy one, it would hold the mailboxes it had
	// already locked. The messages of a skipped mailbox stay live, so the delete below
	// leaves them, and a later cycle reaps them.
	locked, err := lockIdleLiveMessageMailboxes(ctx, tx, reapable, args...)
	if err != nil {
		return 0, fmt.Errorf("failed to cleanup failed uploads: %w", err)
	}
	if _, err := expungeLiveMessages(ctx, tx, locked, reapable, args...); err != nil {
		return 0, fmt.Errorf("failed to cleanup failed uploads: expunge before delete: %w", err)
	}

	// This single query uses a Common Table Expression (CTE) to perform the deletions
	// in one atomic operation, which is more efficient than separate queries.
	// 1. The `deleted_messages` CTE deletes the reapable messages, now expunged, and
	//    returns their ids and keys.
	// 2. The `deleted_pending` CTE then uses these keys to remove the corresponding
	//    entries from `pending_uploads` once no other unuploaded message row in that
	//    account still references the body (for example a copy in a busy mailbox that
	//    lockIdleLiveMessageMailboxes skipped, or a copy still within the grace period),
	//    and only the same still-dead row version the statement saw. A concurrent
	//    delivery or copy can re-arm a row while DELETE
	//    waits for its lock. READ COMMITTED rechecks the new target version, but its
	//    heartbeat subquery keeps the old statement snapshot, so liveness alone is
	//    insufficient. Compare ctid with a separate snapshot lookup by primary key:
	//    a changed row stays for a later cycle, whose snapshot can judge it afresh.
	//    This is a statement-local version check, not a persistent row identifier:
	//    the active snapshot keeps the old tuple from being recycled, and the DELETE's
	//    relation lock excludes table rewrites. id remains the logical lookup key.
	//    The old message reaped above is gone either way; a newly delivered one remains.
	// The final SELECT returns the count of messages that were deleted.
	query := `
		WITH deleted_messages AS (
			DELETE FROM messages m
			WHERE ` + reapable + `
			  AND ` + notLiveInMailbox + `
			RETURNING m.id, m.content_hash, m.account_id
		),
		deleted_pending AS (
			DELETE FROM pending_uploads pu
			WHERE (pu.content_hash, pu.account_id) IN (SELECT content_hash, account_id FROM deleted_messages)
			  AND pu.ctid = (SELECT snapshot_pu.ctid FROM pending_uploads snapshot_pu WHERE snapshot_pu.id = pu.id)
			  AND ` + livePendingUpload + ` IS NOT TRUE
			  AND NOT EXISTS (
				SELECT 1 FROM messages m
				WHERE m.content_hash = pu.content_hash
				  AND m.account_id = pu.account_id
				  AND m.uploaded = FALSE
				  AND NOT EXISTS (SELECT 1 FROM deleted_messages dm WHERE dm.id = m.id)
			  )
		)
		SELECT count(*) FROM deleted_messages
	`

	var deletedCount int64
	err = tx.QueryRow(ctx, query, args...).Scan(&deletedCount)
	if err != nil {
		return 0, fmt.Errorf("failed to cleanup failed uploads: %w", err)
	}

	return deletedCount, nil
}

// RetireGoneInstances deletes the heartbeat rows of instances silent for longer than
// instanceLiveness, but only while they own no pending upload at all: as long as one
// exists, that row is the evidence that permits reaping it (failedUpload). It deletes the
// sessions reports (instance_sessions) of instances silent as long, on the same terms, and
// not while a backend in maintenance names the instance: otherwise a retired id would stay
// "known" for ever.
func (d *Database) RetireGoneInstances(ctx context.Context, tx pgx.Tx, instanceLiveness time.Duration) error {
	if instanceLiveness <= 0 {
		return fmt.Errorf("failed to retire gone instances: instance liveness threshold must be positive, got %s", instanceLiveness)
	}
	_, err := tx.Exec(ctx, `
		WITH deleted_instances AS (
			DELETE FROM instance_heartbeats ih
			WHERE ih.last_seen < now() - $1::interval
			  AND NOT EXISTS (SELECT 1 FROM pending_uploads pu WHERE pu.instance_id = ih.instance_id)
		)
		DELETE FROM instance_sessions s
		WHERE s.reported_at < now() - $1::interval
		  AND NOT EXISTS (SELECT 1 FROM pending_uploads pu WHERE pu.instance_id = s.instance_id)
		  AND NOT EXISTS (SELECT 1 FROM backend_maintenance bm WHERE bm.instance_id = s.instance_id)
	`, instanceLiveness)
	if err != nil {
		return fmt.Errorf("failed to retire gone instances: %w", err)
	}
	return nil
}

// FTSKey identifies one messages_fts_v2 row: a body, and the account that holds it.
//
// The v2 table has one row per (content_hash, account_id) rather than one per hash, so
// every cleanup path that used to speak in hashes now speaks in pairs. That also makes
// cleanup finer-grained than it was: when one account stops referencing a shared body, its
// vector goes, while the accounts still holding that body keep theirs.
type FTSKey struct {
	ContentHash string
	AccountID   int64
}

// PruneOldMessageVectors deletes messages_fts_v2 rows whose fts_retention has expired.
// Each row holds the FTS search vector (text_body_tsv) for one account's copy of a body.
//
// The DELETE uses a CTE with LIMIT to cap each invocation at maxPruneRows rows,
// preventing long-held locks and WAL bloat if fts_retention is shortened dramatically.
// The cleanup worker calls this periodically; remaining rows are pruned on the next cycle.
//
// The range scan uses the idx_messages_fts_v2_sent_date partial index (WHERE sent_date
// IS NOT NULL), so pre-existing rows with NULL sent_date are never selected.
//
// NOTE ON THROUGHPUT: v2 holds one row per account rather than per hash, so at a given
// retention the steady-state delete volume is multiplied by the deduplication ratio. If
// fts_retention is set on a deployment where bodies are widely shared, the per-cycle budget
// in server/cleaner/worker.go has to grow with it or pruning falls behind.
func (d *Database) PruneOldMessageVectors(ctx context.Context, tx pgx.Tx, retention time.Duration) (int64, error) {
	const maxPruneRows = 1_000

	tag, err := tx.Exec(ctx, `
		WITH expired AS (
			SELECT ctid FROM messages_fts_v2
			WHERE sent_date < (now() - $1::interval)
			ORDER BY sent_date
			FOR UPDATE SKIP LOCKED
			LIMIT $2
		)
		DELETE FROM messages_fts_v2
		WHERE ctid IN (SELECT ctid FROM expired)
	`, retention, maxPruneRows)
	if err != nil {
		return 0, fmt.Errorf("failed to prune old message vectors: %w", err)
	}

	return tag.RowsAffected(), nil
}

// DeleteFTSRowsForAccount removes one account's FTS rows in bounded batches, returning the
// number deleted so the caller can loop until it reports zero.
//
// Account deletion previously had no way to reach this data at all: the rows were only ever
// reclaimed by the orphan sweep, which has to scan the whole table to find them. The
// per-account index makes the direct delete possible.
//
// A row of this account may be what another account's row of the same body waits for: a
// copy into another account (restageFTS) and a delivery of a body already indexed (stageFTS)
// stage no text, and the FTS worker fills them from a sibling. Before deleting, the batch
// hands those rows the data (fillWaitingFTSRows) under the bodies' exclusive orphan-sweep
// locks, as DeleteMessagesFTSByKeyBatch does. A body that a delivery or COPY is staging right
// now, holding its lock shared, is left to a later batch: its waiting row is not visible yet.
// The locks are tried, never waited for, so this cannot deadlock with a COPY that takes the
// shared locks of several bodies in another order. FinalizeAccountDeletions keeps an account
// until this has removed every row.
func (d *Database) DeleteFTSRowsForAccount(ctx context.Context, tx pgx.Tx, accountID int64, limit int) (int64, error) {
	// The caller found the account on the read pool, possibly a while ago. The rows are
	// the only copy of the account's search data (text_body is nulled once vectorised),
	// so re-check on the primary, holding the account row against `accounts restore`
	// for the duration of this batch, that the account is really going away. A restored
	// account, or one the replica misreported, keeps its rows: report zero so the loop ends.
	var ready bool
	err := tx.QueryRow(ctx, `SELECT `+accountFinalizableSQL("a")+` FROM accounts a WHERE a.id = $1 FOR SHARE`, accountID).Scan(&ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("failed to check account %d before fts row deletion: %w", accountID, err)
	}
	if !ready {
		return 0, nil
	}

	// Bound the candidates first so at most limit advisory locks are taken (see the lock
	// table note on DeleteMessagesFTSByKeyBatch), and acquire the advisory locks BEFORE
	// locking messages_fts_v2 rows FOR UPDATE: locking the rows first would retain heap
	// tuple locks on skipped hashes and deadlock with another drain's fillWaitingFTSRows.
	// A row the FTS worker holds is skipped, as is a body whose lock is held; both are
	// retried by a later batch.
	rows, err := tx.Query(ctx, `
		WITH candidates AS MATERIALIZED (
			SELECT content_hash
			FROM messages_fts_v2
			WHERE account_id = $1
			ORDER BY content_hash
			LIMIT $2
		),
		locked_hashes AS MATERIALIZED (
			SELECT content_hash
			FROM candidates
			WHERE pg_try_advisory_xact_lock($3, hashtext(content_hash))
		)
		SELECT v.content_hash
		FROM messages_fts_v2 v
		JOIN locked_hashes l ON v.content_hash = l.content_hash
		WHERE v.account_id = $1
		ORDER BY v.content_hash
		FOR UPDATE OF v SKIP LOCKED
	`, accountID, limit, consts.SoraFTSOrphanSweepLockClassID)
	if err != nil {
		return 0, fmt.Errorf("failed to lock fts rows for account %d: %w", accountID, err)
	}
	hashes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("failed to read fts rows for account %d: %w", accountID, err)
	}
	if len(hashes) == 0 {
		return 0, nil
	}

	if err := fillWaitingFTSRows(ctx, tx, hashes); err != nil {
		return 0, err
	}

	tag, err := tx.Exec(ctx, `DELETE FROM messages_fts_v2 WHERE account_id = $1 AND content_hash = ANY($2)`, accountID, hashes)
	if err != nil {
		return 0, fmt.Errorf("failed to delete fts rows for account %d: %w", accountID, err)
	}
	return tag.RowsAffected(), nil
}

// ftsKeyReferencedSQL is the SQL predicate "some messages row still needs the FTS row
// (hash, account)". A messages_fts_v2 row belongs to the OWNER of the mailbox a message is in,
// because that is the account every search scopes to (a shared mailbox is searched through its
// owner). messages.account_id says the same thing for everything delivered since shared
// mailbox ownership landed (June 2026), but before that a message added to a shared mailbox by
// someone else carried that person's id. Both keys count as referenced: the first test stays
// index-only for the common case, and the second keeps the owner-keyed row of such a legacy
// message from being swept as an orphan.
func ftsKeyReferencedSQL(hash, account string) string {
	return fmt.Sprintf(`(EXISTS (SELECT 1 FROM messages m
		        WHERE m.content_hash = %[1]s AND m.account_id = %[2]s)
		 OR EXISTS (SELECT 1 FROM messages m JOIN mailboxes mb ON mb.id = m.mailbox_id
		        WHERE m.content_hash = %[1]s AND mb.account_id = %[2]s))`, hash, account)
}

// GetUnusedFTSKeys finds (content_hash, account_id) pairs in messages_fts_v2 that are no
// longer referenced by any message row for that account. These are candidates for early
// cleanup even before TTL expires.
//
// The orphan test deliberately counts EXPUNGED rows too, matching the pre-v2 behaviour: a
// message sitting in the two-phase deletion window still has a messages row, and
// `sora-admin messages restore` can bring it back without recreating FTS data. Treating an
// expunged row as absent here would make restored mail permanently unsearchable.
//
// One call scans a bounded part of the table: it walks the primary key, which leads with
// content_hash, from just after the pair `after` (the zero FTSKey is the start) and stops at
// a scan bound, at a time limit or once it has `limit` orphans. It returns the cursor to
// pass to the next call, so that successive calls cover the whole table: the last pair it
// examined, never one past an orphan it did not return, and the zero FTSKey once it has
// read the last row, so the next call starts over.
func (d *Database) GetUnusedFTSKeys(ctx context.Context, after FTSKey, limit int) ([]FTSKey, FTSKey, error) {
	const scanWindowSize = 5000
	const maxBatches = 200
	const maxRunDuration = 30 * time.Second

	var allKeys []FTSKey
	cursor := after
	runDeadline := time.Now().Add(maxRunDuration)

	for batch := 0; batch < maxBatches && len(allKeys) < limit; batch++ {
		if time.Now().After(runDeadline) {
			logger.Info("GetUnusedFTSKeys: reached time limit, returning partial results",
				"found", len(allKeys), "requested", limit, "batches", batch)
			break
		}
		if ctx.Err() != nil {
			return nil, after, ctx.Err()
		}

		query := `
			WITH scan_window AS (
				SELECT v.content_hash, v.account_id
				FROM messages_fts_v2 v
				WHERE (v.content_hash, v.account_id) > ($1, $2)
				ORDER BY v.content_hash, v.account_id
				LIMIT $3
			)
			SELECT sw.content_hash, sw.account_id,
			       NOT ` + ftsKeyReferencedSQL("sw.content_hash", "sw.account_id") + ` AS orphan
			FROM scan_window sw
			ORDER BY sw.content_hash, sw.account_id
		`

		rows, err := d.GetReadPool().Query(ctx, query, cursor.ContentHash, cursor.AccountID, scanWindowSize)
		if err != nil {
			return nil, after, fmt.Errorf("failed to query unused FTS keys: %w", err)
		}

		scanned := 0
		full := false
		for rows.Next() {
			var key FTSKey
			var orphan bool
			if err := rows.Scan(&key.ContentHash, &key.AccountID, &orphan); err != nil {
				rows.Close()
				return nil, after, fmt.Errorf("failed to scan unused FTS keys: %w", err)
			}
			if orphan {
				if len(allKeys) == limit {
					full = true // the next call starts with this one
					break
				}
				allKeys = append(allKeys, key)
			}
			scanned++
			cursor = key
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, after, fmt.Errorf("failed to read unused FTS keys: %w", err)
		}

		if full {
			break
		}
		if scanned < scanWindowSize {
			return allKeys, FTSKey{}, nil // read the last row: wrap around
		}

		time.Sleep(10 * time.Millisecond)
	}

	return allKeys, cursor, nil
}

// DeleteMessagesFTSByKeyBatch deletes multiple rows from the messages_fts_v2 table.
//
// Each key is re-validated inside the deleting transaction, the way the S3 orphan path
// re-checks under its locks. The caller's list comes from GetUnusedFTSKeys, a
// read-pool scan allowed to run for tens of seconds, and delivery reuses an existing row
// for a pair it re-delivers (INSERT ... ON CONFLICT DO NOTHING), so a pair that was
// unreferenced when it was scanned can carry a live message by now. Deleting it would
// leave that message unsearchable forever, with no error anywhere.
//
// To prevent race conditions with concurrent deliveries, the sweep coordinates via
// transaction-scoped advisory locks:
//  1. Statement 1 attempts to acquire an exclusive advisory lock (pg_try_advisory_xact_lock)
//     per content_hash and locks the candidate rows (FOR UPDATE OF v SKIP LOCKED). If a
//     delivery transaction is currently staging that hash, it holds a shared advisory lock,
//     so the sweep skips it.
//  2. The rows of other accounts that wait for these bodies' vectors are filled
//     (fillWaitingFTSRows): the orphan may be the only row they can be filled from. Once
//     an account's last message with a body is gone, the copies of that body other
//     accounts received from it can still be waiting for the FTS worker.
//  3. The last statement runs in a new statement snapshot, re-checks ftsKeyReferencedSQL,
//     and deletes unreferenced rows. Any delivery arriving after statement 1 waits on the
//     shared advisory lock until this transaction commits, ensuring its subsequent v2
//     insert snapshot sees the deletion and inserts fresh.
//
// NOTE ON LOCK TABLE CAPACITY: The sweep holds up to len(keys) (capped at BATCH_PURGE_SIZE=1000)
// exclusive advisory locks in this short transaction. The shared lock table holds
// max_locks_per_transaction x (max_connections + max_prepared_transactions) entries for the
// whole server, and running out fails unrelated queries with "out of shared memory", so do
// not raise this batch size without checking that budget.
func (d *Database) DeleteMessagesFTSByKeyBatch(ctx context.Context, tx pgx.Tx, keys []FTSKey) (int64, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	hashes := make([]string, len(keys))
	accounts := make([]int64, len(keys))
	for i, k := range keys {
		hashes[i] = k.ContentHash
		accounts[i] = k.AccountID
	}

	rows, err := tx.Query(ctx, `
		SELECT d.content_hash, d.account_id
		FROM unnest($1::text[], $2::bigint[]) AS d(content_hash, account_id)
		JOIN messages_fts_v2 v
		  ON v.content_hash = d.content_hash AND v.account_id = d.account_id
		WHERE pg_try_advisory_xact_lock($3, hashtext(d.content_hash))
		ORDER BY v.content_hash, v.account_id
		FOR UPDATE OF v SKIP LOCKED
	`, hashes, accounts, consts.SoraFTSOrphanSweepLockClassID)
	if err != nil {
		return 0, fmt.Errorf("failed to lock candidate keys for fts orphan deletion: %w", err)
	}

	var lockedHashes []string
	var lockedAccounts []int64
	for rows.Next() {
		var h string
		var a int64
		if err := rows.Scan(&h, &a); err != nil {
			rows.Close()
			return 0, fmt.Errorf("failed to scan locked fts candidate keys: %w", err)
		}
		lockedHashes = append(lockedHashes, h)
		lockedAccounts = append(lockedAccounts, a)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, fmt.Errorf("failed to read locked fts candidate keys: %w", err)
	}

	if len(lockedHashes) == 0 {
		return 0, nil
	}

	if err := fillWaitingFTSRows(ctx, tx, lockedHashes); err != nil {
		return 0, err
	}

	tag, err := tx.Exec(ctx, `
		DELETE FROM messages_fts_v2 f
		USING unnest($1::text[], $2::bigint[]) AS d(content_hash, account_id)
		WHERE f.content_hash = d.content_hash AND f.account_id = d.account_id
		  AND NOT `+ftsKeyReferencedSQL("f.content_hash", "f.account_id")+`
	`, lockedHashes, lockedAccounts)
	if err != nil {
		return 0, fmt.Errorf("failed to batch delete from messages_fts_v2: %w", err)
	}

	return tag.RowsAffected(), nil
}

// ListSoftDeletedAccountsForHardDelete returns up to limit accounts soft-deleted at least
// gracePeriod ago that HardDeleteAccountStep still has work for, oldest first: owning a
// mailbox, holding a live message, or still holding an unleased pending_uploads row, a
// sieve_scripts row, or a vacation_responses row.
//
// Once the last mailbox is gone, HardDeleteAccountStep expunges legacy rows in other
// accounts' shared mailboxes and only deletes the remaining dependents on the following
// step; a run that stops in between must resume next cycle. Matching unleased
// pending_uploads also re-lists an account whose in-flight upload held a lease when
// deleteAccountDependents ran and later released that lease or let it expire, while
// skipping transfers whose lease is still live. An account the step has finished with
// stays soft-deleted until its expunged messages are reaped (another grace period) and it
// is finalized; excluding it here keeps it from occupying a batch slot and starving newer
// accounts.
//
// This is a fast, read-only query. The hard delete of each account is performed by the
// caller in bounded steps, each in its own transaction — see
// ResilientDatabase.CleanupSoftDeletedAccountsWithRetry.
func (d *Database) ListSoftDeletedAccountsForHardDelete(ctx context.Context, gracePeriod time.Duration, limit int) ([]int64, error) {
	threshold := time.Now().Add(-gracePeriod).UTC()

	// Plan this infrequent listing with its current arguments. Under skew, a cached
	// generic plan can scan live messages once for every already-finished account.
	// Exec keeps bound parameters but avoids reusing that named prepared plan.
	// Keep pending membership uncorrelated and deduplicated by account, so the
	// planner need not rescan an unrelated backlog for every finished account.
	rows, err := d.GetReadPoolWithContext(ctx).Query(ctx, `
		SELECT a.id
		FROM accounts a
		WHERE a.deleted_at IS NOT NULL AND a.deleted_at < $1
		AND (EXISTS (SELECT 1 FROM mailboxes WHERE account_id = a.id)
		     OR EXISTS (SELECT 1 FROM messages WHERE account_id = a.id AND expunged_at IS NULL)
		     OR a.id IN (SELECT DISTINCT account_id FROM pending_uploads WHERE lease_until IS NULL OR lease_until < now())
		     OR EXISTS (SELECT 1 FROM sieve_scripts WHERE account_id = a.id)
		     OR EXISTS (SELECT 1 FROM vacation_responses WHERE account_id = a.id))
		ORDER BY a.deleted_at ASC
		LIMIT $2
	`, pgx.QueryExecModeExec, threshold, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query soft-deleted accounts: %w", err)
	}
	defer rows.Close()

	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, fmt.Errorf("failed to collect soft-deleted account ids: %w", err)
	}
	return ids, nil
}

// SoftDeletedMailbox identifies a tombstoned mailbox awaiting background hard-deletion.
type SoftDeletedMailbox struct {
	ID        int64
	AccountID int64 // owner; DeleteMailbox gates on this
}

// ListSoftDeletedMailboxes returns up to limit mailboxes the IMAP DELETE path marked
// with deleted_at at least gracePeriod ago (two-phase mailbox deletion), oldest first.
//
// This is a fast, read-only query. The actual hard delete of each mailbox (the heavy
// per-message expunge + row removal) is performed by the caller in a SEPARATE
// transaction per mailbox — see ResilientDatabase.PurgeSoftDeletedMailboxesWithRetry.
// Batching many large mailboxes into one transaction would risk exceeding the write
// deadline and rolling back the whole batch every tick (a poison pill that never makes
// progress, since tombstones are processed oldest-first).
func (d *Database) ListSoftDeletedMailboxes(ctx context.Context, gracePeriod time.Duration, limit int) ([]SoftDeletedMailbox, error) {
	threshold := time.Now().Add(-gracePeriod).UTC()

	rows, err := d.GetReadPoolWithContext(ctx).Query(ctx, `
		SELECT id, account_id
		FROM mailboxes
		WHERE deleted_at IS NOT NULL AND deleted_at < $1
		ORDER BY deleted_at ASC
		LIMIT $2
	`, threshold, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query soft-deleted mailboxes: %w", err)
	}
	defer rows.Close()

	var result []SoftDeletedMailbox
	for rows.Next() {
		var m SoftDeletedMailbox
		if err := rows.Scan(&m.ID, &m.AccountID); err != nil {
			return nil, fmt.Errorf("failed to scan soft-deleted mailbox: %w", err)
		}
		result = append(result, m)
	}
	return result, rows.Err()
}

// HardDeleteAccounts performs the first stage of permanent deletion for a batch of accounts
// in one transaction, without bounds: it expunges all their messages and deletes associated
// data like mailboxes, sieve scripts, etc. It does NOT delete the account or credential rows
// themselves, as they are needed for S3 cleanup.
//
// The cleaner does not use this: a batch is O(messages) against a fixed write deadline,
// and it rolls back whole, so one large account would be retried every cycle and never
// progress. It runs HardDeleteAccountStep instead. This stays for callers that know the
// accounts are small, and for tests. Callers must quiesce the soft-deleted accounts:
// this legacy bulk API does not lock or re-check account rows, or serialize an
// account restoration or already-admitted restore/new-mailbox work. The production
// cleaner uses HardDeleteAccountStep, which locks and re-checks the account.
func (d *Database) HardDeleteAccounts(ctx context.Context, tx pgx.Tx, accountIDs []int64) error {
	if len(accountIDs) == 0 {
		return nil
	}

	if err := lockAccountMailboxes(ctx, tx, accountIDs); err != nil {
		return err
	}

	// Mark all messages as expunged BEFORE deleting their mailboxes. Order matters:
	// messages.mailbox_id is ON DELETE SET NULL, and the maintain_mailbox_stats_messages
	// trigger UPSERTs a mailbox_stats row for any still-active message that gets detached
	// by that SET NULL. If the mailbox row is already gone (deleted first), that UPSERT
	// violates mailbox_stats_mailbox_id_fkey and aborts the whole purge transaction.
	// Expunging first means the SET NULL pass only touches already-expunged rows, which the
	// trigger ignores. This also signals the next cleanup phase to remove the S3 objects.
	_, err := tx.Exec(ctx, `
		WITH targets AS MATERIALIZED (
			SELECT m.id FROM messages m
			WHERE m.account_id = ANY($1) AND m.expunged_at IS NULL
			`+lockMessageUpdatesInOrder+`
		)
		UPDATE messages m
		SET expunged_at = now(), expunged_modseq = nextval('messages_modseq')
		FROM targets
		WHERE m.id = targets.id
	`, accountIDs)
	if err != nil {
		return fmt.Errorf("failed to expunge messages for batch deletion: %w", err)
	}

	return deleteAccountDependents(ctx, tx, accountIDs)
}

// HardDeleteAccountStep is one bounded step of the hard delete of a soft-deleted account.
// It purges the account's mailboxes one at a time through PurgeMailboxStep, whose every
// statement is bounded by limit (expunge, tombstone path stamp, message_state detach,
// message detach, then the row), and once no mailbox is left expunges any message the
// account still holds elsewhere (a legacy row in someone else's shared mailbox), also
// bounded, before deleting the remaining dependents and reporting done. Each step commits
// on its own, so a large account drains in a bounded number of bounded steps and progress
// is durable; the account is safe to leave between steps because nothing can log in to or
// deliver into a soft-deleted account.
//
// The account-wide `DELETE FROM mailboxes` this replaced was O(messages) however few were
// live: messages.mailbox_id is ON DELETE SET NULL and message_state.mailbox_id is ON DELETE
// CASCADE, so deleting the row rewrote every message row of the mailbox, expunged or not,
// in one statement, which is what blew the write deadline on a big mailbox in production.
//
// Every step locks the accounts row and re-checks that it is still soft-deleted, so an
// `accounts restore` that ran since the caller's (read-pool) listing stops the hard delete
// before it touches another row; that step reports done with nothing changed. limit <= 0
// means unlimited.
func (d *Database) HardDeleteAccountStep(ctx context.Context, tx pgx.Tx, accountID int64, limit int) (bool, error) {
	var softDeleted bool
	err := tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM accounts WHERE id = $1 FOR UPDATE`, accountID).Scan(&softDeleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to lock account %d for hard deletion: %w", accountID, err)
	}
	if !softDeleted {
		return true, nil
	}

	// Deepest mailbox first, so a parent never outlives its children.
	var mailboxID int64
	err = tx.QueryRow(ctx, `
		SELECT id FROM mailboxes WHERE account_id = $1
		ORDER BY length(path) DESC, id
		LIMIT 1
	`, accountID).Scan(&mailboxID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("failed to pick a mailbox of account %d for hard deletion: %w", accountID, err)
	}
	if err == nil {
		// The owner always holds the delete right, shared or not. Whether this step
		// expunged, detached or removed the mailbox, more steps may be needed.
		if _, err := d.PurgeMailboxStep(ctx, tx, mailboxID, accountID, limit); err != nil {
			return false, fmt.Errorf("failed to purge mailbox %d of account %d: %w", mailboxID, accountID, err)
		}
		return false, nil
	}

	// LIMIT NULL is "no limit" in PostgreSQL, so one statement serves both the bounded
	// and the unlimited caller.
	var limitArg any
	if limit > 0 {
		limitArg = limit
	}
	rows, err := tx.Query(ctx, `
		SELECT id FROM messages
		WHERE account_id = $1 AND expunged_at IS NULL
		LIMIT $2
	`, accountID, limitArg)
	if err != nil {
		return false, fmt.Errorf("failed to list messages of account %d: %w", accountID, err)
	}
	messageIDs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return false, fmt.Errorf("failed to list messages of account %d: %w", accountID, err)
	}
	if len(messageIDs) > 0 {
		// These rows sit in other accounts' mailboxes, where their owners may be
		// changing flags right now: ExpungeMessagesByIDs locks those mailboxes first,
		// so the expunge's stats trigger and a concurrent STORE's cannot both charge
		// one message. It may leave a row that moved under it; the next step lists
		// what is left, so done is reported only once nothing is.
		if _, err := d.ExpungeMessagesByIDs(ctx, tx, messageIDs); err != nil {
			return false, fmt.Errorf("failed to expunge messages of account %d: %w", accountID, err)
		}
		return false, nil
	}

	if err := deleteAccountDependents(ctx, tx, []int64{accountID}); err != nil {
		return false, err
	}
	return true, nil
}

// lockAccountMailboxes locks the mailbox rows of the accounts, and those of other
// accounts' mailboxes their live messages sit in (legacy rows in a shared mailbox), before
// those messages are expunged. This serializes against concurrent EXPUNGE/STORE/MOVE on
// the same mailboxes (which lock the mailbox row first too — see lockMailboxStats),
// keeping unseen_count maintenance race-free, and replaces the previous pg_advisory lock
// to avoid the global advisory-keyspace collision. Both sets are locked in one ascending
// pass, the order every other path locks in: locking the other accounts' mailboxes after
// the owned ones could deadlock against those paths.
//
// For the intended quiesced, soft-deleted callers, the expunge that follows takes
// every live message of the accounts: COPY and cross-mailbox MOVE give the new row
// the destination's owner, same-mailbox MOVE stays in a locked mailbox, and restore
// refuses a soft-deleted account. The bulk caller must prevent account restoration
// or already-admitted restore/new-mailbox work; this helper does not lock account rows.
func lockAccountMailboxes(ctx context.Context, tx pgx.Tx, accountIDs []int64) error {
	rows, err := tx.Query(ctx, `
		SELECT id FROM mailboxes WHERE account_id = ANY($1)
		UNION
		SELECT mailbox_id FROM messages
		WHERE account_id = ANY($1) AND expunged_at IS NULL AND mailbox_id IS NOT NULL
	`, accountIDs)
	if err != nil {
		return fmt.Errorf("failed to query mailbox IDs for locking: %w", err)
	}
	mailboxIDs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return fmt.Errorf("failed to collect mailbox IDs for locking: %w", err)
	}
	if len(mailboxIDs) == 0 {
		return nil
	}
	sort.Slice(mailboxIDs, func(i, j int) bool { return mailboxIDs[i] < mailboxIDs[j] })
	if _, err := tx.Exec(ctx, "SELECT 1 FROM mailboxes WHERE id = ANY($1) ORDER BY id FOR UPDATE", mailboxIDs); err != nil {
		return fmt.Errorf("failed to acquire locks for account deletion: %w", err)
	}
	return nil
}

// deleteAccountDependents removes what the accounts row must be free of before it can be
// finalized, mailboxes last. Every message of the accounts must already be expunged.
//
// A pending upload whose body is in flight (a lease, see PassS3WriteGate) is left: it is
// the only thing keeping the S3 phase away from a body being written without a lock. The
// S3 phase skips that body and its rows stay, so the account is not finalized yet; once
// the upload finalizes, the next pass deletes the body like any other. Unleased pending
// rows go, and their bodies are never uploaded.
func deleteAccountDependents(ctx context.Context, tx pgx.Tx, accountIDs []int64) error {
	batchOps := []struct {
		tableName string
		query     string
	}{
		{"vacation_responses", "DELETE FROM vacation_responses WHERE account_id = ANY($1)"},
		{"sieve_scripts", "DELETE FROM sieve_scripts WHERE account_id = ANY($1)"},
		{"pending_uploads", "DELETE FROM pending_uploads WHERE account_id = ANY($1) AND (lease_until IS NULL OR lease_until < now())"},
		{"mailboxes", "DELETE FROM mailboxes WHERE account_id = ANY($1)"},
	}
	for _, op := range batchOps {
		if _, err := tx.Exec(ctx, op.query, accountIDs); err != nil {
			return fmt.Errorf("failed to batch delete from %s: %w", op.tableName, err)
		}
	}
	return nil
}

// accountFinalizableSQL is the SQL predicate "this accounts row can be deleted": it is
// soft-deleted, and nothing that would block the DELETE is left. messages.account_id is
// ON DELETE RESTRICT and mailboxes.account_id has no ON DELETE action at all, so either
// kind of row makes the DELETE fail with SQLSTATE 23503 and, since the finalize is one
// batch, takes every other account in the batch down with it. A never-used account is
// the usual way to get here: it has no messages, but keeps its mailboxes until
// HardDeleteAccounts runs.
//
// No pending upload of the account may hold a live lease either. pending_uploads cascades
// with the account, so finalizing would delete the row an upload in flight is writing
// under, and give up the account's address while the write can still land; such a write
// would stay in S3 under the address, with nothing pointing at it, or come to sit under a
// new account that takes the address over.
//
// Every query that decides finalization uses this one predicate: the candidate scan on
// the read pool, the FTS drain and the finalize itself on the primary, so they cannot
// disagree.
func accountFinalizableSQL(alias string) string {
	return alias + `.deleted_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM messages WHERE account_id = ` + alias + `.id)
		AND NOT EXISTS (SELECT 1 FROM mailboxes WHERE account_id = ` + alias + `.id)
		AND NOT EXISTS (SELECT 1 FROM pending_uploads WHERE account_id = ` + alias + `.id AND lease_until > now())`
}

// GetDanglingAccountsForFinalDeletion finds accounts that are marked as deleted and have no
// messages or mailboxes left. Once HardDeleteAccounts has removed the mailboxes and all
// messages (and their corresponding S3 objects) are cleaned up, the account's master
// record is safe to be permanently removed.
func (d *Database) GetDanglingAccountsForFinalDeletion(ctx context.Context, limit int, deletedBefore time.Time) ([]int64, error) {
	// deletedBefore keeps the grace period: an account with no messages (never used,
	// or already fully reaped) used to be finalized on the very next tick, so `accounts
	// restore` could not undo a mistaken delete of an empty account.
	//
	rows, err := d.GetReadPool().Query(ctx, `
		SELECT a.id
		FROM accounts a
		WHERE a.deleted_at < $2
		AND `+accountFinalizableSQL("a")+`
		LIMIT $1
	`, limit, deletedBefore)
	if err != nil {
		return nil, fmt.Errorf("failed to query for dangling accounts: %w", err)
	}
	defer rows.Close()

	var accountIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan dangling account id: %w", err)
		}
		accountIDs = append(accountIDs, id)
	}
	return accountIDs, rows.Err()
}

// FinalizeAccountDeletions permanently deletes a batch of accounts and their credentials.
// This should only be called on dangling accounts that have no other dependencies.
func (d *Database) FinalizeAccountDeletions(ctx context.Context, tx pgx.Tx, accountIDs []int64) (int64, error) {
	if len(accountIDs) == 0 {
		return 0, nil
	}

	// Lock the rows and re-check on the primary that each is still finalizable: `accounts
	// restore` may have run between the (read-pool) scan and now, and a restored account
	// must not be finalized; and the scan may have read a lagging replica, in which case
	// an account that still holds rows would fail the whole batch and be picked again
	// next cycle. Only the ids that pass go on; the caller reports the rest.
	//
	// The account's FTS rows must be gone too. Only DeleteFTSRowsForAccount removes them,
	// because one may be the row another account's copy of the body waits for, and the
	// drain first hands that copy its data. This used to delete whatever rows the drain had
	// left; an account the drain did not finish now waits for the next drain.
	rows, err := tx.Query(ctx, `
		SELECT a.id FROM accounts a
		WHERE a.id = ANY($1) AND `+accountFinalizableSQL("a")+`
		  AND NOT EXISTS (SELECT 1 FROM messages_fts_v2 WHERE account_id = a.id)
		FOR UPDATE`, accountIDs)
	if err != nil {
		return 0, fmt.Errorf("failed to lock accounts for finalization: %w", err)
	}
	var confirmed []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("failed to scan account id for finalization: %w", err)
		}
		confirmed = append(confirmed, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("failed to read accounts for finalization: %w", err)
	}
	if len(confirmed) == 0 {
		return 0, nil
	}

	// First, delete credentials associated with the accounts.
	_, err = tx.Exec(ctx, "DELETE FROM credentials WHERE account_id = ANY($1)", confirmed)
	if err != nil {
		return 0, fmt.Errorf("failed to batch delete credentials during finalization: %w", err)
	}

	// Finally, delete the accounts themselves.
	// The ON DELETE RESTRICT on messages provides a final safety check.
	result, err := tx.Exec(ctx, "DELETE FROM accounts WHERE id = ANY($1) AND deleted_at IS NOT NULL", confirmed)
	if err != nil {
		return 0, fmt.Errorf("failed to finalize batch deletion of accounts: %w", err)
	}

	return result.RowsAffected(), nil
}

// CleanupOldHealthStatuses removes health status records that haven't been updated
// for longer than the specified retention period. This is useful for removing
// records of decommissioned servers.
func (d *Database) CleanupOldHealthStatuses(ctx context.Context, tx pgx.Tx, retention time.Duration) (int64, error) {
	cutoffTime := time.Now().Add(-retention)

	query := `DELETE FROM health_status WHERE updated_at < $1`

	result, err := tx.Exec(ctx, query, cutoffTime)
	if err != nil {
		return 0, fmt.Errorf("failed to cleanup old health statuses: %w", err)
	}

	return result.RowsAffected(), nil
}

// GetMessagesForMailboxAndChildren retrieves all messages for a mailbox and its children.
// accountID is the mailbox owner's account ID (mb.account_id), so shared-mailbox messages
// are matched whether stored under the owner's account_id or a grantee's; an empty
// mailboxPath is guarded so corrupt empty paths cannot match the entire account.
func (d *Database) GetMessagesForMailboxAndChildren(ctx context.Context, accountID int64, mailboxID int64, mailboxPath string) ([]Message, error) {
	query := `
		SELECT
			m.id, m.account_id, m.uid, m.mailbox_id, m.content_hash, m.s3_domain, m.s3_localpart,
			m.uploaded, ms.flags, ms.custom_flags, m.internal_date, m.size,
			m.created_modseq, ms.updated_modseq, m.expunged_modseq, 0 as seqnum,
			ms.flags_changed_at, m.subject, m.sent_date, m.sent_utc_offset, m.sent_date_unknown IS TRUE, m.message_id, m.in_reply_to, m.recipients_json
		FROM messages m
		JOIN mailboxes mb ON m.mailbox_id = mb.id
		LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
		WHERE mb.account_id = $1
		  AND (mb.id = $2 OR ($3 != '' AND mb.path LIKE $3 || '%'))
		ORDER BY m.id
	`

	rows, err := d.GetReadPoolWithContext(ctx).Query(ctx, query, accountID, mailboxID, mailboxPath)
	if err != nil {
		return nil, fmt.Errorf("failed to query messages for mailbox and children: %w", err)
	}
	defer rows.Close()

	return scanMessages(rows, false)
}

// PurgeMessagesByIDs permanently deletes messages by their IDs
// This is a hard delete used by the admin tool for immediate purging
func (d *Database) PurgeMessagesByIDs(ctx context.Context, messageIDs []int64) (int64, error) {
	if len(messageIDs) == 0 {
		return 0, nil
	}

	tx, err := d.GetWritePool().Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(context.Background())

	// Live rows are expunged first, under their mailboxes' locks, so that they leave
	// unseen_count (see notLiveInMailbox).
	const byID = `m.id = ANY($1)`
	locked, err := lockLiveMessageMailboxes(ctx, tx, byID, messageIDs)
	if err != nil {
		return 0, fmt.Errorf("failed to purge messages: %w", err)
	}
	deleted, err := hardDeleteMessages(ctx, tx, locked, byID, messageIDs)
	if err != nil {
		return 0, fmt.Errorf("failed to purge messages: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("failed to commit purge transaction: %w", err)
	}

	return deleted, nil
}

// GetMessagesForAccount retrieves all messages for an account
// This is used by the admin tool to identify S3 objects before purging
// Returns only the minimal fields needed to construct S3 keys
func (d *Database) GetMessagesForAccount(ctx context.Context, accountID int64) ([]Message, error) {
	query := `
		SELECT
			m.id, m.account_id, m.uid, m.mailbox_id, m.content_hash, m.s3_domain, m.s3_localpart,
			m.uploaded, ms.flags, ms.custom_flags, m.internal_date, m.size,
			m.created_modseq, ms.updated_modseq, m.expunged_modseq, 0 as seqnum,
			ms.flags_changed_at, m.subject, m.sent_date, m.sent_utc_offset, m.sent_date_unknown IS TRUE, m.message_id, m.in_reply_to, m.recipients_json
		FROM messages m
		LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
		WHERE m.account_id = $1
		ORDER BY m.id
	`

	rows, err := d.GetReadPool().Query(ctx, query, accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to query messages for account: %w", err)
	}
	defer rows.Close()

	return scanMessages(rows, false)
}

// GetPurgeableObjectsForAccount returns up to limit S3 keys of the account's expunged
// message rows after cursor (in (s3_domain, s3_localpart, content_hash) order; a zero
// cursor starts from the beginning), whatever their upload state: an account purge removes
// the bodies the uploader wrote and, idempotently, the keys of bodies that never got there
// (or got there without the row being marked), then the rows themselves. Live rows are left
// out; a purge expunges before it lists, and a row that is live by then is not the purge's
// to delete.
//
// Walking by key cursor visits each key at most once per pass even when some keys are
// skipped (something holds the body's lock, or S3 refused the delete) and their rows stay in
// messages until the next pass.
//
// The keys are the account's rows', not necessarily objects only the account uses: a key is
// <s3_domain>/<s3_localpart>/<hash> from the address a row was stored under, and addresses
// move between accounts, so rows of another account can carry the same key. The S3 phase
// re-checks that under the object's lock and keeps such an object (KeepObject).
//
// It reads the pool the context selects; the purge pins it to the primary, since a lagging
// replica would hand back keys whose rows it already deleted.
func (d *Database) GetPurgeableObjectsForAccount(ctx context.Context, accountID int64, after UserScopedObjectForCleanup, limit int) ([]UserScopedObjectForCleanup, error) {
	rows, err := d.GetReadPoolWithContext(ctx).Query(ctx, `
		SELECT DISTINCT account_id, s3_domain, s3_localpart, content_hash
		FROM messages
		WHERE account_id = $1 AND expunged_at IS NOT NULL
		  AND (s3_domain, s3_localpart, content_hash) > ($2, $3, $4)
		ORDER BY s3_domain, s3_localpart, content_hash
		LIMIT $5
	`, accountID, after.S3Domain, after.S3Localpart, after.ContentHash, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list purgeable objects of account %d: %w", accountID, err)
	}
	defer rows.Close()

	var result []UserScopedObjectForCleanup
	for rows.Next() {
		var o UserScopedObjectForCleanup
		if err := rows.Scan(&o.AccountID, &o.S3Domain, &o.S3Localpart, &o.ContentHash); err != nil {
			return nil, fmt.Errorf("failed to scan purgeable object of account %d: %w", accountID, err)
		}
		result = append(result, o)
	}
	return result, rows.Err()
}

// GetAccountDeletionState reports whether the account row exists and, if so, whether it
// is soft-deleted. It reads the pool the context selects.
func (d *Database) GetAccountDeletionState(ctx context.Context, accountID int64) (exists, softDeleted bool, err error) {
	err = d.GetReadPoolWithContext(ctx).QueryRow(ctx,
		`SELECT deleted_at IS NOT NULL FROM accounts WHERE id = $1`, accountID).Scan(&softDeleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("failed to read deletion state of account %d: %w", accountID, err)
	}
	return true, softDeleted, nil
}
