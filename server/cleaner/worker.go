// Package cleaner provides a worker that periodically cleans up S3 objects
// that are no longer needed, based on the [cleanup] grace_period. Only one
// node runs a cycle at a time: it holds a transaction-scoped PostgreSQL
// advisory lock (db.CLEANUP_ADVISORY_LOCK_ID) for the whole cycle, and a node
// that cannot take it skips the cycle. The cleanup process involves listing
// S3 objects that are candidates for deletion and removing them from both
// S3 and the database. The worker runs at a specified interval, with a
// minimum allowed interval of 1 minute. The grace period is the time after
// which S3 objects are considered for deletion. The worker is designed to be
// started in a separate goroutine and will continue running until the context
// is done. It logs its progress and any errors encountered during the
// cleanup process.
package cleaner

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/migadu/sora/cache"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/resilient"

	"github.com/migadu/sora/storage"
)

// Bounds on the age-restriction expunge phase. The cleanup lock is held for the whole
// cycle, so the phase gives up its remaining backlog to the next cycle once the budget
// is spent. The pause between batches paces WAL generation for concurrent deliveries.
const (
	maxAgeExpungeBudget = 30 * time.Second
	expungeBatchPause   = 2 * time.Second
)

// Bounds on the S3 deletion phase. One fetch is capped at db.BATCH_PURGE_SIZE
// candidates, so a backlog larger than that only drains if the phase keeps fetching;
// the budget is what stops it from holding the cleanup lock for a whole interval.
// Objects are deleted in batches, sized by S3's 1000-key DeleteObjects limit and by
// how many per-object advisory locks one session should hold at a time.
const (
	s3CleanupBudget   = 2 * time.Minute
	s3DeleteBatchSize = 500
)

// vacationHistoryRetention is how long a vacation_responses row is kept: the longest
// Sieve vacation :days, the period in which a sender "is not responded to" again (RFC
// 5230 §4.1). A shorter retention would let a second reply out within the period.
const vacationHistoryRetention = consts.MaxVacationDays * 24 * time.Hour

// DatabaseManager defines the interface for database operations required by the cleaner.
// This allows for mocking in tests.
type DatabaseManager interface {
	AcquireCleanupLockWithRetry(ctx context.Context) (bool, error)
	ReleaseCleanupLockWithRetry(ctx context.Context) error
	ExpungeOldMessagesWithRetry(ctx context.Context, maxAge time.Duration) (int64, error)
	// CleanupFailedUploadsWithRetry deletes the messages whose upload failed for good, but
	// only those whose body exists does not find in S3; it marks the others uploaded.
	CleanupFailedUploadsWithRetry(ctx context.Context, gracePeriod time.Duration, maxAttempts int, instanceLiveness time.Duration, exists func(context.Context, db.UserScopedObjectForCleanup) (bool, error)) (db.FailedUploadCleanup, error)
	GetStrandedUploadInstancesWithRetry(ctx context.Context, maxAttempts int, livenessThreshold time.Duration) ([]db.StrandedUploadInstance, error)
	CleanupSoftDeletedAccountsWithRetry(ctx context.Context, gracePeriod time.Duration) (int64, error)
	PurgeSoftDeletedMailboxesWithRetry(ctx context.Context, gracePeriod time.Duration) (int64, error)
	CleanupOldVacationResponsesWithRetry(ctx context.Context, olderThan time.Duration) (int64, error)
	CleanupOldRedirectsWithRetry(ctx context.Context, olderThan time.Duration) (int64, error)
	CleanupOldHealthStatusesWithRetry(ctx context.Context, retention time.Duration) (int64, error)
	GetUserScopedObjectsForCleanupWithRetry(ctx context.Context, gracePeriod time.Duration, limit int) ([]db.UserScopedObjectForCleanup, error)
	// ExecuteWithS3BodyCleanup runs fn with the objects that are still orphans, or
	// whose rows alone may go (KeepObject), while holding their per-object locks; fn's
	// context is cancelled if the locks are lost.
	ExecuteWithS3BodyCleanup(ctx context.Context, objects []db.UserScopedObjectForCleanup, gracePeriod time.Duration, fn func(context.Context, []db.UserScopedObjectForCleanup) (db.S3BodyCleanupResult, error)) (int64, error)
	PruneOldMessageVectorsWithRetry(ctx context.Context, retention time.Duration) (int64, error)
	GetUnusedFTSKeysWithRetry(ctx context.Context, after db.FTSKey, limit int) ([]db.FTSKey, db.FTSKey, error)
	DeleteMessagesFTSByKeyBatchWithRetry(ctx context.Context, keys []db.FTSKey) (int64, error)
	DeleteFTSRowsForAccountWithRetry(ctx context.Context, accountID int64, limit int) (int64, error)
	// GetDanglingAccountsForFinalDeletionWithRetry lists soft-deleted accounts with no
	// message rows left whose deletion is older than gracePeriod — the same grace the
	// hard-delete phase honours, so an empty account can still be restored in time.
	GetDanglingAccountsForFinalDeletionWithRetry(ctx context.Context, limit int, gracePeriod time.Duration) ([]int64, error)
	FinalizeAccountDeletionsWithRetry(ctx context.Context, accountIDs []int64) (int64, error)
	ReconcileNegativeMailboxStatsWithRetry(ctx context.Context) (int64, error)
}

// S3Manager defines the interface for S3 operations required by the cleaner.
type S3Manager interface {
	DeleteBulkWithRetry(ctx context.Context, keys []string) map[string]error
	IsHealthy() bool // Check if S3 is reachable (circuit breaker state)
}

// CacheManager defines the interface for cache operations required by the cleaner.
type CacheManager interface {
	Delete(contentHash string) error
}

type CleanupWorker struct {
	bodyDeletionProtocol  string
	rdb                   DatabaseManager
	s3                    S3Manager
	cache                 CacheManager
	interval              time.Duration
	gracePeriod           time.Duration
	maxAgeRestriction     time.Duration
	ftsRetention          time.Duration // How long to keep FTS vectors
	ftsSweepCursor        db.FTSKey     // Where the next messages_fts_v2 orphan sweep resumes
	healthStatusRetention time.Duration
	redirectLogRetention  time.Duration // The redirect rate window or grace_period, whichever is longer
	uploadMaxAttempts     int           // Uploader max_attempts: an upload is only given up on beyond it
	instanceLiveness      time.Duration // Silence after which an uploader instance counts as gone
	bodies                bodyChecker   // Asks S3 which bodies it has
	// The missing-body expunge (expungeMissingBodies): off while missingBodiesAfter is 0.
	// bodyInS3 asks missingBodies for another stored body of an account as well.
	missingBodies      missingBodyStore
	missingBodiesAfter time.Duration
	missingBodiesLimit int
	stopCh             chan struct{}
	errCh              chan<- error
	wg                 sync.WaitGroup
	mu                 sync.Mutex
	running            bool
}

// New creates a new CleanupWorker. redirectRateWindow is the longest redirect rate
// window of this node's servers (config.LongestRedirectRateWindow).
func New(rdb *resilient.ResilientDatabase, s3 *storage.S3Storage, cache *cache.Cache, interval, gracePeriod, maxAgeRestriction, ftsRetention, healthStatusRetention, redirectRateWindow time.Duration, uploadMaxAttempts int, instanceLiveness time.Duration, errCh chan<- error, bodyDeletionProtocol ...string) *CleanupWorker {
	protocol := ""
	if len(bodyDeletionProtocol) > 0 {
		protocol = bodyDeletionProtocol[0]
	}
	// Wrap S3 storage with resilient patterns including circuit breakers
	resilientS3 := resilient.NewResilientS3Storage(s3)

	// The redirect rate limit counts redirect_log rows within the window, so they are kept
	// that long, and never for less than grace_period, which kept them before. The cleaner
	// runs on whichever node wins the lock, and a node without an LMTP or Admin API server
	// (an IMAP- or POP3-only backend) knows no window but the 1h default, so a row also
	// keeps the end of the window that charged it (redirect_log.expires_at) and
	// CleanupOldRedirects keeps it until then (#1959). This retention is what applies to a
	// row without one (an older binary's) and to redirect_deliveries.
	redirectLogRetention := max(gracePeriod, redirectRateWindow)

	// The orphan sweep starts at a random point rather than at the lowest hash: a node
	// restarted more often than it takes to cover messages_fts_v2 would otherwise never get
	// past the same low end of the table. Content hashes are hex.
	ftsSweepStart := db.FTSKey{ContentHash: fmt.Sprintf("%016x", rand.Uint64())}

	return &CleanupWorker{
		bodyDeletionProtocol:  protocol,
		rdb:                   rdb,         // *resilient.ResilientDatabase implements DatabaseManager
		s3:                    resilientS3, // *resilient.ResilientS3Storage implements S3Manager
		cache:                 cache,       // *cache.Cache implements CacheManager
		interval:              interval,
		gracePeriod:           gracePeriod,
		maxAgeRestriction:     maxAgeRestriction,
		ftsRetention:          ftsRetention,
		ftsSweepCursor:        ftsSweepStart,
		healthStatusRetention: healthStatusRetention,
		redirectLogRetention:  redirectLogRetention,
		uploadMaxAttempts:     uploadMaxAttempts,
		instanceLiveness:      instanceLiveness,
		bodies:                resilientS3,
		missingBodies:         rdb,
		stopCh:                make(chan struct{}),
		errCh:                 errCh,
	}
}

// SetMissingBodyExpunge turns on the expunge of messages whose body readers found
// missing from S3 (expungeMissingBodies): a missing_bodies record first seen more than
// after ago is acted on, at most limit of them per cycle. An after of 0 turns it off,
// which is the default. Call it before Start.
func (w *CleanupWorker) SetMissingBodyExpunge(after time.Duration, limit int) {
	w.missingBodiesAfter = after
	w.missingBodiesLimit = limit
}

func (w *CleanupWorker) Start(ctx context.Context) error {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return nil
	}
	w.running = true
	w.mu.Unlock()

	w.wg.Add(1)
	go w.run(ctx)

	logger.Info("Cleanup: worker started")
	return nil
}

func (w *CleanupWorker) run(ctx context.Context) {
	defer func() {
		w.mu.Lock()
		w.running = false
		w.mu.Unlock()
		w.wg.Done()
	}()

	var logParts []string
	logParts = append(logParts, fmt.Sprintf("interval: %v", w.interval))
	logParts = append(logParts, fmt.Sprintf("grace period: %v", w.gracePeriod))
	if w.maxAgeRestriction > 0 {
		logParts = append(logParts, fmt.Sprintf("max age restriction: %v", w.maxAgeRestriction))
	}
	if w.ftsRetention > 0 {
		logParts = append(logParts, fmt.Sprintf("FTS vector retention: %v", w.ftsRetention))
	}
	logParts = append(logParts, fmt.Sprintf("health status retention: %v", w.healthStatusRetention))
	logParts = append(logParts, fmt.Sprintf("redirect log retention: %v", w.redirectLogRetention))

	logger.Info("Cleanup: Worker processing", "config", strings.Join(logParts, ", "))

	interval := w.interval
	const minAllowedInterval = config.MinCleanupWakeInterval
	if interval < minAllowedInterval {
		logger.Warn("Cleanup: Configured interval less than minimum - using minimum", "interval", interval, "minimum", minAllowedInterval)
		interval = minAllowedInterval
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Process immediately on start
	if err := w.runOnce(ctx); err != nil {
		w.reportError(err)
	}

	for {
		select {
		case <-ctx.Done():
			logger.Info("Cleanup: worker stopped due to context cancellation")
			return
		case <-w.stopCh:
			logger.Info("Cleanup: worker stopped due to stop signal")
			return
		case <-ticker.C:
			logger.Debug("Cleanup: running S3 cleanup")
			if err := w.runOnce(ctx); err != nil {
				w.reportError(err)
			}
		}
	}
}

// Stop gracefully stops the worker and waits for all goroutines to complete.
// It is safe to call Stop multiple times - subsequent calls are no-ops if already stopped.
func (w *CleanupWorker) Stop() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	w.running = false
	w.mu.Unlock()

	close(w.stopCh)
	w.wg.Wait()

	logger.Info("Cleanup: worker stopped")
}

// reportStrandedInstances warns about instances that still own retryable uploads but
// show no sign of life. Both outcomes need an operator: a gone instance means its
// users' unuploaded mail is being dropped (its disk went with it), and an instance of
// unknown liveness means a backlog that will never be reaped nor delivered.
// Runs under the cluster-wide cleanup lock, so only one node reports per cycle.
func (w *CleanupWorker) reportStrandedInstances(ctx context.Context) {
	stranded, err := w.rdb.GetStrandedUploadInstancesWithRetry(ctx, w.uploadMaxAttempts, w.instanceLiveness)
	if err != nil {
		logger.Error("Cleanup: Failed to list stranded upload instances", "error", err)
		return
	}

	for _, s := range stranded {
		if s.LastSeen.Valid {
			logger.Warn("Cleanup: Upload instance is gone - reaping its unuploaded messages as they pass the grace period",
				"instance_id", s.InstanceID, "pending_uploads", s.PendingCount, "pending_bytes", s.PendingBytes,
				"oldest_pending", s.OldestPending, "last_seen", s.LastSeen.Time, "liveness_threshold", w.instanceLiveness,
				"grace_period", w.gracePeriod)
			continue
		}
		logger.Warn("Cleanup: Upload instance never reported liveness - its unuploaded messages can be neither delivered nor reaped",
			"instance_id", s.InstanceID, "pending_uploads", s.PendingCount, "pending_bytes", s.PendingBytes,
			"oldest_pending", s.OldestPending, "hint", "run an uploader with this instance_id to resume them, or adopt the id in instance_heartbeats once the node is confirmed gone")
	}
}

// deleteS3Objects removes the S3 bodies of candidates and then the message rows that
// referenced them, in batches. It returns how many bodies are gone from S3.
func (w *CleanupWorker) deleteS3Objects(ctx context.Context, candidates []db.UserScopedObjectForCleanup) (int, error) {
	if err := (&config.S3Config{BodyDeletionProtocol: w.bodyDeletionProtocol}).RequireBodyDeletionProtocol(); err != nil {
		return 0, err
	}
	deleted, _, err := reapS3Objects(ctx, w.rdb, w.s3, w.gracePeriod, candidates)
	return deleted, err
}

// s3ObjectReaper is the database side of reapS3Objects.
type s3ObjectReaper interface {
	ExecuteWithS3BodyCleanup(ctx context.Context, objects []db.UserScopedObjectForCleanup, gracePeriod time.Duration, fn func(context.Context, []db.UserScopedObjectForCleanup) (db.S3BodyCleanupResult, error)) (int64, error)
}

// S3BulkDeleter deletes objects by key and reports the keys it could not delete.
type S3BulkDeleter interface {
	DeleteBulkWithRetry(ctx context.Context, keys []string) map[string]error
}

// reapS3Objects removes the S3 bodies of candidates and then the expunged message rows
// that referenced them, in batches, holding each body's advisory lock throughout. A body
// that rows of another account still point at stays, and only the candidate's rows go
// (db.UserScopedObjectForCleanup.KeepObject). It returns how many bodies are gone from S3
// and how many rows went. It is the cleaner's S3 phase, and the account purge's.
//
// Ordering is deliberate and unchanged: the S3 object goes first and the rows follow.
// If the process dies in between, its durable intent keeps the hash quarantined;
// operator reconciliation must settle the remote outcome before new claims. Later
// cleanup may retire the remaining expired candidates after reconciliation. Deleting
// rows before storage would strand the body with no candidate pointing at it.
func reapS3Objects(ctx context.Context, rdb s3ObjectReaper, s3 S3BulkDeleter, gracePeriod time.Duration, candidates []db.UserScopedObjectForCleanup) (int, int64, error) {
	deleted := 0
	var rowsDeleted int64
	var phaseErr error

	batch := make([]db.UserScopedObjectForCleanup, 0, s3DeleteBatchSize)
	// flush reports whether the phase can continue; a failure to take the locks (or to
	// reach the database at all) ends the phase and leaves the rest to the next cycle.
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		// The advisory locks are held for the whole callback: the orphan re-check, the
		// S3 delete and the row delete all see the same "nothing references this body"
		// verdict, and no upload of the body passes its write gate in between.
		retired, err := rdb.ExecuteWithS3BodyCleanup(ctx, batch, gracePeriod, func(ctx context.Context, orphans []db.UserScopedObjectForCleanup) (db.S3BodyCleanupResult, error) {
			if skipped := len(batch) - len(orphans); skipped > 0 {
				logger.Info("Cleanup: objects are no longer orphans or are being uploaded, skipping S3 deletion", "count", skipped)
			}
			if len(orphans) == 0 {
				return db.S3BodyCleanupResult{}, nil
			}

			// Rows of several accounts can carry one key, so an object can come with
			// several candidates: it is deleted once, and the rows of each follow once it
			// is gone. An object that rows of other accounts still point at stays, and only
			// the candidate's rows go.
			keyOf := func(o db.UserScopedObjectForCleanup) string {
				return helpers.NewS3Key(o.S3Domain, o.S3Localpart, o.ContentHash)
			}
			var keys []string
			seen := make(map[string]bool, len(orphans))
			kept := 0
			for _, orphan := range orphans {
				if orphan.KeepObject {
					kept++
				} else if key := keyOf(orphan); !seen[key] {
					seen[key] = true
					keys = append(keys, key)
				}
			}
			if kept > 0 {
				logger.Info("Cleanup: objects are still used by other accounts' rows, deleting only the candidates' rows", "count", kept)
			}

			var failures map[string]error
			if len(keys) > 0 {
				failures = s3.DeleteBulkWithRetry(ctx, keys)
			}
			for _, key := range keys {
				if err, failed := failures[key]; failed {
					logger.Error("Cleanup: Failed to delete S3 object", "key", key, "error", err)
					continue
				}
				deleted++
			}
			gone := make([]db.UserScopedObjectForCleanup, 0, len(orphans))
			for _, orphan := range orphans {
				if !orphan.KeepObject {
					if _, failed := failures[keyOf(orphan)]; failed {
						continue // the body is still there, and so are the rows
					}
				}
				gone = append(gone, orphan)
			}
			result := db.S3BodyCleanupResult{Gone: gone}
			for _, orphan := range orphans {
				if orphan.KeepObject {
					continue
				}
				if failure, failed := failures[keyOf(orphan)]; failed && storage.DeleteDefinitelyRefused(failure) {
					result.Rejected = append(result.Rejected, orphan)
				}
			}
			return result, nil
		})
		rowsDeleted += retired
		batch = batch[:0]
		if err != nil {
			phaseErr = err
			logger.Error("Cleanup: Failed to lock S3 objects for deletion", "error", err)
			return false
		}
		return true
	}

	for _, candidate := range candidates {
		// Validate candidate data before processing
		if candidate.ContentHash == "" || candidate.S3Domain == "" || candidate.S3Localpart == "" {
			logger.Warn("Cleanup: Invalid candidate data", "hash", candidate.ContentHash, "domain", candidate.S3Domain, "localpart", candidate.S3Localpart)
			continue
		}

		// Check for context cancellation in the loop
		select {
		case <-ctx.Done():
			logger.Info("Cleanup: request aborted during S3 cleanup")
			return deleted, rowsDeleted, fmt.Errorf("request aborted during S3 cleanup")
		default:
		}

		batch = append(batch, candidate)
		if len(batch) == s3DeleteBatchSize && !flush() {
			return deleted, rowsDeleted, phaseErr
		}
	}

	flush()
	return deleted, rowsDeleted, phaseErr
}

func (w *CleanupWorker) runOnce(ctx context.Context) error {
	locked, err := w.rdb.AcquireCleanupLockWithRetry(ctx)
	if err != nil {
		logger.Error("Cleanup: failed to acquire advisory lock", "err", err)
		return fmt.Errorf("failed to acquire advisory lock: %w", err)
	}
	if !locked {
		logger.Info("Cleanup: skipped: another instance holds the cleanup lock")
		return nil
	}
	defer func() {
		if err := w.rdb.ReleaseCleanupLockWithRetry(ctx); err != nil {
			logger.Warn("Cleanup: Failed to release advisory lock", "error", err)
		}
	}()

	// Initialize counters for summary logging
	var failedUploads db.FailedUploadCleanup
	var deletedAccountCount, vacationCount, redirectCount, healthCount int64
	var s3DeletedCount int
	var orphanHashCount, finalizedAccountCount int64
	var ftsPrunedCount int64

	// First handle max age restriction if configured.
	// Each call claims at most db.BATCH_PURGE_SIZE over-age messages and returns how many
	// it claimed, so drain the backlog over several bounded transactions until a batch
	// comes back short; whatever does not fit in the budget is picked up by the next cycle.
	if w.maxAgeRestriction > 0 {
		var expungedCount int64
		budget := time.Now().Add(maxAgeExpungeBudget)
		for {
			count, err := w.rdb.ExpungeOldMessagesWithRetry(ctx, w.maxAgeRestriction)
			if err != nil {
				logger.Error("Cleanup: Failed to expunge old messages", "error", err)
				// Continue with other cleanup tasks even if this fails
				break
			}
			expungedCount += count
			if count < db.BATCH_PURGE_SIZE || time.Now().After(budget) {
				break
			}
			// Yield to prevent database CPU/WAL starvation for incoming LMTP requests.
			time.Sleep(expungeBatchPause)
		}
		if expungedCount > 0 {
			logger.Info("Cleanup: Expunged old messages", "count", expungedCount, "max_age", w.maxAgeRestriction)
		}
	}

	// Expunge the messages whose body readers found missing from S3, when turned on
	// ([cleanup] expunge_missing_bodies_after). Every check it makes is a HEAD, so it
	// waits for a healthy S3; it deletes no S3 object, only message rows.
	var missingBodies missingBodyExpungeResult
	if w.missingBodiesAfter > 0 && w.missingBodies != nil && w.bodies != nil {
		if !w.s3.IsHealthy() {
			logger.Warn("Cleanup: Skipping missing-body expunge - S3 is unhealthy (circuit breaker open)")
		} else {
			missingBodies = expungeMissingBodies(ctx, w.missingBodies, w.bodies, time.Now(), w.missingBodiesAfter, w.missingBodiesLimit)
		}
	}

	if err := (&config.S3Config{BodyDeletionProtocol: w.bodyDeletionProtocol}).RequireBodyDeletionProtocol(); err != nil {
		logger.Info("Cleanup: failed-upload and account/mailbox retirement deferred during the body-lock cutover", "reason", err)
	} else {
		// --- Phase 0a: Cleanup of failed uploads ---
		// This removes message metadata for messages that were never successfully uploaded to S3.
		// SAFETY: Only run when S3 is healthy. If S3 is down, messages can't be uploaded,
		// and deleting their metadata would cause permanent message loss.
		if !w.s3.IsHealthy() {
			logger.Warn("Cleanup: Skipping failed upload cleanup - S3 is unhealthy (circuit breaker open). Messages preserved for retry when S3 recovers.")
		} else {
			// Report before reaping: an instance that stopped retrying is invisible to the
			// failed-upload alerting (which only counts attempts >= max_attempts), yet it
			// is exactly the case where mail is about to be dropped.
			w.reportStrandedInstances(ctx)

			failedUploads = w.cleanupFailedUploads(ctx)
		} // end S3 healthy check

		// --- Phase 0: Process soft-deleted accounts ---
		// This prepares accounts for deletion by expunging their messages and removing
		// associated data, making them ready for the subsequent cleanup phases.
		deletedAccountCount, err = w.rdb.CleanupSoftDeletedAccountsWithRetry(ctx, w.gracePeriod)
		if err != nil {
			logger.Error("Cleanup: Failed to process soft-deleted accounts", "error", err)
		} else if deletedAccountCount > 0 {
			logger.Info("Cleanup: Processed soft-deleted accounts", "count", deletedAccountCount)
		}

		// --- Two-phase mailbox deletion: purge soft-deleted mailboxes ---
		// IMAP DELETE only stamps mailboxes.deleted_at (O(1)) and returns; the heavy
		// per-message expunge + row removal happens here, off the client command path.
		// No grace period: unlike accounts there is no IMAP "undelete", and quota/restore
		// availability should track the deletion as closely as the cleanup cadence allows,
		// so tombstones are purged on the next tick.
		if purgedMailboxCount, err := w.rdb.PurgeSoftDeletedMailboxesWithRetry(ctx, 0); err != nil {
			logger.Error("Cleanup: Failed to purge soft-deleted mailboxes", "error", err)
		} else if purgedMailboxCount > 0 {
			logger.Info("Cleanup: Purged soft-deleted mailboxes", "count", purgedMailboxCount)
		}

	}

	// Clean up old vacation responses. A row is what stops a second reply to its sender
	// within the script's :days, so it is kept for the longest :days Sora honours, not
	// for grace_period, the deletion window of expunged messages.
	vacationCount, err = w.rdb.CleanupOldVacationResponsesWithRetry(ctx, vacationHistoryRetention)
	if err != nil {
		logger.Error("Cleanup: Failed to clean up old vacation responses", "error", err)
		// Continue with S3 cleanup even if vacation cleanup fails
	} else if vacationCount > 0 {
		logger.Info("Cleanup: Deleted old vacation responses", "count", vacationCount)
	}

	// Clean up old redirect-rate-limit log entries: the redirect_log table accumulates
	// one row per relayed SIEVE redirect, so it must be pruned or it grows unbounded.
	// The rate limit counts the rows within redirect_rate_window, so they are kept for
	// the longest window or grace_period, whichever is longer (see New), and a row until
	// the window it was charged under has passed, whatever this node's config. The same call
	// prunes redirect_deliveries, which stops a retry of a delivery (an MTA's on LMTP, a
	// caller's on the Admin API) from being redirected again; a retry after that
	// retention is redirected again.
	redirectCount, err = w.rdb.CleanupOldRedirectsWithRetry(ctx, w.redirectLogRetention)
	if err != nil {
		logger.Error("Cleanup: Failed to clean up old redirect log entries", "error", err)
	} else if redirectCount > 0 {
		logger.Info("Cleanup: Deleted old redirect log entries", "count", redirectCount)
	}

	// --- Cleanup of old health statuses ---
	if w.healthStatusRetention > 0 {
		healthCount, err = w.rdb.CleanupOldHealthStatusesWithRetry(ctx, w.healthStatusRetention)
		if err != nil {
			logger.Error("Cleanup: Failed to clean up old health statuses", "error", err)
		} else if healthCount > 0 {
			logger.Info("Cleanup: Deleted old health statuses", "count", healthCount, "retention", w.healthStatusRetention)
		}
	}

	// --- Reconcile drifted mailbox stats ---
	// The unseen_count cache is maintained incrementally by triggers and can drift
	// negative under concurrent flag/expunge races (see db.lockMailboxStats). This
	// heals any underflowed counters and acts as a continuous safety net. Runs under
	// the cluster-wide cleanup lock, so only one node performs it per cycle.
	if reconciledCount, err := w.rdb.ReconcileNegativeMailboxStatsWithRetry(ctx); err != nil {
		logger.Error("Cleanup: Failed to reconcile negative mailbox stats", "error", err)
	} else if reconciledCount > 0 {
		logger.Info("Cleanup: Reconciled mailboxes with negative unseen_count", "count", reconciledCount)
	}

	// --- Phase 1: User-scoped cleanup (S3 objects and message references) ---
	// Get objects to clean up, scoped by user, as S3 storage is user-scoped.
	// One fetch is capped at db.BATCH_PURGE_SIZE, so keep fetching while full batches
	// come back and the budget lasts; otherwise a backlog bigger than the cap could
	// never drain, no matter how often the worker wakes up. The loop also stops as soon
	// as a round makes no progress, so candidates whose S3 delete keeps failing are
	// left to the next cycle instead of being re-fetched forever.
	if err := (&config.S3Config{BodyDeletionProtocol: w.bodyDeletionProtocol}).RequireBodyDeletionProtocol(); err != nil {
		logger.Info("Cleanup: message bodies and their candidate rows retained while S3 deletion is paused", "reason", err)
	} else {
		s3Budget := time.Now().Add(s3CleanupBudget)
		for {
			candidates, err := w.rdb.GetUserScopedObjectsForCleanupWithRetry(ctx, w.gracePeriod, db.BATCH_PURGE_SIZE)
			if err != nil {
				logger.Error("Cleanup: Failed to list user-scoped objects for cleanup", "error", err)
				return fmt.Errorf("failed to list user-scoped objects for cleanup: %w", err)
			}

			if len(candidates) == 0 {
				if s3DeletedCount == 0 {
					logger.Debug("Cleanup: no user-scoped objects to clean up")
				}
				break
			}

			logger.Info("Cleanup: Found user-scoped object groups for S3 cleanup", "count", len(candidates))

			deleted, err := w.deleteS3Objects(ctx, candidates)
			s3DeletedCount += deleted
			if err != nil {
				return err
			}

			if deleted == 0 || len(candidates) < db.BATCH_PURGE_SIZE || time.Now().After(s3Budget) {
				break
			}
		}

	}

	// --- Phase 2a: FTS Vector & Queue Pruning ---
	// This phase deletes exclusively from messages_fts_v2 rows whose fts_retention has expired,
	// removing the FTS search vectors to strictly reclaim database storage bloat.
	if w.ftsRetention > 0 {
		// Process in batches of 1000, up to 10 times per loop to keep transactions tiny.
		for i := 0; i < 10; i++ {
			prunedVectorsCount, err := w.rdb.PruneOldMessageVectorsWithRetry(ctx, w.ftsRetention)
			if err != nil {
				logger.Error("Cleanup: Failed to prune old message vectors", "error", err)
				break
			}

			if prunedVectorsCount > 0 {
				ftsPrunedCount += prunedVectorsCount
				logger.Info("Cleanup: Pruned expired FTS indexes deeply from messages_fts_v2 table", "count", prunedVectorsCount, "age", w.ftsRetention)
				if prunedVectorsCount < 1000 {
					break
				}
				// Yield to prevent database CPU/WAL starvation for incoming LMTP requests
				// A 2-second sleep paces WAL generation at ~500 updates/sec (with 1000-row batches),
				// which allows autovacuum and WAL archiving to keep up effortlessly.
				time.Sleep(2 * time.Second)
			} else {
				break
			}
		}
	}
	// --- Phase 2b: Global resource cleanup (messages_fts_v2 orphan sweep) ---
	// If a user permanently deletes an email (S3 object deleted), their FTS vector
	// is orphaned in messages_fts_v2. The vector TTL (Phase 2a) eventually kills it,
	// but sweeping guarantees we don't leak vectors infinitely if fts_retention = 0.
	// One run scans a bounded part of the table, so each run resumes where the previous
	// one stopped and wraps around at the end.
	orphanKeys, nextCursor, err := w.rdb.GetUnusedFTSKeysWithRetry(ctx, w.ftsSweepCursor, db.BATCH_PURGE_SIZE)
	if err != nil {
		logger.Error("Cleanup: Failed to list unused FTS keys for global cleanup", "error", err)
		return fmt.Errorf("failed to list unused FTS keys for global cleanup: %w", err)
	}

	orphanHashCount = int64(len(orphanKeys))
	if len(orphanKeys) > 0 {
		logger.Info("Cleanup: Found orphaned FTS vectors for global cleanup", "count", len(orphanKeys))

		deletedCount, err := w.rdb.DeleteMessagesFTSByKeyBatchWithRetry(ctx, orphanKeys)
		if err != nil {
			nextCursor = w.ftsSweepCursor // the next run scans these rows again
			logger.Error("Cleanup: Failed to batch delete from messages_fts_v2 - will be retried on next run", "error", err)
		} else if deletedCount > 0 {
			logger.Info("Cleanup: Deleted orphaned FTS vectors", "count", deletedCount)
		}
	}
	w.ftsSweepCursor = nextCursor

	// --- Phase 3: Final account deletion ---
	// After all associated data (S3 objects, messages, etc.) has been cleaned up,
	// we can now safely delete the 'accounts' row itself.
	danglingAccounts, err := w.rdb.GetDanglingAccountsForFinalDeletionWithRetry(ctx, db.BATCH_PURGE_SIZE, w.gracePeriod)
	if err != nil {
		logger.Error("Cleanup: Failed to list dangling accounts for final deletion", "error", err)
		return fmt.Errorf("failed to list dangling accounts for final deletion: %w", err)
	}

	if len(danglingAccounts) > 0 {
		logger.Info("Cleanup: Found dangling accounts for final deletion", "count", len(danglingAccounts))

		// Drain each account's FTS rows in bounded batches BEFORE finalization. An account
		// has one FTS row per distinct body it held, so a single unbounded DELETE inside
		// the finalize transaction could be millions of rows and a correspondingly long
		// lock. FinalizeAccountDeletions skips an account whose rows the drain left (it
		// failed, or a body was being staged); the next cycle drains it again.
		for _, accountID := range danglingAccounts {
			deleted, err := drainAccountFTS(ctx, w.rdb, accountID)
			ftsPrunedCount += deleted
			if err != nil && ctx.Err() == nil {
				logger.Error("Cleanup: Failed to delete FTS rows for account", "account_id", accountID, "error", err)
			}
		}

		deletedCount, err := w.rdb.FinalizeAccountDeletionsWithRetry(ctx, danglingAccounts)
		if err != nil {
			logger.Error("Cleanup: Failed to finalize deletion of account batch", "error", err)
		} else {
			finalizedAccountCount = deletedCount
			if deletedCount > 0 {
				logger.Info("Cleanup: Finalized deletion of dangling accounts", "count", deletedCount)
			}
			// The finalize re-checks each candidate on the primary and skips any that
			// was restored meanwhile or that a lagging replica misreported. A skip is
			// expected now and then; the same accounts skipped every cycle is not.
			if skipped := int64(len(danglingAccounts)) - deletedCount; skipped > 0 {
				logger.Warn("Cleanup: Skipped dangling accounts that were no longer finalizable", "count", skipped)
			}
		}
	}

	// Log cleanup cycle summary for observability
	logger.Info("Cleanup: Cycle completed", "failed_uploads", failedUploads.Reaped,
		"failed_uploads_repaired", failedUploads.Repaired, "failed_uploads_skipped", failedUploads.Skipped,
		"soft_deleted_accounts", deletedAccountCount, "vacation_responses", vacationCount,
		"redirect_log", redirectCount,
		"health_statuses", healthCount, "s3_objects", s3DeletedCount,
		"orphan_fts_hashes", orphanHashCount, "finalized_accounts", finalizedAccountCount,
		"fts_pruned", ftsPrunedCount,
		"missing_body_messages_expunged", missingBodies.Messages,
		"missing_bodies_skipped", missingBodies.Skipped)

	return nil
}

// reportError sends an error to the error channel if configured, otherwise logs it
func (w *CleanupWorker) reportError(err error) {
	if w.errCh != nil {
		select {
		case w.errCh <- err:
		default:
			logger.Error("Cleanup: Worker error (no listener)", "error", err)
		}
	} else {
		logger.Error("Cleanup: Worker error", "error", err)
	}
}
