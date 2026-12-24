package uploader

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/sora/cache"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/circuitbreaker"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/storage"
)

// EmailAddress defines the methods needed from an email address object.
type EmailAddress interface {
	Domain() string
	LocalPart() string
}

// UploaderDB defines the database operations needed by the uploader worker.
// This interface makes the worker testable by allowing mocks.
type UploaderDB interface {
	AcquireAndLeasePendingUploadsWithRetry(ctx context.Context, instanceID string, batchSize int, retryInterval time.Duration, maxAttempts int) ([]db.PendingUpload, error)
	// MarkUploadAttemptWithRetry counts one attempt against max_attempts. Only evidence
	// about the content itself may be counted: an on-disk size that disagrees with the
	// row, an empty file, or a file that is missing while S3 reports the object absent.
	// A provider or database answer is never such evidence — see processSingleUpload.
	MarkUploadAttemptWithRetry(ctx context.Context, contentHash string, accountID int64) error
	// PendingUploadKeys returns the S3 keys that still have to be written before the
	// account's message rows for this content hash may be marked uploaded.
	PendingUploadKeys(ctx context.Context, contentHash string, accountID int64) ([]string, error)
	// PassS3WriteGateWithRetry is asked before anything about an upload touches S3. It
	// takes and at once releases the per-object lock every S3 deleter holds, so a delete
	// already under way makes it answer busy, and any later deleter sees the pending row
	// and leaves the body be; an open gate leases the row to owner alone for ttl, so that
	// nothing deletes it, and no other upload writes under it, while the body is in
	// flight (db.PassS3WriteGate). Another upload's live lease makes it answer busy too,
	// and a row that is already gone abandoned. It costs one statement and holds nothing
	// across the transfer.
	PassS3WriteGateWithRetry(ctx context.Context, pendingID, accountID int64, contentHash, owner string, ttl time.Duration) (db.S3WriteGate, error)
	// RenewPendingUploadLeaseWithRetry extends owner's lease to now + ttl; false means the
	// pending row is gone or leased to someone else.
	RenewPendingUploadLeaseWithRetry(ctx context.Context, pendingID int64, owner string, ttl time.Duration) (bool, error)
	// ReleasePendingUploadLeaseWithRetry ends owner's lease of an upload that did not
	// finish.
	ReleasePendingUploadLeaseWithRetry(ctx context.Context, pendingID int64, owner string) error
	// CompleteLeasedS3UploadWithRetry finalizes the rows whose key is in writtenKeys (or
	// already has a live uploaded sibling) and drops the pending row once nothing is
	// left to write — provided the pending row pendingID is still leased to owner, since
	// only that lease kept deleters and other uploads away from the objects;
	// db.ErrUploadLeaseLost, with nothing changed, otherwise. It ends the lease.
	// writtenKeys are full S3 keys (domain/localpart/hash).
	CompleteLeasedS3UploadWithRetry(ctx context.Context, pendingID int64, owner, contentHash string, accountID int64, writtenKeys []string) error
	// ExistingPendingUploads returns the subset of contentHashes that still have a
	// pending_uploads row for the account. The cleanup scan asks per batch rather than
	// per file: the staging tree is largest during an S3 outage or a stranded backlog,
	// which is exactly when the database is already carrying the queue.
	ExistingPendingUploads(ctx context.Context, accountID int64, contentHashes []string) (map[string]struct{}, error)
	GetUploaderStatsWithRetry(ctx context.Context, maxAttempts int) (*db.UploaderStats, error)
	GetFailedUploadsWithRetry(ctx context.Context, maxAttempts int, limit int) ([]db.PendingUpload, error)
	// PendingUploadBacklog reports the retryable uploads this instance owns. Scoped to
	// the instance because a pending upload is leased only by its creator (the body is
	// a file on that node's disk), so this is the queue this worker alone can drain.
	//
	// changed is called once the totals are read, while their snapshot is still held.
	// It names the bodies the staging count holds as they are on disk, among them those
	// whose staged files changed while the measurement was in flight, and Included
	// reports, from that same snapshot, what the totals count for each of them.
	PendingUploadBacklog(ctx context.Context, instanceID string, maxAttempts int, changed func() []StagedBody) (UploadBacklog, error)
	// RecordInstanceHeartbeatWithRetry proves this instance still exists. Pending
	// uploads are leased only by their creating instance, so the cleaner reaps an
	// unfinished upload once its owner stops beating (db.ListFailedUploads).
	RecordInstanceHeartbeatWithRetry(ctx context.Context, instanceID string) error
}

// UploadBacklog is the state of one instance's retryable pending uploads, i.e. the
// ones still waiting for S3 rather than written off as failed.
type UploadBacklog struct {
	Count  int64
	Bytes  int64
	Oldest time.Time // zero when Count is 0
	// Included is what Bytes counts for each body the changed callback named; a body
	// with no entry has no row in the snapshot.
	Included map[StagedBody]int64
}

// StagedBody names a body staged on this node: the (account_id, content_hash) pair
// pending_uploads is unique on.
type StagedBody struct {
	AccountID   int64
	ContentHash string
}

// resilientUploaderDB adapts the resilient database to UploaderDB, adding the
// batched orphan lookup the cleanup scan needs.
type resilientUploaderDB struct {
	*resilient.ResilientDatabase
}

// PendingUploadBacklog measures the queue this instance still has to write. Served by
// idx_pending_uploads_instance_id_created_at, so the MIN is an index lookup.
//
// Both statements read one REPEATABLE READ snapshot, so Included tells what the totals
// already count for each changed body. It is the primary's: a replica's snapshot lags
// the rows this node's own deliveries have just committed.
func (d resilientUploaderDB) PendingUploadBacklog(ctx context.Context, instanceID string, maxAttempts int, changed func() []StagedBody) (UploadBacklog, error) {
	tx, err := d.BeginTxWithRetry(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return UploadBacklog{}, fmt.Errorf("failed to measure pending upload backlog of instance %s: %w", instanceID, err)
	}
	defer tx.Rollback(context.Background())
	ctx, cancel := context.WithTimeout(ctx, d.GetQueryTimeout())
	defer cancel()

	var backlog UploadBacklog
	var oldest sql.NullTime
	err = tx.QueryRow(ctx, `
		SELECT COUNT(*), COALESCE(SUM(size), 0), MIN(created_at)
		FROM pending_uploads
		WHERE instance_id = $1 AND attempts < $2
	`, instanceID, maxAttempts).Scan(&backlog.Count, &backlog.Bytes, &oldest)
	if err != nil {
		return UploadBacklog{}, fmt.Errorf("failed to measure pending upload backlog of instance %s: %w", instanceID, err)
	}
	if oldest.Valid {
		backlog.Oldest = oldest.Time
	}

	bodies := changed()
	if len(bodies) == 0 || backlog.Count == 0 {
		return backlog, nil
	}
	accountIDs := make([]int64, len(bodies))
	contentHashes := make([]string, len(bodies))
	for i, body := range bodies {
		accountIDs[i], contentHashes[i] = body.AccountID, body.ContentHash
	}
	rows, err := tx.Query(ctx, `
		SELECT p.account_id, p.content_hash, p.size
		FROM unnest($3::bigint[], $4::text[]) AS c(account_id, content_hash)
		JOIN pending_uploads p ON p.account_id = c.account_id AND p.content_hash = c.content_hash
		WHERE p.instance_id = $1 AND p.attempts < $2
	`, instanceID, maxAttempts, accountIDs, contentHashes)
	if err != nil {
		return UploadBacklog{}, fmt.Errorf("failed to look up changed staged bodies of instance %s: %w", instanceID, err)
	}
	defer rows.Close()
	backlog.Included = make(map[StagedBody]int64, len(bodies))
	for rows.Next() {
		var body StagedBody
		var size int64
		if err := rows.Scan(&body.AccountID, &body.ContentHash, &size); err != nil {
			return UploadBacklog{}, fmt.Errorf("failed to scan changed staged body: %w", err)
		}
		backlog.Included[body] = size
	}
	if err := rows.Err(); err != nil {
		return UploadBacklog{}, fmt.Errorf("failed to look up changed staged bodies of instance %s: %w", instanceID, err)
	}
	return backlog, nil
}

func (d resilientUploaderDB) ExistingPendingUploads(ctx context.Context, accountID int64, contentHashes []string) (map[string]struct{}, error) {
	rows, err := d.QueryWithRetry(ctx, `
		SELECT content_hash FROM pending_uploads WHERE account_id = $1 AND content_hash = ANY($2)
	`, accountID, contentHashes)
	if err != nil {
		return nil, fmt.Errorf("failed to list pending uploads for account %d: %w", accountID, err)
	}
	defer rows.Close()

	existing := make(map[string]struct{}, len(contentHashes))
	for rows.Next() {
		var contentHash string
		if err := rows.Scan(&contentHash); err != nil {
			return nil, fmt.Errorf("failed to scan pending upload hash: %w", err)
		}
		existing[contentHash] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list pending uploads for account %d: %w", accountID, err)
	}
	return existing, nil
}

// PendingUploadKeys builds the keys from the s3_domain/s3_localpart recorded on each
// message row at insert time, which is what every reader uses to build its GET key.
// One (content_hash, account_id) pair can span several keys — the pair is unique in
// pending_uploads, while the rows behind it were keyed from whatever the account's
// primary address was when each was inserted — and CompleteS3Upload marks all of them
// uploaded, so each key that has no object yet must be written. A key is left out once
// a non-expunged row carries it as uploaded: its object is already in S3.
//
// Pinned to the master because the message rows and the pending_uploads row commit in
// one transaction: a lagging replica could answer "no keys", which the caller reads as
// "nothing left to write" and would finalize an upload that never happened.
func (d resilientUploaderDB) PendingUploadKeys(ctx context.Context, contentHash string, accountID int64) ([]string, error) {
	return d.PendingUploadKeysWithRetry(ctx, contentHash, accountID)
}

// UploaderS3 defines the S3 storage operations needed by the uploader worker.
type UploaderS3 interface {
	PutWithRetry(ctx context.Context, key string, reader io.Reader, size int64) error
	// ExistsWithRetry checks whether an object already exists in S3.
	// Used to self-heal uploads whose local file is missing but whose content
	// was already stored in S3 by a prior attempt.
	ExistsWithRetry(ctx context.Context, key string) (bool, error)
}

// UploaderCache defines the cache operations needed by the uploader worker.
type UploaderCache interface {
	MoveIn(srcPath, contentHash string) error
}

type UploadWorker struct {
	cleanupGracePeriod time.Duration // set via SetCleanupGracePeriod; <= 0 → default 1h
	rdb                UploaderDB
	s3                 UploaderS3
	cache              UploaderCache
	path               string
	batchSize          int
	concurrency        int
	maxAttempts        int
	retryInterval      time.Duration
	instanceID         string
	notifyCh           chan struct{}
	stopCh             chan struct{}
	errCh              chan<- error
	wg                 sync.WaitGroup
	mu                 sync.Mutex
	running            bool
	// syncUpload enables synchronous upload mode for tests.  When true,
	// NotifyUploadQueued processes the queue in the caller's goroutine
	// instead of waking the background worker.  See EnableSyncUpload.
	syncUpload syncBool

	maxStagingSize     int64
	currentStagingSize int64 // Atomic tracker for this instance's own staging backlog (max_staging_size)
	// stagingPathLocks serializes per-path stat + rename/remove + currentStagingSize
	// accounting so concurrent stagings and removals of the same body cannot drift
	// currentStagingSize, while keeping temp-file writes and fsyncs parallel outside it.
	stagingPathLocks [stagingPathLockStripes]sync.Mutex
	// stagingRefreshMu orders every change of currentStagingSize against the start and
	// end of a staging refresh, and guards stagingRefresh, stagingGen and onDisk.
	stagingRefreshMu sync.Mutex
	// stagingRefresh is non-nil while monitorStuckUploads measures the backlog: for
	// each staged path changed meanwhile, the bytes counted for it before that change.
	stagingRefresh map[string]int64
	// stagingGen numbers the staging refreshes begun. onDisk holds every staged path
	// whose bytes currentStagingSize counts as they are on disk: one changed, or taken
	// up by an upload's finalize, since the last refresh that re-based the count began
	// (or since the worker was made), and one whose body that refresh's snapshot had no
	// pending row for. Any other staged path counts what the snapshot had for it: its
	// pending row, or nothing for a file an earlier run left.
	stagingGen uint64
	onDisk     map[string]countedFile
	// lastStallReport is when the current stall episode was last reported, in Unix
	// nanoseconds; 0 means no episode is in progress. Atomic, like currentStagingSize.
	lastStallReport int64

	// backoffUntil and backoffFailures implement the cycle-level backoff: after a cycle
	// in which every upload failed, the worker stays idle until backoffUntil, doubling
	// the delay for each consecutive such cycle (see noteCycleOutcome). Guarded by
	// backoffMu because sync-upload mode and DrainSync run cycles from other goroutines.
	backoffMu       sync.Mutex
	backoffUntil    time.Time
	backoffFailures int
}

const stagingPathLockStripes = 64

// countedFile is what currentStagingSize counts for a path in onDisk.
type countedFile struct {
	size int64  // its bytes on disk
	gen  uint64 // the stagingGen when it last changed or entered onDisk
}

// stagingPathLock returns the striped mutex guarding path's on-disk replacement/removal
// and its matching currentStagingSize delta.
func (w *UploadWorker) stagingPathLock(path string) *sync.Mutex {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	clean := filepath.Clean(path)
	var h uint64 = offset64
	for i := 0; i < len(clean); i++ {
		h ^= uint64(clean[i])
		h *= prime64
	}
	return &w.stagingPathLocks[h%stagingPathLockStripes]
}

// uploadOutcome classifies what one lease of a pending upload achieved.
type uploadOutcome int

const (
	// uploadDone: the body is in S3 and the row is finalized (or already was).
	uploadDone uploadOutcome = iota
	// uploadRetryLater: the provider, the database or this node's disk did not
	// cooperate. Nothing is known about the content; the attempt is not counted. This
	// is the only outcome that says something about the path to storage, so it is the
	// only one that ends a pass early or drives the cycle-level backoff.
	uploadRetryLater
	// uploadContentProblem: the content itself is wrong or gone — an invalid row, an
	// empty or size-mismatched file, or a file missing while S3 reports the object
	// absent. One attempt is counted. It says nothing about storage: a queue whose
	// head is full of rows with lost bodies must not stall the fresh rows behind them,
	// nor make the worker back off from a provider that is perfectly healthy.
	uploadContentProblem
	// uploadSkipped: nothing was asked of storage and nothing was learned about the
	// content. Either something holds the body's lock right now — a delete, restore or
	// cross-account copy of the same body; the row is leased again after retry_interval —
	// or the pending row is gone (the account was deleted, the upload reaped) and nothing
	// is left to upload.
	uploadSkipped
)

// uploadBackoffMax caps the cycle-level backoff. It bounds how long the worker can
// stay idle after a provider or database outage ends: at most this long after the first
// PUT would have succeeded again, the next cycle runs and drains the backlog.
const uploadBackoffMax = 10 * time.Minute

// uploadBackoffJitter is the most that is added on top of a backoff delay so that
// nodes backing off together do not retry in lockstep.
const uploadBackoffJitter = 4 * time.Second

// defaultRetryInterval is [uploader] retry_interval when the worker is given a value
// that is not positive (see leaseRetryInterval).
const defaultRetryInterval = 30 * time.Second

// leaseRetryInterval is the retry_interval the lease and the cycle backoff use. A pass
// leases until the queue answers empty and relies on rows it has leased being excluded
// by their fresh last_attempt (the lease takes rows whose last_attempt is before
// now - retry_interval). With 0 or less that no longer holds: a row leased a moment ago
// is due again, so an upload the provider refuses is retried at once, over and over, and
// the pass never reaches the backoff. Config validation refuses such a value; the worker
// uses the default for it all the same.
func (w *UploadWorker) leaseRetryInterval() time.Duration {
	if w.retryInterval <= 0 {
		return defaultRetryInterval
	}
	return w.retryInterval
}

// syncBool is a goroutine-safe boolean flag backed by a sync.Mutex.
// We avoid sync/atomic.Bool to prevent a formatter-induced import cycle:
// the goimports tool would silently drop "sync/atomic" if the build tag
// evaluation order is not what we expect.  A mutex-based flag is simpler
// and correct for this low-frequency use case.
type syncBool struct {
	mu  sync.Mutex
	val bool
}

func (b *syncBool) Store(v bool) {
	b.mu.Lock()
	b.val = v
	b.mu.Unlock()
}

func (b *syncBool) Load() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.val
}

func New(ctx context.Context, path string, batchSize int, concurrency int, maxAttempts int, retryInterval time.Duration, maxStagingSize int64, instanceID string, rdb *resilient.ResilientDatabase, s3 *storage.S3Storage, cache *cache.Cache, errCh chan<- error) (*UploadWorker, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, fmt.Errorf("failed to create local path %s: %w", path, err)
		}
	}
	// Wrap S3 storage with resilient patterns including circuit breakers
	resilientS3 := resilient.NewResilientS3Storage(s3)
	// Convert typed-nil *cache.Cache to a proper nil UploaderCache interface.
	// Without this, w.cache != nil is true for a (*cache.Cache)(nil) value,
	// causing a panic when MoveIn is called on the nil receiver.
	var uploaderCache UploaderCache
	if cache != nil {
		uploaderCache = cache
	}
	return newWithS3Interface(path, batchSize, concurrency, maxAttempts, retryInterval, maxStagingSize, instanceID, rdb, resilientS3, uploaderCache, errCh)
}

// NewWithS3Interface creates an UploadWorker with custom UploaderS3 and UploaderCache
// implementations.  This is intended for test environments where a no-op S3 and/or
// a no-op cache are needed.  The caller is responsible for any wrapping it requires.
func NewWithS3Interface(path string, batchSize int, concurrency int, maxAttempts int, retryInterval time.Duration, maxStagingSize int64, instanceID string, rdb *resilient.ResilientDatabase, s3 UploaderS3, uploaderCache UploaderCache, errCh chan<- error) (*UploadWorker, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, fmt.Errorf("failed to create local path %s: %w", path, err)
		}
	}
	return newWithS3Interface(path, batchSize, concurrency, maxAttempts, retryInterval, maxStagingSize, instanceID, rdb, s3, uploaderCache, errCh)
}

func newWithS3Interface(path string, batchSize int, concurrency int, maxAttempts int, retryInterval time.Duration, maxStagingSize int64, instanceID string, rdb *resilient.ResilientDatabase, s3 UploaderS3, uploaderCache UploaderCache, errCh chan<- error) (*UploadWorker, error) {
	notifyCh := make(chan struct{}, 1)
	return &UploadWorker{
		rdb:            resilientUploaderDB{rdb},
		s3:             s3,
		cache:          uploaderCache,
		errCh:          errCh,
		path:           path,
		batchSize:      batchSize,
		concurrency:    concurrency,
		maxAttempts:    maxAttempts,
		retryInterval:  retryInterval,
		maxStagingSize: maxStagingSize,
		instanceID:     instanceID,
		notifyCh:       notifyCh,
		stopCh:         make(chan struct{}),
	}, nil
}

func (w *UploadWorker) Start(ctx context.Context) error {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return nil
	}
	w.running = true
	w.mu.Unlock()

	w.wg.Add(1)
	go w.run(ctx)

	logger.Info("Uploader: worker started")
	return nil
}

func (w *UploadWorker) run(ctx context.Context) {
	defer func() {
		w.mu.Lock()
		w.running = false
		w.mu.Unlock()
		w.wg.Done()
	}()

	monitorTicker := time.NewTicker(5 * time.Minute)
	defer monitorTicker.Stop()

	cleanupTicker := time.NewTicker(5 * time.Minute)
	defer cleanupTicker.Stop()

	heartbeatTicker := time.NewTicker(instanceHeartbeatInterval)
	defer heartbeatTicker.Stop()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	logger.Info("Uploader: worker processing every 10s, cleanup and monitoring every 5min")

	w.makeStagingPrivate()

	// Beat before the first upload: the spool files this instance is about to own
	// may only be reaped once it is known to have stopped beating.
	w.recordHeartbeat(ctx)

	// Learn the staging total before any delivery is admitted: it is cached in memory,
	// so after a restart the guard would otherwise report an empty spool until the
	// first monitor tick, whatever is already on disk.
	if err := w.monitorStuckUploads(ctx); err != nil {
		logger.Error("Uploader: Monitor error", "error", err)
	}

	// Process immediately on start
	w.processQueue(ctx)

	for {
		select {
		case <-ctx.Done():
			logger.Info("Uploader: worker stopped due to context cancellation")
			return
		case <-w.stopCh:
			logger.Info("Uploader: worker stopped due to stop signal")
			return
		case <-ticker.C:
			logger.Debug("Uploader: timer tick")
			if err := w.processQueue(ctx); err != nil {
				w.reportError(err)
			}
		case <-monitorTicker.C:
			logger.Debug("Uploader: monitor tick")
			if err := w.monitorStuckUploads(ctx); err != nil {
				logger.Error("Uploader: Monitor error", "error", err)
			}
		case <-cleanupTicker.C:
			logger.Debug("Uploader: cleanup tick")
			if err := w.cleanupOrphanedFiles(ctx); err != nil {
				logger.Error("Uploader: Cleanup error", "error", err)
			}
		case <-heartbeatTicker.C:
			w.recordHeartbeat(ctx)
		case <-w.notifyCh:
			logger.Debug("Uploader: worker notified")
			_ = w.processQueue(ctx)
		}
	}
}

// makeStagingPrivate closes the account directories that earlier versions made 0755, with
// 0644 bodies in them, to other local users. It touches only what Sora made: the
// directories named by an account ID. The mode of the configured path is the operator's.
func (w *UploadWorker) makeStagingPrivate() {
	entries, err := os.ReadDir(w.path)
	if err != nil {
		logger.Warn("Uploader: Failed to list the staging directory", "path", w.path, "error", err)
		return
	}
	var failed int
	var firstErr error
	for _, entry := range entries {
		if _, err := strconv.ParseInt(entry.Name(), 10, 64); err != nil || !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil || info.Mode().Perm()&0077 == 0 {
			continue
		}
		if err := os.Chmod(filepath.Join(w.path, entry.Name()), 0700); err != nil {
			if failed++; firstErr == nil {
				firstErr = err
			}
		}
	}
	if failed > 0 {
		logger.Warn("Uploader: Failed to make staging directories private; other local users may read staged messages", "path", w.path, "directories", failed, "error", firstErr)
	}
}

// instanceHeartbeatInterval is how often this instance proves it still exists.
// It must stay far below cleanup.instance_liveness_threshold so that a database
// hiccup, or a few missed beats, can never make a live instance look decommissioned
// and get its unuploaded messages reaped.
const instanceHeartbeatInterval = time.Minute

// recordHeartbeat publishes this instance's liveness. A failure is logged and
// otherwise ignored: the next beat overwrites it, and the cleaner only acts after
// instanceLiveness worth of consecutive silence.
func (w *UploadWorker) recordHeartbeat(ctx context.Context) {
	if err := w.rdb.RecordInstanceHeartbeatWithRetry(ctx, w.instanceID); err != nil {
		if ctx.Err() != nil {
			return // shutting down
		}
		logger.Warn("Uploader: Failed to record instance heartbeat", "instance_id", w.instanceID, "error", err)
	}
}

// Stop gracefully stops the worker and waits for all goroutines to complete.
// It is safe to call Stop multiple times - subsequent calls are no-ops if already stopped.
func (w *UploadWorker) Stop() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	w.running = false
	w.mu.Unlock()

	close(w.stopCh)
	w.wg.Wait()

	logger.Info("Uploader: worker stopped")
}

// SetCleanupGracePeriod configures how old a local upload file must be before
// cleanupOrphanedFiles will consider removing it.  The value must be long enough
// to guarantee that any concurrent DB transaction (writing the pending_upload
// record) has committed before the cleanup consults the database.
//
// Set from cfg.Uploader.GetCleanupGracePeriod() at startup.
// If never called (or called with a value <= 0), the default of 1 hour is used.
func (w *UploadWorker) SetCleanupGracePeriod(d time.Duration) {
	w.cleanupGracePeriod = d
}

// EnableSyncUpload puts the worker into synchronous-upload mode.
// In this mode NotifyUploadQueued processes the pending-upload queue in the
// caller's goroutine before returning, so that by the time the caller
// (e.g. the IMAP APPEND handler) hands back the response, messages are
// already marked uploaded=true in the database.
//
// This is intended for test environments that use a no-op or instant S3
// implementation.  It must not be used in production.
func (w *UploadWorker) EnableSyncUpload() {
	w.syncUpload.Store(true)
}

func (w *UploadWorker) NotifyUploadQueued() {
	if w.syncUpload.Load() {
		// Synchronous mode (tests): process the queue inline so the caller
		// can safely FETCH the message immediately after APPEND. Bypasses the
		// cycle-level backoff, which exists to spare a broken provider in
		// production; a test that asks for the queue to be processed must see
		// every row processed.
		_ = w.processPendingUploads(context.Background())
		return
	}
	select {
	case w.notifyCh <- struct{}{}:
	default:
		// Don't block if notifyCh already has a signal
	}
}

// DrainSync synchronously processes all currently pending uploads in the caller's
// goroutine and blocks until they are done.  It is intended for use in tests that
// need uploads to complete (and messages to be marked uploaded=true in the DB)
// before issuing a FETCH command.  It must not be called in production code paths.
func (w *UploadWorker) DrainSync(ctx context.Context) error {
	// Bypasses the cycle-level backoff for the same reason as sync-upload mode.
	return w.processPendingUploads(ctx)
}

// processQueue is what the ticker and the notify channel run: one pass over the queue,
// unless the worker is backing off after a cycle the provider or database turned away.
func (w *UploadWorker) processQueue(ctx context.Context) error {
	if until, _ := w.backoffState(); time.Now().Before(until) {
		logger.Debug("Uploader: cycle skipped, backing off after failed cycle", "until", until)
		return nil
	}
	return w.processPendingUploads(ctx)
}

func (w *UploadWorker) processPendingUploads(ctx context.Context) error {
	sem := make(chan struct{}, w.concurrency)
	var wg sync.WaitGroup
	var done, retryLater atomic.Int64

	for {
		uploads, err := w.rdb.AcquireAndLeasePendingUploadsWithRetry(ctx, w.instanceID, w.batchSize, w.leaseRetryInterval(), w.maxAttempts)
		if err != nil {
			wg.Wait()
			return fmt.Errorf("failed to list pending uploads: %w", err)
		}

		// Track queue depth - critical for monitoring backpressure
		metrics.QueueDepth.WithLabelValues("s3_upload").Set(float64(len(uploads)))

		if len(uploads) == 0 {
			// Nothing to process, break and let the outer loop sleep
			break
		}

		// Uploads of this lease, waited on only while the pass is still probing (see
		// below); in-flight work is otherwise bounded by the semaphore alone, so the
		// next lease is taken while this one is still uploading and one slow body no
		// longer holds up everything leased with it.
		var batch sync.WaitGroup
		for _, upload := range uploads {
			// Check if this upload has exceeded max attempts before processing
			if upload.Attempts >= w.maxAttempts {
				logger.Info("Uploader: Skipping upload due to excessive failed attempts", "hash", upload.ContentHash, "id", upload.ID, "attempts", upload.Attempts)
				continue // Skip this upload and move to the next one in the batch
			}

			select {
			case <-ctx.Done():
				logger.Info("Uploader: request aborted, waiting for in-flight uploads")
				wg.Wait()
				return nil
			case sem <- struct{}{}:
				wg.Add(1)
				batch.Add(1)
				go func(upload db.PendingUpload) {
					defer wg.Done()
					defer batch.Done()
					defer func() { <-sem }()
					switch w.processSingleUpload(ctx, upload) {
					case uploadDone:
						done.Add(1)
					case uploadRetryLater:
						retryLater.Add(1)
					}
				}(upload)
			}
		}

		// Until something has gone through, each lease is a probe: wait for it, and if
		// the provider or the database turned every upload away, stop the pass here so
		// one broken cycle costs one batch of requests, not the whole backlog, and let
		// the backoff decide when to look again. Rows with lost bodies do not count:
		// they say nothing about storage, and the fresh rows queued behind them must
		// still be reached in this pass. Once uploads are landing, lease ahead: the
		// semaphore keeps `concurrency` bodies in flight regardless of batch boundaries.
		if done.Load() == 0 {
			batch.Wait()
			if retryLater.Load() > 0 && done.Load() == 0 {
				break
			}
		}
		// Lease again until the queue answers empty: rows leased in this pass are
		// excluded by their fresh last_attempt, so each lease is new work.
	}
	wg.Wait()
	w.noteCycleOutcome(done.Load(), retryLater.Load())
	return nil
}

// processSingleUpload runs one leased upload to completion and reports what happened:
// the body is in S3 (uploadDone), storage or the database did not cooperate
// (uploadRetryLater), or the content itself is wrong or gone (uploadContentProblem).
//
// Attempts are counted (MarkUploadAttempt) only for evidence about the content itself:
// an invalid row, an empty or size-mismatched file, or a file that is missing while S3
// reports the object absent. Everything the provider or the database answers is about
// them, not about the bytes on disk, and never counts — a rejection they answered for
// 40 minutes once parked 4161 intact bodies at max_attempts, unreadable from any other
// node for two weeks. Such rows are simply leased again after retry_interval, and the
// cycle-level backoff (noteCycleOutcome) keeps a broken provider from being hammered.
func (w *UploadWorker) processSingleUpload(ctx context.Context, upload db.PendingUpload) uploadOutcome {
	// Early validation of upload data
	if !isValidContentHash(upload.ContentHash) {
		logger.Error("Uploader: Invalid content hash in upload record", "hash", upload.ContentHash, "account_id", upload.AccountID)
		if err := w.rdb.MarkUploadAttemptWithRetry(ctx, upload.ContentHash, upload.AccountID); err != nil {
			logger.Error("Uploader: CRITICAL - Failed to mark upload attempt for invalid hash", "hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
		}
		return uploadContentProblem
	}

	logger.Debug("Uploader: Uploading hash", "hash", upload.ContentHash, "account_id", upload.AccountID)

	// The keys come from the message rows, not from the account's current primary
	// address: readers build their GET key from the s3_domain/s3_localpart each row
	// recorded at insert time, so a primary address changed while this upload sat in
	// the queue must not move the object.
	keys, err := w.rdb.PendingUploadKeys(ctx, upload.ContentHash, upload.AccountID)
	if err != nil {
		// A database error; the row is leased again after retry_interval, uncounted.
		logger.Error("Uploader: Failed to resolve storage keys for upload", "hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
		return uploadRetryLater
	}

	filePath := w.FilePath(upload.ContentHash, upload.AccountID)

	// Pass the write gate before anything below touches S3 or the pending row, and hold
	// the lease it grants until the finalize. No lock is held across the transfer, which
	// would pin one pooled connection per upload in flight: the gate orders this upload
	// after any delete of the same body already under way, every later deleter sees the
	// pending row and leaves the body be, and the lease, this upload's alone, keeps
	// anything from deleting that row, and any other upload from writing or finalizing
	// under it, meanwhile. Even an upload with nothing to write takes it: its finalize
	// may drop the row, which must not happen under another upload still writing.
	owner := w.newLeaseOwner()
	switch gate, err := w.rdb.PassS3WriteGateWithRetry(ctx, upload.ID, upload.AccountID, upload.ContentHash, owner, uploadLeaseTTL); {
	case err != nil:
		logger.Error("Uploader: Failed to pass the write gate", "hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
		return uploadRetryLater
	case gate == db.S3WriteBusy:
		logger.Info("Uploader: Body is being deleted, restored, copied or uploaded elsewhere right now; upload deferred", "hash", upload.ContentHash, "account_id", upload.AccountID)
		return uploadSkipped
	case gate == db.S3WriteAbandoned:
		// The staging file goes with the orphan sweep (cleanupOrphanedFiles).
		logger.Info("Uploader: Pending upload is gone (account deleted, upload reaped or finished elsewhere); nothing to upload", "hash", upload.ContentHash, "account_id", upload.AccountID)
		return uploadSkipped
	}

	// Everything from here to the finalize talks to S3 under the lease's context, which is
	// cancelled if the lease is lost. Every way out that does not finalize ends the lease,
	// so a failed upload does not hold up the deletion of its account.
	lease := w.holdLease(ctx, upload, owner)
	finalized := false
	defer func() { lease.end(ctx, finalized) }()

	// The finalize drops the row before the body leaves the spool: count the body as it
	// is on disk until then.
	w.countOnDisk(filePath)

	if len(keys) == 0 {
		logger.Debug("Uploader: Content hash already uploaded - skipping S3 upload", "hash", upload.ContentHash, "account_id", upload.AccountID)
		// Every key these rows point at already holds the content, so finalizing only
		// clears the leftover pending_uploads record.
		// Nothing was written here: every remaining unuploaded row has a live sibling
		// under its own key, and finalize marks them from that.
		err := w.finalize(ctx, lease, upload, nil)
		if errors.Is(err, db.ErrUploadLeaseLost) {
			finalized = true
			return uploadSkipped
		}
		if err != nil {
			logger.Warn("Uploader: Failed to finalize S3 upload - keeping local file for retry", "hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
			return uploadRetryLater
		}
		finalized = true
		// Only delete after successful DB update
		logger.Debug("Uploader: Upload completed (already uploaded hash)", "hash", upload.ContentHash, "account_id", upload.AccountID)

		// The local file is unique to this upload task, so it can be safely removed.
		if err := w.RemoveLocalFile(filePath); err != nil {
			// Log is inside RemoveLocalFile
		}
		return uploadDone // Done with this upload record
	}

	// Stream the body off the disk it already sits on rather than reading it whole:
	// `concurrency` uploads run at once, so a buffered body costs concurrency x message
	// size of RAM on exactly the nodes that are busiest. Nothing here needs the bytes
	// resident - the size guard stats, the S3 seam takes an io.Reader, and the cache
	// moves the file by path.
	file, err := os.Open(filePath)
	if err != nil {
		if !os.IsNotExist(err) {
			// Unexpected error (e.g. permissions, I/O) - the file is there, the node
			// cannot read it right now. Not evidence about the content: leased again,
			// uncounted, and the stall monitor reports it if it persists.
			logger.Error("Uploader: Could not read file", "path", filePath, "account_id", upload.AccountID, "error", err)
			return uploadRetryLater
		}

		// Local file is missing (ENOENT). This can happen when:
		//   a) cleanupOrphanedFiles deleted it just before the DB transaction committed
		//      (the race condition fixed by the 1-hour grace period - this path is now
		//       much rarer but still theoretically possible on very long transactions).
		//   b) The file was uploaded to S3 by a prior attempt, CompleteS3UploadWithRetry
		//      succeeded at marking messages uploaded but the pending_upload DELETE failed,
		//      leaving the record stuck; a subsequent run then deleted the local file.
		//
		// In case (b) - and whenever S3 already has the content for any reason - we can
		// self-heal by calling CompleteS3UploadWithRetry directly, without the local file.
		// This prevents the failed-upload cleanup from eventually deleting the user's messages
		// even though their content is safely stored in S3 (the [OK] EXISTS scenario).
		logger.Warn("Uploader: Local file missing -> checking S3 for existing content",
			"hash", upload.ContentHash, "account_id", upload.AccountID, "path", filePath)

		// Every key has to be there: finalizing marks all the rows behind this upload
		// uploaded, so one key still missing its object leaves those messages readable
		// as nothing at all, with no local copy left to write from.
		s3Exists := true
		for _, key := range keys {
			exists, statErr := w.s3.ExistsWithRetry(lease.ctx, key)
			if statErr != nil {
				// S3 is unreachable - don't count as a permanent failure.
				logger.Warn("Uploader: Could not check S3 existence after missing file",
					"hash", upload.ContentHash, "account_id", upload.AccountID, "key", key, "error", statErr)
				// Do NOT increment attempts: the content may be in S3; we'll retry next cycle.
				return uploadRetryLater
			}
			if !exists {
				logger.Warn("Uploader: Local file missing and key absent from S3",
					"hash", upload.ContentHash, "account_id", upload.AccountID, "key", key)
				s3Exists = false
				break
			}
		}

		if s3Exists {
			// Content is already in S3. Complete the upload (mark messages as uploaded,
			// remove the pending_upload record) so the user's messages are accessible.
			logger.Info("Uploader: Local file missing but content found in S3 - self-healing upload",
				"hash", upload.ContentHash, "account_id", upload.AccountID)

			err = w.finalize(ctx, lease, upload, keys)
			if errors.Is(err, db.ErrUploadLeaseLost) {
				finalized = true
				return uploadSkipped
			}
			if err != nil {
				logger.Error("Uploader: CRITICAL - Failed to complete upload after S3 existence recovery",
					"hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
				return uploadRetryLater // Retry next cycle; do NOT increment attempts
			}
			finalized = true
			logger.Info("Uploader: Upload self-healed via S3 existence check",
				"hash", upload.ContentHash, "account_id", upload.AccountID)
			metrics.UploadWorkerJobs.WithLabelValues("success").Inc()
			return uploadDone
		}

		// File missing AND S3 says it does not have it: the only evidence of permanent
		// loss this worker ever sees. It rests on a single HEAD answer, and B2 is known
		// to answer 404 during outages, so it counts as ONE attempt. The row is parked
		// only after max_attempts consecutive observations (a few minutes of retries),
		// never on one answer; a body that is really gone still ends up in the failed
		// list, just a little later.
		if markErr := w.rdb.MarkUploadAttemptWithRetry(ctx, upload.ContentHash, upload.AccountID); markErr != nil {
			logger.Error("Uploader: CRITICAL - Failed to mark upload attempt after missing file",
				"hash", upload.ContentHash, "account_id", upload.AccountID, "error", markErr)
		}
		logger.Error("Uploader: Could not read file and S3 has no object - counting attempt",
			"path", filePath, "account_id", upload.AccountID, "attempts", upload.Attempts+1, "max_attempts", w.maxAttempts, "error", err)
		return uploadContentProblem
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		// Same as a failed open: a local I/O problem, not evidence about the content.
		logger.Error("Uploader: Could not stat file", "path", filePath, "account_id", upload.AccountID, "error", err)
		return uploadRetryLater
	}

	// Validate data integrity before uploading to S3.
	// The TOCTOU race that caused empty uploads has been fixed (file existence
	// check before StoreLocally), but this guard catches any other corruption
	// scenario (disk errors, unknown bugs) to prevent uploading garbage to S3
	// and marking the message as uploaded when the content is wrong.
	if info.Size() != upload.Size {
		logger.Error("Uploader: CRITICAL - File size mismatch, refusing to upload corrupted data",
			"hash", upload.ContentHash, "account_id", upload.AccountID,
			"file_size", info.Size(), "expected_size", upload.Size, "path", filePath)
		if err := w.rdb.MarkUploadAttemptWithRetry(ctx, upload.ContentHash, upload.AccountID); err != nil {
			logger.Error("Uploader: CRITICAL - Failed to mark upload attempt after size mismatch",
				"hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
		}
		metrics.UploadWorkerJobs.WithLabelValues("failure").Inc()
		return uploadContentProblem
	}

	start := time.Now()

	// Run S3 PUT, once per key the message rows point at, then finalize. Every key gets
	// the whole body, so rewind between them: the resilient layer rewinds only around its
	// own retries of a single PUT. No lock is held across the transfer; the gate above
	// already ordered these writes after any delete of the same body, and the lease keeps
	// the pending row, and so every deleter, in place until the finalize.
	writeAndFinalize := func() error {
		for _, key := range keys {
			if _, err := file.Seek(0, io.SeekStart); err != nil {
				return fmt.Errorf("failed to rewind %s for upload: %w", filePath, err)
			}
			if err := w.s3.PutWithRetry(lease.ctx, key, file, upload.Size); err != nil {
				if lost := lease.stop(); errors.Is(lost, errLeaseLost) {
					return fmt.Errorf("%w: %w", db.ErrUploadLeaseLost, lost)
				}
				return err
			}
		}
		// Finalize before the local source file goes.
		return w.finalize(ctx, lease, upload, keys)
	}
	err = writeAndFinalize()

	if errors.Is(err, db.ErrUploadLeaseLost) {
		// Logged where it was found. Nothing is left to retry: the row is gone, or another
		// upload holds it.
		finalized = true
		metrics.UploadWorkerDuration.Observe(time.Since(start).Seconds())
		return uploadSkipped
	}
	if err != nil {
		// Never counted toward max_attempts, whatever the error looks like. The body on
		// disk is intact and S3 or the database simply did not take it this time; a
		// "permanent-looking" answer (a 403, a 400) is still the provider's word about
		// itself, not about the bytes. Counting it is how a 40-minute provider fault
		// once parked 4161 readable bodies for two weeks. The row is leased again after
		// retry_interval; if every upload in the cycle failed, noteCycleOutcome backs
		// the whole worker off. The transient classification is kept as a log hint for
		// the operator reading the line.
		logger.Error("Uploader: Upload or finalize failed", "hash", upload.ContentHash, "account_id", upload.AccountID,
			"keys", strings.Join(keys, " "), "looks_transient", w.isTransientS3Error(err), "error", err)

		// Track upload failure
		metrics.UploadWorkerJobs.WithLabelValues("failure").Inc()
		metrics.S3UploadAttempts.WithLabelValues("failure").Inc()
		metrics.UploadWorkerDuration.Observe(time.Since(start).Seconds())

		// IMPORTANT: We do not retry here, the retry loop will pick it up later from pending_uploads
		return uploadRetryLater
	}

	finalized = true

	// Move the uploaded file to the global cache (if a cache is configured).
	// If the move fails, or no cache is present, delete the local file.
	if w.cache != nil {
		pathMu := w.stagingPathLock(filePath)
		pathMu.Lock()
		size := fileSize(filePath)
		err := w.cache.MoveIn(filePath, upload.ContentHash)
		if err == nil {
			w.stagedSizeChanged(filePath, size, 0)
		} else if size > 0 {
			if _, statErr := os.Stat(filePath); os.IsNotExist(statErr) {
				w.stagedSizeChanged(filePath, size, 0)
			}
		}
		pathMu.Unlock()
		if err != nil {
			if errors.Is(err, cache.ErrObjectTooLarge) {
				logger.Debug("Uploader: Uploaded hash is too large for the cache - deleting local file", "hash", upload.ContentHash, "size", upload.Size)
			} else {
				logger.Error("Uploader: Failed to move uploaded hash to cache - deleting local file", "hash", upload.ContentHash, "error", err)
			}
			if removeErr := w.RemoveLocalFile(filePath); removeErr != nil {
				// Log is inside RemoveLocalFile
			}
		} else {
			logger.Debug("Uploader: Moved hash to cache after upload", "hash", upload.ContentHash)
		}
	} else {
		// No cache configured — remove the local file after successful DB update.
		if removeErr := w.RemoveLocalFile(filePath); removeErr != nil {
			// Log is inside RemoveLocalFile
		}
	}

	// Track successful upload
	metrics.UploadWorkerJobs.WithLabelValues("success").Inc()
	metrics.S3UploadAttempts.WithLabelValues("success").Inc()
	metrics.UploadWorkerDuration.Observe(time.Since(start).Seconds())

	logger.Debug("Uploader: Upload completed", "hash", upload.ContentHash, "account_id", upload.AccountID)
	return uploadDone
}

// finalizeContext is the context database work after an S3 write runs under: ctx, or,
// once shutdown has cancelled it, a short detached one. Objects already written must not
// be left behind as an upload that never finished — in S3, unmarked in the database —
// because the process is going down.
func finalizeContext(ctx context.Context, contentHash string) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		return ctx, func() {}
	}
	logger.Info("Uploader: Using background context for DB finalization during shutdown", "hash", contentHash)
	return context.WithTimeout(context.Background(), 30*time.Second)
}

// finalize ends the heartbeat and marks the upload done in the database: the rows whose
// keys were written, and the pending row with them once nothing is left to write.
//
// A db.ErrUploadLeaseLost means the lease ran out while the body was in flight, because
// it could not be renewed, and the row went or another upload took it. A deleter may have
// been past these keys by then, so what was written can be left in S3 with nothing
// pointing at it; it is logged with the keys for an operator rather than deleted here,
// since nothing would make such a delete durable.
func (w *UploadWorker) finalize(ctx context.Context, lease *uploadLease, upload db.PendingUpload, keys []string) error {
	lost := lease.stop()
	dbCtx, cancel := finalizeContext(ctx, upload.ContentHash)
	defer cancel()
	err := w.rdb.CompleteLeasedS3UploadWithRetry(dbCtx, upload.ID, lease.owner, upload.ContentHash, upload.AccountID, keys)
	if errors.Is(err, db.ErrUploadLeaseLost) {
		logger.Error("Uploader: Upload lost its lease while in flight; its objects may be left in S3 with nothing pointing at them",
			"hash", upload.ContentHash, "account_id", upload.AccountID, "keys", strings.Join(keys, " "), "lease", lost)
	}
	return err
}

// uploadLeaseTTL is how long a pending row stays leased to an upload past its last
// renewal (pending_uploads.lease_until). Account deletion leaves a leased row alone, so
// this bounds how long a crashed or stalled upload can hold up the deletion of its
// account, and how long after the last renewal a transfer may still be running safely.
// A variable so tests can shorten it.
var uploadLeaseTTL = 2 * time.Minute

// uploadLeaseRenewInterval is how often an upload in flight renews its lease. Each renewal
// is one attempt bounded by a third of it, and the transfer is stopped once renewals have
// failed for uploadLeaseTTL less two intervals, so it stops before the lease can run out.
// A variable so tests can shorten it.
var uploadLeaseRenewInterval = 30 * time.Second

var (
	// errLeaseLost: a renewal found the pending row gone, or leased to another upload.
	errLeaseLost = errors.New("the pending upload row is gone or leased to another upload")
	// errLeaseLapsing: renewals kept failing, and the lease would run out before the next.
	errLeaseLapsing = errors.New("the pending upload lease could not be renewed in time")
)

// uploadLease keeps the pending row of an upload in flight leased to it while the
// transfer runs: see db.PassS3WriteGate for why the row must stand until the finalize.
type uploadLease struct {
	ctx      context.Context // the S3 work runs under it; cancelled when the lease is lost
	cancel   context.CancelCauseFunc
	stopCh   chan struct{}
	stopped  chan struct{}
	stopOnce sync.Once
	lost     error // errLeaseLost or errLeaseLapsing, set by stop

	w      *UploadWorker
	upload db.PendingUpload
	owner  string
}

// newLeaseOwner names one upload attempt as the owner of its pending row's lease: this
// instance, for an operator reading the row, and a random part that no other attempt,
// here or on another node, shares.
func (w *UploadWorker) newLeaseOwner() string {
	return fmt.Sprintf("%s/%016x%016x", w.instanceID, rand.Uint64(), rand.Uint64())
}

// holdLease starts renewing the lease the gate granted, every uploadLeaseRenewInterval,
// until stop. If a renewal finds the row gone, or renewals fail for so long that the lease
// may run out, the lease's context is cancelled and the transfer stops rather than land
// unprotected.
func (w *UploadWorker) holdLease(ctx context.Context, upload db.PendingUpload, owner string) *uploadLease {
	leaseCtx, cancel := context.WithCancelCause(ctx)
	l := &uploadLease{ctx: leaseCtx, cancel: cancel, stopCh: make(chan struct{}), stopped: make(chan struct{}), w: w, upload: upload, owner: owner}
	go func() {
		defer close(l.stopped)
		ticker := time.NewTicker(uploadLeaseRenewInterval)
		defer ticker.Stop()
		renewed := time.Now()
		for {
			select {
			case <-l.stopCh:
				return
			case <-leaseCtx.Done():
				return
			case <-ticker.C:
			}
			renewCtx, cancelRenew := context.WithTimeout(leaseCtx, uploadLeaseRenewInterval/3)
			held, err := w.rdb.RenewPendingUploadLeaseWithRetry(renewCtx, upload.ID, owner, uploadLeaseTTL)
			cancelRenew()
			switch {
			case err == nil && held:
				renewed = time.Now()
			case err == nil:
				logger.Warn("Uploader: Upload lost its lease while in flight; stopping the transfer",
					"hash", upload.ContentHash, "account_id", upload.AccountID)
				cancel(errLeaseLost)
				return
			case time.Since(renewed) >= uploadLeaseTTL-2*uploadLeaseRenewInterval:
				logger.Warn("Uploader: Could not renew the upload lease in time; stopping the transfer",
					"hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
				cancel(fmt.Errorf("%w: %v", errLeaseLapsing, err))
				return
			case leaseCtx.Err() == nil:
				logger.Warn("Uploader: Failed to renew the upload lease; will try again",
					"hash", upload.ContentHash, "account_id", upload.AccountID, "error", err)
			}
		}
	}()
	return l
}

// stop ends the renewals and reports whether the lease was lost while they ran. It waits
// for a renewal in progress, so no renewal can observe the finalize deleting the row.
func (l *uploadLease) stop() error {
	l.stopOnce.Do(func() {
		close(l.stopCh)
		<-l.stopped
		if cause := context.Cause(l.ctx); errors.Is(cause, errLeaseLost) || errors.Is(cause, errLeaseLapsing) {
			l.lost = cause
		}
		l.cancel(nil)
	})
	return l.lost
}

// end stops the lease and, unless the upload was finalized (which ends the lease) or the
// lease is lost, releases it, so that a failed upload does not hold up the deletion of its
// account until the lease runs out. A failed release only means waiting for that.
func (l *uploadLease) end(ctx context.Context, finalized bool) {
	if errors.Is(l.stop(), errLeaseLost) || finalized {
		return
	}
	ctx, cancel := finalizeContext(ctx, l.upload.ContentHash)
	defer cancel()
	if err := l.w.rdb.ReleasePendingUploadLeaseWithRetry(ctx, l.upload.ID, l.owner); err != nil {
		logger.Warn("Uploader: Failed to release the upload lease; it runs out on its own",
			"hash", l.upload.ContentHash, "account_id", l.upload.AccountID, "ttl", uploadLeaseTTL, "error", err)
	}
}

// reportError sends an error to the error channel if configured, otherwise logs it
func (w *UploadWorker) reportError(err error) {
	if w.errCh != nil {
		select {
		case w.errCh <- err:
		default:
			logger.Error("Uploader: Worker error (no listener)", "error", err)
		}
	} else {
		logger.Error("Uploader: Worker error", "error", err)
	}
}

func (w *UploadWorker) FilePath(contentHash string, accountID int64) string {
	return StagingFilePath(w.path, contentHash, accountID)
}

// StagingFilePath is where a body staged under basePath for accountID lives. It is the
// one place that knows the spool layout ({base}/{account_id}/{content_hash}), shared by
// the worker and by tools that inspect the spool without running one (sora-admin).
func StagingFilePath(basePath, contentHash string, accountID int64) string {
	// Validate content hash to prevent path traversal attacks
	if !isValidContentHash(contentHash) {
		logger.Warn("Uploader: Invalid content hash attempted", "hash", contentHash)
		// Return a safe fallback path that will fail cleanly
		return filepath.Join(basePath, "invalid", "invalid")
	}
	// Scope the local file by account ID to prevent conflicts and simplify cleanup.
	return filepath.Join(basePath, fmt.Sprintf("%d", accountID), contentHash)
}

// stagedBodyAt is the inverse of FilePath: the body staged at path, if path is one.
func (w *UploadWorker) stagedBodyAt(path string) (StagedBody, bool) {
	rel, err := filepath.Rel(w.path, path)
	if err != nil {
		return StagedBody{}, false
	}
	account, contentHash, ok := strings.Cut(rel, string(filepath.Separator))
	if !ok || !isValidContentHash(contentHash) {
		return StagedBody{}, false
	}
	accountID, err := strconv.ParseInt(account, 10, 64)
	if err != nil {
		return StagedBody{}, false
	}
	return StagedBody{AccountID: accountID, ContentHash: contentHash}, true
}

// MaxAttempts is the attempts value at which the worker stops leasing a pending upload.
// Readers use it to tell a row still being retried from one the worker has given up on.
func (w *UploadWorker) MaxAttempts() int {
	return w.maxAttempts
}

// backoffState reports the cycle-level backoff: the time before which no cycle runs, and
// how many consecutive all-failed cycles produced it.
func (w *UploadWorker) backoffState() (time.Time, int) {
	w.backoffMu.Lock()
	defer w.backoffMu.Unlock()
	return w.backoffUntil, w.backoffFailures
}

// setBackoffForTest seeds the backoff state. Tests only.
func (w *UploadWorker) setBackoffForTest(until time.Time, failures int) {
	w.backoffMu.Lock()
	defer w.backoffMu.Unlock()
	w.backoffUntil, w.backoffFailures = until, failures
}

// noteCycleOutcome adjusts the cycle-level backoff from what one cycle achieved.
//
// A cycle in which the provider or the database turned every upload away means the
// path to storage is broken for everyone; no single row is at fault. Leasing a thousand
// rows every retry_interval against a provider that rejects all of them only multiplies
// the outage, so the worker idles for retry_interval, doubling per consecutive such cycle
// up to uploadBackoffMax. One success proves the path works again and clears it. Rows
// whose content is gone are not failures in this sense (see uploadContentProblem).
func (w *UploadWorker) noteCycleOutcome(succeeded, failed int64) {
	w.backoffMu.Lock()
	defer w.backoffMu.Unlock()

	if succeeded > 0 || failed == 0 {
		if w.backoffFailures > 0 {
			logger.Info("Uploader: uploads are reaching S3 again, backoff cleared", "consecutive_failed_cycles", w.backoffFailures)
		}
		w.backoffUntil, w.backoffFailures = time.Time{}, 0
		return
	}

	w.backoffFailures++
	delay := w.leaseRetryInterval()
	for i := 1; i < w.backoffFailures && delay < uploadBackoffMax; i++ {
		delay *= 2
	}
	if delay > uploadBackoffMax {
		delay = uploadBackoffMax
	}
	// A few seconds of jitter: nodes that hit the same outage together must not all
	// wake and hammer the provider in the same second when it comes back. Kept small
	// so the doubling schedule stays what the operator configured.
	delay += time.Duration(rand.Int64N(int64(uploadBackoffJitter)))
	w.backoffUntil = time.Now().Add(delay)
	logger.Warn("Uploader: storage turned away every upload in this cycle; backing off",
		"failed", failed, "consecutive_failed_cycles", w.backoffFailures, "retry_in", delay)
}

// isValidContentHash validates that a content hash contains only safe characters
// and is the expected length for BLAKE3 hashes (64 hex characters)
func isValidContentHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	// Check that all characters are valid hex digits
	for _, r := range hash {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func (w *UploadWorker) StoreLocally(contentHash string, accountID int64, data []byte) (*string, error) {
	path := w.FilePath(contentHash, accountID)
	dir := filepath.Dir(path)
	// Nothing removes an account's staging directory once it exists, so it is still
	// there when stageFrom creates its file. The uploader used to remove it as soon as
	// the account's last staged file left, which could land between these two steps
	// and fail the delivery with ENOENT. An empty directory left behind costs an inode,
	// and on ext4 (without inline_data) also its one directory block.
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create directory %s: %w", dir, err)
	}
	if err := w.stageFrom(path, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return &path, nil
}

// linkFile makes a hard link; a variable so tests can refuse one.
var linkFile = os.Link

// chtimesFile refreshes a staged file's grace window; tests can refuse the touch.
var chtimesFile = os.Chtimes

// LinkStaged stages for destAccountID a body staged on this node for srcAccountID. A
// cross-account COPY or MOVE, and a delivery into a shared mailbox another account owns,
// store the body under the mailbox owner, whose own pending upload reads this file. It
// is hard-linked where the filesystem allows it and copied otherwise. An existing
// destination is reused only when its size matches and its grace window is refreshed.
//
// The staging counts against max_staging_size like any other. The monitor refresh
// counts one pending row per account and body, and the destination's upload subtracts
// the body's size when it removes its file, whether or not that file shares the
// source's inode; were the link not added here, the guard would count one body short
// per cross-account staging until the next refresh.
//
// An error wrapping fs.ErrNotExist means the body is not staged here for srcAccountID.
func (w *UploadWorker) LinkStaged(contentHash string, srcAccountID, destAccountID int64) error {
	if !isValidContentHash(contentHash) {
		return fmt.Errorf("invalid content hash %q", contentHash)
	}
	src, dst := w.FilePath(contentHash, srcAccountID), w.FilePath(contentHash, destAccountID)
	if src == dst {
		return nil
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0700); err != nil { // never removed once made, see StoreLocally
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}

	var reuseExisting bool
	var chtimesErr error
	pathMu := w.stagingPathLock(dst)
	pathMu.Lock()
	err := linkFile(src, dst)
	switch {
	case err == nil:
		// os.Link shares src's inode and its st_mtime; touch dst under pathMu so
		// cleanupOrphanedFiles grants destAccountID a full grace period before its
		// pending_uploads row commits.
		now := time.Now()
		chtimesErr = chtimesFile(dst, now, now)
		w.stagedSizeChanged(dst, 0, fileSize(dst))
	case errors.Is(err, fs.ErrExist):
		// Reuse dst only if its size matches src and its grace window is refreshed
		// under pathMu; otherwise fall through to stageFrom to replace it atomically.
		dstInfo, dstErr := os.Stat(dst)
		srcInfo, srcErr := os.Stat(src)
		if dstErr == nil && srcErr == nil && dstInfo.Size() == srcInfo.Size() {
			now := time.Now()
			if chtimesErr = chtimesFile(dst, now, now); chtimesErr == nil {
				reuseExisting = true
			}
		}
	}
	pathMu.Unlock()
	if chtimesErr != nil {
		logger.Warn("Uploader: Failed to refresh staged file mtime", "path", dst, "error", chtimesErr)
	}
	switch {
	case err == nil && chtimesErr == nil:
		if err := syncDir(dir); err != nil {
			logger.Warn("Uploader: Failed to fsync directory (non-fatal)", "dir", dir, "error", err)
		}
		return nil
	case reuseExisting:
		return nil // staged for destAccountID already with matching size, and counted then
	}

	// No protected hard link here (another filesystem, a link limit, an invalid
	// existing dst, or a failed timestamp refresh): copy to a fresh inode. A missing
	// source fails the open, before anything is written.
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("failed to open staged body %s: %w", src, err)
	}
	defer in.Close()
	return w.stageFrom(dst, in)
}

// LinkStagedOrStore stages for destAccountID a body whose bytes the caller holds as
// data: as LinkStaged does from the file staged for srcAccountID, and from data when
// that file is not staged here any more (srcAccountID's upload removed it after the
// caller staged or found it). A delivery into a shared mailbox another account owns
// uses it, the owner's pending upload reading only the owner's file: on an error the
// owner's message must not be stored.
func (w *UploadWorker) LinkStagedOrStore(contentHash string, srcAccountID, destAccountID int64, data []byte) error {
	err := w.LinkStaged(contentHash, srcAccountID, destAccountID)
	if errors.Is(err, fs.ErrNotExist) {
		_, err = w.StoreLocally(contentHash, destAccountID, data)
	}
	return err
}

// stageFrom stages at path, whose directory exists, the body read from r, and counts it
// against max_staging_size.
//
// It writes to a temporary name, fsyncs, then renames into place. The final path is
// only ever a complete, durable file: a crash mid-write leaves a stray .tmp that nobody
// reads (and the orphan sweep removes), never a truncated body that a later delivery of
// the same bytes would adopt ("file exists, skip write") and a reader would serve. The
// rename also keeps a concurrent reader or uploader on the old inode, so a rewrite never
// changes bytes under an open descriptor.
//
// The temporary name is this call's own, created exclusively: two stagings of the same
// body (duplicate APPENDs or deliveries that both passed their caller's Stat) run here
// at once. With a shared name the first rename took the name from under the second,
// which then failed with ENOENT, and a second open with O_TRUNC could empty an inode the
// first was about to rename into place as staged. Each writer now fills its own inode
// and renames a complete file over <hash>.
func (w *UploadWorker) stageFrom(path string, r io.Reader) error {
	tmpPath := fmt.Sprintf("%s.%016x.tmp", path, rand.Uint64())
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("failed to create file %s: %w", tmpPath, err)
	}
	size, err := io.Copy(f, r)
	if err != nil {
		f.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("failed to write file %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmpPath) // an unsynced file must not be left where "exists" means "staged"
		return fmt.Errorf("failed to fsync file %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to close file %s: %w", tmpPath, err)
	}

	// What the count holds for this path is replaced under the per-path lock right
	// around the rename so concurrent stagings of the same body replace rather than
	// multiply the counted size, while temp-file I/O and fsyncs run in parallel.
	pathMu := w.stagingPathLock(path)
	pathMu.Lock()
	renameErr := os.Rename(tmpPath, path)
	if renameErr == nil {
		w.restaged(path, size)
	}
	pathMu.Unlock()
	if renameErr != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("failed to move %s into place: %w", tmpPath, renameErr)
	}

	// Fsync the parent directory to ensure the directory entry is durable.
	dir := filepath.Dir(path)
	if err := syncDir(dir); err != nil {
		logger.Warn("Uploader: Failed to fsync directory (non-fatal)", "dir", dir, "error", err)
		// Non-fatal: the file data is already synced, directory entry may survive without this
	}
	return nil
}

// fileSize returns the size of a file, or 0 if it cannot be stat'ed.
func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// syncDir fsyncs a directory to ensure new file entries are durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// isTransientS3Error checks if an S3 error is transient (network/timeout/circuit breaker)
// and should NOT count toward max_attempts. Only permanent errors should exhaust attempts.
func (w *UploadWorker) isTransientS3Error(err error) bool {
	if err == nil {
		return false
	}

	// Check for known sentinel errors first (preferred method)
	if errors.Is(err, circuitbreaker.ErrCircuitBreakerOpen) ||
		errors.Is(err, circuitbreaker.ErrTooManyRequests) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, syscall.ECONNRESET) {
		return true
	}

	// Fallback to string matching for errors from external libraries (AWS SDK, network stack)
	// that don't expose typed errors
	errStr := strings.ToLower(err.Error())
	transientPatterns := []string{
		"connection refused", "connection reset", "connection timeout",
		"i/o timeout", "network unreachable", "no such host",
		"temporary failure", "service unavailable", "internal server error",
		"bad gateway", "gateway timeout", "timeout", "slowdown",
		"throttling", "rate limit", "closed network connection",
	}
	for _, pattern := range transientPatterns {
		if strings.Contains(errStr, pattern) {
			return true
		}
	}
	return false
}

// RemoveLocalFile removes a staged body. The account's staging directory stays, even
// when empty: a delivery may have just created it and be about to stage into it (see
// StoreLocally).
func (w *UploadWorker) RemoveLocalFile(path string) error {
	pathMu := w.stagingPathLock(path)
	pathMu.Lock()
	size := fileSize(path)
	err := os.Remove(path)
	if err == nil {
		w.stagedSizeChanged(path, size, 0)
	}
	pathMu.Unlock()
	if err != nil {
		logger.Warn("Uploader: Uploaded but could not delete file", "path", path, "error", err)
	}
	return nil
}

// monitorStuckUploads checks for uploads that have exceeded max attempts and logs warnings.
// This provides visibility into failed uploads that need manual intervention.
func (w *UploadWorker) monitorStuckUploads(ctx context.Context) error {
	// The staging size is re-based on the backlog below. Note every staged-file change
	// from here on, so that each is matched against the backlog's snapshot instead of
	// assumed to be missing from it. Begun before the stats query, so that a delivery
	// staged during it is matched too, whichever side of the snapshot its row commits.
	countedBefore, refreshGen := w.beginStagingRefresh()
	var changed map[StagedBody]int64
	endRefresh := func() []StagedBody {
		changed = w.endStagingRefresh()
		return slices.Collect(maps.Keys(changed))
	}
	defer w.endStagingRefresh() // ends it if the measurement failed before endRefresh did

	stats, err := w.rdb.GetUploaderStatsWithRetry(ctx, w.maxAttempts)
	if err != nil {
		return fmt.Errorf("failed to get uploader stats: %w", err)
	}

	// Update Prometheus metrics
	metrics.QueueDepth.WithLabelValues("s3_upload_pending").Set(float64(stats.TotalPending))
	metrics.QueueDepth.WithLabelValues("s3_upload_failed").Set(float64(stats.FailedUploads))

	// Re-base the staging limit guard on THIS instance's staged bytes. stats is
	// cluster-wide (GetUploaderStats has no instance filter), and max_staging_size
	// guards this node's own staging directory: rebasing from the cluster total would
	// make one node's backlog reject deliveries on every node, however empty its disk.
	//
	// Staged files keep changing while the queries run, and the snapshot may or may not
	// hold a change: a delivery stages its body before its row commits, an upload drops
	// its row before its body leaves the spool. So a body changed since countedBefore,
	// or one the count holds as it is on disk (onDisk), is counted as it is on disk, as
	// the live counter already counts it, and its share is taken out of both the
	// snapshot (Included) and countedBefore (before); every other body is counted as
	// the snapshot has it. Applied as a delta, so changes after endRefresh, which the
	// snapshot predates, stay counted too.
	backlog, backlogErr := w.rdb.PendingUploadBacklog(ctx, w.instanceID, w.maxAttempts, endRefresh)
	if backlogErr != nil {
		if ctx.Err() != nil {
			return nil // shutting down
		}
		// Leave the counter alone rather than rebasing from a number that is not ours.
		logger.Error("UploaderMonitor: Failed to measure pending upload backlog", "instance_id", w.instanceID, "error", backlogErr)
	} else {
		delta := backlog.Bytes - countedBefore
		for body, before := range changed {
			delta += before - backlog.Included[body]
		}
		w.rebaseStagingSize(refreshGen, delta, backlog.Included)
	}

	// Log summary
	if stats.TotalPending > 0 || stats.FailedUploads > 0 {
		logger.Info("UploaderMonitor: Queue status", "pending", stats.TotalPending,
			"pending_bytes", stats.TotalPendingSize, "failed", stats.FailedUploads)
	}

	// Alert if failed uploads exist
	if stats.FailedUploads > 0 {
		logger.Warn("UploaderMonitor: ALERT - uploads have failed and need attention", "count", stats.FailedUploads, "max_attempts", w.maxAttempts)

		// Get details of failed uploads
		failed, err := w.rdb.GetFailedUploadsWithRetry(ctx, w.maxAttempts, 10)
		if err != nil {
			logger.Error("UploaderMonitor: Failed to get failed upload details", "error", err)
		} else {
			for _, upload := range failed {
				logger.Warn("UploaderMonitor: Stuck upload", "id", upload.ID, "account_id", upload.AccountID, "hash", upload.ContentHash[:min(16, len(upload.ContentHash))], "attempts", upload.Attempts, "age", time.Since(upload.CreatedAt).Round(time.Minute))
			}
		}
	}

	if backlogErr == nil {
		w.reportStalledBacklog(backlog)
	}

	return nil
}

// uploadStallThreshold is how old this instance's oldest unwritten upload has to get
// before the queue counts as stalled rather than busy. Attempts alone cannot express
// this state: transient S3 errors are deliberately not counted toward max_attempts
// (see processSingleUpload), so a revoked credential or a wedged endpoint produces a
// backlog that grows old with attempts pinned at 0 and stays invisible to the
// failed-upload alert above. An upload still queued an hour later has, at any sane
// retry_interval, not been progressing through retries at all.
const uploadStallThreshold = time.Hour

// uploadStallReportInterval bounds how often one stall episode is reported. The monitor
// ticks every 5 minutes and an outage lasts hours, so a per-tick warning would bury
// itself; the queue-status line at INFO still carries the per-tick detail.
const uploadStallReportInterval = time.Hour

// reportStalledBacklog warns about pending uploads that are simply old, whatever their
// attempt count. Age is the signal that matters because age is what the reaper acts on:
// these bodies exist only as files on this instance's disk, and the cleaner
// (db.ListFailedUploads) deletes their messages once this instance stops looking alive.
//
// Scoped to this instance, which owns every upload it reports - the cluster-wide view of
// backlogs whose owner is already gone belongs to cleaner.reportStrandedInstances.
func (w *UploadWorker) reportStalledBacklog(backlog UploadBacklog) {
	// Publish the age unconditionally, before any threshold. The log warning below fires
	// once an hour at most, which is a poor thing to alert on; this gauge is the surface
	// an operator can actually put a rule against, and it has to keep reporting 0 while
	// the queue is healthy or a stale value would read as a stall forever.
	var oldestAge float64
	if backlog.Count > 0 && !backlog.Oldest.IsZero() {
		oldestAge = time.Since(backlog.Oldest).Seconds()
	}
	metrics.QueueProcessingLag.WithLabelValues("s3_upload").Set(oldestAge)

	if backlog.Count == 0 || backlog.Oldest.IsZero() || time.Since(backlog.Oldest) < uploadStallThreshold {
		// Drained, or still moving: the next episode is news again.
		atomic.StoreInt64(&w.lastStallReport, 0)
		return
	}

	if last := atomic.LoadInt64(&w.lastStallReport); last != 0 && time.Since(time.Unix(0, last)) < uploadStallReportInterval {
		return
	}
	atomic.StoreInt64(&w.lastStallReport, time.Now().UnixNano())

	logger.Warn("UploaderMonitor: ALERT - pending uploads are not reaching S3",
		"instance_id", w.instanceID,
		"oldest_age", time.Since(backlog.Oldest).Round(time.Minute),
		"pending", backlog.Count,
		"pending_bytes", backlog.Bytes,
		"hint", "transient S3 errors do not count toward max_attempts, so this backlog never appears in the failed-upload alert; these message bodies exist only on this instance's disk")
}

// stagedSizeChanged applies a local write or removal of the body staged at path, from
// before to after bytes, to the cached staging size, so the limit guard reflects what
// happened since the last authoritative refresh in monitorStuckUploads rather than a
// value that is up to one monitor interval stale. The caller holds path's staging
// lock, so before is what is counted for path.
func (w *UploadWorker) stagedSizeChanged(path string, before, after int64) {
	if before == after {
		return
	}
	w.stagingRefreshMu.Lock()
	defer w.stagingRefreshMu.Unlock()
	w.stagedSizeChangedLocked(path, before, after)
}

// stagedSizeChangedLocked is stagedSizeChanged with stagingRefreshMu held. An after of
// 0 is a removal.
func (w *UploadWorker) stagedSizeChangedLocked(path string, before, after int64) {
	if w.stagingRefresh != nil {
		if _, seen := w.stagingRefresh[path]; !seen {
			w.stagingRefresh[path] = before
		}
	}
	if after == 0 {
		delete(w.onDisk, path)
	} else {
		if w.onDisk == nil {
			w.onDisk = make(map[string]countedFile)
		}
		w.onDisk[path] = countedFile{size: after, gen: w.stagingGen}
	}
	w.addStagingSize(after - before)
}

// restaged applies a staging of size bytes at path. It replaces what the count holds
// for path, which is not always the file on disk there: a path not in onDisk holds a
// file only if the last re-base counted the file's row, or found no row for a file an
// earlier run left and counted nothing. The staging takes it for the latter, which is
// exact there; the former is then counted twice until the next re-base, which only
// refuses early. The caller holds path's staging lock.
func (w *UploadWorker) restaged(path string, size int64) {
	w.stagingRefreshMu.Lock()
	defer w.stagingRefreshMu.Unlock()
	w.stagedSizeChangedLocked(path, w.onDisk[path].size, size)
}

// countOnDisk puts the body staged at path, which an upload is about to finalize, in
// onDisk at its size on disk, which for an intact body is its row's, the size the count
// holds for it. The finalize drops the row before the body leaves the spool, and a
// refresh whose snapshot falls in between would otherwise drop the body from the count
// before its removal takes it out once more. The worker's loop runs the refresh and
// its upload passes one at a time, so today only an upload run outside that loop
// (sync-upload mode, DrainSync) can meet a refresh. The caller does not hold path's
// staging lock.
func (w *UploadWorker) countOnDisk(path string) {
	pathMu := w.stagingPathLock(path)
	pathMu.Lock()
	defer pathMu.Unlock()
	size := fileSize(path)
	if size == 0 {
		return
	}
	w.stagingRefreshMu.Lock()
	defer w.stagingRefreshMu.Unlock()
	if counted, ok := w.onDisk[path]; ok {
		size = counted.size
	}
	// Preserve an existing entry's accounted size and claim this generation even
	// when the body was already counted. An in-flight refresh must not prune its
	// on-disk protection before finalize removes it.
	w.stagedSizeChangedLocked(path, size, size)
}

// orphanRemoved applies the orphan sweep's removal of the size bytes staged at path,
// which have no pending row. The count holds them only if path is in onDisk. Otherwise
// the file is one an earlier run left, which no re-base counts: subtracting its bytes
// would let the guard admit that much more than fits until the next refresh. (Or the
// last re-base counted its row, which was deleted after the snapshot, as an account
// purge does: its bytes stay counted until the next refresh instead, which only
// refuses early.) The caller holds path's staging lock.
func (w *UploadWorker) orphanRemoved(path string, size int64) {
	w.stagingRefreshMu.Lock()
	defer w.stagingRefreshMu.Unlock()
	if _, counted := w.onDisk[path]; counted {
		w.stagedSizeChangedLocked(path, size, 0)
	}
}

// beginStagingRefresh starts noting staged-file changes for monitorStuckUploads, which
// runs one at a time on the worker's loop, and returns the staging size they are
// changes to and the refresh's generation.
func (w *UploadWorker) beginStagingRefresh() (int64, uint64) {
	w.stagingRefreshMu.Lock()
	defer w.stagingRefreshMu.Unlock()
	w.stagingRefresh = make(map[string]int64)
	w.stagingGen++
	return atomic.LoadInt64(&w.currentStagingSize), w.stagingGen
}

// rebaseStagingSize applies the delta that re-bases the staging size on the snapshot
// of refresh gen. A path last changed before that refresh began whose body has a row
// in the snapshot (included) counts that row from then on, so it leaves onDisk. One
// with no row stays, counted as it is on disk: a delivery stages its body before its
// row commits and an upload drops the row before the body goes, and the snapshot
// cannot tell such a body from an orphan. Dropped from the count, it would be taken
// out once more when it leaves the spool. It leaves onDisk when a later re-base has
// its row, or with its file, an orphan's through the orphan sweep (orphanRemoved).
func (w *UploadWorker) rebaseStagingSize(gen uint64, delta int64, included map[StagedBody]int64) {
	w.stagingRefreshMu.Lock()
	defer w.stagingRefreshMu.Unlock()
	w.addStagingSize(delta)
	for body := range included {
		path := w.FilePath(body.ContentHash, body.AccountID)
		if counted, ok := w.onDisk[path]; ok && counted.gen < gen {
			delete(w.onDisk, path)
		}
	}
}

// endStagingRefresh stops noting changes and returns, for each body in onDisk or
// changed since beginStagingRefresh, the bytes counted for it then. A path that does
// not name a body (none should) is left out, so its change counts as one the snapshot
// predates.
func (w *UploadWorker) endStagingRefresh() map[StagedBody]int64 {
	w.stagingRefreshMu.Lock()
	paths := w.stagingRefresh
	w.stagingRefresh = nil
	if paths != nil {
		// A path in onDisk that did not change since beginStagingRefresh is counted
		// as it was then.
		for path, counted := range w.onDisk {
			if _, changed := paths[path]; !changed {
				paths[path] = counted.size
			}
		}
	}
	w.stagingRefreshMu.Unlock()

	changed := make(map[StagedBody]int64, len(paths))
	for path, before := range paths {
		if body, ok := w.stagedBodyAt(path); ok {
			changed[body] = before
		}
	}
	return changed
}

// addStagingSize adds delta to the cached staging size, clamped at zero.
func (w *UploadWorker) addStagingSize(delta int64) {
	if delta == 0 {
		return
	}
	for {
		cur := atomic.LoadInt64(&w.currentStagingSize)
		// Removing a body the count does not hold (a file an earlier run left, queued
		// again without being staged again) must clamp at zero rather than drive the
		// running total below zero.
		next := max(cur+delta, 0)
		if atomic.CompareAndSwapInt64(&w.currentStagingSize, cur, next) {
			return
		}
	}
}

// IsStagingLimitExceeded checks if this instance's own staging backlog plus the
// provided additional size exceeds the configured max staging size. Other nodes'
// backlogs are not counted (see monitorStuckUploads).
func (w *UploadWorker) IsStagingLimitExceeded(additionalSize int64) bool {
	if w.maxStagingSize <= 0 {
		return false // No limit configured
	}
	currentSize := atomic.LoadInt64(&w.currentStagingSize)
	return currentSize+additionalSize > w.maxStagingSize
}

// stagedFile is a file in the staging tree that the cleanup scan has yet to resolve
// against the pending_uploads table.
type stagedFile struct {
	path        string
	contentHash string
	size        int64
}

// orphanLookupBatchSize bounds both the number of hashes in one orphan lookup and
// how many candidates the cleanup scan holds in memory at a time.
const orphanLookupBatchSize = 500

// cleanupOrphanedFiles removes local files that no longer have a corresponding pending upload record.
// This handles cases where:
// - System crashes before pending upload was created
// - Partial file writes that were never completed
// - Race conditions during concurrent operations
// - Files left behind from failed operations
//
// The cleanup is conservative and only removes files older than a grace period to avoid
// deleting files that are currently being written or have very recent pending uploads.
func (w *UploadWorker) cleanupOrphanedFiles(ctx context.Context) error {
	start := time.Now()

	// Grace period before considering a file orphaned (1 hour).
	//
	// This must be long enough to guarantee that any DB transaction which wrote
	// the pending_upload record has either committed (making the record visible)
	// or rolled back (making the file truly orphaned) before we ever consult the
	// database.  10 minutes was too short: a large-message InsertMessage
	// transaction could still be in-flight when the cleanup ticker fired, so the
	// orphan lookup did not see a record that was about to commit.  The uploader
	// then found "no such file or directory"
	// on every retry and the message was permanently lost (see incident
	// upload id=6197517, account=22385, hash=66e220f4…).
	gracePeriod := w.cleanupGracePeriod
	if gracePeriod <= 0 {
		// A negative value would put the cutoff in the future and make every
		// staged body a candidate, however fresh.
		gracePeriod = time.Hour // safe default - see SetCleanupGracePeriod
	}
	cutoffTime := time.Now().Add(-gracePeriod)

	var filesChecked, filesRemoved int64
	var totalSize int64

	// Candidate files grouped by account, resolved one batch at a time. A lookup
	// failure leaves its whole group on disk: an unanswered query is not evidence
	// that the message was already uploaded.
	batch := make(map[int64][]stagedFile)
	batched := 0
	removeOrphans := func(candidates map[int64][]stagedFile) {
		for accountID, files := range candidates {
			hashes := make([]string, 0, len(files))
			for _, file := range files {
				hashes = append(hashes, file.contentHash)
			}

			existing, err := w.rdb.ExistingPendingUploads(ctx, accountID, hashes)
			if err != nil {
				logger.Warn("UploaderCleanup: Failed to check pending uploads", "account_id", accountID, "files", len(files), "error", err)
				continue
			}

			for _, file := range files {
				if _, stillQueued := existing[file.contentHash]; stillQueued {
					continue
				}
				pathMu := w.stagingPathLock(file.path)
				pathMu.Lock()
				// A delivery may have replaced this old candidate while the lookup
				// was in flight, before its new pending row committed. Recheck the
				// grace period under the same lock as staging and removal.
				info, statErr := os.Stat(file.path)
				if statErr != nil || info.ModTime().After(cutoffTime) {
					pathMu.Unlock()
					if statErr != nil && !os.IsNotExist(statErr) {
						logger.Warn("UploaderCleanup: Failed to stat orphan candidate", "path", file.path, "error", statErr)
					}
					continue
				}
				size := info.Size()
				removeErr := os.Remove(file.path)
				if removeErr == nil {
					w.orphanRemoved(file.path, size)
				}
				pathMu.Unlock()
				if removeErr != nil {
					logger.Warn("UploaderCleanup: Failed to remove orphaned file", "path", file.path, "error", removeErr)
					continue
				}
				filesRemoved++
				totalSize += size
				logger.Info("UploaderCleanup: Removed orphaned file", "hash", file.contentHash, "account_id", accountID, "size", size)
			}
		}
	}

	// Scan the spool, laid out as FilePath writes it: {w.path}/{account_id}/{content_hash}.
	// os.ReadDir follows a spool path or account directory that is a symbolic link (to
	// keep the spool on another volume), as staging and uploading do. filepath.Walk lstats
	// every entry and never descended into one, so such a spool was never swept (#1312).
	// Candidates are joined as FilePath joins them, not resolved: stagingPathLock and the
	// staging count key by that string, so a resolved path would not serialize with a
	// delivery staging the same body.
	scan := func() error {
		accounts, err := os.ReadDir(w.path)
		if err != nil {
			logger.Warn("UploaderCleanup: Error accessing path", "path", w.path, "error", err)
			return nil
		}
		for _, account := range accounts {
			accountDir := filepath.Join(w.path, account.Name())
			accountID, err := strconv.ParseInt(account.Name(), 10, 64)
			if err != nil {
				logger.Warn("UploaderCleanup: Invalid account ID in path", "path", accountDir, "error", err)
				continue
			}
			entries, err := os.ReadDir(accountDir)
			if err != nil {
				logger.Warn("UploaderCleanup: Error accessing path", "path", accountDir, "error", err)
				continue
			}
			for _, entry := range entries {
				if err := ctx.Err(); err != nil {
					return err
				}

				path := filepath.Join(accountDir, entry.Name())
				info, err := entry.Info()
				if err != nil {
					if !os.IsNotExist(err) { // gone since the listing: uploaded or removed
						logger.Warn("UploaderCleanup: Error accessing path", "path", path, "error", err)
					}
					continue
				}
				if info.IsDir() {
					logger.Warn("UploaderCleanup: Unexpected path structure", "path", path)
					continue
				}

				// Skip recently created/modified files (within grace period)
				if info.ModTime().After(cutoffTime) {
					continue
				}

				filesChecked++

				contentHash := entry.Name()
				if !isValidContentHash(contentHash) {
					logger.Warn("UploaderCleanup: Invalid content hash in path", "path", path)
					// Remove invalid files (such as <hash>.<16hex>.tmp crash leftovers).
					// Do not subtract info.Size() from currentStagingSize: non-content-hash
					// files were never staged into place or counted in currentStagingSize.
					if removeErr := os.Remove(path); removeErr != nil {
						logger.Warn("UploaderCleanup: Failed to remove invalid file", "path", path, "error", removeErr)
					} else {
						filesRemoved++
						totalSize += info.Size()
						logger.Info("UploaderCleanup: Removed invalid file", "path", path)
					}
					continue
				}

				batch[accountID] = append(batch[accountID], stagedFile{path: path, contentHash: contentHash, size: info.Size()})
				batched++
				if batched >= orphanLookupBatchSize {
					removeOrphans(batch)
					batch = make(map[int64][]stagedFile)
					batched = 0
				}
			}
		}
		return nil
	}
	err := scan()

	if err == nil {
		removeOrphans(batch)
	}

	duration := time.Since(start)

	if err != nil && err != context.Canceled {
		logger.Error("UploaderCleanup: Walk error", "error", err)
		return err
	}

	// Log cleanup summary
	logger.Info("UploaderCleanup: Completed", "duration", duration,
		"checked", filesChecked, "removed", filesRemoved, "bytes_freed", totalSize)

	// Track metrics
	metrics.UploadWorkerJobs.WithLabelValues("cleanup").Add(float64(filesRemoved))

	return nil
}
