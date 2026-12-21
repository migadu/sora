package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/klauspost/compress/zstd"
	"github.com/migadu/sora/logger"

	"github.com/emersion/go-message/mail" // Import for mail.ReadMessage
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/delivery"
	"github.com/migadu/sora/server/sieveengine"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

// ImporterOptions contains configuration options for the importer
type ImporterOptions struct {
	DryRun               bool
	StartDate            *time.Time
	EndDate              *time.Time
	MailboxFilter        []string
	PreserveFlags        bool
	CleanupDB            bool
	Dovecot              bool
	ImportDelay          time.Duration // Wait before each message, per worker, to control the rate
	SievePath            string        // Path to Sieve script file to import
	SieveExtensions      []string      // [sieve] enabled_extensions the script is validated against (empty = default set)
	PreserveUIDs         bool          // Preserve UIDs from dovecot-uidlist files
	TestMode             bool          // Skip S3 uploads for testing (messages stored in DB only)
	BatchSize            int           // Number of messages to process in each batch (default: 20)
	BatchTransactionMode bool          // Use single transaction per batch (faster but less resilient, default: false)
	Incremental          bool          // Use SQLite cache to skip already-imported messages (default: false = always read all)
	MaxMessageSize       int64         // Maximum message size to import (bytes); 0 or above consts.MaxStoredMessageSize means that maximum
	PathsFile            string        // Path to a file containing a list of relative or absolute paths to import
	FTSRetention         time.Duration // Skip the search row for messages sent before this window (0 = index all)
	// SharedMailboxes is the [shared_mailboxes] config: with sharing enabled, a folder
	// in the shared namespace is imported into a shared mailbox the account owns.
	SharedMailboxes config.SharedMailboxesConfig
}

// resilientDB defines the interface for database operations needed by the importer.
// This allows for mocking the database during testing.
type resilientDB interface {
	GetDatabaseIdentityWithRetry(ctx context.Context) (string, error)
	GetAccountIDByAddressWithRetry(ctx context.Context, address string) (int64, error)
	CreateDefaultMailboxesWithRetry(ctx context.Context, accountID int64) error
	GetOwnedMailboxIDByNameWithRetry(ctx context.Context, accountID int64, name string) (int64, error)
	CreateMailboxWithRetry(ctx context.Context, accountID int64, name string, parentID *int64) error
	SubscribeWithRetry(ctx context.Context, accountID int64, mailboxName string) error
	GetActiveScriptWithRetry(ctx context.Context, accountID int64) (*db.SieveScript, error)
	GetScriptByNameWithRetry(ctx context.Context, name string, accountID int64) (*db.SieveScript, error)
	UpdateScriptWithRetry(ctx context.Context, scriptID, accountID int64, name, content string) (*db.SieveScript, error)
	CreateScriptWithRetry(ctx context.Context, accountID int64, name, content string) (*db.SieveScript, error)
	SetScriptActiveWithRetry(ctx context.Context, scriptID, accountID int64, active bool) error
	QueryRowWithRetry(ctx context.Context, sql string, args ...any) pgx.Row
	GetOrCreateMailboxByNameWithRetry(ctx context.Context, accountID int64, name string) (*db.DBMailbox, error)
	InsertMessageFromImporterWithRetry(ctx context.Context, opts *db.InsertMessageOptions) (int64, int64, error)
	InsertMessagesFromImporterBatchWithRetry(ctx context.Context, opts []*db.InsertMessageOptions) ([]int64, []int64, []string, error)
	DeleteMessageByHashAndMailboxWithRetry(ctx context.Context, accountID, mailboxID int64, hash string) (int64, error)
	BeginTxWithRetry(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
	GetOperationalDatabase() *db.Database
	ExecuteWithSharedS3ObjectLocks(ctx context.Context, accountID int64, contentHashes []string, executionFunc func(ctx context.Context) error) error
}

// msgInfo represents a message to import (used for batching)
type msgInfo struct {
	path     string
	filename string
	hash     string
	size     int64
	mailbox  string
	// imported is this destination's completion proof for the cached hash, used
	// to retain the identity of files imported before the BLAKE3 transition.
	imported bool
}

// uploadedMsg is a message read and parsed from the maildir, on its way to S3 and the
// database.
type uploadedMsg struct {
	msg      msgInfo
	content  []byte
	metadata *messageMetadata
}

// messageMetadata holds parsed message metadata
type messageMetadata struct {
	domain               string
	localpart            string
	accountID            int64
	messageID            string
	subject              string
	plaintextBody        string
	sentDate             time.Time
	sentDateUnknownZone  bool
	internalDate         time.Time // arrival time: maildir filename timestamp / file mtime
	inReplyTo            []string
	references           []string
	bodyStructure        *imap.BodyStructure
	recipients           []helpers.Recipient
	headerPresence       *int16
	messageIDRaw         *string
	flags                []imap.Flag
	preservedUID         *uint32
	preservedUIDValidity *uint32
}

// Importer handles the maildir import process.
type failedImport struct {
	path   string
	reason string
}

type Importer struct {
	ctx         context.Context // Context for cancellation support
	maildirPath string
	root        *os.Root // the maildir, which every file below it is read through (openMaildirFile)
	email       string
	jobs        int
	sqliteDB    *sql.DB // SQLite database for caching (nil in non-incremental mode)
	dbPath      string  // Path to the SQLite database file
	rdb         resilientDB
	s3          objectStorage
	options     ImporterOptions

	// user is the account the import is for. Run looks it up once (lookupAccount),
	// before it scans or uploads anything, and every step uses it from there.
	user *server.User

	// databaseUUID is the primary database identity, resolved once before recovery/import.
	databaseUUID string

	totalMessages    int64
	importedMessages int64
	skippedMessages  int64
	failedMessages   int64
	// newUIDMessages counts imported messages that had a UID to preserve and were
	// stored under a new one: the mailbox has another UIDVALIDITY, or already has
	// that UID.
	newUIDMessages int64
	startTime      time.Time

	failedPathsMutex sync.Mutex
	failedPaths      []failedImport
	// scanRefused is published after scan workers finish. Keep refused cache
	// rows (including their legacy hash/upload history), but omit them this run.
	scanRefused map[maildirFileKey]struct{}

	// sieveOutcome is what became of --sieve-path, for the summary.
	sieveOutcome string

	// Dovecot keyword mapping: ID -> keyword name
	dovecotKeywords map[int]string
	// folderKeywords caches each folder's own dovecot-keywords map by folder directory
	// (see keywordsForMessagePath); dovecotKeywords above is the root (INBOX) one.
	folderKeywords   map[string]map[int]string
	folderKeywordsMu sync.Mutex

	// Dovecot UID lists: mailbox path -> UID list
	dovecotUIDLists map[string]*DovecotUIDList

	// Cache for mailbox lookups (for batching optimization)
	mailboxCache map[string]*db.DBMailbox
	cacheMu      sync.RWMutex

	// Batch size configuration
	batchSize int // default: 20
}

// importRootOpened, when set, runs in NewImporter as soon as the root is open: a test
// replaces --maildir-path there, as the maildir's owner can at any moment.
var importRootOpened func()

// NewImporter creates a new Importer instance.
func NewImporter(ctx context.Context, maildirPath, email string, jobs int, rdb *resilient.ResilientDatabase, s3 objectStorage, options ImporterOptions) (*Importer, error) {
	// The import runs on exactly this many workers: with none it would never drain its queue.
	if jobs < 1 {
		return nil, fmt.Errorf("jobs must be at least 1, got %d", jobs)
	}
	// Every message and metadata file is read through this root. It is opened first,
	// so a directory that a link on the path may not choose is refused before the
	// cache is created in it (openImportRoot).
	root, err := openImportRoot(maildirPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open maildir: %w", err)
	}
	var importer *Importer
	defer func() {
		if importer == nil {
			root.Close()
		}
	}()
	if importRootOpened != nil {
		importRootOpened()
	}
	maildirPath = effectiveMaildirPath(maildirPath, root)
	// Always create SQLite database in the maildir path to persist maildir state
	dbPath := filepath.Join(maildirPath, maildirCacheName)

	if options.Incremental {
		logger.Info("Using maildir database for incremental import", "path", dbPath)
	} else {
		logger.Info("Incremental mode disabled - will read all files (database still created for tracking)", "path", dbPath)
	}

	// The cache is opened in the directory openImportRoot checked, through root: the
	// path may lead elsewhere by now.
	sqliteDB, err := openMaildirCache(root)
	if err != nil {
		return nil, err
	}

	// Create the table for storing message information.
	// s3_uploaded tracks whether the message has been successfully uploaded to S3
	_, err = sqliteDB.Exec(`
		CREATE TABLE IF NOT EXISTS messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			path TEXT NOT NULL,
			filename TEXT NOT NULL,
			hash TEXT NOT NULL,
			size INTEGER NOT NULL,
			mailbox TEXT NOT NULL,
			s3_uploaded INTEGER DEFAULT 0,
			s3_uploaded_at TIMESTAMP,
			UNIQUE(hash, mailbox),
			UNIQUE(filename, mailbox)
		);
		CREATE INDEX IF NOT EXISTS idx_mailbox ON messages(mailbox);
		CREATE INDEX IF NOT EXISTS idx_hash ON messages(hash);
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to create messages table: %w", err)
	}

	// Migrate existing databases: add s3_uploaded columns if they don't exist
	// Check if s3_uploaded column exists
	var columnExists bool
	err = sqliteDB.QueryRow(`
		SELECT COUNT(*) > 0
		FROM pragma_table_info('messages')
		WHERE name='s3_uploaded'
	`).Scan(&columnExists)
	if err != nil {
		return nil, fmt.Errorf("failed to check for s3_uploaded column: %w", err)
	}

	if !columnExists {
		logger.Info("Migrating SQLite database: adding s3_uploaded columns")
		// Keep the compatibility columns' default at zero for newly scanned files.
		// Pre-existing rows are marked once so recovery can verify their destination;
		// only the per-destination completion ledger is authoritative thereafter.
		// Commit the columns and legacy backfill together so an interrupted upgrade
		// does not strand an existing cache between those states.
		migrationTx, err := sqliteDB.Begin()
		if err != nil {
			return nil, fmt.Errorf("failed to begin SQLite migration: %w", err)
		}
		defer migrationTx.Rollback()

		if _, err = migrationTx.Exec(`ALTER TABLE messages ADD COLUMN s3_uploaded INTEGER DEFAULT 0`); err != nil {
			return nil, fmt.Errorf("failed to add s3_uploaded column: %w", err)
		}

		if _, err = migrationTx.Exec(`ALTER TABLE messages ADD COLUMN s3_uploaded_at TIMESTAMP`); err != nil {
			return nil, fmt.Errorf("failed to add s3_uploaded_at column: %w", err)
		}

		// Assume the rows that already existed are on S3. recoverOrphanedSQLiteState
		// re-checks every one of them against PostgreSQL on this same run and resets
		// the ones that never landed, so a wrong assumption here self-corrects.
		if _, err = migrationTx.Exec(`UPDATE messages SET s3_uploaded = 1, s3_uploaded_at = CURRENT_TIMESTAMP`); err != nil {
			return nil, fmt.Errorf("failed to mark existing messages as uploaded: %w", err)
		}

		if err = migrationTx.Commit(); err != nil {
			return nil, fmt.Errorf("failed to commit SQLite migration: %w", err)
		}

		logger.Info("SQLite database migration completed successfully - all existing messages marked as uploaded")
	}

	// Older importer builds recorded only this database-local numeric account ID.
	// Keep the column readable, but never treat it as a destination identity.
	var hasAccountID bool
	if err := sqliteDB.QueryRow(`SELECT COUNT(*) > 0 FROM pragma_table_info('messages') WHERE name = 'account_id'`).Scan(&hasAccountID); err != nil {
		return nil, fmt.Errorf("failed to check for account_id column: %w", err)
	}
	if !hasAccountID {
		if _, err := sqliteDB.Exec(`ALTER TABLE messages ADD COLUMN account_id INTEGER`); err != nil {
			return nil, fmt.Errorf("failed to add account_id column: %w", err)
		}
	}
	// Histories are independent: importing A -> B -> A must still remember mail
	// deliberately deleted from A. Exported/legacy cache rows have no such proof.
	if _, err := sqliteDB.Exec(`CREATE TABLE IF NOT EXISTS import_completions (
		database_uuid TEXT NOT NULL,
		account_id INTEGER NOT NULL,
		hash TEXT NOT NULL,
		mailbox TEXT NOT NULL,
		completed_at TIMESTAMP NOT NULL,
		PRIMARY KEY (database_uuid, account_id, hash, mailbox)
	)`); err != nil {
		return nil, fmt.Errorf("failed to create import completion ledger: %w", err)
	}

	// The rare legacy-SHA path asks whether any destination completed this exact
	// copy. Keep that lookup indexed independently of the destination-leading PK.
	if _, err := sqliteDB.Exec(`CREATE INDEX IF NOT EXISTS idx_import_completion_copy ON import_completions(hash, mailbox)`); err != nil {
		return nil, fmt.Errorf("failed to index import completion copies: %w", err)
	}

	// Create index after migration (idempotent operation)
	_, err = sqliteDB.Exec(`CREATE INDEX IF NOT EXISTS idx_s3_uploaded ON messages(s3_uploaded)`)
	if err != nil {
		return nil, fmt.Errorf("failed to create s3_uploaded index: %w", err)
	}

	// Set batch size from options or use default
	batchSize := 20 // Default
	if options.BatchSize > 0 {
		batchSize = options.BatchSize
	}

	importer = &Importer{
		ctx:             ctx,
		maildirPath:     maildirPath,
		root:            root,
		email:           email,
		jobs:            jobs,
		sqliteDB:        sqliteDB,
		dbPath:          dbPath,
		rdb:             rdb,
		s3:              s3,
		options:         options,
		startTime:       time.Now(),
		dovecotKeywords: make(map[int]string),
		folderKeywords:  make(map[string]map[int]string),
		dovecotUIDLists: make(map[string]*DovecotUIDList),
		mailboxCache:    make(map[string]*db.DBMailbox),
		batchSize:       batchSize,
	}

	// Parse Dovecot keywords if Dovecot mode is enabled
	if options.Dovecot {
		if err := importer.parseDovecotKeywords(); err != nil {
			logger.Info("Warning: Failed to parse dovecot-keywords", "error", err)
			// Don't fail creation for keyword parsing errors
		}
	}

	return importer, nil
}

// recordFailedPath safely records a file path and reason that failed to be imported.
func (i *Importer) recordFailedPath(path, reason string) {
	i.failedPathsMutex.Lock()
	defer i.failedPathsMutex.Unlock()
	i.failedPaths = append(i.failedPaths, failedImport{path: path, reason: reason})
}

// Close closes the importer and its resources. The maildir database file stays on
// disk: Run removes it for --cleanup-db, and only after an import that succeeded.
func (i *Importer) Close() error {
	err := i.closeCache()
	if i.root != nil {
		i.root.Close()
		i.root = nil
	}
	return err
}

// closeCache closes the maildir database.
func (i *Importer) closeCache() error {
	if i.sqliteDB == nil {
		return nil
	}
	db := i.sqliteDB
	i.sqliteDB = nil
	if err := db.Close(); err != nil {
		return fmt.Errorf("failed to close maildir database: %w", err)
	}
	return nil
}

// finish ends Run: it closes the maildir database and, with --cleanup-db, removes it
// if the run succeeded. The file records which messages are already imported, so after
// a failed, partly failed or interrupted run it is kept: it is what lets the re-run
// (--incremental) import only what is missing instead of the whole maildir again.
func (i *Importer) finish(runErr error) {
	// The root is closed last: the database is removed through it.
	defer i.Close()
	if err := i.closeCache(); err != nil {
		logger.Warn("Failed to close maildir database", "path", i.dbPath, "error", err)
		return
	}
	switch {
	case !i.options.CleanupDB:
		logger.Info("Maildir database saved", "path", i.dbPath)
	case i.options.DryRun:
		// A dry run imports nothing and promises no changes, and the file may hold an
		// earlier run's record (previewing the retry of a partly failed run).
		logger.Info("Dry run, keeping the import database", "path", i.dbPath)
	case runErr != nil:
		logger.Warn("Import did not complete, keeping the import database for the next run", "path", i.dbPath, "error", runErr)
	default:
		logger.Info("Cleaning up import database", "path", i.dbPath)
		if err := i.root.Remove(maildirCacheName); err != nil {
			logger.Warn("Failed to remove import database", "path", i.dbPath, "error", err)
		}
	}
}

// recoveryHashBatchSize is how many cached hashes are checked against
// PostgreSQL per round trip during orphan recovery.
const recoveryHashBatchSize = 500

// Run starts the import process.
func (i *Importer) Run() (err error) {
	defer func() {
		if p := recover(); p != nil {
			// A run that panicked did not complete: err is still nil here.
			i.finish(fmt.Errorf("import aborted: %v", p))
			panic(p)
		}
		i.finish(err)
	}()

	// The account first: an import for an address without one would otherwise scan
	// the maildir and upload every message to S3, only to fail each at its insert.
	if err := i.lookupAccount(); err != nil {
		return err
	}

	// Resolve the primary destination identity and recover the cache before any
	// scan, subscription/script write, upload or message insert. An unchecked
	// completion mark must never silently hide a message in an incremental run.
	if err := i.recoverOrphanedSQLiteState(); err != nil {
		return fmt.Errorf("failed to recover import cache: %w", err)
	}

	// Process Dovecot subscriptions if Dovecot mode is enabled
	if i.options.Dovecot {
		if err := i.processSubscriptions(); err != nil {
			logger.Info("Warning: Failed to process subscriptions", "error", err)
			// Don't fail the import for subscription errors
		}
	}

	// Import Sieve script if provided
	if i.options.SievePath != "" {
		if err := i.importSieveScript(); err != nil {
			// The summary says what became of the script on every path: a refused
			// link (readSieveFile) or a database error must not pass unnoticed in
			// a migration of many accounts, which leaves the account without its
			// filter.
			if i.options.DryRun {
				i.sieveOutcome = fmt.Sprintf("would NOT be imported: %v", err)
			} else {
				i.sieveOutcome = fmt.Sprintf("NOT imported: %v", err)
			}
			logger.Warn("Failed to import Sieve script", "error", err)
		}
	}

	logger.Info("Scanning maildir...")
	if err := i.scanMaildir(); err != nil {
		return fmt.Errorf("failed to scan maildir: %w", err)
	}

	// Sync mailbox state (UIDVALIDITY) before starting import
	// This ensures that mailboxes have the correct UIDVALIDITY from Dovecot
	// even if the first imported message doesn't have a preserved UID.
	if i.options.PreserveUIDs {
		logger.Info("Syncing mailbox state (UIDVALIDITY)...")
		if err := i.syncMailboxState(); err != nil {
			// Log warning but continue - import might still work partially
			logger.Info("Warning: Failed to sync mailbox state", "error", err)
		}
	}

	// Count messages based on mode
	var totalCount, alreadyOnS3 int64
	if i.options.Incremental {
		// Eligibility is destination-specific even when two imports share this cache.
		countErr := i.sqliteDB.QueryRow("SELECT COUNT(*) FROM messages m WHERE NOT "+destinationCompletedSQL,
			i.databaseUUID, i.user.AccountID()).Scan(&totalCount)
		if countErr != nil {
			return fmt.Errorf("failed to count messages in database: %w", countErr)
		}

		if err := i.sqliteDB.QueryRow("SELECT COUNT(*) FROM messages m WHERE "+destinationCompletedSQL,
			i.databaseUUID, i.user.AccountID()).Scan(&alreadyOnS3); err != nil {
			return fmt.Errorf("failed to count completed messages: %w", err)
		}

		// Set totalMessages to the actual count in database
		atomic.StoreInt64(&i.totalMessages, totalCount)
		logger.Info("Found new messages to import (incremental mode)", "new", totalCount, "already_on_s3", alreadyOnS3)
	} else {
		// Non-incremental mode: count all scanned messages in SQLite (but we'll import all)
		countErr := i.sqliteDB.QueryRow("SELECT COUNT(*) FROM messages").Scan(&totalCount)
		if countErr != nil {
			return fmt.Errorf("failed to count messages in database: %w", countErr)
		}

		// Set totalMessages to the actual count in database
		atomic.StoreInt64(&i.totalMessages, totalCount)
		logger.Info("Found messages to import (non-incremental mode - reading all)", "total", totalCount)
	}

	if i.options.DryRun {
		logger.Info("DRY RUN: Analyzing what would be imported...")
		err := i.performDryRun()
		i.printSieveOutcome()
		return err
	}

	// Only proceed with import if we have messages
	if totalCount == 0 {
		logger.Info("No messages to import")
		if i.failedMessages == 0 {
			i.printSieveOutcome()
			return nil
		}
		// Every message still to import failed in the scan (unreadable, empty, over
		// the size limit): the run did not import everything, so report it as any
		// other run with failed messages.
	} else {
		logger.Info("Starting import process", "count", totalCount)
		if err := i.importMessages(); err != nil {
			return fmt.Errorf("failed to import messages: %w", err)
		}
	}

	if err := i.printSummary(); err != nil {
		logger.Warn("Failed to print summary", "error", err)
	}

	if i.failedMessages > 0 {
		return fmt.Errorf("import completed with %d failed messages", i.failedMessages)
	}

	return nil
}

// accountLookupError is the error of a failed lookup of the account email names, for
// `import maildir` and `import s3`. Only consts.ErrUserNotFound says the account does
// not exist, and only then is the operator told to create it: any other error (the
// database unreachable past the retries, an interrupt cancelling the context) is a
// lookup that failed, for an account that may well exist.
func accountLookupError(email string, err error) error {
	if errors.Is(err, consts.ErrUserNotFound) {
		return fmt.Errorf("account not found for %s: %w\nHint: Create the account first using: sora-admin accounts create --email %s --password <password>", email, err, email)
	}
	return fmt.Errorf("failed to look up account %s: %w", email, err)
}

// lookupAccount looks up the account the import is for and keeps it on the importer.
func (i *Importer) lookupAccount() error {
	address, err := server.NewAddress(i.email)
	if err != nil {
		return fmt.Errorf("invalid email address: %w", err)
	}
	accountID, err := i.rdb.GetAccountIDByAddressWithRetry(i.ctx, address.FullAddress())
	if err != nil {
		return accountLookupError(i.email, err)
	}
	i.user = server.NewUser(address, accountID)
	return nil
}

// processSubscriptions reads and processes the Dovecot subscriptions file
func (i *Importer) processSubscriptions() error {
	subscriptionsPath := filepath.Join(i.maildirPath, "subscriptions")

	// Check if subscriptions file exists
	if _, err := i.statMaildir(subscriptionsPath); errors.Is(err, fs.ErrNotExist) {
		logger.Info("No subscriptions file found - skipping subscription processing", "path", subscriptionsPath)
		return nil
	}

	logger.Info("Processing Dovecot subscriptions", "path", subscriptionsPath)

	// Read the subscriptions file
	content, err := i.readMaildirFile(subscriptionsPath, maxDovecotSubscriptionsSize)
	if err != nil {
		return fmt.Errorf("failed to read subscriptions file: %w", err)
	}

	folders := parseDovecotSubscriptions(string(content))
	if len(folders) == 0 {
		logger.Info("No folders found in subscriptions file")
		return nil
	}

	logger.Info("Found subscribed folders", "count", len(folders), "folders", folders)

	user := i.user

	// Ensure default mailboxes exist first
	if i.options.DryRun {
		logger.Info("DRY RUN: Would create any missing default mailboxes", "email", i.email)
	} else if err := i.rdb.CreateDefaultMailboxesWithRetry(i.ctx, user.AccountID()); err != nil {
		logger.Info("Warning: Failed to create default mailboxes", "email", i.email, "error", err)
		// Don't fail the subscription processing, as mailboxes might already exist
	}

	// Process each subscribed folder
	for _, subscribed := range folders {
		// Named as the folder import names a folder, so the subscription is to the
		// mailbox that folder's messages went to.
		folderName, err := importedFolderName(subscribed)
		if err != nil {
			logger.Warn("Skipping subscription", "name", subscribed, "error", err)
			continue
		}

		if i.options.DryRun {
			logger.Info("DRY RUN: Would subscribe to mailbox", "name", folderName)
			continue
		}

		// Subscriptions are name-based (migration 000046), so record the subscription
		// directly without materializing a mailbox. Dovecot permits subscriptions to
		// folders that don't exist; the previous get-or-create created phantom empty
		// mailboxes for those. Folders that DO exist are created by the folder-import
		// pass, so this only records the name.
		if err := i.rdb.SubscribeWithRetry(i.ctx, user.AccountID(), folderName); err != nil {
			logger.Info("Warning: Failed to subscribe to mailbox", "name", folderName, "error", err)
		} else {
			logger.Info("Successfully subscribed to mailbox", "name", folderName)
		}
	}

	return nil
}

// readSieveFile reads path through a root at its directory. The root follows a
// symbolic link only to a file within that directory, as Pigeonhole's own
// ~/.dovecot.sieve -> sieve/<name>.sieve; a link out of it, or an absolute one, does
// not open. The usual --sieve file of a Dovecot migration is that link, which is the
// user's, and the import runs with privileges the user lacks: the link must not
// choose which file those privileges read into the user's account. Neither may a link
// on the way to the directory (~/sieve made a link to another user's): the root is
// opened by openImportRoot. Only a regular file is read (openRegularFile), at most
// maxSieveScriptSize+1 bytes to detect an oversized file without reading it whole.
func readSieveFile(path string) ([]byte, error) {
	// Split without cleaning: a link followed by .. must reach the checked walk
	// before its target determines which directory holds the script.
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	if name == "" {
		name = "." // a trailing separator still names a directory, not a script
	}
	root, err := openImportRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := openRegularFile(root, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxSieveScriptSize+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxSieveScriptSize {
		return nil, fmt.Errorf("script exceeds the maximum size of %d bytes", maxSieveScriptSize)
	}
	return content, nil
}

// importSieveScript imports a Sieve script file for the user
func (i *Importer) importSieveScript() error {
	scriptContent, err := readSieveFile(i.options.SievePath)
	if errors.Is(err, fs.ErrNotExist) {
		logger.Info("Sieve script file does not exist - ignoring", "path", i.options.SievePath)
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read Sieve script file %s: %w", i.options.SievePath, err)
	}

	// A script delivery cannot compile is skipped whole, so it must not become
	// the active script. It is still stored, under its own name so no working
	// script is overwritten, for the user to see and fix through ManageSieve,
	// and the mail import goes on.
	compileErr := sieveengine.ValidateScript(string(scriptContent), i.options.SieveExtensions)

	if i.options.DryRun {
		if compileErr != nil {
			i.sieveOutcome = fmt.Sprintf("would be stored but left INACTIVE: it does not compile: %v", compileErr)
			logger.Warn("DRY RUN: Sieve script does not compile; it would be stored but left inactive", "path", i.options.SievePath, "error", compileErr)
		} else {
			i.sieveOutcome = "would be imported and activated"
			logger.Info("DRY RUN: Would import and activate Sieve script", "path", i.options.SievePath)
		}
		return nil
	}

	logger.Info("Importing Sieve script", "path", i.options.SievePath)

	user := i.user

	scriptName := "imported"
	if compileErr != nil {
		scriptName = "imported-invalid"
	} else {
		// A script that compiles replaces the active one, if any, by name.
		existingScript, err := i.rdb.GetActiveScriptWithRetry(i.ctx, user.AccountID())
		if err != nil && err != consts.ErrDBNotFound {
			return fmt.Errorf("failed to check for existing active script: %w", err)
		}
		if existingScript != nil {
			logger.Info("User already has an active Sieve script - it will be replaced", "name", existingScript.Name)
			scriptName = existingScript.Name
		}
	}

	// Create or update the script
	var script *db.SieveScript
	existingByName, err := i.rdb.GetScriptByNameWithRetry(i.ctx, scriptName, user.AccountID())
	if compileErr != nil && err == nil {
		// An earlier run stored this name. If it compiles now, the user fixed it
		// since; it is theirs and is kept. If it is still broken, it is
		// deactivated before its content is replaced, so nothing between the
		// two steps can leave broken content active.
		if sieveengine.ValidateScript(existingByName.Script, i.options.SieveExtensions) == nil {
			i.sieveOutcome = fmt.Sprintf("not stored: %q from an earlier import was fixed by the user and is kept; the file still does not compile: %v", scriptName, compileErr)
			logger.Warn("Sieve script does not compile; an earlier import's script of that name was fixed by the user and is kept", "name", scriptName, "user", i.email, "error", compileErr)
			return nil
		}
		if existingByName.Active {
			if err := i.rdb.SetScriptActiveWithRetry(i.ctx, existingByName.ID, user.AccountID(), false); err != nil {
				return fmt.Errorf("failed to deactivate Sieve script: %w", err)
			}
		}
	}
	switch err {
	case nil:
		// Script with this name exists, update it
		script, err = i.rdb.UpdateScriptWithRetry(i.ctx, existingByName.ID, user.AccountID(), scriptName, string(scriptContent))
		if err != nil {
			return fmt.Errorf("failed to update existing Sieve script: %w", err)
		}
		logger.Info("Updated existing Sieve script", "name", scriptName)
	case consts.ErrDBNotFound:
		// Create new script
		script, err = i.rdb.CreateScriptWithRetry(i.ctx, user.AccountID(), scriptName, string(scriptContent))
		if err != nil {
			return fmt.Errorf("failed to create Sieve script: %w", err)
		}
		logger.Info("Created new Sieve script", "name", scriptName)
	default:
		return fmt.Errorf("failed to check for existing script by name: %w", err)
	}

	if compileErr != nil {
		// A new row is inactive; an existing one was deactivated above.
		i.sieveOutcome = fmt.Sprintf("stored as %q but left INACTIVE: it does not compile: %v", scriptName, compileErr)
		logger.Warn("Sieve script does not compile; stored but left inactive", "name", scriptName, "user", i.email, "error", compileErr)
		return nil
	}

	// Activate the script
	if err := i.rdb.SetScriptActiveWithRetry(i.ctx, script.ID, user.AccountID(), true); err != nil {
		return fmt.Errorf("failed to activate Sieve script: %w", err)
	}

	i.sieveOutcome = fmt.Sprintf("imported and activated as %q", scriptName)
	logger.Info("Successfully imported and activated Sieve script", "name", scriptName, "user", i.email)
	return nil
}

// parseDovecotKeywords reads and parses the Dovecot keywords file
func (i *Importer) parseDovecotKeywords() error {
	keywordsPath := filepath.Join(i.maildirPath, "dovecot-keywords")

	// Check if keywords file exists
	if _, err := i.statMaildir(keywordsPath); errors.Is(err, fs.ErrNotExist) {
		logger.Info("No dovecot-keywords file found - custom keywords will not be imported", "path", keywordsPath)
		return nil
	}

	logger.Info("Parsing Dovecot keywords", "path", keywordsPath)

	keywords, err := parseKeywordsFile(keywordsPath, i.openMaildirFile)
	if err != nil {
		return err
	}
	keywordCount := 0
	for id, keyword := range keywords {
		i.dovecotKeywords[id] = keyword
		keywordCount++
	}

	if keywordCount > 0 {
		logger.Info("Loaded Dovecot custom keywords", "count", keywordCount)
	}

	return nil
}

// performDryRun analyzes what would be imported without making changes
func (i *Importer) performDryRun() error {
	fmt.Printf("\n=== DRY RUN: Import Analysis ===\n\n")

	user := i.user

	// The ledger, rather than another destination's compatibility projection,
	// determines which messages this incremental preview includes.
	query := "SELECT path, filename, hash, size, mailbox FROM messages m"
	var args []any
	if i.options.Incremental {
		query += " WHERE NOT " + destinationCompletedSQL
		args = []any{i.databaseUUID, user.AccountID()}
	}
	query += " ORDER BY mailbox, path"
	rows, err := i.sqliteDB.QueryContext(i.ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to query messages from sqlite: %w", err)
	}
	defer rows.Close()

	var totalWouldImport, totalWouldSkip, totalToScan int64
	currentMailbox := ""
	var mailboxWouldImport, mailboxWouldSkip int

	// The current mailbox's ID in Sora, 0 while it does not exist yet.
	var mailboxID int64

	for rows.Next() {
		// An interrupt stops the report: the messages after it are not checked, and a
		// summary would claim they were.
		if err := i.ctx.Err(); err != nil {
			return fmt.Errorf("dry run interrupted: %w", err)
		}

		var path, filename, hash, mailbox string
		var size int64
		if err := rows.Scan(&path, &filename, &hash, &size, &mailbox); err != nil {
			logger.Info("Failed to scan row", "error", err)
			continue
		}
		if _, refused := i.scanRefused[maildirFileKey{filename, mailbox}]; refused {
			continue
		}

		totalToScan++

		// Check if we're starting a new mailbox
		if mailbox != currentMailbox {
			// Print summary for previous mailbox
			if currentMailbox != "" {
				fmt.Printf("   Summary: %d would import, %d would skip\n\n", mailboxWouldImport, mailboxWouldSkip)
			}

			// Start new mailbox
			currentMailbox = mailbox
			mailboxWouldImport = 0
			mailboxWouldSkip = 0
			fmt.Printf("Mailbox: %s\n", mailbox)

			// Look the mailbox up once (the rows come ordered by mailbox), among the
			// account's own: the import never writes into a same-named mailbox shared
			// with the account. Only a mailbox that does not exist yet means its
			// messages are new; any other error leaves them unchecked.
			mailboxID, err = i.rdb.GetOwnedMailboxIDByNameWithRetry(i.ctx, user.AccountID(), mailbox)
			if errors.Is(err, consts.ErrMailboxNotFound) {
				mailboxID = 0
			} else if err != nil {
				return fmt.Errorf("dry run: failed to look up mailbox %q: %w", mailbox, err)
			}
		}

		// Check date filter if specified
		if i.shouldSkipMessage(path) {
			mailboxWouldSkip++
			totalWouldSkip++
			continue
		}

		// Check if message already exists in Sora
		var alreadyExists bool
		if mailboxID != 0 {
			if alreadyExists, err = i.isMessageAlreadyImported(hash, mailboxID); err != nil {
				return fmt.Errorf("dry run: %s in %s: %w", filename, mailbox, err)
			}
		}

		action := "IMPORT"
		reason := "new message"

		if alreadyExists {
			mailboxWouldSkip++
			totalWouldSkip++
			continue
		}

		mailboxWouldImport++

		// Extract basic message info
		subject := "(unknown subject)"
		dateStr := "(unknown date)"

		// Try to extract subject and date from message file
		if info, err := i.statMaildir(path); err == nil {
			dateStr = info.ModTime().Format("2006-01-02 15:04")
		}

		// Try to get subject from the first KB of the message, decompressed as the
		// import reads it
		if head := i.messageHead(path, 1024); head != "" {
			// Simple subject extraction
			if idx := strings.Index(strings.ToLower(head), "subject:"); idx != -1 {
				subjectLine := head[idx+8:]
				if endIdx := strings.Index(subjectLine, "\n"); endIdx != -1 {
					subject = strings.TrimSpace(subjectLine[:endIdx])
					if len(subject) > 50 {
						subject = subject[:47] + "..."
					}
				}
			}
		}

		if subject == "" || subject == "\r" {
			subject = "(no subject)"
		}

		// Show detailed message info
		fmt.Printf("   %s %s\n", action, filename)
		fmt.Printf("      Subject: %s\n", subject)
		fmt.Printf("      Date: %s | Size: %s | Hash: %s\n",
			dateStr,
			formatImportSize(size),
			shortHash(hash)+"...")
		fmt.Printf("      Action: %s: %s\n", action, reason)

		// Show flags if preserve-flags is enabled
		if i.options.PreserveFlags {
			flags := i.parseMaildirFlagsWith(filename, i.keywordsForMessagePath(path))
			if len(flags) > 0 {
				var flagNames []string
				for _, flag := range flags {
					flagNames = append(flagNames, string(flag))
				}
				fmt.Printf("      Flags: %v\n", flagNames)
			}
		}

		fmt.Println()
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("failed to read messages from sqlite: %w", err)
	}

	// Print summary for last mailbox
	if currentMailbox != "" {
		fmt.Printf("   Summary: %d would import, %d would skip\n\n", mailboxWouldImport, mailboxWouldSkip)
	}

	totalWouldImport = totalToScan - totalWouldSkip

	// Overall summary
	fmt.Printf("=== DRY RUN: Overall Summary ===\n")
	fmt.Printf("Would import: %d messages\n", totalWouldImport)
	fmt.Printf("Would skip: %d messages\n", totalWouldSkip)
	fmt.Printf("Total files to analyze: %d\n", totalToScan)

	if i.options.Dovecot {
		fmt.Printf("Would process Dovecot subscriptions and keywords\n")
	}

	fmt.Printf("\nRun without --dry-run to perform the actual import.\n")
	return nil
}

// formatImportSize formats a byte size into human readable format
func formatImportSize(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// printSieveOutcome says what became of --sieve-path, on every path that
// ends an import, not only the one that prints the full summary.
func (i *Importer) printSieveOutcome() {
	if i.sieveOutcome != "" {
		fmt.Printf("  Sieve script:      %s\n", i.sieveOutcome)
	}
}

// printSummary prints a summary of the import process.
func (i *Importer) printSummary() error {
	duration := time.Since(i.startTime)
	fmt.Printf("\n\nImport Summary:\n")
	fmt.Printf("  Total messages:    %d\n", i.totalMessages)
	fmt.Printf("  Imported:          %d\n", i.importedMessages)
	fmt.Printf("  Skipped:           %d\n", i.skippedMessages)
	fmt.Printf("  Failed:            %d\n", i.failedMessages)
	if n := atomic.LoadInt64(&i.newUIDMessages); n > 0 {
		fmt.Printf("  Imported with a new UID: %d (UID not preserved; clients download these again)\n", n)
	}
	i.printSieveOutcome()
	fmt.Printf("  Duration:          %s\n", duration.Round(time.Second))
	if i.importedMessages > 0 {
		rate := float64(i.importedMessages) / duration.Seconds()
		fmt.Printf("  Import rate:       %.1f messages/sec\n", rate)
	}
	if i.options.Dovecot {
		fmt.Printf("\nNote: Dovecot subscriptions and keywords files processed if present.\n")
	}

	i.failedPathsMutex.Lock()
	defer i.failedPathsMutex.Unlock()
	if len(i.failedPaths) > 0 {
		fmt.Printf("\nFailed Messages (%d):\n", len(i.failedPaths))
		for _, fp := range i.failedPaths {
			fmt.Printf("  - %s (Reason: %s)\n", fp.path, fp.reason)
		}
		fmt.Printf("\nYou can retry these specific paths using the --paths-file flag.\n")
	}

	return nil
}

// errMessageTooLarge is the refusal, by the scan or the upload, of a message larger
// than the import takes.
var errMessageTooLarge = errors.New("message too large")

// importSizeLimit is the largest message the import takes: maxSize bytes, capped at
// consts.MaxStoredMessageSize (also the default when maxSize is 0 or less), and, for
// a compressed file, at maxDecompressedSize.
func importSizeLimit(maxSize int64, compressed bool) int64 {
	limit := maxSize
	if limit <= 0 || limit > consts.MaxStoredMessageSize {
		limit = consts.MaxStoredMessageSize
	}
	if compressed && limit > maxDecompressedSize {
		limit = maxDecompressedSize
	}
	return limit
}

// hashMaildirFile is hashMessageFile of the maildir file at path (openMaildirFile).
func (i *Importer) hashMaildirFile(path string) (string, int64, error) {
	file, err := i.openMaildirFile(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	return hashMessageFile(file, i.options.MaxMessageSize)
}

// hashMessageFile returns the content hash (helpers.HashContent) and size of the
// message in a maildir file, decompressing it the way the upload does. It streams the
// file, so the scan never holds a whole message in memory.
//
// It reads no more of the message than the import takes (importSizeLimit). Past that
// it fails with errMessageTooLarge without reading the rest: a compressed file of a
// few hundred bytes can expand to gigabytes, and hashing all of it only to refuse it
// afterwards keeps a scan worker busy for as long as that takes.
//
// A message holding a NUL is the exception: the import stores it with its
// NUL-bearing parts re-encoded (storedMessage), so it is read again in full and
// its hash is that of the stored message. The size stays the message's as read,
// which the limit applies to.
func hashMessageFile(file *os.File, maxSize int64) (string, int64, error) {
	reader, compressed, err := maildirContentReader(file)
	if err != nil {
		return "", 0, err
	}
	defer reader.Close()

	limit := importSizeLimit(maxSize, compressed)
	src := io.LimitReader(reader, limit+1)

	hasher := helpers.NewContentHasher()
	var nul nulDetector
	size, err := io.Copy(io.MultiWriter(hasher, &nul), src)
	if err != nil {
		return "", 0, fmt.Errorf("failed to hash file: %w", err)
	}
	if size > limit {
		return "", 0, fmt.Errorf("%w: more than %d bytes", errMessageTooLarge, limit)
	}
	if nul {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return "", 0, fmt.Errorf("failed to hash file: %w", err)
		}
		content, err := readMessageFile(file, maxSize)
		if err != nil {
			return "", 0, err
		}
		stored, err := storedMessage(content)
		if err != nil {
			return "", 0, err
		}
		return helpers.HashContent(stored), int64(len(content)), nil
	}

	return hex.EncodeToString(hasher.Sum(nil)), size, nil
}

// checkStoredImportSize refuses a message, as the import would store it, that
// sora cannot store. A variable so that a test can lower the bound.
var checkStoredImportSize = delivery.CheckStorableSize

// storedMessage is the message the import stores for content as read: a part
// holding NUL base64 encoded, as APPEND and delivery store it, since FETCH BODY
// sends ordinary literals, which cannot carry NUL (RFC 9051 §4.3). The size
// limits apply to content; the re-encoded form must still be storable, which is
// checked before it is allocated (errMessageTooLarge).
func storedMessage(content []byte) ([]byte, error) {
	stored, _, err := helpers.EncodeNULParts(content, func(size int64) error {
		return checkStoredImportSize(int(size))
	})
	if err != nil {
		return nil, fmt.Errorf("%w: re-encoded: %w", errMessageTooLarge, err)
	}
	return stored, nil
}

// nulDetector is an io.Writer that records whether a NUL octet passed through it.
type nulDetector bool

func (d *nulDetector) Write(p []byte) (int, error) {
	if !*d && bytes.IndexByte(p, 0) >= 0 {
		*d = true
	}
	return len(p), nil
}

// messageHead returns up to n bytes from the start of the message in a maildir file
// (openMaildirFile), decompressed as the import reads it (maildirContentReader), or ""
// when the file cannot be read.
func (i *Importer) messageHead(path string, n int) string {
	file, err := i.openMaildirFile(path)
	if err != nil {
		return ""
	}
	defer file.Close()

	reader, _, err := maildirContentReader(file)
	if err != nil {
		return ""
	}
	defer reader.Close()

	// A short read is a message under n bytes, and a stream that breaks further on still
	// starts with the bytes read so far.
	buf := make([]byte, n)
	got, _ := io.ReadFull(reader, buf)
	return string(buf[:got])
}

// legacyImportHash is the content hash sora-admin import used before it switched to
// helpers.HashContent: the hex SHA-256 of the message. Only a SQLite cache such a version
// wrote still holds it.
func legacyImportHash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// resolveMailboxName determines the mailbox name from the maildir path
func (i *Importer) resolveMailboxName(path string) (string, error) {
	cleanPath := filepath.Clean(i.maildirPath)
	relPath, err := filepath.Rel(cleanPath, path)
	if err != nil {
		return "", fmt.Errorf("could not get relative path for %s: %w", path, err)
	}

	if relPath == "." {
		return "INBOX", nil
	}
	// Folders are named Maildir++ style (".Sent", ".Work.Projects") or without the
	// leading dot ("Sent"): drop the dot, then turn the maildir separator (.) into
	// the IMAP one (/). importedFolderName restores escaped characters after that
	// split, so an escaped '.' ("v1\2e2", as the exporter writes "v1.2") stays in its
	// level.
	return importedFolderName(strings.ReplaceAll(strings.TrimPrefix(relPath, "."), ".", "/"))
}

// unescapeMaildirLevel restores the characters of one level of a folder name (a
// directory's or a subscription's) escaped with maildirEscapeChar, before the level
// is decoded from modified UTF-7, as
// Dovecot's mailbox_list_unescape_name_params does. Only a printable US-ASCII
// character is restored: escaping only ever applies to those, and a mailbox name
// must not gain a control character or a byte of invalid UTF-8 from a directory
// name. Any other escape character is kept as it is.
func unescapeMaildirLevel(level string) string {
	if strings.IndexByte(level, maildirEscapeChar) < 0 {
		return level
	}
	var b strings.Builder
	for n := 0; n < len(level); n++ {
		if level[n] == maildirEscapeChar && n+2 < len(level) {
			if v, err := hex.DecodeString(level[n+1 : n+3]); err == nil && v[0] >= 0x20 && v[0] <= 0x7e {
				b.WriteByte(v[0])
				n += 2
				continue
			}
		}
		b.WriteByte(level[n])
	}
	return b.String()
}

// importedFolderName is the Sora mailbox name for a folder name read from a maildir,
// its levels already separated by '/': in each level the escaped characters restored
// (unescapeMaildirLevel) and then modified UTF-7 decoded (Dovecot's encoding of
// non-ASCII names), as Dovecot's mailbox_list_default_get_vname_part turns a storage
// name into a mailbox name; then trimmed, and special folders mapped. A name with TAB,
// CR or LF is refused. Folders and the subscriptions file are both named through it,
// as Dovecot names both by the storage name, so a subscription names the mailbox the
// folder's messages went to.
//
// Each level is decoded on its own, and one that is not valid modified UTF-7 keeps
// its raw name. The levels above it still decode as the parent folders' own names
// did, so the mailbox stays below them instead of below a raw-named copy of them.
func importedFolderName(name string) (string, error) {
	if strings.ContainsAny(name, "&"+string(maildirEscapeChar)) {
		delim := string(consts.MailboxDelimiter)
		levels := strings.Split(name, delim)
		for i, level := range levels {
			level = unescapeMaildirLevel(level)
			if decoded, err := helpers.DecodeModifiedUTF7(level); err != nil {
				logger.Warn("Failed to decode Modified UTF-7 mailbox name level, using raw level", "name", name, "mailbox_level", level, "error", err)
			} else {
				level = decoded
			}
			// A storage escape must not introduce hierarchy. Dovecot can escape a
			// visible separator inside one level; Sora uses '/' as its hierarchy
			// delimiter and cannot represent that literal character in a level.
			if strings.Contains(level, delim) {
				return "", fmt.Errorf("hierarchy delimiter in escaped mailbox level %q", level)
			}
			levels[i] = level
		}
		name = strings.Join(levels, delim)
	}
	if strings.ContainsAny(name, "\t\r\n") {
		return "", fmt.Errorf("invalid characters in mailbox name %q", name)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("empty mailbox name")
	}
	name = specialFolderName(name)
	if !helpers.MailboxNameValid(name) {
		return "", fmt.Errorf("invalid mailbox name %q", name)
	}
	return name, nil
}

// specialFolderName maps the names other mail systems give their special folders
// ("Sent Items", "Spam", ...) to Sora's.
func specialFolderName(name string) string {
	switch strings.ToLower(name) {
	case "sent", "sent items", "sent mail":
		return "Sent"
	case "drafts", "draft":
		return "Drafts"
	case "trash", "deleted", "deleted items":
		return "Trash"
	case "junk", "spam":
		return "Junk"
	case "archive", "archives":
		return "Archive"
	}
	return name
}

// parseMaildirFlagsWith extracts IMAP flags from a maildir filename. The a-z keyword
// letters in it are indexes into the dovecot-keywords file OF THAT FOLDER, and every
// folder has its own file and numbering, so keywords is keywordsForMessagePath's map
// for the message.
func (i *Importer) parseMaildirFlagsWith(filename string, keywords map[int]string) []imap.Flag {
	var flags []imap.Flag

	// Maildir flags are after the colon, e.g., "1234567890.M123P456.hostname:2,FS"
	if idx := strings.LastIndex(filename, ":2,"); idx != -1 && idx+3 < len(filename) {
		flagStr := filename[idx+3:]
		for _, char := range flagStr {
			switch char {
			case 'F':
				flags = append(flags, imap.FlagFlagged)
			case 'S':
				flags = append(flags, imap.FlagSeen)
			case 'R':
				flags = append(flags, imap.FlagAnswered)
			// Maildir info flags (cr.yp.to/proto/maildir.html, and what this tool's
			// exporter writes): D = Draft, T = Trashed (\Deleted). These were once
			// swapped, which turned every imported Dovecot draft into a \Deleted
			// message that the user's next EXPUNGE destroyed.
			case 'D':
				flags = append(flags, imap.FlagDraft)
			case 'T':
				flags = append(flags, imap.FlagDeleted)
			default:
				// Handle Dovecot custom keywords (a-z represent keyword IDs 0-25)
				if char >= 'a' && char <= 'z' {
					keywordID := int(char - 'a')
					if keywordName, exists := keywords[keywordID]; exists {
						// Add custom keyword as IMAP flag
						flags = append(flags, imap.Flag(keywordName))
					} else {
						logger.Info("Warning: Unknown keyword ID in filename", "id", keywordID, "char", string(char), "filename", filename)
					}
				}
			}
		}
	}

	// NOTE: Do NOT set \Recent on import.
	// Per RFC 3501, \Recent is session-specific and not a persistent flag.
	// Persisting it causes clients to treat all messages as new/recent after import,
	// which often triggers a full re-sync/redownload.
	return flags
}

// validateMessage performs basic validation on a message. Its size limit is
// MaxMessageSize, never above consts.MaxStoredMessageSize: the database refuses a
// larger message, so it is skipped here instead of being read and uploaded first.
func (i *Importer) validateMessage(size int64) error {
	if size == 0 {
		return errors.New("empty message")
	}
	if limit := importSizeLimit(i.options.MaxMessageSize, false); size > limit {
		return fmt.Errorf("message too large: %d bytes (max: %d)", size, limit)
	}
	return nil
}

// isValidMaildirMessage checks if a filename looks like a valid maildir message.
func isValidMaildirMessage(filename string) bool {
	// Skip hidden files (metadata files typically start with .)
	if strings.HasPrefix(filename, ".") {
		return false
	}

	// If it's a regular file in cur/ or new/, it should be a message
	// Invalid files will be caught by the email parser later
	return true
}

// shouldImportMailbox checks if a mailbox should be imported based on filters.
func (i *Importer) shouldImportMailbox(mailboxName string) bool {
	if len(i.options.MailboxFilter) == 0 {
		return true
	}

	for _, filter := range i.options.MailboxFilter {
		if strings.EqualFold(mailboxName, filter) {
			return true
		}
		// Support wildcard matching
		if strings.HasSuffix(filter, "*") {
			prefix := strings.TrimSuffix(filter, "*")
			if strings.HasPrefix(strings.ToLower(mailboxName), strings.ToLower(prefix)) {
				return true
			}
		}
	}

	return false
}

// isMessageAlreadyImported checks if a message with the given hash already exists in the Sora database.
func (i *Importer) isMessageAlreadyImported(hash string, mailboxID int64) (bool, error) {
	var count int
	err := i.rdb.QueryRowWithRetry(i.ctx,
		"SELECT COUNT(*) FROM messages WHERE content_hash = $1 AND mailbox_id = $2 AND expunged_at IS NULL",
		hash, mailboxID).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check if message exists: %w", err)
	}
	return count > 0, nil
}

// openMaildirFile opens path, a file below the maildir (as the scan names it, or as the
// import cache holds it), through the maildir root. The root follows a symbolic link
// only to a file below it: a link pointing out of the maildir, or an absolute one, does
// not open, wherever it is in the path (a cur/ or new/ directory as well as a message
// or metadata file) and however it changes while the import runs. The maildir may have
// been written by its owner, and the import runs with privileges the owner lacks: a
// link must not choose which files those privileges read into the owner's mailbox.
// Folders that are links are not walked at all (scanMaildir). Only a regular file
// opens (openRegularFile).
func (i *Importer) openMaildirFile(path string) (*os.File, error) {
	name, err := i.maildirName(path)
	if err != nil {
		return nil, err
	}
	return openRegularFile(i.root, name)
}

// readMaildirFile is os.ReadFile through the maildir root (openMaildirFile), for a
// file of at most limit bytes (readFileUpTo).
func (i *Importer) readMaildirFile(path string, limit int64) ([]byte, error) {
	file, err := i.openMaildirFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readFileUpTo(file, limit)
}

// maxDovecotKeywordsSize and maxDovecotSubscriptionsSize are the most of a
// dovecot-keywords and a subscriptions file the import and the export read. Whoever
// can write to the maildir, or to the export's destination, decides their size, and a
// sparse file costs them no disk: read whole, a huge one would exhaust the memory of
// the host running sora-admin. These are resource limits for metadata reads. Ordinary
// Dovecot-generated keywords use at most 26 lines, with a 1 KiB reader line bound
// (maildir-keywords.c); subscriptions use one line per subscribed folder.
const (
	maxDovecotKeywordsSize      = 64 << 10 // 64 KiB
	maxDovecotSubscriptionsSize = 4 << 20  // 4 MiB
)

// readFileUpTo reads file to its end, which must come within limit bytes: a larger
// file is refused, naming it, after reading limit+1 bytes of it, however large it is
// or grows.
func readFileUpTo(file *os.File, limit int64) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", file.Name(), limit)
	}
	return content, nil
}

// errNotRegularFile refuses a file the import would read that is a FIFO, a socket or
// a device.
var errNotRegularFile = errors.New("not a regular file")

// errAnotherUsersFile refuses a file the import would read that whoever named it may
// not have been able to read (checkNamedByOwner).
var errAnotherUsersFile = errors.New("may be another user's file")

// fileUID returns the user that owns the file info describes: one from the os package
// or one openImportRoot's walk made (statInfo). It is a variable so that a test can
// make a file appear to belong to another user, which only root can arrange.
var fileUID = func(info fs.FileInfo) uint32 {
	if st, ok := info.Sys().(*unix.Stat_t); ok {
		return st.Uid
	}
	return info.Sys().(*syscall.Stat_t).Uid
}

// openRegularFile opens name below root if it is regular and passes the Unix
// owner-directory check below. It fails with errNotRegularFile or
// errAnotherUsersFile otherwise. The files the import reads may have been written by their owner, who can
// make one a FIFO (mkfifo; rsync -a copies them), and opening a FIFO for reading waits
// until something opens it for writing: the run would never finish, and cancelling it
// would not end the wait. The file is opened with O_NONBLOCK to avoid that FIFO writer
// wait, and the open file is checked, so a file replaced since a stat or directory
// listing cannot get past the check. A regular file is then read in blocking mode, as
// os.Open reads it.
//
// The owner can also make a name a hard link, which root cannot tell from the file's
// first name, to a file elsewhere on the same file system, one they cannot read where
// the system lets them link it (BSD and macOS do, as Linux does with
// fs.protected_hardlinks = 0). The import runs with privileges the owner lacks, so any
// file without read bits set in all three Unix DAC classes (0o444) must pass
// checkNamedByOwner; Unix evaluates owner, group, and other classes in
// first-match order, so 0o004 alone (e.g. 0604 or 0044) still denies group members or
// the owner. A link count is no test: Dovecot copies a message between folders as a
// hard link (maildir_copy_with_hardlinks), and cp -al backups link every file.
func openRegularFile(root *os.Root, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = &fs.PathError{Op: "open", Path: name, Err: errNotRegularFile}
	}
	if err == nil && info.Mode().Perm()&0o444 != 0o444 {
		err = checkNamedByOwner(root, name, info)
	}
	if err == nil {
		var conn syscall.RawConn
		if conn, err = file.SyscallConn(); err == nil {
			cerr := conn.Control(func(fd uintptr) { err = syscall.SetNonblock(int(fd), false) })
			if cerr != nil {
				err = cerr
			}
		}
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// checkNamedByOwner refuses info, the file openRegularFile opened as name below root,
// with errAnotherUsersFile unless the directory that actually holds the resolved file
// belongs to the file's owner, grants neither group nor other write access (0o022 == 0),
// and (for non-root owners) info grants owner read access (0o400). Group members with
// write access can also add a name, including a hard link. This checks Unix UID and
// mode bits, not access granted through filesystem ACLs.
//
// The root's own owner says nothing: --maildir-path, or the --sieve file's directory,
// may be a directory of root's that anyone may write into (/tmp), and a maildir
// extracted as root into a directory root made keeps its owner's files below it.
// Components are walked from root by descriptor (Lstat, Readlink, OpenRoot),
// requiring the final entry to be the file opened so a directory or entry
// replaced meanwhile cannot vouch for it. Any symbolic link along the path must stay
// strictly below the directory holding that link (no absolute or .. segments), live in
// a directory without group or other write access, and belong (together with its
// directory) to root or to the file's owner — allowing Pigeonhole's
// ~/.dovecot.sieve -> sieve/<name>.sieve under either a user-owned or root-owned home
// directory while checking the target sieve/ directory itself.
func checkNamedByOwner(root *os.Root, name string, info fs.FileInfo) error {
	refuse := func(reason string) error {
		return &fs.PathError{
			Op:   "open",
			Path: name,
			Err:  fmt.Errorf("%w: %s, and not everyone may read it", errAnotherUsersFile, reason),
		}
	}
	unwrap := func(err error) error {
		if cause := errors.Unwrap(err); cause != nil {
			return cause
		}
		return err
	}

	clean := filepath.Clean(name)
	if !filepath.IsLocal(clean) || clean == "." {
		return refuse("it is not found below the directory that holds its name")
	}
	sep := string(filepath.Separator)
	parts := strings.Split(clean, sep)

	curDir := root
	ownCur := false
	defer func() {
		if ownCur {
			curDir.Close()
		}
	}()

	const maxSymlinks = 8
	uid := fileUID(info)
	symlinks := 0
	followedLink := false

	for len(parts) > 0 {
		curDirInfo, err := curDir.Stat(".")
		if err != nil {
			return err
		}
		seg, rest := parts[0], parts[1:]
		linfo, err := curDir.Lstat(seg)
		if err != nil {
			return refuse(fmt.Sprintf("it is not found below the directory that holds its name (%v)", unwrap(err)))
		}

		if linfo.Mode()&fs.ModeSymlink != 0 {
			symlinks++
			if symlinks > maxSymlinks {
				return refuse("too many symbolic links hold its name")
			}
			if curDirInfo.Mode().Perm()&0o022 != 0 {
				return refuse("group or others may write into the directory that holds it")
			}
			target, err := curDir.Readlink(seg)
			if err != nil {
				return refuse(fmt.Sprintf("it is not found below the directory that holds its name (%v)", unwrap(err)))
			}
			if target == "" || strings.HasPrefix(target, sep) {
				return refuse("it is not found below the directory that holds its name")
			}
			rawTarget := strings.Split(target, sep)
			targetParts := make([]string, 0, len(rawTarget))
			for _, p := range rawTarget {
				switch p {
				case "", ".":
					continue
				case "..":
					return refuse("it is not found below the directory that holds its name")
				default:
					targetParts = append(targetParts, p)
				}
			}
			if len(targetParts) == 0 {
				return refuse("it is not found below the directory that holds its name")
			}
			if dirUID := fileUID(curDirInfo); dirUID != 0 && dirUID != uid {
				return refuse(fmt.Sprintf("it belongs to uid %d, the directory that holds its link to uid %d", uid, dirUID))
			}
			if linkUID := fileUID(linfo); linkUID != 0 && linkUID != uid {
				return refuse(fmt.Sprintf("it belongs to uid %d, the link that names it to uid %d", uid, linkUID))
			}
			parts = append(targetParts, rest...)
			followedLink = true
			continue
		}

		if len(rest) == 0 {
			switch {
			case !os.SameFile(linfo, info):
				return refuse("it was replaced while it was opened")
			case curDirInfo.Mode().Perm()&0o022 != 0:
				return refuse("group or others may write into the directory that holds it")
			case uid != fileUID(curDirInfo):
				return refuse(fmt.Sprintf("it belongs to uid %d, the directory that holds it to uid %d", uid, fileUID(curDirInfo)))
			case uid != 0 && info.Mode().Perm()&0o400 == 0:
				return refuse("its owner may not read it")
			default:
				return nil
			}
		}

		if !linfo.IsDir() {
			return refuse("it was replaced while it was opened")
		}
		if followedLink {
			if curDirInfo.Mode().Perm()&0o022 != 0 {
				return refuse("group or others may write into the directory that holds it")
			}
			if dirUID := fileUID(curDirInfo); dirUID != 0 && dirUID != uid {
				return refuse(fmt.Sprintf("it belongs to uid %d, a directory on its link path to uid %d", uid, dirUID))
			}
		}
		nextDir, err := curDir.OpenRoot(seg)
		if err != nil {
			return refuse(fmt.Sprintf("it is not found below the directory that holds its name (%v)", unwrap(err)))
		}
		nextInfo, err := nextDir.Stat(".")
		if err != nil {
			nextDir.Close()
			return err
		}
		if !os.SameFile(linfo, nextInfo) {
			nextDir.Close()
			return refuse("it was replaced while it was opened")
		}
		if ownCur {
			curDir.Close()
		}
		curDir = nextDir
		ownCur = true
		parts = rest
	}
	return refuse("it was replaced while it was opened")
}

// maxImportRootLinks bounds the symbolic links openImportRoot follows, as
// filepath.EvalSymlinks does.
const maxImportRootLinks = 255

// openImportRoot opens the directory at path, --maildir-path or the directory of the
// --sieve file, as the root the import reads through. The import often runs as root,
// and a user can make an entry of their home directory (~/Maildir, ~/sieve) a symbolic
// link to any directory the import can read, such as another user's maildir, which
// would then be read into the account named by --email. So a link on the way is
// followed only when it belongs to root, to the user the import runs as, or to the
// owner of the directory it leads to, as a link a user made to a directory of their
// own does. A link of root or of that user leads only where that user could name
// directly, as maildirCacheLinkRule trusts them. Any other link is refused, naming it,
// so the operator can name the directory itself. The owner of a link says who made
// it, not who gave it its name: where users may hard-link a file they do not own, a
// link with more than one name is refused too, and a link of that user, when it is
// not root, is followed only from a directory of root or of that user that nobody
// else may write, sticky or not, below directories no other user can rename entries
// in (renamableParent): nobody else can then have moved or hard-linked it into place.
//
// path is walked a component at a time by descriptor from the file system root (a
// relative one from the working directory), as the system resolves it: a ".." after a
// link goes up from the link's target. The directories on the way are opened for
// search only (openSearchDir), so, as for an open by path, the user running the import
// needs only search permission on them. The root is then opened by the name the walk
// reached it by, which has no link in it, and returned only if it is the directory the
// walk checked, so an entry replaced meanwhile cannot change what is read through it.
func openImportRoot(path string) (*os.Root, error) {
	return openLinkCheckedRoot(path, walkExisting)
}

// openExportRoot opens the directory at path, --maildir-path of an export, as the root
// the export writes every message and metadata file through, under openImportRoot's
// rule for the links on the way: an export into a user's maildir in place also often
// runs as root, and would write the account's mail into the directory the user's link
// chooses. The directories missing on the way are created, as os.MkdirAll creates
// them, once every link on the way has been checked: only names of path itself are
// created, never one that a link's target names (os.MkdirAll does not create through a
// link that leads nowhere either). So a link that is refused leaves nothing created.
// As for openImportRoot, the directories above need only be searchable, and one a
// directory is created in writable, as for os.MkdirAll.
func openExportRoot(path string) (*os.Root, error) {
	return openLinkCheckedRoot(path, walkCreate)
}

// openExportPreviewRoot is openExportRoot for the export's dry run, which creates
// nothing. Where openExportRoot would start creating the directories missing on the
// way, once every link on the way is checked, it returns a nil root and no error: the
// target does not exist, so it holds no cache and every message is new. Anything else
// fails as it fails openExportRoot, a link the export refuses included, so a dry run
// never reads a directory the export would not write into.
func openExportPreviewRoot(path string) (*os.Root, error) {
	return openLinkCheckedRoot(path, walkPreview)
}

// rootWalk is what openLinkCheckedRoot does with a name of its path that is missing.
type rootWalk int

const (
	walkExisting rootWalk = iota // fail (openImportRoot)
	walkCreate                   // create it, once every link is checked (openExportRoot)
	walkPreview                  // return no root, once every link is checked (openExportPreviewRoot)
)

// openLinkCheckedRoot is openImportRoot, openExportRoot or openExportPreviewRoot, as
// mode says.
func openLinkCheckedRoot(path string, mode rootWalk) (*os.Root, error) {
	sep := string(filepath.Separator)
	euid := uint32(geteuid())
	given := path
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		path = wd + sep + path
	}

	// A step is a name to walk to, which may be missing when create says so (and is
	// then created, or ends a preview), or, after the target of a link that is
	// neither root's nor the running user's, the check that the directory the target
	// reached belongs to the link's owner.
	type step struct {
		name    string
		create  bool
		link    string
		linkUID uint32
	}
	split := func(p string) []step {
		var steps []step
		for _, name := range strings.Split(p, sep) {
			if name != "" && name != "." {
				steps = append(steps, step{name: name})
			}
		}
		return steps
	}

	// dirs are the descriptors of the directories walked to, dirs[0] the file system
	// root; resolved names the last of them, with no link in it.
	var dirs []int
	var resolved string
	closeDirs := func() {
		for _, dir := range dirs {
			unix.Close(dir)
		}
		dirs = nil
	}
	defer closeDirs()
	restart := func() error {
		closeDirs()
		top, err := openSearchDir(unix.AT_FDCWD, sep)
		if err != nil {
			return &fs.PathError{Op: "open", Path: sep, Err: err}
		}
		dirs, resolved = []int{top}, sep
		return nil
	}
	if err := restart(); err != nil {
		return nil, err
	}

	steps := split(path)
	for i := range steps {
		steps[i].create = mode != walkExisting
	}
	// missing are, with create, the names of path from the first one that does not
	// exist: nothing below it exists to be checked, and a ".." after it goes back to
	// the directory that holds it. They are created (mkdir) once the rest of path is
	// checked, so a link the walk refuses leaves nothing created; a preview stops at
	// the first of them that is still missing then.
	var missing []step
	mkdir := false
	links := 0
	for len(steps) > 0 || len(missing) > 0 {
		if len(steps) == 0 {
			steps, missing, mkdir = missing, nil, true
		}
		st := steps[0]
		steps = steps[1:]
		if len(missing) > 0 {
			if st.name == ".." {
				missing = missing[:len(missing)-1]
			} else {
				missing = append(missing, st)
			}
			continue
		}
		cur := dirs[len(dirs)-1]
		switch {
		case st.link != "":
			info, err := fstatDir(cur, resolved)
			if err != nil {
				return nil, &fs.PathError{Op: "stat", Path: resolved, Err: err}
			}
			if uid := fileUID(info); uid != st.linkUID {
				return nil, fmt.Errorf("refusing %s: %s is a symbolic link of uid %d to %s, a directory of uid %d, and a link is followed only if it belongs to root, to the user this runs as (uid %d) or to the owner of the directory it leads to; name that directory instead", given, st.link, st.linkUID, resolved, uid, euid)
			}
			continue
		case st.name == "..":
			if len(dirs) > 1 {
				unix.Close(cur)
				dirs = dirs[:len(dirs)-1]
				resolved = filepath.Dir(resolved)
			}
			continue
		}

		name := filepath.Join(resolved, st.name)
		info, err := lstatAt(cur, st.name)
		if st.create && errors.Is(err, fs.ErrNotExist) {
			if !mkdir {
				missing = append(missing, st)
				continue
			}
			if mode == walkPreview {
				return nil, nil
			}
			mkdirErr := ignoringEINTR(func() error { return unix.Mkdirat(cur, st.name, 0755) })
			if mkdirErr != nil && mkdirErr != unix.EEXIST {
				return nil, &fs.PathError{Op: "mkdir", Path: name, Err: mkdirErr}
			}
			info, err = lstatAt(cur, st.name)
		}
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if links++; links > maxImportRootLinks {
				return nil, &fs.PathError{Op: "open", Path: given, Err: syscall.ELOOP}
			}
			target, err := readlinkAt(cur, st.name)
			if err != nil {
				return nil, &fs.PathError{Op: "readlink", Path: name, Err: err}
			}
			// The owner checked must be that of the link the target was read from.
			again, err := lstatAt(cur, st.name)
			if err != nil || !sameStat(info, again) {
				return nil, fmt.Errorf("refusing %s: %s was replaced while it was opened", given, name)
			}
			// The owner says who made the link, not who gave it this name: where users
			// may hard-link a file they do not own (hardLinksProtected), alice can name
			// root's /var/mail/bob, or bob's own link to his maildir, ~/Maildir.
			// Only the names the link has now are seen: one alice made earlier has
			// a single name again once /var/mail/bob is removed, or bob replaces his
			// link, and is then followed as its owner's. For root's and the target
			// owner's links that residual stays (only the running user's links are
			// also checked for who may write the directory holding them, below); the
			// operator can name the directory itself instead (docs/IMPORT_EXPORT.md,
			// section 3).
			if nlink := uint64(again.st.Nlink); nlink > 1 && !hardLinksProtected() {
				return nil, fmt.Errorf("refusing %s: %s is a symbolic link with %d names, and on this system any user may have given it this one with a hard link; name the directory it leads to instead", given, name, nlink)
			}
			next := split(target)
			switch uid := fileUID(again); {
			case uid == 0:
			case uid == euid:
				// A link of the user this runs as, not root, is trusted as leading
				// only where that user could name directly, which holds only if that
				// user also gave it this name (#1868). Another user who can rename an
				// entry of a directory above the one holding it may have put a
				// directory of their own there: the rule maildirCacheLinkRule applies
				// above the cache's directory (renamableParent). One who can create
				// an entry in the directory holding it may have moved the link there
				// with rename(2) from a directory they can write, or, where hard
				// links are not protected, given it a second name there that has a
				// single name again once the operator removes the first. The sticky
				// bit (/tmp) keeps others from renaming an entry they do not own, not
				// from creating one, so that directory may be writable by its owner
				// only, as checkNamedByOwner requires of a directory holding a link.
				parent, owner, perm, err := renamableParent(name, int(euid))
				if err == nil && parent == "" {
					if owner, perm, err = directoryOwnerAndMode(resolved); err == nil && perm&0o022 != 0 {
						parent = resolved
					}
				}
				if err != nil {
					return nil, fmt.Errorf("refusing %s: failed to check the directories holding the symbolic link %s: %w", given, name, err)
				}
				if parent == resolved {
					return nil, fmt.Errorf("refusing %s: %s is a symbolic link of the user this runs as (uid %d), but users other than root and uid %d can create entries in %s, the directory holding it (owner uid %d, mode %04o), and so may have given it this name; name the directory it leads to instead", given, name, euid, euid, parent, owner, perm)
				}
				if parent != "" {
					return nil, fmt.Errorf("refusing %s: %s is a symbolic link of the user this runs as (uid %d), but users other than root and uid %d can rename entries in %s, on its path (owner uid %d, mode %04o), and so may have given it this name; name the directory it leads to instead", given, name, euid, euid, parent, owner, perm)
				}
				// The pathname checks may have inspected a replacement after this
				// walk opened a directory. Apply the same rule to the pinned
				// ancestry that supplied the link, not just its current name.
				for at, label := len(dirs)-1, resolved; at >= 0; at, label = at-1, filepath.Dir(label) {
					info, err := fstatDir(dirs[at], label)
					if err != nil {
						return nil, fmt.Errorf("refusing %s: failed to check the opened directory holding symbolic link %s: %w", given, name, err)
					}
					owner := fileUID(info)
					writable := info.Mode().Perm()&0o022 != 0
					stickyAncestor := at < len(dirs)-1 && info.Mode()&os.ModeSticky != 0
					if (owner != 0 && owner != euid) || (writable && !stickyAncestor) {
						return nil, fmt.Errorf("refusing %s: %s is a symbolic link of the user this runs as (uid %d), but its opened directory ancestry at %s permits another user to name it (owner uid %d, mode %04o); name the directory it leads to instead", given, name, euid, label, owner, info.Mode().Perm())
					}
				}
			default:
				next = append(next, step{link: name, linkUID: uid})
			}
			steps = append(next, steps...)
			if filepath.IsAbs(target) {
				if err := restart(); err != nil {
					return nil, err
				}
			}
			continue
		}
		if !info.IsDir() {
			return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
		}
		// The walk goes on from the directory opened here, not from the one lstatted:
		// the open does not follow a link, and every later check looks at what it
		// opened. The two differ at an automount point that is not mounted yet, which
		// lstats as the directory that triggers the mount (stat does not mount, the
		// open of a directory does), and the open reaches the directory a walk by
		// path reaches. A directory renamed in between is walked as if renamed before.
		dir, err := openSearchDir(cur, st.name)
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		dirs = append(dirs, dir)
		resolved = name
	}

	// Only the root itself must be readable: it is opened by its name, and the name
	// must still lead to the directory the walk checked, which dirs still holds open.
	checked, err := fstatDir(dirs[len(dirs)-1], resolved)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: resolved, Err: err}
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return nil, err
	}
	if info, err := root.Stat("."); err != nil || !sameFileID(checked, info) {
		root.Close()
		return nil, fmt.Errorf("refusing %s: %s was replaced while it was opened", given, resolved)
	}
	return root, nil
}

// readMaildirDir is os.ReadDir through the maildir root (openMaildirFile). Only a
// directory opens: with O_DIRECTORY anything else fails before it is opened, so a
// FIFO does not wait for a writer (openRegularFile).
func (i *Importer) readMaildirDir(path string) ([]os.DirEntry, error) {
	name, err := i.maildirName(path)
	if err != nil {
		return nil, err
	}
	return maildirFS{i.root}.ReadDir(name)
}

// maildirFS is the maildir root as an fs.FS, for the scan's fs.WalkDir. ReadDir lists
// a directory through an O_DIRECTORY open, which fails on anything else before it is
// opened, so a FIFO the maildir's owner swaps in does not wait for a writer.
type maildirFS struct{ root *os.Root }

func (m maildirFS) Open(name string) (fs.File, error) { return m.root.FS().Open(name) }

func (m maildirFS) Stat(name string) (fs.FileInfo, error) { return m.root.Stat(name) }

func (m maildirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	dir, err := m.root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, err
}

// statMaildir is os.Stat of path, below the maildir, through the root: once the root
// is open, the maildir's owner may make --maildir-path lead to another directory.
func (i *Importer) statMaildir(path string) (fs.FileInfo, error) {
	name, err := i.maildirName(path)
	if err != nil {
		return nil, err
	}
	return i.root.Stat(name)
}

// maildirName returns the name of path below the maildir root. A path the cache holds
// from a run given another spelling of the maildir (a link to it, or the directory a
// link names) is named by its resolved directory against the checked root, never by
// re-resolving the live maildirPath; the root still decides what the name reaches.
func (i *Importer) maildirName(path string) (string, error) {
	if name, err := filepath.Rel(filepath.Clean(i.maildirPath), path); err == nil && filepath.IsLocal(name) {
		return name, nil
	}
	if i.root != nil && i.root.Name() != "" {
		if name, err := filepath.Rel(filepath.Clean(i.root.Name()), path); err == nil && filepath.IsLocal(name) {
			return name, nil
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	resolvedPath := filepath.Join(dir, filepath.Base(abs))
	if i.root != nil && i.root.Name() != "" {
		if name, err := filepath.Rel(filepath.Clean(i.root.Name()), resolvedPath); err == nil && filepath.IsLocal(name) {
			return name, nil
		}
		if rootInfo, err := i.root.Stat("."); err == nil {
			if evalRoot, err := filepath.EvalSymlinks(i.root.Name()); err == nil {
				if evalInfo, statErr := os.Stat(evalRoot); statErr == nil && sameFileID(rootInfo, evalInfo) {
					if name, err := filepath.Rel(evalRoot, resolvedPath); err == nil && filepath.IsLocal(name) {
						return name, nil
					}
				}
			}
		}
		return "", fmt.Errorf("%s is not below the maildir %s", path, i.maildirPath)
	}
	root, err := filepath.Abs(i.maildirPath)
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		return "", err
	}
	if name, err := filepath.Rel(root, resolvedPath); err == nil && filepath.IsLocal(name) {
		return name, nil
	}
	return "", fmt.Errorf("%s is not below the maildir %s", path, i.maildirPath)
}

// isMaildirFolder checks if the directory name in fsys is a valid maildir folder.
func isMaildirFolder(fsys fs.FS, name string) bool {
	// A maildir folder is one that holds messages: cur/ or new/. tmp/ is where a
	// writer stages files and is routinely absent from copies (rsync --exclude tmp,
	// backups); requiring it silently skipped whole folders of mail.
	_, errCur := fs.Stat(fsys, pathpkg.Join(name, "cur"))
	_, errNew := fs.Stat(fsys, pathpkg.Join(name, "new"))
	if errors.Is(errCur, fs.ErrNotExist) && errors.Is(errNew, fs.ErrNotExist) {
		return false
	}
	if _, errTmp := fs.Stat(fsys, pathpkg.Join(name, "tmp")); errors.Is(errTmp, fs.ErrNotExist) {
		logger.Info("Maildir folder has no tmp/ directory; importing it anyway", "folder", name)
	}
	return true
}

// isMaildirMessageDir reports whether name is one of a maildir folder's message
// directories, which hold message files and never a folder.
func isMaildirMessageDir(name string) bool {
	switch name {
	case "cur", "new", "tmp":
		return true
	}
	return false
}

// fileToProcess is a struct to send file info to worker goroutines for processing.
type fileToProcess struct {
	path        string
	filename    string
	mailboxName string
}

type maildirFileKey struct {
	filename string
	mailbox  string
}

// scanMaildir scans the maildir path and populates the SQLite database.
func (i *Importer) scanMaildir() error {
	// Ensure path is clean and safe
	cleanPath := filepath.Clean(i.maildirPath)
	// Everything below is reached through the root openImportRoot checked: the path
	// may lead to another directory by now.
	fsys := maildirFS{i.root}

	// First, validate that the root path is a valid maildir
	if !isMaildirFolder(fsys, ".") {
		// Check if there's a Maildir subdirectory (common mistake)
		possibleMaildir := filepath.Join(cleanPath, "Maildir")
		if isMaildirFolder(fsys, "Maildir") {
			return fmt.Errorf("path '%s' is not a valid maildir root.\nDid you mean to use '%s' instead?\nThe path should point directly to a maildir (containing cur/ or new/)", cleanPath, possibleMaildir)
		}

		// Check for other common maildir subdirectories
		entries, err := fsys.ReadDir(".")
		if err == nil {
			var suggestions []string
			for _, entry := range entries {
				if entry.IsDir() {
					if isMaildirFolder(fsys, entry.Name()) {
						suggestions = append(suggestions, filepath.Join(cleanPath, entry.Name()))
					}
				}
			}
			if len(suggestions) > 0 {
				return fmt.Errorf("path '%s' is not a valid maildir root.\nFound possible maildir(s): %s\nThe path should point directly to a maildir (containing cur/ or new/)", cleanPath, strings.Join(suggestions, ", "))
			}
		}

		return fmt.Errorf("path '%s' is not a valid maildir root (must contain cur/ or new/)", cleanPath)
	}

	// The walk starts at the root, the directory the path named when it was checked,
	// and never follows a symbolic link below it. It reports every path below the path
	// given, which mailbox names, keywords and uidlists are resolved against.

	// --- Parallel Processing Setup ---
	var wg sync.WaitGroup
	// This channel will be used by the producer (the walk) to send files to consumers (workers).
	filesToProcess := make(chan fileToProcess, i.jobs*10) // Buffered channel

	var refusedMu sync.Mutex
	refusedFiles := make(map[maildirFileKey]struct{})
	// refuse reports a file the scan drops, once, and leaves it out of this run's
	// import: a cache row an earlier run left for it would otherwise be read again
	// and the file reported a second time. Refusals apply only to this run.
	// Deleting a prior cache row would also lose a successful legacy import's
	// SHA-256 identity and duplicate it under BLAKE3 if a later run raises the limit
	// again.
	refuse := func(file fileToProcess, reason string) {
		logger.Warn("Refusing message", "path", file.path, "reason", reason)
		i.recordFailedPath(file.path, reason)
		atomic.AddInt64(&i.failedMessages, 1)
		refusedMu.Lock()
		refusedFiles[maildirFileKey{file.filename, file.mailboxName}] = struct{}{}
		refusedMu.Unlock()
	}

	// Start worker goroutines
	for w := 0; w < i.jobs; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for file := range filesToProcess {
				if i.isSharedNamespaceRoot(file.mailboxName) {
					refuse(file, fmt.Sprintf("folder maps to the shared namespace root %q, which holds no messages; import it under another name", file.mailboxName))
					continue
				}

				// Use streaming hash function
				// Every file the scan drops is reported by path at the end: a message that
				// never reaches the cache is otherwise invisible to every later count.
				hash, size, err := i.hashMaildirFile(file.path)
				if errors.Is(err, errMessageTooLarge) {
					refuse(file, fmt.Sprintf("invalid message: %v", err))
					continue
				}
				if err != nil {
					refuse(file, fmt.Sprintf("read/hash error: %v", err))
					continue
				}

				// Validate message
				if err := i.validateMessage(size); err != nil {
					refuse(file, fmt.Sprintf("invalid message: %v", err))
					continue
				}

				// Always store in SQLite database for tracking
				// Try to insert, relying on unique constraints to prevent duplicates
				// This operation is thread-safe with the "sqlite" driver.
				_, err = i.sqliteDB.Exec("INSERT OR IGNORE INTO messages (path, filename, hash, size, mailbox) VALUES (?, ?, ?, ?, ?)",
					file.path, file.filename, hash, size, file.mailboxName)
				if err != nil {
					refuse(file, fmt.Sprintf("cache insert error: %v", err))
					continue
				}
			}
		}()
	}

	// --- Filesystem Walk (Producer) ---
	var walkErr error
	if i.options.PathsFile != "" {
		walkErr = i.processPathsFile(cleanPath, filesToProcess)
	} else {
		// The walk lists a directory through an O_DIRECTORY open (maildirFS.ReadDir),
		// which fails on anything else before opening it. filepath.Walk opened a folder
		// it had lstatted with a blocking open, and the maildir's owner can swap the
		// folder for a FIFO in between with one rename: the open waited for a writer
		// and the scan never returned. A folder swapped away is a scan error, as any
		// folder that cannot be listed is.
		walkErr = fs.WalkDir(fsys, ".", func(walked string, entry fs.DirEntry, err error) error {
			select {
			case <-i.ctx.Done():
				return i.ctx.Err() // Stop walking if context is cancelled.
			default:
			}
			if err != nil {
				return err
			}
			path := filepath.Join(cleanPath, filepath.FromSlash(walked))

			// A folder below the root that is a symbolic link is not followed either: a
			// link to a folder of the same maildir is an alias (dsync skips those too),
			// and one pointing elsewhere would have the import read outside the path it
			// was given. It is named, so its mail is never left out without a word; so is
			// a link whose target cannot be read within the maildir (one out of it, or
			// to a volume that is not mounted), which may be a folder too: the target
			// is looked up through the root, not by the path. cur/, new/ and tmp/ and
			// the message files in them are not folders: they are read through the
			// maildir root (openMaildirFile), which follows a link only within the
			// maildir. A cur/ or new/ it does not read is named below, and a message
			// file it does not read is refused by path.
			if entry.Type()&os.ModeSymlink != 0 {
				parent := pathpkg.Dir(walked)
				// The root itself may be named cur, new or tmp; only a message
				// directory below it makes this entry a message rather than a folder.
				inMessageDir := parent != "." && isMaildirMessageDir(pathpkg.Base(parent))
				if !isMaildirMessageDir(entry.Name()) && !inMessageDir {
					if target, statErr := fsys.Stat(walked); statErr != nil {
						logger.Warn("Skipping maildir entry: it is a symbolic link whose target cannot be read within the maildir", "path", path, "error", statErr)
					} else if target.IsDir() {
						logger.Warn("Skipping maildir folder: it is a symbolic link, which the import does not follow", "path", path)
					}
				}
				return nil
			}

			// We are looking for directories that are maildir folders.
			if !entry.IsDir() {
				return nil
			}

			// Security check: ensure path is within maildir. filepath.Rel rejects
			// sibling-prefix bypasses (e.g. /srv/maildir-evil vs /srv/maildir) that a
			// strings.HasPrefix check would allow.
			if rel, relErr := filepath.Rel(cleanPath, filepath.Clean(path)); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("path outside maildir: %s", path)
			}

			// Check if this directory is a maildir folder
			if !isMaildirFolder(fsys, walked) {
				// This is not a maildir folder, continue walking.
				return nil
			}

			// Determine mailbox name
			relPath, err := filepath.Rel(cleanPath, path)
			if err != nil {
				return fmt.Errorf("could not get relative path for %s: %w", path, err)
			}

			mailboxName, err := i.resolveMailboxName(path)
			if err != nil {
				logger.Info("Warning: Skipping maildir folder", "path", relPath, "error", err)
				return nil
			}

			logger.Info("Processing maildir folder", "path", relPath, "mailbox", mailboxName, "has_delimiter", strings.Contains(mailboxName, "/"))

			// Check if this mailbox should be imported
			if !i.shouldImportMailbox(mailboxName) {
				logger.Info("Skipping mailbox (filtered)", "mailbox", mailboxName)
				return nil
			}

			// This is a maildir folder, process the messages within it.
			// Only scan 'cur' and 'new' directories (skip 'tmp' as it contains incomplete messages)
			for _, subDir := range []string{"cur", "new"} {
				messages, err := i.readMaildirDir(filepath.Join(path, subDir))
				if os.IsNotExist(err) {
					// A folder may hold only one of cur/ and new/ (isMaildirFolder).
					logger.Info("Failed to read directory", "path", filepath.Join(path, subDir), "error", err)
					continue
				}
				if err != nil {
					// One that exists and is not read (a link out of the maildir, no
					// permission) leaves its messages out of the import: name it.
					logger.Warn("Skipping maildir message directory: it cannot be read", "path", filepath.Join(path, subDir), "error", err)
					continue
				}

				for _, message := range messages {
					if message.IsDir() || !isValidMaildirMessage(message.Name()) {
						continue
					}

					file := fileToProcess{
						path:        filepath.Join(path, subDir, message.Name()),
						filename:    message.Name(),
						mailboxName: mailboxName,
					}
					// A FIFO, socket or device is refused without being opened, as
					// opening one may act on the device. A symbolic link is opened,
					// which refuses it unless it names a regular file (openMaildirFile).
					if typ := message.Type(); typ&os.ModeSymlink == 0 && !typ.IsRegular() {
						refuse(file, errNotRegularFile.Error())
						continue
					}
					filesToProcess <- file
				}
			}

			// Parse dovecot-uidlist if preserving UIDs
			if i.options.PreserveUIDs {
				uidList, err := parseDovecotUIDListFile(i.openMaildirFile(filepath.Join(path, "dovecot-uidlist")))
				if err != nil {
					logger.Info("Warning: Failed to parse dovecot-uidlist", "path", path, "error", err)
				} else if uidList != nil {
					i.dovecotUIDLists[path] = uidList
					logger.Info("Loaded dovecot-uidlist", "mailbox", mailboxName,
						"uidvalidity", uidList.UIDValidity, "next_uid", uidList.NextUID, "mappings", len(uidList.UIDMappings))
				}
			}

			// Do not skip the directory, so we can find nested maildir folders.
			return nil
		})
	}

	// Close the channel to signal workers that there are no more files.
	close(filesToProcess)

	// Wait for all workers to finish processing.
	wg.Wait()
	i.scanRefused = refusedFiles

	return walkErr
}

// syncMailboxState ensures mailboxes exist and have correct UIDVALIDITY
func (i *Importer) syncMailboxState() error {
	var firstErr error
	user := i.user

	for path, uidList := range i.dovecotUIDLists {
		if uidList == nil {
			continue
		}

		mailboxName, err := i.resolveMailboxName(path)
		if err != nil {
			logger.Info("Warning: Failed to resolve mailbox name for state sync", "path", path, "error", err)
			continue
		}

		if !i.shouldImportMailbox(mailboxName) || i.isSharedNamespaceRoot(mailboxName) {
			continue
		}

		// Get or create the mailbox. A dry run only looks it up, among the account's own
		// mailboxes as getOrCreateMailbox does: a same-named mailbox another owner shares
		// with the account is not the one the import would change.
		var mailboxID int64
		if i.options.DryRun {
			mailboxID, err = i.rdb.GetOwnedMailboxIDByNameWithRetry(i.ctx, user.AccountID(), mailboxName)
			if errors.Is(err, consts.ErrMailboxNotFound) {
				logger.Info("DRY RUN: Would create mailbox with the Dovecot UIDVALIDITY", "mailbox", mailboxName,
					"uidvalidity", uidList.UIDValidity)
				continue
			}
		} else {
			var mailbox *db.DBMailbox
			if mailbox, err = i.getOrCreateMailbox(i.ctx, user.AccountID(), mailboxName); err == nil {
				mailboxID = mailbox.ID
			}
		}
		if err != nil {
			logger.Info("Warning: Failed to get/create mailbox for state sync", "mailbox", mailboxName, "error", err)
			continue
		}

		if err := i.syncMailboxUIDs(mailboxID, mailboxName, uidList); err != nil {
			logger.Warn("Failed to sync mailbox UID state", "mailbox", mailboxName, "error", err)
			if firstErr == nil {
				firstErr = fmt.Errorf("sync mailbox %q: %w", mailboxName, err)
			}
		}
	}

	return firstErr
}

// syncMailboxUIDs initializes an empty mailbox to the Dovecot sequence before
// importing its first message, which may have no preserved UID.
func (i *Importer) syncMailboxUIDs(mailboxID int64, name string, list *DovecotUIDList) error {
	highest := max(int64(list.NextUID)-1, 0)
	var current uint32
	var hasMessages bool
	pool := i.rdb.GetOperationalDatabase().GetWritePool()
	err := pgx.BeginTxFunc(i.ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		query := `SELECT uid_validity FROM mailboxes WHERE id = $1 AND deleted_at IS NULL`
		if !i.options.DryRun {
			query += " FOR UPDATE"
		}
		err := tx.QueryRow(i.ctx, query, mailboxID).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return consts.ErrMailboxNotFound
		}
		if err != nil {
			return err
		}
		if current == list.UIDValidity {
			// The mailbox already has Dovecot's UIDVALIDITY, from an earlier import.
			// Keep its highest UID at or above Dovecot's: a message that cannot keep
			// its UID (not in the uidlist, or its UID is taken) then gets one above
			// every UID the uidlist may still bring, instead of taking the UID of a
			// message imported later.
			if i.options.DryRun {
				return nil
			}
			_, err := tx.Exec(i.ctx, `
				UPDATE mailboxes SET highest_uid = GREATEST(highest_uid, $2)
				WHERE id = $1 AND deleted_at IS NULL AND highest_uid < $2
			`, mailboxID, highest)
			return err
		}

		// A writer we waited for may have appended the first message. Read
		// with a fresh snapshot after taking its lock, in a separate statement.
		// Expunged rows count: they hold their UIDs until the cleaner purges
		// them, so a highest_uid set below them makes every delivery ask for a
		// UID that is taken.
		err = tx.QueryRow(i.ctx, `
			SELECT EXISTS (SELECT 1 FROM messages WHERE mailbox_id = $1)
		`, mailboxID).Scan(&hasMessages)
		if err != nil || hasMessages || i.options.DryRun {
			return err
		}
		tag, err := tx.Exec(i.ctx, `
			UPDATE mailboxes SET uid_validity = $2, highest_uid = $3
			WHERE id = $1 AND deleted_at IS NULL
		`, mailboxID, list.UIDValidity, highest)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return consts.ErrMailboxNotFound
		}
		return nil
	})
	if err != nil || current == list.UIDValidity {
		return err
	}
	if hasMessages {
		logger.Info("Warning: Mailbox not empty and UIDVALIDITY mismatch - cannot safely update",
			"mailbox", name, "current", current, "dovecot", list.UIDValidity)
		return nil
	}
	message := "Updated UIDVALIDITY and highest_uid"
	if i.options.DryRun {
		message = "DRY RUN: Would update UIDVALIDITY and highest_uid"
	}
	logger.Info(message, "mailbox", name, "old_uidvalidity", current,
		"new_uidvalidity", list.UIDValidity, "highest_uid", highest)
	return nil
}

// findMovedFile attempts to find a file that has been renamed (e.g. flags changed)
// It looks for a file in the same directory with the same unique ID prefix.
func (i *Importer) findMovedFile(originalPath string) (string, bool) {
	dir := filepath.Dir(originalPath)
	filename := filepath.Base(originalPath)

	// Dovecot Maildir format: unique_id:2,flags
	// We want to match the unique_id part.
	// The separator is usually ":2,".
	parts := strings.SplitN(filename, ":2,", 2)
	if len(parts) != 2 {
		return "", false
	}
	prefix := parts[0] + ":2,"

	entries, err := i.readMaildirDir(dir)
	if err != nil {
		return "", false
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		// Look for a file that starts with the same prefix but has different flags
		if strings.HasPrefix(name, prefix) && name != filename {
			return filepath.Join(dir, name), true
		}
	}

	return "", false
}

// shouldSkipMessage applies date filters
func (i *Importer) shouldSkipMessage(path string) bool {
	if i.options.StartDate == nil && i.options.EndDate == nil {
		return false
	}

	info, err := i.statMaildir(path)
	if err != nil {
		return false
	}

	modTime := info.ModTime()
	if i.options.StartDate != nil && modTime.Before(*i.options.StartDate) {
		return true
	}
	if i.options.EndDate != nil && modTime.After(*i.options.EndDate) {
		return true
	}
	return false
}

// isSharedNamespaceRoot reports whether mailboxName is the shared namespace root
// ("Shared" for "Shared/") while sharing is enabled. The root is a container: IMAP
// refuses to CREATE or SELECT it, so messages imported into it could not be read, and
// as a shared mailbox it cannot be renamed out of the namespace to reach them. The scan
// refuses the messages of such a folder; the root itself is still created as the
// parent of the folders below it.
func (i *Importer) isSharedNamespaceRoot(mailboxName string) bool {
	shared := i.options.SharedMailboxes
	return shared.Enabled &&
		strings.EqualFold(mailboxName, strings.TrimSuffix(shared.NamespacePrefix, string(consts.MailboxDelimiter)))
}

// getOrCreateMailbox returns cached mailbox or fetches/creates it
func (i *Importer) getOrCreateMailbox(ctx context.Context, AccountID int64, name string) (*db.DBMailbox, error) {
	// First, check with a read lock for high concurrency
	i.cacheMu.RLock()
	mailbox, ok := i.mailboxCache[name]
	i.cacheMu.RUnlock()
	if ok {
		return mailbox, nil
	}

	// Not in cache, so acquire a write lock to fetch/create and update the cache
	i.cacheMu.Lock()
	defer i.cacheMu.Unlock()

	// Double-check, in case another goroutine created it while we were waiting for the lock
	if mailbox, ok := i.mailboxCache[name]; ok {
		return mailbox, nil
	}

	// Still not there, so we are responsible for creating it
	// This single call handles both getting and creating, avoiding a redundant lookup.
	// With the shared mailbox config in the context, a name in the shared namespace
	// (and each missing level above it) becomes a shared mailbox the account owns, as
	// `sora-admin mailbox create` makes it; without it, a personal mailbox in the
	// shared namespace, which IMAP then cannot share.
	ctx = context.WithValue(ctx, consts.ConfigContextKey, &config.Config{SharedMailboxes: i.options.SharedMailboxes})
	mailbox, err := i.rdb.GetOrCreateMailboxByNameWithRetry(ctx, AccountID, name)

	if err == nil {
		i.mailboxCache[name] = mailbox // Cache the result
	}
	return mailbox, err
}

// maildirContentReader returns a reader over the message stored in a maildir file: the file
// itself, or its decompression when Dovecot's zlib plugin (mail_compress in 2.4) stored it
// compressed with gz, bz2, lz4 or zstd. Like Dovecot's compression_detect_handler(), it
// goes by the magic bytes, never by the file name. compressed reports whether it
// decompresses. The scan's hash and the upload both read through it, so they always see
// the same bytes. The caller closes content, which hands a zstd decoder back for reuse.
func maildirContentReader(r io.Reader) (content io.ReadCloser, compressed bool, err error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(len(dovecotLZ4Magic)) // the longest magic
	if err != nil && err != io.EOF {
		return nil, false, err
	}

	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, false, fmt.Errorf("failed to create gzip reader: %w", err)
		}
		return zr, true, nil
	case len(magic) >= 10 && bytes.HasPrefix(magic, []byte("BZh")) && magic[3] >= '1' && magic[3] <= '9' &&
		(bytes.Equal(magic[4:10], []byte{0x31, 0x41, 0x59, 0x26, 0x53, 0x59}) ||
			bytes.Equal(magic[4:10], []byte{0x17, 0x72, 0x45, 0x38, 0x50, 0x90})):
		// Require a complete bzip2 block or end-of-stream signature, beyond the
		// four-byte prefix Dovecot checks: a plain message can legitimately start
		// with a header such as "BZh1:".
		return io.NopCloser(bzip2.NewReader(br)), true, nil
	case bytes.HasPrefix(magic, []byte(dovecotLZ4Magic)):
		zr, err := newDovecotLZ4Reader(br)
		if err != nil {
			return nil, false, err
		}
		return io.NopCloser(zr), true, nil
	case bytes.HasPrefix(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := newMaildirZstdReader(br)
		if err != nil {
			return nil, false, fmt.Errorf("failed to create zstd reader: %w", err)
		}
		return zr, true, nil
	// Compressions this tool cannot read must fail loudly: hashing and uploading the
	// compressed bytes as if they were the message would store garbage under a valid-
	// looking hash. xz is what Dovecot 2.2 wrote (2.3 still reads it, 2.4 does not); the
	// LZ4 frame format is not Dovecot's lz4.
	case bytes.HasPrefix(magic, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return nil, false, fmt.Errorf("xz-compressed maildir file is not supported; decompress it first")
	case bytes.HasPrefix(magic, []byte{0x04, 0x22, 0x4d, 0x18}):
		return nil, false, fmt.Errorf("lz4-compressed maildir file is not supported; decompress it first")
	}
	return io.NopCloser(br), false, nil
}

// zstdDecoders holds the zstd decoders of maildir files no one is reading. On the first
// block of a frame a decoder allocates its history, the frame's window and up to 1 MiB
// more, and keeps it across Reset. Dovecot's default level writes a 2 MiB window however
// small the message, so a decoder per file would allocate 3 MiB per message, in the scan
// and again in the upload.
var zstdDecoders sync.Pool

// maildirZstdReader reads one zstd-compressed maildir file through a reused decoder.
type maildirZstdReader struct {
	d *zstd.Decoder
}

func newMaildirZstdReader(r io.Reader) (*maildirZstdReader, error) {
	d, _ := zstdDecoders.Get().(*zstd.Decoder)
	if d == nil {
		// The window, which the decoder holds in memory, is capped at the 128 MiB libzstd
		// (and so Dovecot) decodes by default, ZSTD_WINDOWLOG_LIMIT_DEFAULT. A
		// single-goroutine decoder decodes in the caller's goroutine and starts none of
		// its own.
		var err error
		d, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(1<<27))
		if err != nil {
			return nil, err
		}
	}
	if err := d.Reset(r); err != nil {
		return nil, err
	}
	return &maildirZstdReader{d: d}, nil
}

func (z *maildirZstdReader) Read(p []byte) (int, error) {
	return z.d.Read(p)
}

// Close hands the decoder back for the next file, without its reference to this one.
func (z *maildirZstdReader) Close() error {
	if z.d != nil {
		z.d.Reset(nil)
		zstdDecoders.Put(z.d)
		z.d = nil
	}
	return nil
}

// maxDecompressedSize bounds the decompression of a compressed maildir file, so a
// compression bomb cannot exhaust memory in the upload or keep the scan busy.
const maxDecompressedSize = 256 << 20 // 256 MiB

// readMaildirMessage is readMessageFile of the maildir file at path (openMaildirFile).
func (i *Importer) readMaildirMessage(path string) ([]byte, error) {
	file, err := i.openMaildirFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readMessageFile(file, i.options.MaxMessageSize)
}

// readMessageFile returns the message in a maildir file, decompressed as
// hashMessageFile reads it (maildirContentReader). Like hashMessageFile it reads no
// more of the message than the import takes (importSizeLimit), and past that fails
// with errMessageTooLarge without reading the rest: the file may have grown since the
// scan sized it, or this run's scan may not have visited it (--paths-file), so only
// what is read now can decide, and refusing it must not cost memory in proportion to
// the file.
func readMessageFile(file *os.File, maxSize int64) ([]byte, error) {
	reader, compressed, err := maildirContentReader(file)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	limit := importSizeLimit(maxSize, compressed)
	src := io.LimitReader(reader, limit+1)
	var content []byte
	if fi, serr := file.Stat(); serr == nil && !compressed {
		// An uncompressed file is the message: allocate it at once, as os.ReadFile
		// does, with room for the read that sees the end of it (bytes.MinRead). One
		// above the limit is read to the byte past it, and is allocated no more.
		buf := bytes.NewBuffer(make([]byte, 0, int(min(fi.Size(), limit+1))+bytes.MinRead))
		_, err = buf.ReadFrom(src)
		content = buf.Bytes()
	} else {
		// A decompressed size is known only once read. The batch holds the message
		// until the insert, and io.ReadAll leaves far less spare capacity than a
		// bytes.Buffer, which doubles.
		content, err = io.ReadAll(src)
	}
	if err != nil {
		if compressed {
			return nil, fmt.Errorf("failed to decompress content: %w", err)
		}
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("%w: more than %d bytes", errMessageTooLarge, limit)
	}
	return content, nil
}

// parseMessageMetadata extracts metadata from message content
func (i *Importer) parseMessageMetadata(content []byte, filename, path string) (*messageMetadata, error) {
	// Parse email
	messageContent, err := server.ParseMessage(bytes.NewReader(content))
	if err != nil {
		return nil, fmt.Errorf("failed to parse: %w", err)
	}

	mailHeader := mail.Header{Header: messageContent.Header}

	subject, _ := mailHeader.Subject()
	messageID, _ := mailHeader.MessageID()
	sentDate, sentDateUnknownZone, _ := helpers.ParseDateHeaderWithZone(mailHeader.Get("Date"))
	inReplyTo, _ := mailHeader.MsgIDList("In-Reply-To")
	references, _ := mailHeader.MsgIDList("References")

	if len(inReplyTo) == 0 {
		inReplyTo = nil
	}
	if len(references) == 0 {
		references = nil
	}

	bodyStructure := helpers.ExtractBodyStructure(bytes.NewReader(content))

	// Validate body structure and use fallback if invalid (e.g., multipart with no children)
	if err := helpers.ValidateBodyStructure(&bodyStructure); err != nil {
		logger.Warn("Invalid body structure in message, using fallback", "file", filename, "error", err)
		fallback := &imap.BodyStructureSinglePart{
			Type:    "text",
			Subtype: "plain",
			Size:    uint32(len(content)),
			Text:    &imap.BodyStructureText{}, // body-fld-lines is mandatory for a text part
		}
		bodyStructure = fallback
	}

	plaintextBody, extractErr := helpers.FTSPlaintextBody(messageContent)
	if extractErr != nil {
		logger.Debug("Plaintext extraction encountered errors", "file", filename, "error", extractErr)
	}

	recipients := helpers.ExtractRecipients(messageContent.Header)

	// Flags
	var flags []imap.Flag
	if i.options.PreserveFlags {
		flags = i.parseMaildirFlagsWith(filename, i.keywordsForMessagePath(path))
	} else {
		// \Recent must not be persisted; return no flags by default.
		flags = nil
	}

	// Preserved UIDs
	var preservedUID *uint32
	var preservedUIDValidity *uint32
	if i.options.PreserveUIDs {
		maildirPath := i.messageFolderDir(path)
		if uidList, ok := i.dovecotUIDLists[maildirPath]; ok && uidList != nil {
			if uid, found := uidList.GetUIDForFile(filename); found {
				preservedUID = &uid
				preservedUIDValidity = &uidList.UIDValidity
			}
		}
	}

	// Get account info (cached at importer level)
	address, _ := server.NewAddress(i.email)

	return &messageMetadata{
		domain:               address.Domain(),
		localpart:            address.LocalPart(),
		accountID:            0, // Set in insertBatchToDB
		messageID:            messageID,
		subject:              subject,
		plaintextBody:        plaintextBody,
		sentDate:             sentDate,
		sentDateUnknownZone:  sentDateUnknownZone,
		internalDate:         i.maildirInternalDate(filename, path, sentDate),
		inReplyTo:            inReplyTo,
		references:           references,
		bodyStructure:        &bodyStructure,
		recipients:           recipients,
		headerPresence:       helpers.ExtractHeaderPresence(messageContent.Header),
		messageIDRaw:         helpers.ExtractMessageIDRaw(messageContent.Header, messageID),
		flags:                flags,
		preservedUID:         preservedUID,
		preservedUIDValidity: preservedUIDValidity,
	}, nil
}

// readBatch reads and parses the batch's files in parallel using a worker pool. It
// writes nothing: the hash a body is stored under is final only once its bytes are
// read, and processBatch locks the bodies by those hashes before it writes any.
func (i *Importer) readBatch(batch []msgInfo) []uploadedMsg {
	var (
		read []uploadedMsg
		mu   sync.Mutex
		wg   sync.WaitGroup
	)

	// Use semaphore to limit concurrent reads
	sem := make(chan struct{}, i.jobs) // Reuse jobs config

	for _, msg := range batch {
		wg.Add(1)
		sem <- struct{}{} // Acquire

		go func(msg msgInfo) {
			defer wg.Done()
			defer func() { <-sem }() // Release

			// Check for cancellation before starting work
			select {
			case <-i.ctx.Done():
				return
			default:
			}

			// --delay waits before each message, independently in each worker.
			if i.options.ImportDelay > 0 {
				select {
				case <-i.ctx.Done():
					return
				case <-time.After(i.options.ImportDelay):
				}
			}

			// Read the message, decompressed if Dovecot stored the file compressed.
			// The scan's size check does not cover these bytes: the row may be one an
			// earlier run cached under a higher limit, for a file this scan did not
			// visit (--paths-file), and the file may have changed since the scan. The
			// cached size may be stale for the same reasons, so the check is on what
			// would be stored, which readMaildirMessage reads no more of than the limit.
			content, err := i.readMaildirMessage(msg.path)
			if os.IsNotExist(err) {
				// If file not found, it might have been renamed (e.g. flags changed)
				// Try to find it by unique ID prefix
				if newPath, found := i.findMovedFile(msg.path); found {
					logger.Info("File moved, found at new path", "old", msg.path, "new", newPath)
					msg.path = newPath
					msg.filename = filepath.Base(newPath)
					content, err = i.readMaildirMessage(newPath)
				}
			}
			if err != nil && !errors.Is(err, errMessageTooLarge) {
				logger.Warn("Failed to read file", "path", msg.path, "error", err)
				i.recordFailedPath(msg.path, fmt.Sprintf("read error: %v", err))
				atomic.AddInt64(&i.failedMessages, 1)
				return
			}
			if err == nil {
				err = i.validateMessage(int64(len(content)))
			}
			if err != nil {
				logger.Warn("Invalid message", "path", msg.path, "error", err)
				i.recordFailedPath(msg.path, fmt.Sprintf("invalid message: %v", err))
				atomic.AddInt64(&i.failedMessages, 1)
				return
			}
			// The limit is on the message as read, the size the scan caches; what is
			// stored and hashed may be larger by its re-encoded NUL-bearing parts.
			readSize := len(content)
			if content, err = storedMessage(content); err != nil {
				logger.Warn("Invalid message", "path", msg.path, "error", err)
				i.recordFailedPath(msg.path, fmt.Sprintf("invalid message: %v", err))
				atomic.AddInt64(&i.failedMessages, 1)
				return
			}

			// The hash in the SQLite cache was computed at scan time — possibly by an
			// earlier run, since the scan keeps the first row for a (filename, mailbox).
			// The bytes about to be uploaded are what counts: they name the S3 key and
			// the content_hash of the database row. If the file changed in place under
			// the same name, uploading the new bytes under the old hash would overwrite
			// the object an existing row references, with no signal anywhere.
			//
			// One mismatch is not a change: a sora-admin from before the switch to
			// helpers.HashContent imported the unchanged file under the SHA-256 of its
			// content. That hash is kept, so the batch insert recognises the row the
			// earlier run inserted (its duplicate check is on message_id and content_hash)
			// instead of importing the message a second time under the new hash.
			if got := helpers.HashContent(content); got != msg.hash {
				keepLegacy, err := i.keepLegacyImportIdentity(msg, content)
				if err != nil {
					logger.Warn("Failed to verify the cached legacy identity", "path", msg.path, "error", err)
					i.recordFailedPath(msg.path, fmt.Sprintf("legacy identity verification failed: %v", err))
					atomic.AddInt64(&i.failedMessages, 1)
					return
				}
				if !keepLegacy {
					logger.Warn("File content changed since the scan; using its current hash",
						"path", msg.path, "scanned_hash", msg.hash, "current_hash", got)
					if _, uerr := i.sqliteDB.Exec("UPDATE messages SET hash = ?, size = ?, s3_uploaded = 0 WHERE path = ? AND mailbox = ?",
						got, readSize, msg.path, msg.mailbox); uerr != nil {
						logger.Warn("Failed to update the cached hash", "path", msg.path, "error", uerr)
						i.recordFailedPath(msg.path, fmt.Sprintf("content changed since scan and the cache could not be updated: %v", uerr))
						atomic.AddInt64(&i.failedMessages, 1)
						return
					}
					msg.hash = got
					msg.size = int64(readSize)
				}
			}

			// Check for cancellation after I/O
			select {
			case <-i.ctx.Done():
				return
			default:
			}

			// Parse message
			metadata, err := i.parseMessageMetadata(content, msg.filename, msg.path)
			if err != nil {
				logger.Warn("Failed to parse message", "path", msg.path, "error", err)
				i.recordFailedPath(msg.path, fmt.Sprintf("parse error: %v", err))
				atomic.AddInt64(&i.failedMessages, 1)
				return
			}

			mu.Lock()
			read = append(read, uploadedMsg{
				msg:      msg,
				content:  content,
				metadata: metadata,
			})
			mu.Unlock()
		}(msg)
	}

	wg.Wait()
	return read
}

// interruptedErr reports operator cancellation on i.ctx (SIGINT/SIGTERM), or nil when
// i.ctx is unset or active. A cancelled batch guard ctx while interruptedErr() == nil
// means the S3 object-lock holder was lost, not an operator interrupt.
func (i *Importer) interruptedErr() error {
	if i.ctx == nil {
		return nil
	}
	return i.ctx.Err()
}

// guardLossReason returns the error that ended a batch's S3 object-lock guard context.
func guardLossReason(ctx context.Context, err error) error {
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return err
	}
	return ctx.Err()
}

// uploadBatchToS3 uploads the read messages to S3 in parallel using a worker pool and
// returns the ones stored (in test mode, which stores nothing, all of them). It runs
// under the bodies' S3 object locks, and ctx is cancelled if they are lost.
func (i *Importer) uploadBatchToS3(ctx context.Context, read []uploadedMsg) []uploadedMsg {
	var (
		uploaded []uploadedMsg
		mu       sync.Mutex
		wg       sync.WaitGroup
	)

	recordGuardLostUpload := func(path string) {
		if i.interruptedErr() != nil {
			return
		}
		reason := guardLossReason(ctx, nil)
		logger.Warn("S3 upload aborted because S3 object lock was lost", "path", path, "error", reason)
		i.recordFailedPath(path, fmt.Sprintf("s3 object lock lost: %v", reason))
		atomic.AddInt64(&i.failedMessages, 1)
	}

	// Use semaphore to limit concurrent uploads
	sem := make(chan struct{}, i.jobs) // Reuse jobs config

	for _, up := range read {
		wg.Add(1)
		sem <- struct{}{} // Acquire

		go func(up uploadedMsg) {
			defer wg.Done()
			defer func() { <-sem }() // Release

			// Check for cancellation before S3 upload
			select {
			case <-ctx.Done():
				recordGuardLostUpload(up.msg.path)
				return
			default:
			}

			// Upload to S3 (FileBasedS3Mock now has proper locking for directory creation)
			if !i.options.TestMode && i.s3 != nil {
				s3Key := helpers.NewS3Key(up.metadata.domain, up.metadata.localpart, up.msg.hash)

				var s3Err error
				maxRetries := 3
				backoff := 500 * time.Millisecond
				for attempt := 1; attempt <= maxRetries; attempt++ {
					if attempt > 1 {
						select {
						case <-time.After(backoff):
						case <-ctx.Done():
							recordGuardLostUpload(up.msg.path)
							return
						}
						backoff *= 2
						logger.Info("Retrying S3 upload", "path", up.msg.path, "attempt", attempt)
					}
					s3Err = putStoredBody(ctx, i.s3, s3Key, bytes.NewReader(up.content), int64(len(up.content)))
					if ctx.Err() != nil {
						recordGuardLostUpload(up.msg.path)
						return
					}
					if s3Err == nil {
						break
					}
				}

				if s3Err != nil {
					logger.Warn("S3 upload failed after retries", "path", up.msg.path, "error", s3Err)
					i.recordFailedPath(up.msg.path, fmt.Sprintf("s3 upload error: %v", s3Err))
					atomic.AddInt64(&i.failedMessages, 1)
					return
				}
			}

			// Success - add to uploaded list
			mu.Lock()
			uploaded = append(uploaded, up)
			mu.Unlock()
		}(up)
	}

	wg.Wait()
	return uploaded
}

// insertBatchToDB inserts all uploaded messages in a batch.
// It groups messages by mailbox and uses the highly-optimized InsertMessagesFromImporterBatchWithRetry.
//
// It returns an error when ctx is cancelled: on an operator interrupt (i.ctx cancelled)
// remaining messages stay uncounted and pending for the next run, whereas on advisory-lock
// guard loss (ctx cancelled while i.ctx is active) every uncommitted message is recorded
// in failedPaths and counted in failedMessages before returning.
func (i *Importer) insertBatchToDB(ctx context.Context, uploaded []uploadedMsg) (inserted, present []markedMessage, err error) {
	user := i.user

	// Group messages by mailbox to take advantage of batch inserts
	type groupedMsg struct {
		opt  *db.InsertMessageOptions
		hash string
		path string
		// hadUID: the message had a UID to preserve. The insert clears
		// opt.PreservedUID when it stores the message under a new one.
		hadUID bool
	}
	insertedMark := func(gm groupedMsg, mailbox string) markedMessage {
		return markedMessage{
			hash: gm.hash, mailbox: mailbox, path: gm.path,
			newUID: gm.hadUID && gm.opt.PreservedUID == nil,
		}
	}

	mailboxGroups := make(map[string][]groupedMsg)
	var mailboxOrder []string

	for upIdx, up := range uploaded {
		// Get/create mailbox (cached)
		mailbox, err := i.getOrCreateMailbox(ctx, user.AccountID(), up.msg.mailbox)
		if err != nil {
			if ctx.Err() != nil {
				if intErr := i.interruptedErr(); intErr != nil {
					return nil, nil, intErr // interrupted; nothing is stored yet
				}
				reason := fmt.Sprintf("mailbox error: %v", guardLossReason(ctx, err))
				var failed int64
				for _, mbName := range mailboxOrder {
					for _, gm := range mailboxGroups[mbName] {
						i.recordFailedPath(gm.path, reason)
						failed++
					}
				}
				for _, rem := range uploaded[upIdx:] {
					i.recordFailedPath(rem.msg.path, reason)
					failed++
				}
				atomic.AddInt64(&i.failedMessages, failed)
				return nil, nil, err
			}
			logger.Error("Failed to get or create mailbox", "mailbox", up.msg.mailbox, "error", err)
			i.recordFailedPath(up.msg.path, fmt.Sprintf("mailbox error: %v", err))
			atomic.AddInt64(&i.failedMessages, 1)
			continue
		}

		opt := &db.InsertMessageOptions{
			AccountID:            user.AccountID(),
			MailboxID:            mailbox.ID,
			S3Domain:             user.Domain(),
			S3Localpart:          user.LocalPart(),
			MailboxName:          mailbox.Name,
			ContentHash:          up.msg.hash,
			MessageID:            up.metadata.messageID,
			Flags:                up.metadata.flags,
			InternalDate:         up.metadata.internalDate,
			Size:                 int64(len(up.content)),
			Subject:              up.metadata.subject,
			PlaintextBody:        up.metadata.plaintextBody,
			SentDate:             up.metadata.sentDate,
			SentDateUnknownZone:  up.metadata.sentDateUnknownZone,
			InReplyTo:            up.metadata.inReplyTo,
			References:           up.metadata.references,
			BodyStructure:        up.metadata.bodyStructure,
			Recipients:           up.metadata.recipients,
			HeaderPresence:       up.metadata.headerPresence,
			MessageIDRaw:         up.metadata.messageIDRaw,
			PreservedUID:         up.metadata.preservedUID,
			PreservedUIDValidity: up.metadata.preservedUIDValidity,
			FTSRetention:         i.options.FTSRetention,
		}
		if _, exists := mailboxGroups[up.msg.mailbox]; !exists {
			mailboxOrder = append(mailboxOrder, up.msg.mailbox)
		}
		mailboxGroups[up.msg.mailbox] = append(mailboxGroups[up.msg.mailbox], groupedMsg{
			opt:    opt,
			hash:   up.msg.hash,
			path:   up.msg.path,
			hadUID: opt.PreservedUID != nil,
		})
	}

	slices.Sort(mailboxOrder)
	recordRemainingGuardLoss := func(err error, currentRest []groupedMsg, nextMailboxIdx int) {
		reason := fmt.Sprintf("db insert error: %v", guardLossReason(ctx, err))
		var failed int64
		for _, gm := range currentRest {
			i.recordFailedPath(gm.path, reason)
			failed++
		}
		for _, mbName := range mailboxOrder[nextMailboxIdx:] {
			for _, gm := range mailboxGroups[mbName] {
				i.recordFailedPath(gm.path, reason)
				failed++
			}
		}
		if failed > 0 {
			atomic.AddInt64(&i.failedMessages, failed)
		}
	}

	const maxBatchSize = 500

	for mbIdx, mailboxName := range mailboxOrder {
		group := mailboxGroups[mailboxName]
		for idx := 0; idx < len(group); idx += maxBatchSize {
			end := idx + maxBatchSize
			if end > len(group) {
				end = len(group)
			}
			chunk := group[idx:end]

			opts := make([]*db.InsertMessageOptions, 0, len(chunk))
			for _, gm := range chunk {
				opts = append(opts, gm.opt)
			}

			_, _, insertedHashesBatch, err := i.rdb.InsertMessagesFromImporterBatchWithRetry(ctx, opts)
			if err != nil {
				if ctx.Err() != nil {
					// Cancelled context: inserting the chunk message by message on the
					// cancelled context would only fail each one.
					if intErr := i.interruptedErr(); intErr != nil {
						return inserted, present, intErr
					}
					recordRemainingGuardLoss(err, group[idx:], mbIdx+1)
					return inserted, present, err
				}
				{
					// The batch failed as a whole — a unique violation the dedup did not
					// catch, or one message that could not be prepared (the batch refuses
					// to drop it silently). Either way the batch says nothing about which
					// message is at fault, so fall back to inserting them one by one: the
					// per-message path reports each duplicate, UID conflict or failure
					// by path instead of writing off the chunk.
					logger.Info("Batch insert failed, falling back to individual inserts", "mailbox_id", opts[0].MailboxID, "chunk_size", len(chunk), "error", err)
					for gmIdx, gm := range chunk {
						_, _, indErr := i.rdb.InsertMessageFromImporterWithRetry(ctx, gm.opt)
						if indErr != nil {
							if ctx.Err() != nil {
								if intErr := i.interruptedErr(); intErr != nil {
									return inserted, present, intErr
								}
								rest := append(append([]groupedMsg(nil), chunk[gmIdx:]...), group[end:]...)
								recordRemainingGuardLoss(indErr, rest, mbIdx+1)
								return inserted, present, indErr
							}
							if errors.Is(indErr, consts.ErrUIDConflict) {
								// The preserved UID is already taken in the target mailbox: the
								// message was NOT stored. A "skip" would hide a lost message.
								logger.Error("Preserved UID already in use, message not imported", "path", gm.path, "hash", gm.hash)
								i.recordFailedPath(gm.path, uidConflictReason)
								atomic.AddInt64(&i.failedMessages, 1)
								continue
							}
							if errors.Is(indErr, consts.ErrDBUniqueViolation) {
								present = append(present, markedMessage{hash: gm.hash, mailbox: mailboxName, path: gm.path})
								continue
							}
							logger.Error("DB insert failed for message", "hash", gm.hash, "error", indErr)
							i.recordFailedPath(gm.path, fmt.Sprintf("db insert error: %v", indErr))
							atomic.AddInt64(&i.failedMessages, 1)
							continue
						}
						inserted = append(inserted, insertedMark(gm, mailboxName))
					}
					continue
				}
			}

			remainingInserted := make(map[string]int, len(insertedHashesBatch))
			for _, hash := range insertedHashesBatch {
				remainingInserted[hash]++
			}
			for _, gm := range chunk {
				if remainingInserted[gm.hash] > 0 {
					remainingInserted[gm.hash]--
					inserted = append(inserted, insertedMark(gm, mailboxName))
				} else {
					present = append(present, markedMessage{hash: gm.hash, mailbox: mailboxName, path: gm.path})
				}
			}
		}
	}

	return inserted, present, nil
}

// uidConflictReason is the failure reason of a message whose insert hit the unique
// index on (mailbox_id, uid). A preserved UID the mailbox already has is not such a
// failure: the insert gives that message the next free UID (db.assignMessageUID).
const uidConflictReason = "preserved UID already in use in the target mailbox (re-run without --preserve-uids to import it)"

// batchUIDConflictError ends a batch transaction at the message whose preserved UID
// the target mailbox already uses.
type batchUIDConflictError struct {
	path string
	err  error
}

func (e *batchUIDConflictError) Error() string {
	return fmt.Sprintf("preserved UID of %s already in use in the target mailbox: %v", e.path, e.err)
}

func (e *batchUIDConflictError) Unwrap() error { return e.err }

// insertBatchToDBWithTransaction inserts all uploaded messages in a SINGLE transaction
// This is faster (20x) but less resilient - if one message fails, entire batch rolls back
func (i *Importer) insertBatchToDBWithTransaction(ctx context.Context, uploaded []uploadedMsg) ([]markedMessage, error) {
	user := i.user

	var successHashes, present []markedMessage

	// Begin a single transaction for the entire batch
	tx, err := i.rdb.BeginTxWithRetry(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(context.Background())

	// Get the underlying database for direct access to InsertMessageFromImporter
	database := i.rdb.GetOperationalDatabase()

	// Stage dedup skips until tx.Commit and markBatchInSQLite succeed: if the batch
	// aborts, processBatch records and counts the entire uploaded slice as failed.
	var skipped int64
	// Likewise the messages stored under a new UID.
	var newUIDs int64

	// Track mailbox IDs for rollback compensation
	var successList []struct {
		hash      string
		mailboxID int64
	}

	// Process all messages in this single transaction
	for _, up := range uploaded {
		// Get/create mailbox (cached)
		mailbox, err := i.getOrCreateMailbox(ctx, user.AccountID(), up.msg.mailbox)
		if err != nil {
			return nil, fmt.Errorf("failed to get or create mailbox '%s': %w", up.msg.mailbox, err)
		}

		// Insert using the transaction handle (no retry wrapper - transaction handles atomicity)
		opt := &db.InsertMessageOptions{
			AccountID:            user.AccountID(),
			MailboxID:            mailbox.ID,
			S3Domain:             user.Domain(),
			S3Localpart:          user.LocalPart(),
			MailboxName:          mailbox.Name,
			ContentHash:          up.msg.hash,
			MessageID:            up.metadata.messageID,
			Flags:                up.metadata.flags,
			InternalDate:         up.metadata.internalDate,
			Size:                 int64(len(up.content)),
			Subject:              up.metadata.subject,
			PlaintextBody:        up.metadata.plaintextBody,
			SentDate:             up.metadata.sentDate,
			SentDateUnknownZone:  up.metadata.sentDateUnknownZone,
			InReplyTo:            up.metadata.inReplyTo,
			References:           up.metadata.references,
			BodyStructure:        up.metadata.bodyStructure,
			Recipients:           up.metadata.recipients,
			HeaderPresence:       up.metadata.headerPresence,
			MessageIDRaw:         up.metadata.messageIDRaw,
			PreservedUID:         up.metadata.preservedUID,
			PreservedUIDValidity: up.metadata.preservedUIDValidity,
			FTSRetention:         i.options.FTSRetention,
		}
		_, _, err = database.InsertMessageFromImporter(ctx, tx, opt)

		if err != nil {
			if errors.Is(err, consts.ErrUIDConflict) {
				// The preserved UID is already taken in the target mailbox: this message
				// was NOT stored (never a dedup skip). The unique violation behind it has
				// aborted the transaction, so nothing else of the batch can be stored
				// either: stop here instead of sending statements PostgreSQL ignores
				// until the rollback, whose error would then hide this cause.
				logger.Error("Preserved UID already in use, message not imported", "path", up.msg.path, "hash", up.msg.hash)
				return nil, &batchUIDConflictError{path: up.msg.path, err: err}
			}
			if errors.Is(err, consts.ErrDBUniqueViolation) {
				// Message already exists - remember completion after this transaction commits.
				present = append(present, markedMessage{hash: up.msg.hash, mailbox: up.msg.mailbox})
				skipped++
				continue
			}
			// Non-recoverable error - rollback entire batch (defer handles this)
			return nil, fmt.Errorf("failed to insert message (hash: %s): %w", up.msg.hash, err)
		}

		successList = append(successList, struct {
			hash      string
			mailboxID int64
		}{
			hash:      up.msg.hash,
			mailboxID: mailbox.ID,
		})
		successHashes = append(successHashes, markedMessage{hash: up.msg.hash, mailbox: up.msg.mailbox})
		if up.metadata.preservedUID != nil && opt.PreservedUID == nil {
			newUIDs++
		}
	}

	// Commit the PostgreSQL transaction first
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to commit batch transaction: %w", err)
	}

	// CRITICAL: Mark in SQLite AFTER PostgreSQL commit
	// If SQLite update fails, we have messages in PG but not marked in cache
	// This is safe: next run will try to re-import, S3 upload is idempotent,
	// and PG insert will return ErrDBUniqueViolation (we skip and continue)
	if err := i.markBatchInSQLite(append(append([]markedMessage(nil), successHashes...), present...)); err != nil {
		// PostgreSQL already committed - we can't rollback
		// Log the error and try to delete from PostgreSQL to maintain consistency
		logger.Error("Failed to update SQLite cache after PG commit - attempting rollback compensation",
			"error", err, "batch_size", len(successHashes))

		// Attempt to delete the just-inserted messages from PostgreSQL
		if rollbackErr := i.rollbackBatchFromPostgreSQL(user.AccountID(), successList); rollbackErr != nil {
			// Both SQLite update AND compensation failed - messages are in PG only
			// Recovery mechanism will NOT fix this (it only resets SQLite orphans)
			logger.Error("CRITICAL: Rollback compensation failed - messages orphaned in PostgreSQL",
				"error", rollbackErr, "original_error", err, "batch_size", len(successHashes))
			return nil, fmt.Errorf("failed to update SQLite cache and rollback compensation failed (messages orphaned): %w", err)
		}

		// Compensation succeeded - messages removed from PostgreSQL
		logger.Info("Rollback compensation succeeded - batch reverted", "batch_size", len(successHashes))
		return nil, fmt.Errorf("failed to update SQLite cache (batch reverted): %w", err)
	}

	if skipped > 0 {
		atomic.AddInt64(&i.skippedMessages, skipped)
	}
	atomic.AddInt64(&i.newUIDMessages, newUIDs)

	return successHashes, nil
}

// rollbackBatchFromPostgreSQL deletes messages from PostgreSQL by hash and mailbox
// Used for rollback compensation when SQLite update fails after PG commit
func (i *Importer) rollbackBatchFromPostgreSQL(accountID int64, successList []struct {
	hash      string
	mailboxID int64
}) error {
	if len(successList) == 0 {
		return nil
	}

	var deletedCount int64
	var failedCount int64

	for _, item := range successList {
		_, err := i.rdb.DeleteMessageByHashAndMailboxWithRetry(i.ctx, accountID, item.mailboxID, item.hash)
		if err != nil {
			if errors.Is(err, consts.ErrDBNotFound) {
				// Message already gone - that's fine
				continue
			}
			// Real error - log but continue trying others
			logger.Error("Failed to delete message during rollback compensation",
				"hash", shortHash(item.hash), "mailbox_id", item.mailboxID, "error", err)
			failedCount++
			continue
		}
		deletedCount++
	}

	if failedCount > 0 {
		return fmt.Errorf("rollback compensation partially failed: deleted %d, failed %d of %d messages",
			deletedCount, failedCount, len(successList))
	}

	logger.Info("Rollback compensation completed", "deleted", deletedCount, "attempted", len(successList))
	return nil
}

// shortHash abbreviates a content hash for logging. It is length-safe: these strings
// reach the log from error paths, and a panic while reporting an error loses the error.
func shortHash(hash string) string {
	if len(hash) <= 12 {
		return hash
	}
	return hash[:12]
}

// markedMessage identifies one cached row to mark imported. The SQLite cache is keyed
// UNIQUE(hash, mailbox), so the mailbox is part of the identity: the same content can be
// filed in several mailboxes and each copy needs its own PostgreSQL row.
type markedMessage struct {
	newUID  bool // the message had a preserved UID but was assigned a new one
	hash    string
	mailbox string
	path    string
}

// sqliteMarkTimeout bounds markBatchInSQLite. Marking one batch is a short local
// transaction: running into this means the cache file is stuck (locked, stalled disk).
var sqliteMarkTimeout = 30 * time.Second

// markBatchInSQLite marks the cache rows of messages whose PostgreSQL rows are
// committed, so that an --incremental run skips them.
//
// The messages are already in the mailbox when this runs, so the mark is detached from
// the import's cancellation (SIGINT/SIGTERM cancel i.ctx): an interrupt that abandoned
// it would count committed messages as failed and leave their rows unmarked, and the
// next --incremental run would read and upload those files again. The timeout still
// bounds it, and is reported as the timeout it is.
func (i *Importer) markBatchInSQLite(marked []markedMessage) error {
	if len(marked) == 0 {
		return nil
	}

	logger.Info("Marking batch in SQLite", "count", len(marked))

	ctx, cancel := context.WithTimeout(context.WithoutCancel(i.ctx), sqliteMarkTimeout)
	defer cancel()

	if err := i.markRowsInSQLite(ctx, marked); err != nil {
		// Nothing but the deadline ends ctx: it does not inherit i.ctx's cancellation.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("SQLite transaction timed out after %s: %w", sqliteMarkTimeout, err)
		}
		return err
	}

	logger.Info("SQLite transaction committed successfully")
	return nil
}

func (i *Importer) markRowsInSQLite(ctx context.Context, marked []markedMessage) error {
	tx, err := i.sqliteDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin SQLite transaction: %w", err)
	}
	defer tx.Rollback()

	// The projection and ledger use the exact (hash, mailbox) cache identity.
	// A completion in one folder cannot hide an unimported copy in another.
	stmt, err := tx.PrepareContext(ctx, `
		UPDATE messages
		SET s3_uploaded = 1, s3_uploaded_at = ?, account_id = ?
		WHERE hash = ? AND mailbox = ?
	`)
	if err != nil {
		return fmt.Errorf("failed to prepare SQLite statement: %w", err)
	}
	defer stmt.Close()

	now := time.Now()
	var accountID any
	if i.user != nil {
		accountID = i.user.AccountID()
	}
	for _, m := range marked {
		if _, err := stmt.ExecContext(ctx, now, accountID, m.hash, m.mailbox); err != nil {
			return fmt.Errorf("failed to update SQLite for hash %s in %s: %w",
				shortHash(m.hash), m.mailbox, err)
		}
		if i.databaseUUID != "" && i.user != nil {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO import_completions
				(database_uuid, account_id, hash, mailbox, completed_at)
				SELECT ?, ?, hash, mailbox, ? FROM messages WHERE hash = ? AND mailbox = ?`,
				i.databaseUUID, i.user.AccountID(), now, m.hash, m.mailbox); err != nil {
				return fmt.Errorf("failed to record import completion: %w", err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit SQLite transaction: %w", err)
	}
	return nil
}

// processBatch reads a batch, uploads bodies under shared global hash locks, and
// carries the holder capability into each actual uploaded-state write transaction.
// Each transaction verifies an overlap with the original holder and retains its own
// locks through commit; the outer connection alone cannot fence a later SQL commit.
// Existing per-message versus batch commit and SQLite completion semantics remain.
func (i *Importer) processBatch(batch []msgInfo) error {
	logger.Info("Processing batch", "size", len(batch),
		"progress", i.getProgressPrefix())

	// Phase 1: Read and parse the files (nothing is written yet)
	read := i.readBatch(batch)
	if len(read) == 0 {
		logger.Warn("No message in batch could be read")
		// readBatch already recorded real read failures; an interrupt remains pending.
		if err := i.ctx.Err(); err != nil {
			return err
		}
		return nil
	}

	stored, err := i.withBodiesLocked(read, func(ctx context.Context) error {
		return i.storeBatch(ctx, batch, read)
	})
	if err != nil && !stored {
		if intErr := i.interruptedErr(); intErr != nil {
			return intErr
		}
		// Nothing of the batch was stored.
		logger.Error("Batch not stored", "error", err)
		for _, up := range read {
			i.recordFailedPath(up.msg.path, err.Error())
		}
		atomic.AddInt64(&i.failedMessages, int64(len(read)))
	}
	return err
}

// writePoolLockedJobs returns how many of jobs database's write pool can run at once when
// each holds one of its connections for S3 object locks (ExecuteWithSharedS3ObjectLocks)
// and needs a second one for the rows it commits under them, as the imports do: jobs
// whose locks held every connection would each wait for a second one until its write
// timeout failed it. It fails when the pool cannot run a single job.
func writePoolLockedJobs(database *db.Database, jobs int) (int, error) {
	if database == nil {
		return jobs, nil
	} // in-memory test/custom database double
	poolSize := int(database.GetWritePool().Stat().MaxConns())
	if poolSize < 2 {
		return 0, fmt.Errorf("import requires at least 2 write-pool connections; configure database.write.max_connections >= 2 (got %d)", poolSize)
	}
	return max(1, min(jobs, poolSize/2)), nil
}

// withBodiesLocked runs fn while the S3 object locks of read's bodies are held in shared
// mode (see processBatch), and reports whether fn ran. When it did not, nothing was
// stored.
func (i *Importer) withBodiesLocked(read []uploadedMsg, fn func(ctx context.Context) error) (ran bool, err error) {
	if i.user == nil {
		return false, fmt.Errorf("import user has not been initialized")
	}
	accountID := i.user.AccountID()
	hashes := make([]string, len(read))
	for k, up := range read {
		hashes[k] = up.msg.hash
	}
	err = i.rdb.ExecuteWithSharedS3ObjectLocks(i.ctx, accountID, hashes, func(ctx context.Context) error {
		ran = true
		return fn(ctx)
	})
	if err != nil && !ran {
		return false, fmt.Errorf("failed to lock the message bodies: %w", err)
	}
	return ran, err
}

// storeBatch uploads the read messages' bodies to S3 and inserts their rows, under the
// bodies' S3 object locks; ctx is cancelled if they are lost.
func (i *Importer) storeBatch(ctx context.Context, batch []msgInfo, read []uploadedMsg) error {
	// Phase 2: Parallel S3 uploads (no DB state modified yet)
	uploaded := i.uploadBatchToS3(ctx, read)

	logger.Info("Upload phase complete", "uploaded", len(uploaded), "batch_size", len(batch))

	// An interrupt (SIGINT/SIGTERM cancel i.ctx) stops the batch before its insert
	// phase, whose database calls would only fail on the cancelled context. Uploads
	// that saw it returned without counting their message, and none of the batch is
	// stored yet: what was not counted stays pending for the next run.
	if err := i.interruptedErr(); err != nil {
		logger.Info("Import interrupted, batch left for the next run", "uploaded", len(uploaded), "batch_size", len(batch))
		return err
	}

	if ctx.Err() != nil {
		// S3 object lock was lost during the upload phase while i.ctx remained active.
		// uploadBatchToS3 already counted and recorded the messages that did not upload;
		// any messages that finished uploading before lock loss cannot be inserted under
		// a lost holder either, so record and count them as failed too.
		reason := guardLossReason(ctx, nil)
		logger.Error("S3 object lock lost during upload phase, batch aborted",
			"uploaded", len(uploaded), "batch_size", len(batch), "error", reason)
		for _, up := range uploaded {
			i.recordFailedPath(up.msg.path, fmt.Sprintf("s3 object lock lost: %v", reason))
		}
		if len(uploaded) > 0 {
			atomic.AddInt64(&i.failedMessages, int64(len(uploaded)))
		}
		return reason
	}

	if len(uploaded) == 0 {
		// uploadBatchToS3 already counted and recorded each message it dropped.
		logger.Warn("No message in the batch was uploaded", "batch_size", len(batch))
		return nil
	}

	logger.Info("Starting DB insert phase", "count", len(uploaded))

	// Phase 3: DB inserts (strategy depends on BatchTransactionMode flag)
	var successHashes []markedMessage
	var err error

	if i.options.BatchTransactionMode {
		// One PostgreSQL transaction covers the batch. SQLite marks follow its commit;
		// a mark failure invokes best-effort PostgreSQL compensation.
		logger.Info("Using batch transaction mode")
		successHashes, err = i.insertBatchToDBWithTransaction(ctx, uploaded)
	} else {
		// Safe path: Individual transactions per message (more resilient)
		// Need to update SQLite after since each message commits individually
		logger.Info("Using individual transaction mode")
		// When insertBatchToDB stops early (interrupt or lock guard loss), successHashes
		// holds the messages committed before it stopped: they are marked like any others.
		var present []markedMessage
		successHashes, present, err = i.insertBatchToDB(ctx, uploaded)
		logger.Info("DB inserts complete, marking in SQLite", "count", len(successHashes)+len(present))

		// Phase 4: Mark successful messages in SQLite cache
		// For safe mode, this happens AFTER individual commits
		toMark := append(append([]markedMessage(nil), successHashes...), present...)
		if markErr := i.markBatchInSQLite(toMark); markErr != nil {
			// FATAL: If SQLite update fails, messages will be re-imported
			logger.Error("Failed to update SQLite cache - messages may be re-imported on retry", "error", markErr)
			for _, m := range toMark {
				i.recordFailedPath(m.path, fmt.Sprintf("failed to update SQLite cache: %v", markErr))
			}
			atomic.AddInt64(&i.failedMessages, int64(len(toMark)))
			return fmt.Errorf("failed to update SQLite cache: %w", markErr)
		}
		// A failed SQLite mark counts the whole group as failed. Publish
		// the subset imported with new UIDs only after marking succeeds.
		var newUIDs int64
		for _, m := range successHashes {
			if m.newUID {
				newUIDs++
			}
		}
		atomic.AddInt64(&i.newUIDMessages, newUIDs)
		if len(present) > 0 {
			atomic.AddInt64(&i.skippedMessages, int64(len(present)))
		}

		logger.Info("SQLite marking complete")
	}

	if err != nil {
		if intErr := i.interruptedErr(); intErr != nil {
			// Interrupted: the database calls failed on the cancelled context. What
			// the batch did not store is not a failure: its cache rows stay unmarked,
			// pending for the next run, and importMessages reports the interruption.
			// The batch returns the interruption, not the error of the call it cut
			// short ("failed to begin transaction: context canceled").
			atomic.AddInt64(&i.importedMessages, int64(len(successHashes)))
			logger.Info("Import interrupted, rest of the batch left for the next run",
				"imported", len(successHashes), "batch_size", len(batch))
			return intErr
		}
		logger.Error("Batch processing failed", "error", err)
		// Everything in uploaded that wasn't successfully inserted is already tracked if individual mode
		// Let's ensure BatchTransactionMode logs all if it aborted: the message
		// whose preserved UID ended the transaction with its own reason.
		if i.options.BatchTransactionMode {
			var conflict *batchUIDConflictError
			errors.As(err, &conflict)
			for _, up := range uploaded {
				if conflict != nil && up.msg.path == conflict.path {
					i.recordFailedPath(up.msg.path, uidConflictReason)
					continue
				}
				i.recordFailedPath(up.msg.path, fmt.Sprintf("batch transaction aborted: %v", err))
			}
			atomic.AddInt64(&i.failedMessages, int64(len(uploaded)))
		} else if len(successHashes) > 0 {
			// In individual mode, successHashes were committed to PostgreSQL and marked
			// in SQLite above; unstored messages were counted in insertBatchToDB.
			atomic.AddInt64(&i.importedMessages, int64(len(successHashes)))
		}
		return err
	}

	atomic.AddInt64(&i.importedMessages, int64(len(successHashes)))
	logger.Info("Batch complete", "imported", len(successHashes))
	return nil
}

// processPathsFile reads specific message paths from a file and sends them to the workers
func (i *Importer) processPathsFile(cleanPath string, filesToProcess chan<- fileToProcess) error {
	content, err := os.ReadFile(i.options.PathsFile)
	if err != nil {
		return fmt.Errorf("failed to read paths file: %w", err)
	}

	logger.Info("Processing specific paths from file", "file", i.options.PathsFile)
	lines := strings.Split(string(content), "\n")
	processedDirs := make(map[string]bool)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var fullPath string
		if filepath.IsAbs(line) {
			fullPath = filepath.Clean(line)
		} else {
			fullPath = filepath.Join(cleanPath, line)
		}

		if rel, relErr := filepath.Rel(cleanPath, fullPath); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			logger.Warn("Skipping path outside maildir", "path", line)
			continue
		}

		// Message paths are structured like dir/cur/msg_file or dir/new/msg_file
		// dir is the maildir folder root.
		dir := filepath.Dir(filepath.Dir(fullPath))

		if i.options.PreserveUIDs && !processedDirs[dir] {
			uidList, err := parseDovecotUIDListFile(i.openMaildirFile(filepath.Join(dir, "dovecot-uidlist")))
			if err == nil && uidList != nil {
				i.dovecotUIDLists[dir] = uidList
				logger.Info("Loaded dovecot-uidlist", "path", dir)
			}
			processedDirs[dir] = true
		}

		mailboxName, err := i.resolveMailboxName(dir)
		if err != nil {
			logger.Warn("Skipping path", "path", line, "error", err)
			continue
		}

		if !i.shouldImportMailbox(mailboxName) {
			continue
		}

		filename := filepath.Base(fullPath)
		if isValidMaildirMessage(filename) {
			filesToProcess <- fileToProcess{
				path:        fullPath,
				filename:    filename,
				mailboxName: mailboxName,
			}
		}
	}
	return nil
}

// importMessages reads from the SQLite database and imports messages into Sora using batching.
func (i *Importer) importMessages() error {
	if i.totalMessages == 0 {
		logger.Info("No messages to import")
		i.printSieveOutcome()
		return nil
	}

	// One connection holds admission locks; inserts need another.
	if database := i.rdb.GetOperationalDatabase(); database != nil {
		if _, err := writePoolLockedJobs(database, 1); err != nil {
			return err
		}
	}
	// Initialize mailbox cache
	i.mailboxCache = make(map[string]*db.DBMailbox)

	// Drain the SQLite cursor before processing batches. Both the selection
	// and the legacy-hash flag use this destination's ledger, not s3_uploaded.
	query := "SELECT path, filename, hash, size, mailbox, " + destinationCompletedSQL + " FROM messages m"
	args := []any{i.databaseUUID, i.user.AccountID()}
	if i.options.Incremental {
		query += " WHERE NOT " + destinationCompletedSQL
		args = append(args, i.databaseUUID, i.user.AccountID())
	}
	query += " ORDER BY mailbox, path"
	rows, err := i.sqliteDB.QueryContext(i.ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to query messages: %w", err)
	}

	var allMessages []msgInfo
	for rows.Next() {
		var msg msgInfo
		if err := rows.Scan(&msg.path, &msg.filename, &msg.hash,
			&msg.size, &msg.mailbox, &msg.imported); err != nil {
			logger.Info("Failed to scan row", "error", err)
			continue
		}
		if _, refused := i.scanRefused[maildirFileKey{msg.filename, msg.mailbox}]; refused {
			continue
		}

		// Apply filters
		if i.shouldSkipMessage(msg.path) {
			atomic.AddInt64(&i.skippedMessages, 1)
			continue
		}

		allMessages = append(allMessages, msg)
	}
	rows.Close() // CRITICAL: Close rows to release SQLite connection

	logger.Info("Loaded messages from SQLite", "count", len(allMessages))

	// Now process in batches without holding the SQLite connection
	batch := make([]msgInfo, 0, i.batchSize)
	var firstBatchErr error

	for _, msg := range allMessages {
		// Check for cancellation
		select {
		case <-i.ctx.Done():
			logger.Info("Import cancelled by user")
			return i.ctx.Err()
		default:
		}

		batch = append(batch, msg)

		// Process when batch is full. A batch the interrupt ended has logged it
		// already, and an interrupt is not a batch error.
		if len(batch) >= i.batchSize {
			if err := i.processBatch(batch); err != nil && i.ctx.Err() == nil {
				logger.Warn("Batch processing had errors", "error", err)
				if firstBatchErr == nil {
					firstBatchErr = err
				}
			}
			batch = batch[:0] // Reset batch
		}
	}

	// Process remaining messages
	if len(batch) > 0 {
		if err := i.processBatch(batch); err != nil && i.ctx.Err() == nil {
			logger.Warn("Final batch had errors", "error", err)
			if firstBatchErr == nil {
				firstBatchErr = err
			}
		}
	}

	// A cancellation during the final batch is not caught by the loop above, and the
	// uploads that see it return without counting a failure: such a run is not complete.
	if err := i.ctx.Err(); err != nil {
		logger.Info("Import cancelled by user")
		return err
	}

	// Counted message failures keep Run's existing summary. A holder failure after
	// otherwise counted completion must still give the command a nonzero outcome.
	if firstBatchErr != nil && atomic.LoadInt64(&i.failedMessages) == 0 {
		return firstBatchErr
	}

	return nil
}

// getProgressPrefix returns a progress prefix for log messages
func (i *Importer) getProgressPrefix() string {
	imported := atomic.LoadInt64(&i.importedMessages)
	failed := atomic.LoadInt64(&i.failedMessages)
	skipped := atomic.LoadInt64(&i.skippedMessages)
	total := atomic.LoadInt64(&i.totalMessages)

	processed := imported + failed + skipped
	percentage := float64(processed) * 100.0 / float64(total)

	return fmt.Sprintf("[%d/%d %.1f%%]", processed, total, percentage)
}

// parseKeywordsFile reads one dovecot-keywords file ("<index> <keyword>" per line,
// index 0-25 ↔ letters a-z in maildir filenames), opened with open, of at most
// maxDovecotKeywordsSize bytes. Malformed lines are skipped, and so is a line whose
// index no letter names, as Dovecot skips it (maildir-keywords.c). The file's writer
// decides how long and how many those lines are, so one warning names the file, how
// many were skipped and the first of them, shortened.
func parseKeywordsFile(path string, open func(string) (*os.File, error)) (map[int]string, error) {
	var content []byte
	file, err := open(path)
	if err == nil {
		content, err = readFileUpTo(file, maxDovecotKeywordsSize)
		file.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read dovecot-keywords file: %w", err)
	}
	keywords := make(map[int]string)
	skipped, firstSkipped := 0, ""
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		index, keyword, found := strings.Cut(line, " ")
		id, err := strconv.Atoi(index)
		if !found || err != nil || id < 0 || id >= maxMaildirKeywords {
			if skipped == 0 {
				firstSkipped = line
			}
			skipped++
			continue
		}
		keywords[id] = keyword
	}
	if skipped > 0 {
		logger.Warn("Skipping malformed dovecot-keywords lines", "path", path, "count", skipped, "first", truncateString(firstSkipped, 80))
	}
	return keywords, nil
}

// messageFolderDir maps a message path (including one cached under an earlier
// spelling of the maildir) onto its folder directory under i.maildirPath.
func (i *Importer) messageFolderDir(messagePath string) string {
	if rel, err := i.maildirName(messagePath); err == nil {
		return filepath.Dir(filepath.Dir(filepath.Join(filepath.Clean(i.maildirPath), rel)))
	}
	return filepath.Dir(filepath.Dir(messagePath))
}

// keywordsForMessagePath returns the keyword map that applies to a message file:
// Dovecot keeps a dovecot-keywords file PER FOLDER, each with its own index → name
// numbering, so the letters in a file under .Sent/cur/ mean whatever .Sent/dovecot-
// keywords says — not what the root file says. A folder without its own file, or
// whose file cannot be read, gets an empty map: Dovecot clears the folder's list when
// the file does not exist (maildir-keywords.c, maildir_keywords_sync), so its letters
// have no name there, and the root map (INBOX's) names nothing outside the root.
// Dovecot then makes up "unknown-<N>" for such a letter (maildir_keywords_char_idx);
// the import drops it with the "Unknown keyword ID" warning instead, as it does any
// letter that the folder's file does not name.
// Results are cached per folder directory; safe for the parallel workers.
func (i *Importer) keywordsForMessagePath(path string) map[int]string {
	// path is <folder>/{cur,new}/<file>
	dir := i.messageFolderDir(path)
	i.folderKeywordsMu.Lock()
	defer i.folderKeywordsMu.Unlock()
	if kws, ok := i.folderKeywords[dir]; ok {
		return kws
	}
	keywordsPath := filepath.Join(dir, "dovecot-keywords")
	var kws map[int]string
	// Like the root (INBOX) file, read in NewImporter, a folder's file is read only
	// with --dovecot.
	if dir == filepath.Clean(i.maildirPath) {
		kws = i.dovecotKeywords
	} else if i.options.Dovecot {
		if _, err := i.statMaildir(keywordsPath); err == nil {
			parsed, perr := parseKeywordsFile(keywordsPath, i.openMaildirFile)
			if perr != nil {
				logger.Warn("Failed to read folder dovecot-keywords, importing its messages without keywords", "path", keywordsPath, "error", perr)
			} else {
				kws = parsed
				logger.Info("Loaded folder dovecot-keywords", "path", keywordsPath, "count", len(parsed))
			}
		}
	}
	i.folderKeywords[dir] = kws
	return kws
}

// maildirInternalDate is the IMAP INTERNALDATE for an imported maildir file: the time
// the message arrived, which maildir records as the leading Unix timestamp of the
// filename (what Dovecot and the exporter here write) and, failing that, as the file's
// modification time. The Date: header (sentDate) is the sender's clock, not arrival;
// using it as INTERNALDATE altered the arrival time of every imported message and
// re-stamped mtimes on export. sentDate is zero for a message without a Date: header
// that parses; it is stored with its INTERNALDATE as the sent date.
func (i *Importer) maildirInternalDate(filename, path string, sentDate time.Time) time.Time {
	base := filepath.Base(filename)
	if dot := strings.IndexByte(base, '.'); dot > 0 {
		if secs, err := strconv.ParseInt(base[:dot], 10, 64); err == nil && secs > 0 {
			return time.Unix(secs, 0)
		}
	}
	if info, err := i.statMaildir(path); err == nil && !info.ModTime().IsZero() {
		return info.ModTime()
	}
	if sentDate.IsZero() {
		return time.Now()
	}
	return sentDate
}
