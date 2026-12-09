package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Connection metrics
var (
	ConnectionsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_connections_total",
			Help: "Total number of connections established",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	ConnectionsCurrent = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_connections_current",
			Help: "Current number of active connections",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	AuthenticatedConnectionsCurrent = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_authenticated_connections_current",
			Help: "Current number of authenticated connections",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	ConnectionDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name: "sora_connection_duration_seconds",
			Help: "Duration of connections in seconds",
			// Custom buckets for email protocols with long-lived connections
			// LMTP: typically <1s (delivery)
			// POP3: seconds to minutes (download and disconnect)
			// ManageSieve: seconds to minutes (script management)
			// IMAP: minutes to hours (IDLE limited to 24h max by absolute_session_timeout)
			// Buckets: 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 2.5s, 5s, 10s, 30s, 1m, 5m, 15m, 30m, 1h, 2h, 6h, 12h, 24h
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 900, 1800, 3600, 7200, 21600, 43200, 86400},
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	AuthenticationAttempts = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_authentication_attempts_total",
			Help: "Total number of authentication attempts",
		},
		[]string{"protocol", "server_name", "hostname", "result"},
	)

	PasswordVerificationAttempts = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_password_verification_attempts_total",
			Help: "Total number of password hash verification attempts by hash type",
		},
		[]string{"hash_type", "result"},
	)

	PasswordDummyVerifications = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_password_dummy_verifications_total",
			Help: "Total number of bcrypt comparisons against the dummy hash, spent by failed logins with no password hash to check so that they cost what a wrong password costs",
		},
	)
)

// Database performance metrics
var (
	DBQueriesTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_db_queries_total",
			Help: "Total number of database queries executed",
		},
		[]string{"operation", "status", "role"},
	)

	DBQueryDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name: "sora_db_query_duration_seconds",
			Help: "Duration of database queries in seconds",
			// Buckets extend to 60s because search operations (search_messages_complex_fast,
			// etc.) are bounded by the 60s search_timeout, not by a 2s ceiling. With the old
			// top finite bucket at 2.0s, any search slower than 2s fell into the (2.0, +Inf]
			// overflow bucket, where histogram_quantile cannot interpolate — pinning p99 at
			// ~2.0s and making the metric useless for the very queries it most needed to track.
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0},
		},
		[]string{"operation", "role"},
	)

	MessageFetchChunked = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_message_fetch_chunked_total",
			Help: "Total number of chunked message fetches (result sets larger than chunk_size)",
		},
		[]string{"type"}, // "uid_set", "seq_set", "all_messages"
	)

	MessageFetchChunks = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_message_fetch_chunks",
			Help:    "Number of chunks required per large message fetch",
			Buckets: []float64{1, 2, 5, 10, 20, 50, 100},
		},
		[]string{"type"}, // "uid_set", "seq_set", "all_messages"
	)

	MailboxesTotal = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_mailboxes_total",
			Help: "Approximate total number of mailboxes (planner row estimate, includes mailboxes pending purge)",
		},
	)

	AccountsTotal = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_accounts_total",
			Help: "Approximate total number of accounts (planner row estimate, includes accounts pending purge)",
		},
	)

	// Account purges. A purge is requested on any node and performed by the purge worker
	// of a node with object storage; the mark sits in the database in between. A growing
	// age of the oldest pending request means nothing is picking purges up.
	AccountPurgesPending = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_account_purges_pending",
			Help: "Accounts marked for purging that no purge worker has finished yet",
		},
	)

	AccountPurgeOldestPendingSeconds = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_account_purge_oldest_pending_seconds",
			Help: "Age of the oldest pending account purge request, 0 when there is none",
		},
	)

	AccountPurgesTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_account_purges_total",
			Help: "Account purge attempts by the purge worker, by result",
		},
		[]string{"result"},
	)

	// Full-text search indexing. There was previously no visibility into the FTS pipeline
	// at all, which matters more now that messages_fts_v2 holds one row per account rather
	// than one per body: the worker's write volume scales with how widely bodies are shared,
	// and a worker that falls behind makes newly delivered mail silently unsearchable
	// (searches simply return fewer results -- no error is raised anywhere).
	FTSQueueDepth = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_fts_queue_depth",
			Help: "Rows staged for full-text indexing that have no search vector yet",
		},
	)

	FTSRowsTotal = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_fts_rows_total",
			Help: "Approximate total number of per-account full-text search rows (planner row estimate)",
		},
	)

	FTSRowsIndexed = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_fts_rows_indexed_total",
			Help: "Rows given a search vector by the FTS worker, including vectors copied to sibling accounts",
		},
	)

	LargeBodyStorageSkipped = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_large_body_storage_skipped_total",
			Help: "Total number of message bodies truncated to their first 64KB for full-text indexing",
		},
	)
)

// Storage metrics
var (
	S3OperationsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_s3_operations_total",
			Help: "Total number of S3 operations",
		},
		[]string{"operation", "status"},
	)

	S3OperationDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_s3_operation_duration_seconds",
			Help:    "Duration of S3 operations in seconds",
			Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0},
		},
		[]string{"operation"},
	)

	S3UploadAttempts = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_s3_upload_attempts_total",
			Help: "Total number of S3 upload attempts",
		},
		[]string{"result"},
	)
)

// Cache metrics (local message body cache). The lookup caches of logins and routing
// have their own sora_lookup_cache_* metrics.
var (
	CacheOperationsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_cache_operations_total",
			Help: "Total number of message body cache operations",
		},
		[]string{"operation", "result"},
	)

	CacheSizeBytes = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_cache_size_bytes",
			Help: "Current cache size in bytes",
		},
	)

	CacheObjectsTotal = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_cache_objects_total",
			Help: "Current number of objects in cache",
		},
	)
)

// Authentication cache metrics
var (
	LookupCacheHitsTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_lookup_cache_hits_total",
			Help: "Total number of authentication cache hits",
		},
	)

	LookupCacheMissesTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_lookup_cache_misses_total",
			Help: "Total number of authentication cache misses",
		},
	)

	// A node has one lookup cache per server that enables it (backends, proxies, the
	// User API), so the gauges are per cache: protocol is the server type ("imap",
	// "imap_proxy", "userapi", ...), server_name the server's configured name.
	LookupCacheEntriesTotal = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_lookup_cache_entries_total",
			Help: "Current number of entries in authentication cache",
		},
		[]string{"protocol", "server_name"},
	)

	LookupCacheHitRate = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_lookup_cache_hit_rate",
			Help: "Authentication cache hit rate percentage (0-100)",
		},
		[]string{"protocol", "server_name"},
	)

	LookupCacheSharedFetchesTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_lookup_cache_shared_fetches_total",
			Help: "Total number of shared fetches (thundering herd prevented)",
		},
	)

	// How a proxy used what its lookup cache returned for a login or a route: hit, miss,
	// or the finer outcomes of a proxy that revalidates (hit_negative,
	// revalidate_negative_different_pw, revalidate_positive_different_pw, ...).
	LookupCacheResults = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_lookup_cache_results_total",
			Help: "Proxy lookup cache reads by how the proxy used the entry",
		},
		[]string{"protocol", "result"}, // protocol: imap_proxy/pop3_proxy/managesieve_proxy/lmtp_proxy/userapi_proxy
	)
)

// Protocol-specific metrics that don't fit a generic model
var (
	// LMTP-specific
	LMTPExternalRelay = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_lmtp_external_relay_total",
			Help: "Total number of external relay attempts",
		},
		[]string{"result"},
	)

	// Relay queue metrics
	RelayQueueDepth = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_relay_queue_depth",
			Help: "Number of messages in relay queue by state",
		},
		[]string{"state"}, // pending, processing, failed
	)

	RelayDelivery = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_relay_delivery_total",
			Help: "Total number of relay delivery attempts",
		},
		[]string{"type", "result"}, // type: redirect, vacation; result: success, failure, no_handler
	)

	RelayDeliveryDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_relay_delivery_duration_seconds",
			Help:    "Duration of relay delivery attempts",
			Buckets: []float64{0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0},
		},
		[]string{"type", "result"}, // type: redirect, vacation; result: success, failure
	)

	RelayQueueAge = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_relay_queue_age_seconds",
			Help:    "Age of messages in relay queue when processed",
			Buckets: []float64{1, 5, 10, 30, 60, 300, 600, 1800, 3600, 7200, 14400, 28800, 86400}, // 1s to 1 day
		},
		[]string{"type"}, // type: redirect, vacation
	)

	// Relay queue operation metrics
	RelayQueueOperations = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_relay_queue_operations_total",
			Help: "Total number of relay queue operations",
		},
		[]string{"operation", "result"}, // operation: enqueue, acquire, mark_success, mark_failure; result: success, error
	)

	RelayQueueOperationDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_relay_queue_operation_duration_seconds",
			Help:    "Duration of relay queue operations",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0},
		},
		[]string{"operation"}, // operation: enqueue, acquire, mark_success, mark_failure
	)

	// IMAP-specific
	IMAPIdleConnections = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_imap_idle_connections_current",
			Help: "Current number of IMAP connections in IDLE state",
		},
	)

	IMAPNotifySessions = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_imap_notify_sessions_current",
			Help: "Current number of IMAP sessions with an active NOTIFY (RFC 5465) watch",
		},
	)

	IMAPNotifyEventsSent = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_imap_notify_events_sent_total",
			Help: "Total NOTIFY notifications delivered, by response type",
		},
		[]string{"type"}, // status, list, fetch
	)

	IMAPNotifyOverflows = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_imap_notify_overflow_total",
			Help: "Total NOTIFY watches dropped with NOTIFICATIONOVERFLOW",
		},
	)

	IMAPSearchRefused = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_imap_search_refused_total",
			Help: "Total IMAP SEARCH, SORT, THREAD and ESEARCH commands refused with NO [LIMIT], by reason",
		},
		// result_cap: more than db.MaxSearchResults matches; rate_limit: the account's
		// search rate limit, which sora_protocol_errors_total{error_type="rate_limited"}
		// counts as well.
		[]string{"reason"},
	)

	IMAPBodyNULReplaced = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_body_section_nul_replaced_total",
			Help: "Total FETCH BODY sections sent with their NUL octets replaced by 0x80",
		},
		[]string{"protocol"},
	)

	// MissingBodiesRecorded counts reads of a message marked uploaded whose S3 object is
	// gone (NoSuchKey), each recorded in missing_bodies: content loss, or an S3 fault.
	MissingBodiesRecorded = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_missing_bodies_recorded_total",
			Help: "Total reads of a message marked uploaded whose S3 object was missing (NoSuchKey), recorded in missing_bodies",
		},
		[]string{"protocol"},
	)

	// MissingBodyExpunges counts what the cleaner's missing-body expunge did with the
	// missing_bodies records it looked at, and the runs it refused.
	MissingBodyExpunges = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_missing_body_expunges_total",
			Help: "Missing-body records the cleaner expunged the messages of, cleared or skipped, and runs it refused",
		},
		[]string{"result"},
	)

	IMAPPreviewTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_imap_preview_total",
			Help: "Total FETCH PREVIEW items answered, by where the preview came from",
		},
		// loaded: a body the FETCH had already loaded; memo: the in-memory preview
		// cache; local: the body cache or staging file; storage: an S3 download;
		// nil: not readily available, answered NIL to PREVIEW (LAZY). Answered ""
		// without a download: unavailable (body not on this node and not uploaded,
		// or an earlier load failed), too_large, limited (a budget), error (S3).
		[]string{"source"},
	)

	// ManageSieve-specific
	ManageSieveScriptsUploaded = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_managesieve_scripts_uploaded_total",
			Help: "Total number of SIEVE scripts uploaded",
		},
	)

	ManageSieveScriptsActivated = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_managesieve_scripts_activated_total",
			Help: "Total number of SIEVE scripts activated",
		},
	)
)

// Background worker metrics
var (
	UploadWorkerJobs = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_upload_worker_jobs_total",
			Help: "Total number of upload worker jobs processed",
		},
		[]string{"result"},
	)

	UploadWorkerDuration = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "sora_upload_worker_duration_seconds",
			Help:    "Duration of upload worker jobs in seconds",
			Buckets: []float64{0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0},
		},
	)
)

// Health status metrics
var (
	ComponentHealthStatus = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_component_health_status",
			Help: "Health status of components (0=unreachable, 1=unhealthy, 2=degraded, 3=healthy)",
		},
		[]string{"component", "hostname"},
	)

	ComponentHealthChecks = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_component_health_checks_total",
			Help: "Total number of health checks performed",
		},
		[]string{"component", "hostname", "status"},
	)

	ComponentHealthCheckDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_component_health_check_duration_seconds",
			Help:    "Duration of health checks in seconds",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0},
		},
		[]string{"component", "hostname"},
	)
)

// Session memory metrics
var (
	SessionMemoryPeakBytes = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_session_memory_peak_bytes",
			Help:    "Peak memory allocated by session during its lifetime in bytes",
			Buckets: []float64{1024, 10240, 102400, 1048576, 10485760, 52428800, 104857600}, // 1KB to 100MB
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	SessionMemoryLimitExceeded = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_session_memory_limit_exceeded_total",
			Help: "Total number of times session memory limit was exceeded",
		},
		[]string{"protocol", "server_name", "hostname"},
	)
)

// Timeout scheduler metrics
var (
	TimeoutSchedulerConnectionsTotal = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_timeout_scheduler_connections_total",
			Help: "Total number of connections registered with timeout scheduler",
		},
		[]string{"shard"},
	)

	TimeoutSchedulerCheckDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "sora_timeout_scheduler_check_duration_seconds",
			Help:    "Duration of timeout check cycles per shard",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0},
		},
		[]string{"shard"},
	)

	// Connection timeout events (different from command timeouts)
	ConnectionTimeoutsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_connection_timeouts_total",
			Help: "Total number of connection timeouts by protocol and reason",
		},
		[]string{"protocol", "server_name", "hostname", "reason"}, // reason: idle, slow_throughput, session_max, tls_on_plain_port, plain_text_on_tls_port
	)
)

// Memory usage metrics for internal caches and maps
var (
	// Auth rate limiter memory usage
	AuthRateLimiterIPUsernameEntries = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_auth_rate_limiter_ip_username_entries",
			Help: "Number of IP+username entries in auth rate limiter",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	AuthRateLimiterIPEntries = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_auth_rate_limiter_ip_entries",
			Help: "Number of IP failure entries in auth rate limiter",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	AuthRateLimiterUsernameEntries = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_auth_rate_limiter_username_entries",
			Help: "Number of username failure entries in auth rate limiter",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	AuthRateLimiterBlockedIPs = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_auth_rate_limiter_blocked_ips",
			Help: "Number of blocked IPs in auth rate limiter",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	// Auth delay queue metrics. Labelled by the call site only: a client-address
	// label would add series for every address ever delayed and never drop them.
	// Per-address detail is in the logs and, for addresses that end up blocked, in
	// GET /admin/auth/blocked.
	AuthDelayQueueDepth = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_auth_delay_queue_depth",
			Help: "Current number of connections waiting in an auth delay",
		},
		[]string{"protocol"},
	)

	AuthDelayRejections = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_auth_delay_rejections_total",
			Help: "Total number of connections rejected because their IP's auth delay queue was full",
		},
		[]string{"protocol"},
	)

	AuthDelayCompleted = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_auth_delay_completed_total",
			Help: "Total number of auth delays completed successfully",
		},
		[]string{"protocol"},
	)

	AuthDelayCancelled = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_auth_delay_cancelled_total",
			Help: "Total number of auth delays cancelled (connection closed, shutdown, etc.)",
		},
		[]string{"protocol"},
	)

	// Connection tracker memory usage (proxy mode)
	ConnectionTrackerUsers = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_connection_tracker_users",
			Help: "Number of users tracked in connection tracker",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	ConnectionTrackerInstanceIDs = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_connection_tracker_instance_ids",
			Help: "Number of instance IDs tracked across all users",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	ConnectionTrackerIPs = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_connection_tracker_ips",
			Help: "Number of IPs tracked across all users",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	ConnectionTrackerBroadcastQueue = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "sora_connection_tracker_broadcast_queue_size",
			Help: "Size of connection tracker broadcast queue",
		},
		[]string{"protocol", "server_name", "hostname"},
	)

	// Affinity manager memory usage
	AffinityManagerEntries = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_affinity_manager_entries",
			Help: "Number of affinity entries in affinity manager",
		},
	)

	AffinityManagerBroadcastQueue = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_affinity_manager_broadcast_queue_size",
			Help: "Size of affinity manager broadcast queue",
		},
	)

	// Note: Old auth cache metrics (CacheSize, CacheHitRatio) removed - replaced by LookupCacheEntriesTotal and LookupCacheHitRate
)

// Auth cache metrics (persistent SQLite-backed credential cache)
var (
	AuthCacheOperations = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_auth_cache_operations_total",
			Help: "Total auth cache operations by result (hit, miss, error)",
		},
		[]string{"result"},
	)

	AuthCacheEntries = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_auth_cache_entries_total",
			Help: "Current number of entries in the persistent auth cache",
		},
	)
)

// Cache warmup metrics
var (
	WarmupOperationsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_warmup_operations_total",
			Help: "Total number of cache warmup operations by state (enqueued, dropped, started, completed, cancelled, error)",
		},
		[]string{"server_name", "state"},
	)
)

// Backend maintenance metrics (proxies honoring `sora-admin backends maintenance`, and
// backends refusing new sessions while in it)
var (
	BackendMaintenanceHosts = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_backend_maintenance_hosts",
			Help: "Backend hosts in maintenance, as this proxy last read the list",
		},
	)

	BackendMaintenancePollFailures = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "sora_backend_maintenance_poll_failures_total",
			Help: "Failed reads of the backend maintenance list; until a first read succeeds the proxy dials no backend",
		},
	)

	BackendMaintenanceSessionsClosed = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_backend_maintenance_sessions_closed_total",
			Help: "Sessions a proxy closed because their backend is in maintenance",
		},
		[]string{"proxy"},
	)

	BackendMaintenanceRefusing = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "sora_backend_maintenance_refusing",
			Help: "1 while this backend refuses new sessions because it is in maintenance (or does not know yet whether it is), else 0",
		},
	)

	BackendMaintenanceSessionsRefused = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_backend_maintenance_sessions_refused_total",
			Help: "New sessions (logins, LMTP transactions, Admin API deliveries) this backend refused because it is in maintenance",
		},
		[]string{"protocol"},
	)
)

// Spam training metrics
var (
	SpamTrainingMessagesTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sora_spam_training_messages_total",
			Help: "Messages moved to or from Junk, by spam training outcome (submitted, failed, too_large, dropped)",
		},
		[]string{"result"},
	)
)
