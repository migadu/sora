package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/migadu/sora/affinitycache"
	"github.com/migadu/sora/authcache"
	"github.com/migadu/sora/cache"
	"github.com/migadu/sora/cluster"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/errors"
	"github.com/migadu/sora/pkg/health"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/pkg/spamtraining"
	"github.com/migadu/sora/pkg/sqlitefile"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/adminapi"
	"github.com/migadu/sora/server/cleaner"
	"github.com/migadu/sora/server/credchanges"
	"github.com/migadu/sora/server/delivery"
	"github.com/migadu/sora/server/fts"
	"github.com/migadu/sora/server/imap"
	"github.com/migadu/sora/server/imapproxy"
	"github.com/migadu/sora/server/lmtp"
	"github.com/migadu/sora/server/lmtpproxy"
	"github.com/migadu/sora/server/managesieve"
	"github.com/migadu/sora/server/managesieveproxy"
	"github.com/migadu/sora/server/pop3"
	"github.com/migadu/sora/server/pop3proxy"
	"github.com/migadu/sora/server/proxy"
	"github.com/migadu/sora/server/relayqueue"
	"github.com/migadu/sora/server/sieveengine"
	"github.com/migadu/sora/server/uploader"
	mailapi "github.com/migadu/sora/server/userapi"
	"github.com/migadu/sora/server/userapiproxy"
	"github.com/migadu/sora/storage"
	"github.com/migadu/sora/tlsmanager"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Version information, injected at build time.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// serverManager tracks running servers for coordinated shutdown. It has no bare
// Add: a server that counted itself from its own goroutine could be missed by a
// Wait that had already begun (#769).
type serverManager struct {
	wg sync.WaitGroup
}

// Go runs start in a new goroutine that Wait waits for. The goroutine is counted
// before it starts, so a Wait that begins after Go returns includes it.
func (sm *serverManager) Go(start func()) {
	sm.wg.Go(start)
}

// Wait returns once every goroutine started by Go has returned.
func (sm *serverManager) Wait() {
	sm.wg.Wait()
}

// serverDependencies encapsulates all shared services and dependencies needed by servers
type serverDependencies struct {
	storage            *storage.S3Storage
	resilientDB        *resilient.ResilientDatabase
	uploadWorker       *uploader.UploadWorker
	cacheInstance      *cache.Cache
	cleanupWorker      *cleaner.CleanupWorker
	purgeWorker        *cleaner.PurgeWorker // performs requested account purges; only where there is object storage
	ftsWorker          *fts.Worker
	relayQueue         *relayqueue.DiskQueue
	relayWorker        *relayqueue.Worker
	healthIntegration  *health.HealthIntegration
	metricsCollector   *metrics.Collector
	clusterManager     *cluster.Manager
	tlsManager         *tlsmanager.Manager
	affinityManager    *server.AffinityManager
	spamTrainingClient *spamtraining.Client // Spam filter training client (optional)
	// hostname is this node's SMTP-visible name: greetings, the "by" host of the Received
	// header, the domain of vacation Message-IDs, and metrics labels. Never the lease key.
	hostname string
	// instanceID is the upload-lease key written to pending_uploads.instance_id and
	// instance_heartbeats.instance_id. Internal; never appears on the wire to a client.
	instanceID            string
	ftsRetention          time.Duration
	config                config.Config
	serverManager         *serverManager
	connectionTrackers    map[string]*server.ConnectionTracker // protocol -> tracker (for admin API kick)
	connectionTrackersMux sync.Mutex                           // protects connectionTrackers map
	authCacheInstance     *authcache.Cache                     // persistent auth cache
	credChanges           atomic.Pointer[credchanges.Watcher]
	proxyServers          map[string]adminapi.ProxyServer // proxy name -> proxy server interface (for backend health)
	proxyServersMux       sync.Mutex                      // protects proxyServers map
	maintenance           *proxy.Maintenance              // backends in maintenance, honored by every proxy (nil without proxies or DB)
	maintenanceGate       *server.MaintenanceGate         // refuses new sessions while this backend is in maintenance (nil on a node that does not report its sessions)
	runningServers        map[string]ConfigReloader       // server name -> reloadable server
	runningServersMux     sync.Mutex                      // protects runningServers, registering and registered
	// registering are the servers startServers started that take a reload and have
	// neither registered for one nor stopped starting; registered is closed when none
	// is left (see expectRegistrations).
	registering map[string]bool
	registered  chan struct{}
}

// connectionTrackersSnapshot and proxyServersSnapshot copy the maps under their mutexes,
// for readers that run while servers still register (the Admin API serves as soon as
// its own goroutine starts, independently of the other servers' start goroutines).
func (deps *serverDependencies) connectionTrackersSnapshot() map[string]*server.ConnectionTracker {
	deps.connectionTrackersMux.Lock()
	defer deps.connectionTrackersMux.Unlock()
	return maps.Clone(deps.connectionTrackers)
}

func (deps *serverDependencies) proxyServersSnapshot() map[string]adminapi.ProxyServer {
	deps.proxyServersMux.Lock()
	defer deps.proxyServersMux.Unlock()
	return maps.Clone(deps.proxyServers)
}

// ConfigReloader is implemented by servers that support runtime config reload via SIGHUP.
// Existing connections keep their current settings; new connections use the updated values.
type ConfigReloader interface {
	ReloadConfig(config.ServerConfig) error
}

// registerServer tracks a running server for config reload
func (deps *serverDependencies) registerServer(name string, server ConfigReloader) {
	// New DB-backed caches cannot serve a verdict until the next successful
	// revocation synchronization, including servers introduced by reload.
	if deps.resilientDB != nil {
		if holder, ok := server.(loginCacheHolder); ok {
			holder.GetLookupCache().Suspend()
		}
	}
	deps.runningServersMux.Lock()
	if deps.runningServers == nil {
		deps.runningServers = make(map[string]ConfigReloader)
	}
	deps.runningServers[name] = server
	deps.settleLocked(name)
	deps.runningServersMux.Unlock()
	if deps.resilientDB != nil {
		deps.notifyCredentialChanges()
	}
}

// expectRegistrations notes, before startServers starts any of them, the servers that
// take a reload (the types in reloadableServerSettings). Each registers for it from its
// own start goroutine, after its listener is set up, so a reload run before then passes
// it over as not running: the settings its ReloadConfig would apply are reported as
// needing a restart, and it keeps the ones it started with. serversRegistered tells
// when every one has registered, or stopped starting without (skipped for want of an
// api_key or jwt_secret, or failed, which ends the process).
func (deps *serverDependencies) expectRegistrations(servers []config.ServerConfig) {
	deps.runningServersMux.Lock()
	defer deps.runningServersMux.Unlock()
	deps.registering = make(map[string]bool)
	deps.registered = make(chan struct{})
	for _, s := range servers {
		if _, reloads := reloadableServerSettings[s.Type]; reloads {
			deps.registering[s.Name] = true
		}
	}
	if len(deps.registering) == 0 {
		deps.registering = nil
		close(deps.registered)
	}
}

// startReturned is called when a server's start goroutine returns: a server that
// stopped starting without registering for reload is not waited for.
func (deps *serverDependencies) startReturned(name string) {
	deps.runningServersMux.Lock()
	defer deps.runningServersMux.Unlock()
	deps.settleLocked(name)
}

// settleLocked stops waiting for name to register. The caller holds runningServersMux.
func (deps *serverDependencies) settleLocked(name string) {
	if deps.registering == nil {
		return
	}
	delete(deps.registering, name)
	if len(deps.registering) == 0 {
		deps.registering = nil
		close(deps.registered)
	}
}

// serversRegistered is closed once every server expectRegistrations noted has
// registered for reload or stopped starting.
func (deps *serverDependencies) serversRegistered() <-chan struct{} {
	deps.runningServersMux.Lock()
	defer deps.runningServersMux.Unlock()
	return deps.registered
}

// relayQueueOption is the relay queue as the servers' delivery.RelayQueue option: a nil
// interface on a node without [relay]. Assigning the nil *relayqueue.DiskQueue directly
// would store a nil pointer in a non-nil interface, so every "relay not configured" check
// (RelayQueue == nil) would take the configured branch and call Enqueue on the nil queue.
func (deps *serverDependencies) relayQueueOption() delivery.RelayQueue {
	if deps.relayQueue == nil {
		return nil
	}
	return deps.relayQueue
}

// relayWorkerOption is relayQueueOption for the worker LMTP wakes after an enqueue.
func (deps *serverDependencies) relayWorkerOption() lmtp.RelayWorkerNotifier {
	if deps.relayWorker == nil {
		return nil
	}
	return deps.relayWorker
}

func main() {
	// Before anything else: until SIGHUP is taken, it terminates the process.
	sighup := listenForSIGHUP()

	errorHandler := errors.NewErrorHandler()
	cfg := config.NewDefaultConfig()

	// Parse command-line flags
	showVersion := flag.Bool("version", false, "Show version information and exit")
	flag.BoolVar(showVersion, "v", false, "Show version information and exit")
	configPath := flag.String("config", "config.toml", "Path to TOML configuration file")
	flag.Parse()

	if *showVersion {
		fmt.Printf("sora version %s (commit: %s, built at: %s)\n", version, commit, date)
		os.Exit(0)
	}

	// Logging is configured by the file loadAndValidateConfig reads. What is logged until
	// logger.Initialize, the warnings about that file among it, is held and then written
	// where [logging] says, at its level.
	logger.Hold()
	logger.Info("---------------------")
	logger.Info("SORA application starting", "version", version, "commit", commit, "built", date)

	// Load and validate configuration
	loadAndValidateConfig(*configPath, &cfg, errorHandler)

	// Apply the configured bcrypt cost (clamped) for password hashing/rehash.
	db.SetBcryptCost(cfg.GetBcryptCost())

	// Apply the configured Sieve script execution budget (also the per-match regex
	// large-input deadline). Clamped to a sane range inside the setter.
	sieveengine.SetScriptExecutionTimeout(cfg.Sieve.GetMaxExecutionTime())

	// Initialize logging (log/slog), flushing records held since logger.Hold.
	logFile, err := logger.Initialize(cfg.Logging)
	if err != nil {
		fmt.Fprintf(logger.Stderr(), "SORA: Warning initializing logger: %v\n", err)
	}
	if logFile != nil {
		defer func(f *logger.LogFile) {
			logger.Sync() // Flush any buffered log entries
			// A record, not a line through logger.Stderr(): that writes into the file
			// too, and left a plain line in a JSON log file on every stop.
			logger.Info("Closing log file", "path", f.Name())
			if err := f.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "SORA: Error closing log file %s: %v\n", f.Name(), err)
			}
		}(logFile)
	} else {
		defer logger.Sync() // Still sync even without a log file
	}

	logger.Info("Logging configuration", "format", cfg.Logging.Format, "log_level", cfg.Logging.Level)

	// Initialize global timeout scheduler with configured shard count
	shardCount := cfg.TimeoutScheduler.ShardCount
	if err := server.InitializeGlobalTimeoutScheduler(shardCount); err != nil {
		errorHandler.FatalError("initialize timeout scheduler", err)
		os.Exit(errorHandler.WaitForExit())
	}
	switch shardCount {
	case 0:
		logger.Info("Timeout scheduler initialized", "mode", "default", "shards", "runtime.NumCPU()")
	case -1:
		logger.Info("Timeout scheduler initialized", "mode", "physical_cores", "shards", "runtime.NumCPU()/2")
	default:
		logger.Info("Timeout scheduler initialized", "mode", "custom", "shards", shardCount)
	}

	// Set up context and signal handling
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-signalChan
		logger.Info("Received signal - shutting down", "signal", sig)
		cancel()
	}()

	// Initialize all core services
	deps, initErr := initializeServices(ctx, cfg, errorHandler)
	if initErr != nil {
		errorHandler.FatalError("initialize services", initErr)
		os.Exit(errorHandler.WaitForExit())
	}

	// Clean up resources on exit
	if deps.resilientDB != nil {
		defer deps.resilientDB.Close()
	}
	if deps.authCacheInstance != nil {
		defer deps.authCacheInstance.Close()
	}
	if deps.affinityManager != nil {
		defer deps.affinityManager.Stop()
	}
	if deps.cacheInstance != nil {
		defer deps.cacheInstance.Close()
	}
	if deps.clusterManager != nil {
		defer deps.clusterManager.Shutdown()
	}
	if deps.healthIntegration != nil {
		defer deps.healthIntegration.Stop()
	}
	if deps.metricsCollector != nil {
		defer deps.metricsCollector.Stop()
	}
	if deps.cleanupWorker != nil {
		defer deps.cleanupWorker.Stop()
	}
	if deps.purgeWorker != nil {
		defer deps.purgeWorker.Stop()
	}
	if deps.ftsWorker != nil {
		defer deps.ftsWorker.Stop()
	}
	if deps.uploadWorker != nil {
		defer deps.uploadWorker.Stop()
	}
	if deps.relayWorker != nil {
		defer deps.relayWorker.Stop()
	}
	if deps.spamTrainingClient != nil {
		defer deps.spamTrainingClient.Close()
	}

	// Start all configured servers
	errChan := startServers(ctx, deps)

	// A SIGHUP reloads the configuration once the servers that take a reload have
	// registered for it; one that came during start-up reloads then.
	sighup.startWhenServersRegistered(ctx, deps, func() { deps.reloadConfig(*configPath) })

	// Wait for shutdown signal or error
	select {
	case <-ctx.Done():
		errorHandler.Shutdown(ctx)
		// Wait for all servers to finish shutting down gracefully before releasing resources
		logger.Info("Waiting for all servers to stop gracefully")

		// Wait for server functions to return (listeners closed, Serve() calls returned)
		done := make(chan struct{})
		go func() {
			deps.serverManager.Wait()
			close(done)
		}()

		select {
		case <-done:
			logger.Info("All server listeners closed")
		case <-time.After(10 * time.Second):
			logger.Warn("Server shutdown timeout reached after 10 seconds")
		}

		// Give additional time for connection goroutines to finish and release database resources
		// This ensures advisory locks are released and no goroutines are accessing the database
		logger.Info("Waiting for active connections to finish")
		time.Sleep(3 * time.Second)
		logger.Info("Shutdown grace period complete - releasing database resources")
	case err := <-errChan:
		errorHandler.FatalError("server operation", err)
		os.Exit(errorHandler.WaitForExit())
	}
}

// readConfigFile reads the config file identically for startup and reload.
func readConfigFile(configPath string) (config.Config, error) {
	var cfg config.Config
	err := config.LoadServerConfig(configPath, &cfg)
	return cfg, err
}

// reloadConfig is what a SIGHUP does once the servers run. It reads the file once and
// hands that one config to both halves of the reload, the global report and the
// per-server reload, so they cannot act on two versions of the file.
func (deps *serverDependencies) reloadConfig(configPath string) {
	logger.Info("SIGHUP received - reloading configuration", "config", configPath)
	newCfg, err := readConfigFile(configPath)
	if err != nil {
		logger.Error("Config reload failed - keeping current config", "error", err)
		return
	}
	handleConfigReload(&deps.config, &newCfg)
	deps.reloadServers(&newCfg)
}

// reloadableGlobalSettings are the global settings a change to which takes effect
// without restarting sora, so a reload does not report them. None of sora's own is
// among them: their consumers took them at start-up, or (for [shared_mailboxes]) read
// the process-wide config with no lock, so a reload leaves the running config as it is.
// [admin_cli] is sora-admin's, which reads the file on every run; sora never reads it.
var reloadableGlobalSettings = []string{
	"admin_cli.addr", "admin_cli.api_key", "admin_cli.insecure_skip_verify", "admin_cli.import_message_limit",
}

// handleConfigReload reports the global settings next, the config a SIGHUP read,
// changes from current, the running one, and leaves current as it is. Every one of
// them takes effect on restart. Each server's [[server]] block is reloadServers' to
// apply. Whether a restart would start with next at all is this report's to say, for
// the whole file, [[server]] blocks included.
func handleConfigReload(current, next *config.Config) {
	// Names only: values include passwords and keys.
	if changed := current.RestartRequiredChanges(next, reloadableGlobalSettings); len(changed) > 0 {
		logger.Info("Config reload: global settings changed but require restart to take effect", "fields", changed)
	}

	// Every server and proxy takes trusted_networks at start-up: until a restart, the
	// networks they started with stay trusted and added ones are not.
	if !slices.Equal(next.Servers.TrustedNetworks, current.Servers.TrustedNetworks) {
		logger.Warn("Config reload: servers.trusted_networks changed but requires restart to take effect; the networks the servers started with stay trusted until then",
			"current", current.Servers.TrustedNetworks, "new", next.Servers.TrustedNetworks)
	}

	// A file start-up refuses is an error, not just a change: the restart the notices
	// above ask for would fail. These are the checks start-up and `sora-admin config
	// validate` run, and each problem is reported, as start-up reports them.
	for _, p := range next.Validate() {
		logger.Error("Config reload: "+p.Section+" is invalid and the server will not start with this config", "error", p.Err)
	}
	// session_memory_limit and max_message_size are both reloadable.
	warnSessionMemoryShortfalls(next)
}

// warnSessionMemoryShortfalls warns about each imap and pop3 server of cfg that never
// fetches some of the messages an lmtp server of cfg delivers: FETCH and RETR hold the
// whole body in the session memory budget, and refuse one larger than the budget with
// NO [LIMIT] and -ERR [SYS/PERM].
func warnSessionMemoryShortfalls(cfg *config.Config) {
	for _, s := range cfg.SessionMemoryShortfalls() {
		logger.Warn("session_memory_limit is below the max_message_size of an lmtp server: a delivered message larger than session_memory_limit is stored, "+
			"but this server can never fetch it (IMAP NO [LIMIT], POP3 -ERR [SYS/PERM]); sora-admin imports are bounded by [admin_cli] import_message_limit instead",
			"server", s.Server, "type", s.Type, "session_memory_limit", s.SessionMemoryLimit,
			"lmtp_server", s.LMTPServer, "max_message_size", s.MaxMessageSize)
	}
}

// loadAndValidateConfig loads configuration from file and validates all server configurations
func loadAndValidateConfig(configPath string, cfg *config.Config, errorHandler *errors.ErrorHandler) {
	// Load configuration from TOML file
	loaded, err := readConfigFile(configPath)
	*cfg = loaded
	if err != nil {
		if os.IsNotExist(err) {
			// If default config doesn't exist, that's okay - use defaults
			if configPath == "config.toml" {
				logger.Info("Default configuration file not found - using application defaults", "path", configPath)
			} else {
				// User specified a config file that doesn't exist - that's an error
				errorHandler.ConfigError(configPath, err)
				os.Exit(errorHandler.WaitForExit())
			}
		} else {
			errorHandler.ConfigError(configPath, err)
			os.Exit(errorHandler.WaitForExit())
		}
	} else {
		logger.Info("Loaded configuration", "path", configPath)
	}
	if invalid := sieveengine.InvalidExtensions(cfg.Sieve.EnabledExtensions); len(invalid) > 0 {
		logger.Warn("[sieve] enabled_extensions names extensions the engine does not support; they are ignored, and the default set is used if none remain",
			"invalid", invalid, "effective", sieveengine.EffectiveExtensions(cfg.Sieve.EnabledExtensions))
	}

	// Get all configured servers
	allServers := cfg.GetAllServers()
	for _, server := range cfg.DynamicServers {
		if !server.IsEnabled() {
			logger.Info("Server block has enabled = false - not starting it", "server", server.Name, "type", server.Type)
		}
	}

	// The whole-file checks are the ones `sora-admin config validate` runs. Report every
	// problem before exiting, so one restart attempt shows all that is left to fix.
	if problems := cfg.Validate(); len(problems) > 0 {
		// The file has been parsed, and Validate does not check [logging]: report the
		// problems where it says (syslog, a log file, ...), after what start-up held, like
		// every later start-up failure. Initialize falls back to stderr for an output it
		// cannot open. A file that cannot be read has no [logging], so ConfigError above
		// writes to stderr.
		if _, err := logger.Initialize(cfg.Logging); err != nil {
			fmt.Fprintf(logger.Stderr(), "SORA: Warning initializing logger: %v\n", err)
		}
		for _, p := range problems {
			errorHandler.ValidationError(p.Section, p.Err)
		}
		os.Exit(errorHandler.WaitForExit())
	}
	warnSessionMemoryShortfalls(cfg)

	// Surface the trusted_networks posture so operators notice the fail-closed default and
	// the insecure-wide pattern. (security-audit M2)
	if len(cfg.Servers.TrustedNetworks) == 0 {
		logger.Info("trusted_networks is empty (fail-closed default): PROXY/XCLIENT client-IP forwarding and " +
			"auth rate-limit exemption are disabled; LMTP and lmtp_proxy still accept delivery from the default " +
			"private ranges (loopback and RFC 1918). " +
			"Set [servers] trusted_networks to your proxy IPs to enable forwarding/exemption.")
	} else if config.TrustedNetworksHaveBroadPrivateRanges(cfg.Servers.TrustedNetworks) {
		logger.Warn("trusted_networks includes whole private ranges (e.g. 10.0.0.0/8): every host on those " +
			"networks is trusted to spoof client IPs via PROXY/XCLIENT and to bypass auth rate limiting. " +
			"Narrow trusted_networks to your actual proxy IPs; use auth_rate_limit.exempt_networks to scope " +
			"rate-limit exemption separately.")
	}

	logger.Info("Found configured servers", "count", len(allServers))
}

// logInstanceIdentity records both of this node's resolved names once at startup. An
// operator needs the instance id to read the cleanup worker's stranded-instance warnings,
// which name the owner of unuploaded mail by exactly that string; and needs the mail
// hostname because it is what other mail systems see.
func logInstanceIdentity(identity config.NodeIdentity) {
	osHostname, err := os.Hostname()

	// Warn only about the identity that is actually unsafe. An instance_id that differs
	// from the hostname is the normal, intended configuration, so it must not warn on every
	// boot; an id that no live instance owns is instead reported - by name, and only when
	// one really exists - by the cleanup worker (cleaner.reportStrandedInstances).
	if identity.InstanceID == config.FallbackInstanceID {
		logger.Warn("Instance ID could not be derived from the host - using the fallback identity. "+
			"Set [uploader] instance_id to a unique name per node: a shared instance id makes two nodes claim "+
			"each other's pending uploads, whose message bodies only exist on the node that queued them",
			"instance_id", identity.InstanceID, "error", err)
	} else {
		source := "hostname"
		if identity.InstanceID != osHostname {
			source = "uploader.instance_id"
		}
		logger.Info("Resolved instance ID", "instance_id", identity.InstanceID, "source", source,
			"note", "owner of this node's pending_uploads and instance_heartbeats rows; drain the upload queue before changing it")
	}

	// The mail hostname is not internal: it is the "by" host of the Received header stamped
	// on every delivery, and the domain of the Message-ID on vacation auto-replies. Both are
	// supposed to be fully qualified (RFC 5321 4.4), and a Message-ID whose domain does not
	// resolve is a spam signal on a message the user did not choose to send. Note that
	// cluster.node_id does NOT fix this - the mail hostname is taken from the host itself,
	// so the remedy is to give the machine a fully-qualified name.
	if !strings.Contains(identity.MailHostname, ".") {
		logger.Warn("Mail hostname is not fully qualified - it appears in the Received header of every "+
			"delivery and in the Message-ID of vacation auto-replies. Give this host an FQDN",
			"mail_hostname", identity.MailHostname)
	}
	logger.Info("Resolved mail hostname", "mail_hostname", identity.MailHostname,
		"note", "SMTP-visible name of this node: protocol greetings, Received 'by' host, vacation Message-ID domain")
}

// proxiesWithAffinity names the enabled proxy servers that set enable_affinity.
func proxiesWithAffinity(cfg config.Config) []string {
	var names []string
	for _, s := range cfg.GetAllServers() {
		switch s.Type {
		case "imap_proxy", "pop3_proxy", "managesieve_proxy", "lmtp_proxy", "user_api_proxy":
			if s.EnableAffinity {
				names = append(names, s.Name)
			}
		}
	}
	return names
}

// initializeServices initializes all core services (S3, database, cache, workers) if storage services are needed
func initializeServices(ctx context.Context, cfg config.Config, errorHandler *errors.ErrorHandler) (*serverDependencies, error) {
	// This node's two names, resolved together so they cannot drift apart.
	//
	// instanceID is written to pending_uploads.instance_id (by the IMAP/LMTP/delivery
	// append paths) and to instance_heartbeats.instance_id (by the upload worker); those
	// two must agree or the cleaner reaps unuploaded mail owned by an instance that looks
	// dead. See config.Config.InstanceID for the WARNING about changing it on a node with
	// queued uploads.
	//
	// hostname is the SMTP-visible name and goes everywhere else. Keeping cluster.node_id
	// out of it is deliberate: node_id is an internal label, and it was reaching the
	// Received header of every delivery and the Message-ID of every vacation reply.
	identity := cfg.NodeIdentity()
	hostname, instanceID := identity.MailHostname, identity.InstanceID
	logInstanceIdentity(identity)

	// What this node runs decides what it connects to. The settings each needs ([uploader]
	// and [cleanup] with a mail backend, [database] and [s3]) were checked with the file.
	storageServicesNeeded := cfg.HasMailBackend()
	databaseUser := cfg.DatabaseUser() // the first server that queries the database
	s3Needed := cfg.NeedsS3()

	deps := &serverDependencies{
		hostname:           hostname,
		instanceID:         instanceID,
		config:             cfg,
		serverManager:      &serverManager{}, // Initialize server manager for coordinated shutdown
		connectionTrackers: make(map[string]*server.ConnectionTracker),
		proxyServers:       make(map[string]adminapi.ProxyServer),
	}

	// The User API serves message bodies (/user/messages/{id}/body and /raw) from S3, so
	// it needs the [s3] connection on a node without mail services too. It reads through
	// to S3 without the cache and workers those start below. Without any [s3] settings it
	// serves everything but bodies.
	if !s3Needed {
		for _, server := range cfg.GetAllServers() {
			if server.Type == "http_user_api" {
				logger.Warn("User API: no [s3] configured on this node; message bodies (/user/messages/{id}/body and /raw) cannot be served")
				break
			}
		}
	}

	// Check the staging path before any uploader or cleanup worker starts.
	if storageServicesNeeded {
		// The default [uploader] path moved off /tmp. Before any worker starts, refuse to
		// strand bodies a previous release staged at the old default, as this user.
		if err := uploader.CheckLegacyStaging(cfg.Uploader.Path, config.DefaultUploaderPath, config.LegacyDefaultUploaderPath, os.Geteuid()); err != nil {
			errorHandler.ValidationError("uploader path", err)
			os.Exit(errorHandler.WaitForExit())
		}
	}

	// Initialize S3 storage for mail services or a User API body reader.
	if s3Needed {
		// Without access_key and secret_key the AWS default credential chain supplies
		// them, and storage.New refuses to start when it finds none.
		s3EndpointToUse := cfg.S3.Endpoint
		s3Timeout, err := cfg.S3.GetTimeout()
		if err != nil {
			errorHandler.ValidationError("S3 timeout", err)
			os.Exit(errorHandler.WaitForExit())
		}
		logger.Info("Connecting to S3", "endpoint", s3EndpointToUse, "bucket", cfg.S3.Bucket, "timeout", s3Timeout)
		deps.storage, err = storage.New(s3EndpointToUse, cfg.S3.AccessKey, cfg.S3.SecretKey, cfg.S3.Bucket, !cfg.S3.DisableTLS, cfg.S3.GetDebug(), s3Timeout, storage.WithRegion(cfg.S3.Region))
		if err != nil {
			errorHandler.FatalError(fmt.Sprintf("initialize S3 storage at endpoint '%s'", s3EndpointToUse), err)
			os.Exit(errorHandler.WaitForExit())
		}

		// Enable encryption if configured
		if cfg.S3.Encrypt {
			if err := deps.storage.EnableEncryption(cfg.S3.EncryptionKey); err != nil {
				errorHandler.FatalError("enable S3 encryption", err)
				os.Exit(errorHandler.WaitForExit())
			}
		}
	}

	// Initialize the resilient database with runtime failover (if needed)
	var err error
	if databaseUser != nil {
		logger.Info("Connecting to database with resilient failover configuration")
		deps.resilientDB, err = resilient.NewResilientDatabase(ctx, &cfg.Database, true, true)
		if err != nil {
			errorHandler.FatalError("initialize resilient database", err)
			os.Exit(errorHandler.WaitForExit())
		}
		applySharedMailboxAccess(ctx, deps.resilientDB, cfg.SharedMailboxes)
	} else {
		logger.Info("Skipping database initialization - no server on this node queries it")
	}

	// Start database metrics and health monitoring if database is available
	if deps.resilientDB != nil {
		deps.resilientDB.StartPoolMetrics(ctx)
		deps.resilientDB.StartPoolHealthMonitoring(ctx)
		logger.Info("Database resilience features initialized: failover, circuit breakers, pool monitoring")
		// The redirect rate limit is one limit only with one redirect_rate_window and one
		// redirect_rate_limit on every node: warn about this node's and about the windows
		// and limits other nodes charge (#1994, #2020).
		go delivery.WatchRedirectRateWindows(ctx, deps.resilientDB, cfg.RedirectRateWindows(), cfg.RedirectRateLimits(), time.Hour)
	}

	// Initialize persistent auth cache if enabled (survives restarts, prevents thundering herd)
	if cfg.AuthCache.Enabled {
		acPath := cfg.AuthCache.Path
		if acPath == "" {
			acPath = config.DefaultAuthCachePath
		}
		acMaxAge := cfg.AuthCache.GetMaxAgeWithDefault()
		acPurgeUnused := cfg.AuthCache.GetPurgeUnusedWithDefault()
		acCleanupInterval := cfg.AuthCache.GetCleanupIntervalWithDefault()
		// Keep the configured persistent-cache lifetime within the feed retention.
		// Startup provenance checks flush untracked/other-database rows; full-gap
		// recovery flushes all local state before re-enabling hits.
		if acMaxAge > credchanges.Retention {
			logger.Warn("AuthCache: max_age capped to the retention of credential changes", "max_age", acMaxAge, "capped_to", credchanges.Retention)
			acMaxAge = credchanges.Retention
		}

		// Ensure the database file's parent directory exists. For a file: URI that is the
		// directory of the file the URI names, not filepath.Dir of the URI; a name that is
		// not a file is refused by authcache.New.
		if file, _, err := sqlitefile.Parse(acPath); err == nil && file != "" {
			if dir := filepath.Dir(file); dir != "." {
				os.MkdirAll(dir, 0755)
			}
		}

		ac, err := authcache.New(acPath, acMaxAge, acPurgeUnused, acCleanupInterval)
		if err != nil {
			logger.Error("AuthCache: Failed to initialize - continuing without auth cache", "error", err)
		} else {
			deps.authCacheInstance = ac
			if deps.resilientDB != nil {
				ac.Suspend()
				deps.resilientDB.SetAuthCache(ac)
			}
			ac.StartCleanupLoop(ctx)
			logger.Info("AuthCache: Initialized persistent authentication cache", "path", acPath, "max_age", acMaxAge, "purge_unused", acPurgeUnused, "cleanup_interval", acCleanupInterval)
		}
	}

	// Initialize health monitoring
	logger.Info("Initializing health monitoring")
	deps.healthIntegration = health.NewHealthIntegration(deps.resilientDB)

	if storageServicesNeeded {
		logger.Info("Mail storage services are enabled. Starting cache, uploader, fts daemon, and cleaner.")

		// Register S3 health check
		deps.healthIntegration.RegisterS3Check(deps.storage)

		// Initialize the local cache using configuration defaulting methods
		cacheSizeBytes := cfg.LocalCache.GetCapacityWithDefault()
		maxObjectSizeBytes := cfg.LocalCache.GetMaxObjectSizeWithDefault()
		purgeInterval := cfg.LocalCache.GetPurgeIntervalWithDefault()
		orphanCleanupAge := cfg.LocalCache.GetOrphanCleanupAgeWithDefault()

		deps.cacheInstance, err = cache.New(cfg.LocalCache.Path, cacheSizeBytes, maxObjectSizeBytes, purgeInterval, orphanCleanupAge, deps.resilientDB)
		if err != nil {
			errorHandler.FatalError("initialize cache", err)
			os.Exit(errorHandler.WaitForExit())
		}
		deps.cacheInstance.StartPurgeLoop(ctx)

		// Register cache health check
		deps.healthIntegration.RegisterCustomCheck(&health.HealthCheck{
			Name:     "cache",
			Interval: 30 * time.Second,
			Timeout:  5 * time.Second,
			Critical: false,
			Check: func(ctx context.Context) error {
				stats, err := deps.cacheInstance.GetStats()
				if err != nil {
					return fmt.Errorf("cache error: %w", err)
				}
				if stats.TotalSizeBytes < 0 {
					return fmt.Errorf("cache stats unavailable")
				}
				return nil
			},
		})

		// Register database failover health check
		deps.healthIntegration.RegisterCustomCheck(&health.HealthCheck{
			Name:     "database_failover",
			Interval: 45 * time.Second,
			Timeout:  5 * time.Second,
			Critical: true,
			Check: func(ctx context.Context) error {
				var errorMessages []string
				row := deps.resilientDB.QueryRowWithRetry(ctx, "SELECT 1")
				var result int
				if err := row.Scan(&result); err != nil {
					errorMessages = append(errorMessages, fmt.Sprintf("database connectivity check failed: %v", err))
				}
				if len(errorMessages) > 0 {
					return fmt.Errorf("%s", strings.Join(errorMessages, "; "))
				}
				return nil
			},
		})

		// Start cache metrics collection
		metricsInterval := cfg.LocalCache.GetMetricsIntervalWithDefault()
		metricsRetention := cfg.LocalCache.GetMetricsRetentionWithDefault()

		logger.Info("Cache: Starting metrics collection", "interval", metricsInterval)
		go func() {
			metricsTicker := time.NewTicker(metricsInterval)
			cleanupTicker := time.NewTicker(24 * time.Hour)
			defer metricsTicker.Stop()
			defer cleanupTicker.Stop()

			for {
				select {
				case <-ctx.Done():
					return
				case <-metricsTicker.C:
					metrics := deps.cacheInstance.GetMetrics(instanceID)
					uptimeSeconds := int64(time.Since(metrics.StartTime).Seconds())

					// The cache_metrics row is keyed per instance and labelled with the host
					// it runs on - the two columns exist precisely because they differ.
					if err := deps.resilientDB.StoreCacheMetricsWithRetry(ctx, instanceID, hostname, metrics.Hits, metrics.Misses, uptimeSeconds); err != nil {
						logger.Info("Cache: Failed to store metrics", "error", err)
					}
				case <-cleanupTicker.C:
					if deleted, err := deps.resilientDB.CleanupOldCacheMetricsWithRetry(ctx, metricsRetention); err != nil {
						logger.Info("Cache: Failed to cleanup old metrics", "error", err)
					} else if deleted > 0 {
						logger.Info("Cache: Cleaned up old metrics records", "count", deleted)
					}
				}
			}
		}()

		// Initialize and start the cleanup worker using configuration defaulting methods
		gracePeriod := cfg.Cleanup.GetGracePeriodWithDefault()
		wakeInterval := cfg.Cleanup.GetWakeIntervalWithDefault()
		maxAgeRestriction := cfg.Cleanup.GetMaxAgeRestrictionWithDefault()
		ftsRetention := cfg.Cleanup.GetFTSRetentionWithDefault()
		deps.ftsRetention = ftsRetention
		healthStatusRetention := cfg.Cleanup.GetHealthStatusRetentionWithDefault()
		instanceLiveness := cfg.Cleanup.GetInstanceLivenessThresholdWithDefault()
		redirectRateWindow := cfg.LongestRedirectRateWindow()

		cleanupErrChan := make(chan error, 1)
		deps.cleanupWorker = cleaner.New(deps.resilientDB, deps.storage, deps.cacheInstance, wakeInterval, gracePeriod, maxAgeRestriction, ftsRetention, healthStatusRetention, redirectRateWindow, cfg.Uploader.MaxAttempts, instanceLiveness, cleanupErrChan, cfg.S3.BodyDeletionProtocol)
		if after := cfg.Cleanup.GetExpungeMissingBodiesAfterWithDefault(); after > 0 {
			limit := cfg.Cleanup.GetExpungeMissingBodiesLimitWithDefault()
			deps.cleanupWorker.SetMissingBodyExpunge(after, limit)
			logger.Info("Cleanup: expunging messages whose body is missing from S3", "after", after, "limit", limit)
		}
		deps.ftsWorker = fts.NewWorker(deps.resilientDB)

		// Start error listener for cleanup worker
		go func() {
			for err := range cleanupErrChan {
				logger.Error("Cleanup worker error", "error", err)
			}
		}()

		// Start FTS worker
		logger.Info("Starting FTS background daemon")
		deps.ftsWorker.Start(ctx)

		// Start cleanup worker
		if err := deps.cleanupWorker.Start(ctx); err != nil {
			errorHandler.FatalError("start cleanup worker", err)
			os.Exit(errorHandler.WaitForExit())
		}

		// The purge worker performs account purges requested through the Admin API on
		// any node; it runs here because this node has object storage.
		deps.purgeWorker = cleaner.NewPurgeWorker(deps.resilientDB, deps.storage, cfg.Cleanup.GetPurgePollIntervalWithDefault(), cfg.S3.BodyDeletionProtocol)
		if err := deps.purgeWorker.Start(ctx); err != nil {
			errorHandler.FatalError("start purge worker", err)
			os.Exit(errorHandler.WaitForExit())
		}

		// Initialize and start the upload worker
		retryInterval := cfg.Uploader.GetRetryIntervalWithDefault()
		uploadErrChan := make(chan error, 1)
		maxStagingSize, err := cfg.Uploader.GetMaxStagingSize()
		if err != nil {
			errorHandler.FatalError("parse uploader max_staging_size", err)
			os.Exit(errorHandler.WaitForExit())
		}
		deps.uploadWorker, err = uploader.New(ctx, cfg.Uploader.Path, cfg.Uploader.BatchSize, cfg.Uploader.Concurrency, cfg.Uploader.MaxAttempts, retryInterval, maxStagingSize, instanceID, deps.resilientDB, deps.storage, deps.cacheInstance, uploadErrChan)
		if err != nil {
			errorHandler.FatalError("create upload worker", err)
			os.Exit(errorHandler.WaitForExit())
		}
		cleanupGracePeriod, cgpErr := cfg.Uploader.GetCleanupGracePeriod()
		if cgpErr != nil {
			errorHandler.FatalError("parse uploader cleanup_grace_period", cgpErr)
			os.Exit(errorHandler.WaitForExit())
		}
		deps.uploadWorker.SetCleanupGracePeriod(cleanupGracePeriod)

		// Start error listener for upload worker
		go func() {
			for err := range uploadErrChan {
				logger.Error("Upload worker error", "error", err)
			}
		}()

		if err := deps.uploadWorker.Start(ctx); err != nil {
			errorHandler.FatalError("start upload worker", err)
			os.Exit(errorHandler.WaitForExit())
		}
	} else {
		logger.Info("Skipping startup of cache, uploader, and cleaner services as no mail storage services (IMAP, POP3, LMTP) are enabled.")
	}

	// Initialize relay queue and worker if enabled
	if cfg.Relay.IsQueueEnabled() {
		logger.Info("Initializing relay queue and worker")

		// Parse configuration
		backoff, err := cfg.Relay.Queue.GetRetryBackoff()
		if err != nil {
			logger.Warn("Invalid relay queue backoff configuration - using defaults", "error", err)
			backoff = nil // Will use defaults in NewDiskQueue
		}

		workerInterval, err := cfg.Relay.Queue.GetWorkerInterval()
		if err != nil {
			logger.Warn("Invalid relay queue worker interval - using default (1m)", "error", err)
			workerInterval = 1 * time.Minute
		}

		// Create disk queue
		queuePath := cfg.Relay.GetQueuePath()
		deps.relayQueue, err = relayqueue.NewDiskQueue(
			queuePath,
			cfg.Relay.Queue.MaxAttempts,
			backoff,
		)
		if err != nil {
			errorHandler.FatalError("create relay queue", err)
			os.Exit(errorHandler.WaitForExit())
		}

		logger.Info("Relay queue initialized", "path", queuePath, "max_attempts", deps.relayQueue.MaxAttempts())

		// Create relay handler from global relay config if configured
		if cfg.Relay.IsConfigured() {
			var relayHandler delivery.RelayHandler
			var relayType string

			// Parse circuit breaker configuration
			cbThreshold := cfg.Relay.Queue.GetCircuitBreakerThreshold()
			cbTimeout, err := cfg.Relay.Queue.GetCircuitBreakerTimeout()
			if err != nil {
				errorHandler.FatalError("parse circuit breaker timeout", err)
				os.Exit(errorHandler.WaitForExit())
			}
			cbMaxRequests := cfg.Relay.Queue.GetCircuitBreakerMaxRequests()

			cbConfig := delivery.CircuitBreakerConfig{
				Threshold:   cbThreshold,
				Timeout:     cbTimeout,
				MaxRequests: cbMaxRequests,
			}

			if cfg.Relay.IsSMTP() {
				relayType = "smtp"
				relayHandler = delivery.NewRelayHandlerFromConfig(
					relayType,
					cfg.Relay.SMTPHost,
					"",
					"",
					"relay_queue",
					cfg.Relay.GetSMTPTLS(),
					cfg.Relay.GetSMTPTLSVerify(),
					cfg.Relay.SMTPUseStartTLS,
					cfg.Relay.SMTPTLSCertFile,
					cfg.Relay.SMTPTLSKeyFile,
					cfg.Relay.GetSMTPHELOHost(),
					&serverLogger{},
					cbConfig,
				)
				logger.Info("Relay handler configured: type=smtp", "host", cfg.Relay.SMTPHost, "helo", cfg.Relay.GetSMTPHELOHost(), "tls", cfg.Relay.GetSMTPTLS(), "tls_verify", cfg.Relay.GetSMTPTLSVerify(), "starttls", cfg.Relay.SMTPUseStartTLS, "cb_threshold", cbThreshold, "cb_timeout", cbTimeout, "cb_max_requests", cbMaxRequests)
			} else if cfg.Relay.IsHTTP() {
				relayType = "http"
				relayHandler = delivery.NewRelayHandlerFromConfig(
					relayType,
					"",
					cfg.Relay.HTTPURL,
					cfg.Relay.AuthToken,
					"relay_queue",
					false,
					false,
					false,
					"",
					"",
					"",
					&serverLogger{},
					cbConfig,
				)
				logger.Info("Relay handler configured: type=http", "url", config.MaskEndpointURL(cfg.Relay.HTTPURL), "cb_threshold", cbThreshold, "cb_timeout", cbTimeout, "cb_max_requests", cbMaxRequests)
			}
			if warning := cfg.Relay.TransportWarning(); warning != "" {
				logger.Warn(warning)
			}

			if relayHandler == nil {
				// The queue exists but nothing would ever drain it: every Sieve redirect
				// would be 250-accepted into pending/ and sit there forever. Refuse to
				// start rather than accept mail into a dead end.
				errorHandler.FatalError("configure relay", fmt.Errorf("unsupported [relay] type %q: expected \"smtp\" or \"http\"", cfg.Relay.Type))
				os.Exit(errorHandler.WaitForExit())
			}

			if relayHandler != nil {
				batchSize := cfg.Relay.Queue.BatchSize
				if batchSize <= 0 {
					batchSize = 100 // Default
				}

				concurrency := cfg.Relay.Queue.Concurrency
				if concurrency <= 0 {
					concurrency = 5 // Default concurrency for concurrent message processing
				}

				cleanupInterval, err := cfg.Relay.Queue.GetCleanupInterval()
				if err != nil {
					errorHandler.FatalError("parse cleanup interval", err)
					os.Exit(errorHandler.WaitForExit())
				}

				failedRetention, err := cfg.Relay.Queue.GetFailedRetention()
				if err != nil {
					errorHandler.FatalError("parse failed retention", err)
					os.Exit(errorHandler.WaitForExit())
				}

				errCh := make(chan error, 10) // Buffered error channel

				// Start error listener
				go func() {
					for err := range errCh {
						logger.Error("Relay worker error", "error", err)
					}
				}()

				deps.relayWorker = relayqueue.NewWorker(
					deps.relayQueue,
					relayHandler,
					workerInterval,
					batchSize,
					concurrency,
					cleanupInterval,
					failedRetention,
					errCh,
				)

				if err := deps.relayWorker.Start(ctx); err != nil {
					errorHandler.FatalError("start relay worker", err)
					os.Exit(errorHandler.WaitForExit())
				}

				logger.Info("Relay worker started", "interval", workerInterval, "batch_size", batchSize, "concurrency", concurrency, "cleanup_interval", cleanupInterval, "failed_retention", failedRetention)

				// Register relay queue health check
				deps.healthIntegration.RegisterRelayQueueCheck(deps.relayQueue)
				logger.Info("Registered relay queue health check")

				// Register circuit breaker health check for the relay handler
				if smtpHandler, ok := relayHandler.(*delivery.SMTPRelayHandler); ok {
					if cb := smtpHandler.GetCircuitBreaker(); cb != nil {
						deps.healthIntegration.RegisterCircuitBreakerCheck("smtp_relay", cb)
						logger.Info("Registered SMTP relay circuit breaker health check")
					}
				} else if httpHandler, ok := relayHandler.(*delivery.HTTPRelayHandler); ok {
					if cb := httpHandler.GetCircuitBreaker(); cb != nil {
						deps.healthIntegration.RegisterCircuitBreakerCheck("http_relay", cb)
						logger.Info("Registered HTTP relay circuit breaker health check")
					}
				}
			} else {
				logger.Warn("Relay queue enabled but no valid relay handler configured")
			}
		} else {
			logger.Warn("Relay queue enabled but global [relay] configuration is missing")
		}
	}

	// Initialize cluster manager if enabled
	if cfg.Cluster.Enabled {
		// Open the persistent affinity store, if configured, before joining the cluster:
		// the affinity manager writes every gossip event it applies to the store, and
		// affinity gossip that arrives between the join and the manager's creation finds
		// no handler and is dropped, so nothing slow may run there.
		var affinityStore server.AffinityPersistStore
		if cfg.Cluster.Affinity.Enabled && cfg.Cluster.Affinity.CachePath != "" {
			store, err := affinitycache.New(cfg.Cluster.Affinity.CachePath)
			if err != nil {
				logger.Error("Failed to initialize affinity cache - continuing without persistence", "path", cfg.Cluster.Affinity.CachePath, "error", err)
			} else {
				affinityStore = store
				logger.Info("Affinity cache initialized", "path", cfg.Cluster.Affinity.CachePath)
			}
		}

		affinityTTL, err := cfg.Cluster.Affinity.GetTTL()
		if err != nil {
			logger.Warn("Invalid affinity TTL in config, falling back to 24h", "error", err)
			affinityTTL = 24 * time.Hour
		}

		affinityCleanup, err := cfg.Cluster.Affinity.GetCleanupInterval()
		if err != nil {
			logger.Warn("Invalid affinity cleanup interval in config, falling back to 1h", "error", err)
			affinityCleanup = 1 * time.Hour
		}

		logger.Info("Initializing cluster manager")
		deps.clusterManager, err = cluster.New(cfg.Cluster)
		if err != nil {
			errorHandler.FatalError("initialize cluster manager", err)
			os.Exit(errorHandler.WaitForExit())
		}
		logger.Info("Cluster manager initialized", "node_id", deps.clusterManager.GetNodeID(), "members", deps.clusterManager.GetMemberCount(), "leader", deps.clusterManager.GetLeaderID())

		// Initialize affinity manager for cluster-wide user-to-backend affinity. With
		// [cluster.affinity] enabled = false there is none: proxies with enable_affinity
		// route by consistent hash, and no affinity is gossiped or persisted.
		deps.affinityManager = server.NewAffinityManagerWithStore(ctx, deps.clusterManager, cfg.Cluster.Affinity.Enabled, affinityTTL, affinityCleanup, affinityStore)
		if deps.affinityManager != nil {
			logger.Info("Affinity manager initialized for cluster-wide user routing", "ttl", affinityTTL, "cleanup_interval", affinityCleanup)
		} else {
			logger.Info("Cluster-wide affinity disabled by [cluster.affinity] enabled = false")
		}
	}

	// enable_affinity is served by the cluster affinity manager. Without one it does
	// nothing, so say which proxies asked for it rather than drop it silently.
	if deps.affinityManager == nil {
		if names := proxiesWithAffinity(cfg); len(names) > 0 {
			logger.Warn("enable_affinity has no effect without [cluster] and [cluster.affinity] enabled - these proxies route by consistent hash", "servers", names)
		}
	}

	// Initialize TLS manager if TLS is enabled
	if cfg.TLS.Enabled {
		logger.Info("Initializing TLS manager", "provider", cfg.TLS.Provider)
		deps.tlsManager, err = tlsmanager.New(cfg.TLS, deps.clusterManager)
		if err != nil {
			errorHandler.FatalError("initialize TLS manager", err)
			os.Exit(errorHandler.WaitForExit())
		}
		// Fence ACME issuance on the database when there is one. Gossip leadership alone
		// is not a fence: cluster.electLeader has no quorum, so a network partition
		// elects a leader on each side and both would order the same certificate.
		if deps.resilientDB != nil {
			deps.tlsManager.SetCertificateFence(certificateIssuanceFence{rdb: deps.resilientDB})
			logger.Info("TLS certificate issuance fenced on the database")
		} else {
			logger.Info("TLS certificate issuance fenced on cluster leadership only - no database configured")
		}
		logger.Info("TLS manager initialized successfully")
	}

	// Start health monitoring
	deps.healthIntegration.Start(ctx)
	logger.Info("Health monitoring started - collecting metrics every 30-60 seconds")

	// Start metrics collector for database statistics (if database is available)
	if deps.resilientDB != nil {
		if deps.cacheInstance != nil {
			deps.metricsCollector = metrics.NewCollectorWithCache(deps.resilientDB, deps.cacheInstance, 60*time.Second)
		} else {
			deps.metricsCollector = metrics.NewCollector(deps.resilientDB, 60*time.Second)
		}
		go deps.metricsCollector.Start(ctx)
	}

	// Initialize spam training client if configured
	if cfg.SpamTraining.IsConfigured() {
		var err error
		deps.spamTrainingClient, err = spamtraining.NewClient(&cfg.SpamTraining)
		if err != nil {
			logger.Warn("Failed to initialize spam training client", "error", err)
			deps.spamTrainingClient = nil
		} else {
			logger.Info("Spam training client initialized",
				"endpoint", config.MaskEndpointURL(cfg.SpamTraining.Endpoint),
				"cb_threshold", cfg.SpamTraining.CircuitBreaker.GetThreshold())
		}
	}

	return deps, nil
}

// startServers starts all configured servers and returns an error channel for monitoring
func startServers(ctx context.Context, deps *serverDependencies) chan error {
	errChan := make(chan error, 1)
	allServers := deps.config.GetAllServers()

	// Before any server starts: each proxy server attaches this set as it is created, and
	// the backend servers admit their sessions through deps.maintenanceGate.
	deps.maintenance = startBackendMaintenance(ctx, deps)
	startSessionsReport(ctx, deps)
	// Before any server starts too: the persistent auth cache may hold a login that
	// changed while this node was down.
	startCredentialChanges(ctx, deps)

	// Start HTTP-01 challenge server for Let's Encrypt if using autocert
	if deps.tlsManager != nil {
		handler := deps.tlsManager.HTTPHandler()
		if handler != nil {
			go func() {
				logger.Info("Starting HTTP-01 challenge server on :80 for Let's Encrypt")
				httpServer := &http.Server{
					Addr:    ":80",
					Handler: handler,
					// Internet-facing (HTTP-01) — bound slow clients (slowloris).
					ReadHeaderTimeout: 10 * time.Second,
					ReadTimeout:       30 * time.Second,
					WriteTimeout:      30 * time.Second,
					IdleTimeout:       120 * time.Second,
				}

				// Graceful shutdown handler
				go func() {
					<-ctx.Done()
					shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if err := httpServer.Shutdown(shutdownCtx); err != nil {
						logger.Warn("HTTP-01 challenge server shutdown error", "error", err)
					}
				}()

				if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					logger.Error("HTTP-01 challenge server error", "error", err)
					errChan <- fmt.Errorf("HTTP-01 challenge server failed: %w", err)
				}
			}()
		}
		// Arm renewal for the certificates already cached. Not before this point: one
		// that is due is renewed at once, and that order needs the issuance fence
		// (installed with the manager) and HTTP-01 (enabled by HTTPHandler above).
		deps.tlsManager.StartRenewals()
	}

	// Start all configured servers dynamically. A reload waits for those that take one
	// to register for it.
	deps.expectRegistrations(allServers)
	for _, server := range allServers {
		// Warn about unused config options
		server.WarnUnusedConfigOptions(func(format string, args ...any) { logger.Warn(fmt.Sprintf(format, args...)) })

		// Surface a dangerous misconfiguration: plaintext authentication allowed without
		// TLS on a publicly reachable listener (clients would send credentials in the
		// clear). Mirrors each server's effective insecure-auth (InsecureAuth || !TLS)
		// and stays silent on the normal private-backend-behind-proxy deployment, where
		// BindIsPubliclyReachable is false for loopback/private binds (and for a wildcard
		// bind on a host with no globally-routable address).
		switch server.Type {
		case "imap", "pop3", "managesieve", "imap_proxy", "pop3_proxy", "managesieve_proxy":
			if (server.InsecureAuth || !server.TLS) && helpers.BindIsPubliclyReachable(server.Addr) {
				logger.Warn("plaintext authentication is allowed without TLS on a publicly reachable address; set tls = true and leave insecure_auth off (insecure_auth = false alone has no effect without TLS)",
					"type", server.Type, "name", server.Name, "addr", server.Addr)
			}
		case "metrics":
			// The metrics endpoint exposes per-domain (optionally per-user) activity
			// and a detailed view of internal state, and it has no access control
			// unless one is configured. Same reachability test as above, so the usual
			// private-network scrape stays quiet.
			if len(server.AllowedHosts) == 0 && server.APIKey == "" && helpers.BindIsPubliclyReachable(server.Addr) {
				logger.Warn("metrics endpoint is served without access control on a publicly reachable address; set allowed_hosts and/or api_key",
					"type", server.Type, "name", server.Name, "addr", server.Addr)
			}
		}

		var start func(context.Context, *serverDependencies, config.ServerConfig, chan error)
		switch server.Type {
		case "imap":
			start = startDynamicIMAPServer
		case "lmtp":
			start = startDynamicLMTPServer
		case "pop3":
			start = startDynamicPOP3Server
		case "managesieve":
			start = startDynamicManageSieveServer
		case "metrics":
			configureMetrics(server)
			start = startDynamicMetricsServer
		case "imap_proxy":
			start = startDynamicIMAPProxyServer
		case "pop3_proxy":
			start = startDynamicPOP3ProxyServer
		case "managesieve_proxy":
			start = startDynamicManageSieveProxyServer
		case "lmtp_proxy":
			start = startDynamicLMTPProxyServer
		case "http_admin_api":
			start = startDynamicHTTPAdminAPIServer
		case "http_user_api":
			start = startDynamicHTTPUserAPIServer
		case "user_api_proxy":
			start = startDynamicUserAPIProxyServer
		default:
			logger.Info("Unknown server type - skipping", "type", server.Type, "name", server.Name)
			continue
		}
		// Counted here, before main can wait for the servers on a shutdown signal.
		deps.serverManager.Go(func() {
			// One that returns without registering for reload is not waited for.
			defer deps.startReturned(server.Name)
			start(ctx, deps, server, errChan)
		})
	}
	if deps.resilientDB != nil {
		go func() {
			select {
			case <-deps.serversRegistered():
				if ctx.Err() == nil {
					deps.notifyCredentialChanges()
				}
			case <-ctx.Done():
			}
		}()
	}

	return errChan
}

// proxyTrackerInstanceID names a proxy listener's connection tracker to its peers.
// A tracker discards every event and snapshot that carries its own ID as coming
// from itself, so in cluster mode the ID must differ between nodes. The OS
// hostname does not: containers and cloned VMs commonly share one. cluster.node_id
// does, because memberlist admits only one member per name. Outside cluster mode
// the ID never leaves the node and the hostname is kept.
func proxyTrackerInstanceID(clusterMgr *cluster.Manager, hostname, serverName string) string {
	if clusterMgr != nil {
		return clusterMgr.GetNodeID() + "-" + serverName
	}
	return hostname + "-" + serverName
}

// startConnectionTrackerForProxy initializes and starts a connection tracker for a proxy server (with gossip).
// Returns both the tracker and the map key to use for registration.
// authCache, when not nil, is the node's persistent auth cache: a kick or forgotten
// logins drop the account from it too.
func startConnectionTrackerForProxy(protocol string, serverName string, hostname string, maxConnectionsPerUser int, maxConnectionsPerUserPerIP int, clusterMgr *cluster.Manager, clusterCfg *config.ClusterConfig, authCache *authcache.Cache, srv interface {
	SetConnectionTracker(*server.ConnectionTracker)
}) (*server.ConnectionTracker, string) {
	instanceID := proxyTrackerInstanceID(clusterMgr, hostname, serverName)

	// LMTP proxy connections are short-lived (often seconds) and typically originate from
	// trusted internal infrastructure.
	//
	// Cluster-wide gossip tracking (especially snapshot-only at 60s intervals) is not useful
	// and can add overhead and complexity for little gain.
	//
	// For LMTP we keep a local-only tracker for monitoring/visibility, and we force limits
	// to 0 to ensure tracking never rejects delivery connections.
	if protocol == "LMTP" {
		logger.Info("Proxy: Starting local LMTP connection tracker (no gossip)",
			"protocol", protocol,
			"name", serverName,
			"instance", instanceID,
			"max_per_user", 0,
			"max_per_user_per_ip", 0,
		)

		tracker := server.NewProxyConnectionTracker(protocol, serverName, hostname, instanceID, nil, 0, 0, 0, false)
		if tracker != nil {
			srv.SetConnectionTracker(tracker)
		}
		mapKey := protocol + "-" + instanceID
		return tracker, mapKey
	}

	// Other proxy protocols use cluster-wide gossip tracking.
	if clusterMgr == nil {
		// Nothing else counts a user's connections through the proxy, so the per-user
		// limits the block sets are not applied.
		var limits []any
		if maxConnectionsPerUser != 0 {
			limits = append(limits, "max_connections_per_user", maxConnectionsPerUser)
		}
		if maxConnectionsPerUserPerIP != 0 {
			limits = append(limits, "max_connections_per_user_per_ip", maxConnectionsPerUserPerIP)
		}
		if len(limits) == 0 {
			logger.Debug("Proxy: Connection tracking disabled (requires cluster mode)", "protocol", protocol, "name", serverName)
			return nil, ""
		}
		logger.Warn("Proxy: per-user connection limits are not applied without [cluster]: the proxy counts a user's connections only through the cluster connection tracker",
			append([]any{"protocol", protocol, "name", serverName}, limits...)...)
		return nil, ""
	}

	// Get queue size from config (or use default)
	maxEventQueueSize := 0
	if clusterCfg != nil {
		maxEventQueueSize = clusterCfg.GetMaxEventQueueSize()
	}

	logger.Info("Proxy: Starting gossip connection tracker", "protocol", protocol, "name", serverName, "instance", instanceID, "max_per_user", maxConnectionsPerUser, "max_per_user_per_ip", maxConnectionsPerUserPerIP)

	tracker := server.NewProxyConnectionTracker(protocol, serverName, hostname, instanceID, clusterMgr, maxConnectionsPerUser, maxConnectionsPerUserPerIP, maxEventQueueSize, false)
	if tracker != nil {
		if authCache != nil {
			tracker.SetAuthCache(authCache)
		}
		srv.SetConnectionTracker(tracker)
	}

	// Return tracker and the map key (protocol-instanceID)
	mapKey := protocol + "-" + instanceID
	return tracker, mapKey
}

// Dynamic server functions
func startDynamicIMAPServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	appendLimit := serverConfig.GetAppendLimitWithDefault()

	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	proxyProtocolTimeout := serverConfig.GetProxyProtocolTimeoutWithDefault()

	// Parse search rate limit window
	searchRateLimitWindow, err := serverConfig.GetSearchRateLimitWindow()
	if err != nil {
		logger.Warn("IMAP: Invalid limits.search_rate_limit_window - using default (1 minute)", "name", serverConfig.Name, "error", err)
		searchRateLimitWindow = time.Minute
	}

	// Parse session memory limit
	sessionMemoryLimit, err := serverConfig.GetSessionMemoryLimit()
	if err != nil {
		logger.Warn("IMAP: Invalid limits.session_memory_limit - using default (100MB)", "name", serverConfig.Name, "error", err)
		sessionMemoryLimit = 100 * 1024 * 1024
	}

	// A body larger than the cache's max_object_size is never cached, so by
	// default it is not downloaded for a preview either.
	previewS3MaxSize, err := serverConfig.GetPreviewS3MaxSize(deps.config.LocalCache.GetMaxObjectSizeWithDefault())
	if err != nil {
		logger.Warn("IMAP: Invalid limits.preview_s3_max_size - using the cache's max_object_size", "name", serverConfig.Name, "error", err)
		previewS3MaxSize = deps.config.LocalCache.GetMaxObjectSizeWithDefault()
	}
	previewOptions := imap.PreviewOptions{
		Enabled:      serverConfig.EnablePreview,
		S3PerMin:     serverConfig.GetPreviewS3PerMin(),
		S3Burst:      serverConfig.GetPreviewS3Burst(),
		S3NodePerMin: serverConfig.GetPreviewS3NodePerMin(),
		S3MaxSize:    previewS3MaxSize,
	}

	// Parse auth idle timeout
	authIdleTimeout := serverConfig.GetAuthIdleTimeoutWithDefault()

	// Parse command timeout
	commandTimeout := serverConfig.GetCommandTimeoutWithDefault()

	// Parse absolute session timeout
	absoluteSessionTimeout := serverConfig.GetAbsoluteSessionTimeoutWithDefault()

	// Parse per-command timeout overrides (nil if not configured)
	commandTimeoutOverrides, err := serverConfig.GetCommandTimeoutsOverrides()
	if err != nil {
		logger.Warn("IMAP: Invalid command timeout override - ignoring", "name", serverConfig.Name, "error", err)
		commandTimeoutOverrides = nil
	}

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	s, err := imap.New(ctx, serverConfig.Name, deps.hostname, serverConfig.Addr, deps.storage, deps.resilientDB, deps.uploadWorker, deps.cacheInstance,
		imap.IMAPServerOptions{
			InstanceID:                   deps.instanceID,
			MaintenanceGate:              deps.maintenanceGate,
			Debug:                        serverConfig.Debug,
			TLS:                          serverConfig.TLS,
			TLSCertFile:                  serverConfig.TLSCertFile,
			TLSKeyFile:                   serverConfig.TLSKeyFile,
			TLSVerify:                    serverConfig.TLSVerify,
			TLSUseStartTLS:               serverConfig.TLSUseStartTLS,
			TLSConfig:                    tlsConfig,
			MasterUsername:               []byte(serverConfig.MasterUsername),
			MasterPassword:               []byte(serverConfig.MasterPassword),
			MasterSASLUsername:           []byte(serverConfig.MasterSASLUsername),
			MasterSASLPassword:           []byte(serverConfig.MasterSASLPassword),
			MasterSASLAllowedNetworks:    serverConfig.MasterSASLAllowedNetworks,
			AppendLimit:                  appendLimit,
			FTSRetention:                 deps.ftsRetention,
			MaxConnections:               serverConfig.MaxConnections,
			MaxConnectionsPerIP:          serverConfig.MaxConnectionsPerIP,
			ListenBacklog:                serverConfig.ListenBacklog,
			ProxyProtocol:                serverConfig.ProxyProtocol,
			ProxyProtocolTimeout:         proxyProtocolTimeout,
			TrustedNetworks:              deps.config.Servers.TrustedNetworks,
			AuthRateLimit:                authRateLimit,
			LookupCache:                  serverConfig.LookupCache,
			SearchRateLimitPerMin:        serverConfig.GetSearchRateLimitPerMin(),
			SearchRateLimitWindow:        searchRateLimitWindow,
			SearchRateLimitBurst:         serverConfig.GetSearchRateLimitBurst(),
			ThreadMaxMessages:            serverConfig.GetThreadMaxMessages(),
			Preview:                      previewOptions,
			SessionMemoryLimit:           sessionMemoryLimit,
			AuthIdleTimeout:              authIdleTimeout,
			CommandTimeout:               commandTimeout,
			CommandTimeoutOverrides:      commandTimeoutOverrides,
			AbsoluteSessionTimeout:       absoluteSessionTimeout,
			MinBytesPerMinute:            serverConfig.GetMinBytesPerMinute(),
			EnableWarmup:                 deps.config.LocalCache.EnableWarmup,
			WarmupMessageCount:           deps.config.LocalCache.WarmupMessageCount,
			WarmupMailboxes:              deps.config.LocalCache.WarmupMailboxes,
			WarmupAsync:                  deps.config.LocalCache.WarmupAsync,
			WarmupTimeout:                deps.config.LocalCache.WarmupTimeout,
			WarmupInterval:               deps.config.LocalCache.WarmupInterval,
			CapabilityFilters:            serverConfig.ClientFilters,
			DisabledCaps:                 serverConfig.DisabledCaps,
			AdditionalCaps:               serverConfig.AdditionalCaps,
			IDName:                       serverConfig.IDName,
			IDVersion:                    serverConfig.IDVersion,
			IDVendor:                     serverConfig.IDVendor,
			IDSupportURL:                 serverConfig.IDSupportURL,
			Version:                      version,
			MetadataMaxEntrySize:         deps.config.Metadata.MaxEntrySize,
			MetadataMaxEntriesPerMailbox: deps.config.Metadata.MaxEntriesPerMailbox,
			MetadataMaxEntriesPerServer:  deps.config.Metadata.MaxEntriesPerServer,
			MetadataMaxTotalSize:         deps.config.Metadata.MaxTotalSize,
			InsecureAuth:                 serverConfig.InsecureAuth || !serverConfig.TLS, // Default true when TLS not enabled (backend behind proxy)
			Config:                       &deps.config,
			SpamTraining:                 deps.spamTrainingClient,
		})
	if err != nil {
		errChan <- err
		return
	}

	// Start local connection tracker for backend server (always enabled for admin visibility)
	instanceID := fmt.Sprintf("%s-%s", deps.hostname, serverConfig.Name)
	tracker := server.NewConnectionTracker("IMAP", serverConfig.Name, deps.hostname, instanceID, nil, serverConfig.MaxConnectionsPerUser, serverConfig.MaxConnectionsPerUserPerIP, 0, true)
	if tracker != nil {
		s.SetConnTracker(tracker)
		defer tracker.Stop()
		// Store in deps for admin API access
		if deps.connectionTrackers != nil {
			deps.connectionTrackersMux.Lock()
			deps.connectionTrackers["IMAP-"+serverConfig.Name] = tracker
			deps.connectionTrackersMux.Unlock()
		}
	}

	go func() {
		<-ctx.Done()
		s.Close()
	}()

	deps.registerServer(serverConfig.Name, s)

	if err := s.Serve(serverConfig.Addr); err != nil {
		errChan <- err
	}
}

func startDynamicLMTPServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	lmtpServer, err := lmtp.New(ctx, serverConfig.Name, deps.hostname, serverConfig.Addr, deps.storage, deps.resilientDB, deps.uploadWorker, buildLMTPServerOptions(deps, serverConfig))

	if err != nil {
		errChan <- fmt.Errorf("failed to create LMTP server: %w", err)
		return
	}

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down LMTP server", "name", serverConfig.Name)
		if err := lmtpServer.Close(); err != nil {
			logger.Info("Error closing LMTP server", "error", err)
		}
	}()

	deps.registerServer(serverConfig.Name, lmtpServer)

	lmtpServer.Start(errChan)
}

// buildLMTPServerOptions maps the running config onto the LMTP server options, split out
// of the start path (as buildAdminAPIServerOptions is) so the config -> options threading
// is exercised on its own.
func buildLMTPServerOptions(deps *serverDependencies, serverConfig config.ServerConfig) lmtp.LMTPServerOptions {
	proxyProtocolTimeout := serverConfig.GetProxyProtocolTimeoutWithDefault()

	maxMessageSize := serverConfig.GetMaxMessageSizeWithDefault()

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	redirectRateWindow, err := serverConfig.GetRedirectRateWindow()
	if err != nil {
		logger.Warn("LMTP: Invalid limits.redirect_rate_window - using default (1 hour)", "name", serverConfig.Name, "error", err)
		redirectRateWindow = time.Hour
	}

	lmtpCommandTimeoutOverrides, err := serverConfig.GetLMTPCommandTimeoutsOverrides()
	if err != nil {
		logger.Warn("LMTP: Invalid lmtp_command_timeouts - using defaults", "name", serverConfig.Name, "error", err)
		lmtpCommandTimeoutOverrides = nil
	}

	return lmtp.LMTPServerOptions{
		InstanceID:              deps.instanceID,
		MaintenanceGate:         deps.maintenanceGate,
		RelayQueue:              deps.relayQueueOption(),  // Global relay queue; nil without [relay]
		RelayWorker:             deps.relayWorkerOption(), // Global relay worker for immediate processing
		TLSVerify:               serverConfig.TLSVerify,
		TLS:                     serverConfig.TLS,
		TLSCertFile:             serverConfig.TLSCertFile,
		TLSKeyFile:              serverConfig.TLSKeyFile,
		TLSUseStartTLS:          serverConfig.TLSUseStartTLS,
		TLSConfig:               tlsConfig,
		Debug:                   serverConfig.Debug,
		MaxConnections:          serverConfig.MaxConnections,
		MaxConnectionsPerIP:     serverConfig.MaxConnectionsPerIP,
		ListenBacklog:           serverConfig.ListenBacklog,
		ProxyProtocol:           serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:    proxyProtocolTimeout,
		TrustedNetworks:         deps.config.Servers.TrustedNetworks,
		MaxMessageSize:          maxMessageSize,
		FTSRetention:            deps.ftsRetention,
		SieveExtensions:         deps.config.Sieve.EnabledExtensions,
		InsecureAuth:            serverConfig.InsecureAuth || !serverConfig.TLS, // Default true when TLS not enabled (LMTP behind trusted network)
		RedirectRateLimit:       serverConfig.GetRedirectRateLimit(),
		RedirectRateWindow:      redirectRateWindow,
		MaxRedirectHops:         serverConfig.GetMaxRedirectHops(),
		SharedMailboxes:         deps.config.SharedMailboxes,
		CommandTimeoutOverrides: lmtpCommandTimeoutOverrides,
		IdleTimeout:             serverConfig.GetCommandTimeoutWithDefault(),
		DeliveryMemoryLimit:     deliveryMemoryLimit(serverConfig, "LMTP"),
	}
}

// deliveryMemoryLimit is the server's limits.delivery_memory_limit; one that does not
// parse is no limit, the default, with a warning.
func deliveryMemoryLimit(serverConfig config.ServerConfig, protocol string) int64 {
	limit, err := serverConfig.GetDeliveryMemoryLimit()
	if err != nil {
		logger.Warn(protocol+": Invalid limits.delivery_memory_limit - using no limit (the default)", "name", serverConfig.Name, "error", err)
		return 0
	}
	serverConfig.WarnDeliveryMemoryLimit(func(format string, args ...any) {
		logger.Warn(protocol + ": " + fmt.Sprintf(format, args...))
	})
	return limit
}

func startDynamicPOP3Server(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	proxyProtocolTimeout := serverConfig.GetProxyProtocolTimeoutWithDefault()

	sessionMemoryLimit, err := serverConfig.GetSessionMemoryLimit()
	if err != nil {
		logger.Warn("POP3: Invalid limits.session_memory_limit - using default (100MB)", "name", serverConfig.Name, "error", err)
		sessionMemoryLimit = 100 * 1024 * 1024
	}

	// Parse auth idle timeout
	authIdleTimeout := serverConfig.GetAuthIdleTimeoutWithDefault()

	commandTimeout := serverConfig.GetCommandTimeoutWithDefault()

	pop3CommandTimeoutOverrides, err := serverConfig.GetPOP3CommandTimeoutsOverrides()
	if err != nil {
		logger.Warn("POP3: Invalid pop3_command_timeouts - using defaults", "name", serverConfig.Name, "error", err)
		pop3CommandTimeoutOverrides = nil
	}

	// Parse absolute session timeout
	absoluteSessionTimeout := serverConfig.GetAbsoluteSessionTimeoutWithDefault()

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	s, err := pop3.New(ctx, serverConfig.Name, deps.hostname, serverConfig.Addr, deps.storage, deps.resilientDB, deps.uploadWorker, deps.cacheInstance, pop3.POP3ServerOptions{
		MaintenanceGate:           deps.maintenanceGate,
		Debug:                     serverConfig.Debug,
		TLS:                       serverConfig.TLS,
		TLSCertFile:               serverConfig.TLSCertFile,
		TLSKeyFile:                serverConfig.TLSKeyFile,
		TLSVerify:                 serverConfig.TLSVerify,
		TLSUseStartTLS:            serverConfig.TLSUseStartTLS,
		TLSConfig:                 tlsConfig,
		MasterUsername:            serverConfig.MasterUsername,
		MasterPassword:            serverConfig.MasterPassword,
		MasterSASLUsername:        serverConfig.MasterSASLUsername,
		MasterSASLPassword:        serverConfig.MasterSASLPassword,
		MasterSASLAllowedNetworks: serverConfig.MasterSASLAllowedNetworks,
		MaxConnections:            serverConfig.MaxConnections,
		MaxConnectionsPerIP:       serverConfig.MaxConnectionsPerIP,
		ListenBacklog:             serverConfig.ListenBacklog,
		ProxyProtocol:             serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:      proxyProtocolTimeout,
		TrustedNetworks:           deps.config.Servers.TrustedNetworks,
		AuthRateLimit:             authRateLimit,
		LookupCache:               serverConfig.LookupCache,
		SessionMemoryLimit:        sessionMemoryLimit,
		AuthIdleTimeout:           authIdleTimeout,
		CommandTimeout:            commandTimeout,
		CommandTimeoutOverrides:   pop3CommandTimeoutOverrides,
		AbsoluteSessionTimeout:    absoluteSessionTimeout,
		MinBytesPerMinute:         serverConfig.GetMinBytesPerMinute(),
		InsecureAuth:              serverConfig.InsecureAuth || !serverConfig.TLS, // Default true when TLS not enabled (backend behind proxy)
		StrictUTF8Content:         serverConfig.StrictUTF8Content,
		Config:                    &deps.config,
	})

	if err != nil {
		errChan <- err
		return
	}

	// Start local connection tracker for backend server (always enabled for admin visibility)
	instanceID := fmt.Sprintf("%s-%s", deps.hostname, serverConfig.Name)
	tracker := server.NewConnectionTracker("POP3", serverConfig.Name, deps.hostname, instanceID, nil, serverConfig.MaxConnectionsPerUser, serverConfig.MaxConnectionsPerUserPerIP, 0, true)
	if tracker != nil {
		s.SetConnTracker(tracker)
		defer tracker.Stop()
		// Store in deps for admin API access
		if deps.connectionTrackers != nil {
			deps.connectionTrackersMux.Lock()
			deps.connectionTrackers["POP3-"+serverConfig.Name] = tracker
			deps.connectionTrackersMux.Unlock()
		}
	}

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down POP3 server", "name", serverConfig.Name)
		s.Close()
	}()

	deps.registerServer(serverConfig.Name, s)

	s.Start(errChan)
}

func startDynamicManageSieveServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	maxSize := serverConfig.GetMaxScriptSizeWithDefault()

	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	proxyProtocolTimeout := serverConfig.GetProxyProtocolTimeoutWithDefault()

	authIdleTimeout := serverConfig.GetAuthIdleTimeoutWithDefault()

	commandTimeout := serverConfig.GetCommandTimeoutWithDefault()

	msCommandTimeoutOverrides, err := serverConfig.GetManageSieveCommandTimeoutsOverrides()
	if err != nil {
		logger.Warn("ManageSieve: Invalid managesieve_command_timeouts - using defaults", "name", serverConfig.Name, "error", err)
		msCommandTimeoutOverrides = nil
	}

	// Parse absolute session timeout
	absoluteSessionTimeout := serverConfig.GetAbsoluteSessionTimeoutWithDefault()

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	s, err := managesieve.New(ctx, serverConfig.Name, deps.hostname, serverConfig.Addr, deps.resilientDB, managesieve.ManageSieveServerOptions{
		InsecureAuth:              serverConfig.InsecureAuth || !serverConfig.TLS, // Ignored when TLS not configured
		TLSVerify:                 serverConfig.TLSVerify,
		TLS:                       serverConfig.TLS,
		TLSCertFile:               serverConfig.TLSCertFile,
		TLSKeyFile:                serverConfig.TLSKeyFile,
		TLSUseStartTLS:            serverConfig.TLSUseStartTLS,
		TLSConfig:                 tlsConfig,
		Debug:                     serverConfig.Debug,
		MaxScriptSize:             maxSize,
		SupportedExtensions:       deps.config.Sieve.EnabledExtensions,
		MasterUsername:            serverConfig.MasterUsername,
		MasterPassword:            serverConfig.MasterPassword,
		MasterSASLUsername:        serverConfig.MasterSASLUsername,
		MasterSASLPassword:        serverConfig.MasterSASLPassword,
		MasterSASLAllowedNetworks: serverConfig.MasterSASLAllowedNetworks,
		MaxConnections:            serverConfig.MaxConnections,
		MaxConnectionsPerIP:       serverConfig.MaxConnectionsPerIP,
		ListenBacklog:             serverConfig.ListenBacklog,
		ProxyProtocol:             serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:      proxyProtocolTimeout,
		TrustedNetworks:           deps.config.Servers.TrustedNetworks,
		AuthRateLimit:             authRateLimit,
		LookupCache:               serverConfig.LookupCache,
		AuthIdleTimeout:           authIdleTimeout,
		CommandTimeout:            commandTimeout,
		CommandTimeoutOverrides:   msCommandTimeoutOverrides,
		AbsoluteSessionTimeout:    absoluteSessionTimeout,
		MinBytesPerMinute:         serverConfig.GetMinBytesPerMinute(),
		Config:                    &deps.config,
		MaintenanceGate:           deps.maintenanceGate,
	})

	if err != nil {
		errChan <- err
		return
	}

	// Start local connection tracker for backend server (always enabled for admin visibility)
	instanceID := fmt.Sprintf("%s-%s", deps.hostname, serverConfig.Name)
	tracker := server.NewConnectionTracker("ManageSieve", serverConfig.Name, deps.hostname, instanceID, nil, serverConfig.MaxConnectionsPerUser, serverConfig.MaxConnectionsPerUserPerIP, 0, true)
	if tracker != nil {
		s.SetConnTracker(tracker)
		defer tracker.Stop()
		// Store in deps for admin API access
		if deps.connectionTrackers != nil {
			deps.connectionTrackersMux.Lock()
			deps.connectionTrackers["ManageSieve-"+serverConfig.Name] = tracker
			deps.connectionTrackersMux.Unlock()
		}
	}

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down ManageSieve server", "name", serverConfig.Name)
		s.Close()
	}()

	deps.registerServer(serverConfig.Name, s)

	s.Start(errChan)
}

// configureMetrics applies a metrics block's collection settings. A tuning key the
// block leaves out keeps the default a node without a metrics block has.
func configureMetrics(server config.ServerConfig) {
	metrics.Configure(
		server.EnableUserMetrics,
		server.GetEnableDomainMetrics(),
		server.GetUserMetricsThreshold(),
		server.GetMaxTrackedUsers(),
		server.GetHashUsernames(),
	)
}

func startDynamicMetricsServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	mux := http.NewServeMux()
	mux.Handle(serverConfig.MetricsPath(), metricsAccessGuard(serverConfig.AllowedHosts, serverConfig.APIKey, promhttp.Handler()))

	server := &http.Server{
		Addr:    serverConfig.Addr,
		Handler: mux,
		// Bound slow clients (slowloris).
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down metrics server", "name", serverConfig.Name)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Info("Error shutting down metrics server", "error", err)
		}
	}()

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		errChan <- fmt.Errorf("metrics server failed: %w", err)
	}
}

func startDynamicIMAPProxyServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	connectTimeout := serverConfig.GetConnectTimeoutWithDefault()
	remoteDNSRefresh, err := serverConfig.GetRemoteDNSRefresh()
	if err != nil {
		logger.Warn("IMAP proxy: invalid remote_dns_refresh - using default", "name", serverConfig.Name, "error", err)
	}
	authIdleTimeout := serverConfig.GetAuthIdleTimeoutWithDefault()

	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	remotePort, err := serverConfig.GetRemotePort()
	if err != nil {
		errChan <- fmt.Errorf("invalid remote_port for IMAP proxy %s: %w", serverConfig.Name, err)
		return
	}

	// Parse timeout configurations
	commandTimeout := serverConfig.GetCommandTimeoutWithDefault()

	absoluteSessionTimeout := serverConfig.GetAbsoluteSessionTimeoutWithDefault()

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	server, err := imapproxy.New(ctx, deps.resilientDB, deps.hostname, imapproxy.ServerOptions{
		Name:                                  serverConfig.Name,
		Addr:                                  serverConfig.Addr,
		RemoteAddrs:                           serverConfig.RemoteAddrs,
		Pools:                                 proxy.PoolSpecsFromConfig(deps.config.Pools, config.PoolProtocol(serverConfig.Type)),
		RemotePort:                            remotePort,
		MasterUsername:                        serverConfig.MasterUsername,
		MasterPassword:                        serverConfig.MasterPassword,
		MasterSASLUsername:                    serverConfig.MasterSASLUsername,
		MasterSASLPassword:                    serverConfig.MasterSASLPassword,
		TLS:                                   serverConfig.TLS,
		TLSCertFile:                           serverConfig.TLSCertFile,
		TLSKeyFile:                            serverConfig.TLSKeyFile,
		TLSVerify:                             serverConfig.TLSVerify,
		TLSUseStartTLS:                        serverConfig.TLSUseStartTLS,
		TLSConfig:                             tlsConfig,
		RemoteTLS:                             serverConfig.RemoteTLS,
		RemoteTLSUseStartTLS:                  serverConfig.RemoteTLSUseStartTLS,
		RemoteTLSVerify:                       serverConfig.RemoteTLSVerify,
		RemoteTLSCAFile:                       serverConfig.RemoteTLSCAFile,
		RemoteUseProxyProtocol:                serverConfig.RemoteUseProxyProtocol,
		RemoteUseIDCommand:                    serverConfig.RemoteUseIDCommand,
		RemoteSkipForwardingWithProxyProtocol: serverConfig.RemoteSkipForwardingWithProxyProtocol,
		ProxyProtocol:                         serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:                  serverConfig.GetProxyProtocolTimeoutWithDefault(),
		ConnectTimeout:                        connectTimeout,
		RemoteDNSRefresh:                      remoteDNSRefresh,
		AuthIdleTimeout:                       authIdleTimeout,
		CommandTimeout:                        commandTimeout,
		AbsoluteSessionTimeout:                absoluteSessionTimeout,
		MinBytesPerMinute:                     serverConfig.GetMinBytesPerMinute(),
		EnableAffinity:                        serverConfig.EnableAffinity,
		EnableBackendHealthCheck:              serverConfig.GetRemoteHealthChecks(),
		AuthRateLimit:                         authRateLimit,
		LookupCache:                           serverConfig.LookupCache,
		RemoteLookup:                          serverConfig.RemoteLookup,
		TrustedProxies:                        deps.config.Servers.TrustedNetworks,
		MaxConnections:                        serverConfig.MaxConnections,
		MaxConnectionsPerIP:                   serverConfig.MaxConnectionsPerIP,
		ClusterManager:                        deps.clusterManager,
		ClusterRateLimitSync:                  deps.config.Cluster.RateLimitSync,
		TrustedNetworks:                       deps.config.Servers.TrustedNetworks,
		ListenBacklog:                         serverConfig.ListenBacklog,
		MaxAuthErrors:                         serverConfig.GetMaxAuthErrors(),
		InsecureAuth:                          serverConfig.InsecureAuth || !serverConfig.TLS,
		AdditionalCaps:                        serverConfig.AdditionalCaps,
		IDName:                                serverConfig.IDName,
		IDVersion:                             serverConfig.IDVersion,
		IDVendor:                              serverConfig.IDVendor,
		IDSupportURL:                          serverConfig.IDSupportURL,
		Debug:                                 serverConfig.Debug,
	})
	if err != nil {
		errChan <- fmt.Errorf("failed to create IMAP proxy server: %w", err)
		return
	}

	// Set affinity manager on connection manager if cluster is enabled
	if connMgr := server.GetConnectionManager(); connMgr != nil {
		if deps.affinityManager != nil {
			connMgr.SetAffinityManager(deps.affinityManager)
			logger.Info("IMAP Proxy: Affinity manager attached to connection manager", "name", serverConfig.Name)
		}

		// Register remotelookup health check if remotelookup is enabled
		if routingLookup := connMgr.GetRoutingLookup(); routingLookup != nil {
			if healthChecker, ok := routingLookup.(health.RemoteLookupHealthChecker); ok {
				deps.healthIntegration.RegisterRemoteLookupCheck(healthChecker, serverConfig.Name)
				logger.Info("Registered remotelookup health check for IMAP proxy", "name", serverConfig.Name)
			}
		}
	}

	// Start connection tracker if enabled.
	if tracker, mapKey := startConnectionTrackerForProxy("IMAP", serverConfig.Name, deps.hostname, serverConfig.MaxConnectionsPerUser, serverConfig.MaxConnectionsPerUserPerIP, deps.clusterManager, &deps.config.Cluster, deps.authCacheInstance, server); tracker != nil {
		defer tracker.Stop()
		deps.connectionTrackersMux.Lock()
		deps.connectionTrackers[mapKey] = tracker
		deps.connectionTrackersMux.Unlock()
	}

	deps.attachBackendMaintenance(ctx, "IMAP-"+serverConfig.Name, server.GetConnectionManager(), server.MaintenanceTargets)

	// Register proxy server for backend health monitoring via Admin API
	deps.proxyServersMux.Lock()
	deps.proxyServers["IMAP-"+serverConfig.Name] = server
	deps.proxyServersMux.Unlock()

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down IMAP proxy server", "name", serverConfig.Name)
		server.Stop()
	}()

	deps.registerServer(serverConfig.Name, server)

	if err := server.Start(); err != nil && ctx.Err() == nil {
		errChan <- fmt.Errorf("IMAP proxy server error: %w", err)
	}
}

func startDynamicPOP3ProxyServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	connectTimeout := serverConfig.GetConnectTimeoutWithDefault()
	remoteDNSRefresh, err := serverConfig.GetRemoteDNSRefresh()
	if err != nil {
		logger.Warn("POP3 proxy: invalid remote_dns_refresh - using default", "name", serverConfig.Name, "error", err)
	}
	authIdleTimeout := serverConfig.GetAuthIdleTimeoutWithDefault()

	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	remotePort, err := serverConfig.GetRemotePort()
	if err != nil {
		errChan <- fmt.Errorf("invalid remote_port for POP3 proxy %s: %w", serverConfig.Name, err)
		return
	}

	// Parse timeout configurations
	commandTimeout := serverConfig.GetCommandTimeoutWithDefault()

	absoluteSessionTimeout := serverConfig.GetAbsoluteSessionTimeoutWithDefault()

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	server, err := pop3proxy.New(ctx, deps.hostname, serverConfig.Addr, deps.resilientDB, pop3proxy.POP3ProxyServerOptions{
		Name:                                  serverConfig.Name,
		RemoteAddrs:                           serverConfig.RemoteAddrs,
		Pools:                                 proxy.PoolSpecsFromConfig(deps.config.Pools, config.PoolProtocol(serverConfig.Type)),
		RemotePort:                            remotePort,
		MasterUsername:                        serverConfig.MasterUsername,
		MasterPassword:                        serverConfig.MasterPassword,
		MasterSASLUsername:                    serverConfig.MasterSASLUsername,
		MasterSASLPassword:                    serverConfig.MasterSASLPassword,
		TLS:                                   serverConfig.TLS,
		TLSCertFile:                           serverConfig.TLSCertFile,
		TLSKeyFile:                            serverConfig.TLSKeyFile,
		TLSVerify:                             serverConfig.TLSVerify,
		TLSUseStartTLS:                        serverConfig.TLSUseStartTLS,
		TLSConfig:                             tlsConfig,
		RemoteTLS:                             serverConfig.RemoteTLS,
		RemoteTLSUseStartTLS:                  serverConfig.RemoteTLSUseStartTLS,
		RemoteTLSVerify:                       serverConfig.RemoteTLSVerify,
		RemoteTLSCAFile:                       serverConfig.RemoteTLSCAFile,
		RemoteUseProxyProtocol:                serverConfig.RemoteUseProxyProtocol,
		RemoteUseXCLIENT:                      serverConfig.RemoteUseXCLIENT,
		RemoteSkipForwardingWithProxyProtocol: serverConfig.RemoteSkipForwardingWithProxyProtocol,
		RemoteUseUTF8:                         serverConfig.RemoteUseUTF8,
		ProxyProtocol:                         serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:                  serverConfig.GetProxyProtocolTimeoutWithDefault(),
		ConnectTimeout:                        connectTimeout,
		RemoteDNSRefresh:                      remoteDNSRefresh,
		AuthIdleTimeout:                       authIdleTimeout,
		CommandTimeout:                        commandTimeout,
		AbsoluteSessionTimeout:                absoluteSessionTimeout,
		MinBytesPerMinute:                     serverConfig.GetMinBytesPerMinute(),
		Debug:                                 serverConfig.Debug,
		EnableAffinity:                        serverConfig.EnableAffinity,
		EnableBackendHealthCheck:              serverConfig.GetRemoteHealthChecks(),
		AuthRateLimit:                         authRateLimit,
		RemoteLookup:                          serverConfig.RemoteLookup,
		TrustedProxies:                        deps.config.Servers.TrustedNetworks,
		MaxConnections:                        serverConfig.MaxConnections,
		MaxConnectionsPerIP:                   serverConfig.MaxConnectionsPerIP,
		ClusterManager:                        deps.clusterManager,
		ClusterRateLimitSync:                  deps.config.Cluster.RateLimitSync,
		TrustedNetworks:                       deps.config.Servers.TrustedNetworks,
		ListenBacklog:                         serverConfig.ListenBacklog,
		LookupCache:                           serverConfig.LookupCache,
		MaxAuthErrors:                         serverConfig.GetMaxAuthErrors(),
		InsecureAuth:                          serverConfig.InsecureAuth || !serverConfig.TLS,
	})
	if err != nil {
		errChan <- fmt.Errorf("failed to create POP3 proxy server: %w", err)
		return
	}

	// Set affinity manager on connection manager if cluster is enabled
	if connMgr := server.GetConnectionManager(); connMgr != nil {
		if deps.affinityManager != nil {
			connMgr.SetAffinityManager(deps.affinityManager)
			logger.Info("POP3 Proxy: Affinity manager attached to connection manager", "name", serverConfig.Name)
		}

		// Register remotelookup health check if remotelookup is enabled
		if routingLookup := connMgr.GetRoutingLookup(); routingLookup != nil {
			if healthChecker, ok := routingLookup.(health.RemoteLookupHealthChecker); ok {
				deps.healthIntegration.RegisterRemoteLookupCheck(healthChecker, serverConfig.Name)
				logger.Info("Registered remotelookup health check for POP3 proxy", "name", serverConfig.Name)
			}
		}
	}

	// Start connection tracker if enabled.
	if tracker, mapKey := startConnectionTrackerForProxy("POP3", serverConfig.Name, deps.hostname, serverConfig.MaxConnectionsPerUser, serverConfig.MaxConnectionsPerUserPerIP, deps.clusterManager, &deps.config.Cluster, deps.authCacheInstance, server); tracker != nil {
		defer tracker.Stop()
		deps.connectionTrackersMux.Lock()
		deps.connectionTrackers[mapKey] = tracker
		deps.connectionTrackersMux.Unlock()
	}

	// POP3 sessions are not closed for maintenance: one closed before its QUIT loses its
	// deletions. They end on their own, and the backend's report keeps --wait waiting.
	deps.attachBackendMaintenance(ctx, "POP3-"+serverConfig.Name, server.GetConnectionManager(), nil)

	// Register proxy server for backend health monitoring via Admin API
	deps.proxyServersMux.Lock()
	deps.proxyServers["POP3-"+serverConfig.Name] = server
	deps.proxyServersMux.Unlock()

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down POP3 proxy server", "name", serverConfig.Name)
		server.Stop()
	}()

	deps.registerServer(serverConfig.Name, server)

	server.Start()
}

func startDynamicManageSieveProxyServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	connectTimeout := serverConfig.GetConnectTimeoutWithDefault()
	remoteDNSRefresh, err := serverConfig.GetRemoteDNSRefresh()
	if err != nil {
		logger.Warn("ManageSieve proxy: invalid remote_dns_refresh - using default", "name", serverConfig.Name, "error", err)
	}
	authIdleTimeout := serverConfig.GetAuthIdleTimeoutWithDefault()

	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	remotePort, err := serverConfig.GetRemotePort()
	if err != nil {
		errChan <- fmt.Errorf("invalid remote_port for ManageSieve proxy %s: %w", serverConfig.Name, err)
		return
	}

	// Parse timeout configurations
	commandTimeout := serverConfig.GetCommandTimeoutWithDefault()

	absoluteSessionTimeout := serverConfig.GetAbsoluteSessionTimeoutWithDefault()

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	server, err := managesieveproxy.New(ctx, deps.resilientDB, deps.hostname, managesieveproxy.ServerOptions{
		Name:                     serverConfig.Name,
		Addr:                     serverConfig.Addr,
		RemoteAddrs:              serverConfig.RemoteAddrs,
		Pools:                    proxy.PoolSpecsFromConfig(deps.config.Pools, config.PoolProtocol(serverConfig.Type)),
		RemotePort:               remotePort,
		InsecureAuth:             serverConfig.InsecureAuth || !serverConfig.TLS, // Ignored when TLS not configured
		MasterUsername:           serverConfig.MasterUsername,
		MasterPassword:           serverConfig.MasterPassword,
		MasterSASLUsername:       serverConfig.MasterSASLUsername,
		MasterSASLPassword:       serverConfig.MasterSASLPassword,
		TLS:                      serverConfig.TLS,
		TLSUseStartTLS:           serverConfig.TLSUseStartTLS,
		TLSCertFile:              serverConfig.TLSCertFile,
		TLSKeyFile:               serverConfig.TLSKeyFile,
		TLSVerify:                serverConfig.TLSVerify,
		TLSConfig:                tlsConfig,
		RemoteTLS:                serverConfig.RemoteTLS,
		RemoteTLSUseStartTLS:     serverConfig.RemoteTLSUseStartTLS,
		RemoteTLSVerify:          serverConfig.RemoteTLSVerify,
		RemoteTLSCAFile:          serverConfig.RemoteTLSCAFile,
		RemoteUseProxyProtocol:   serverConfig.RemoteUseProxyProtocol,
		ProxyProtocol:            serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:     serverConfig.GetProxyProtocolTimeoutWithDefault(),
		ConnectTimeout:           connectTimeout,
		RemoteDNSRefresh:         remoteDNSRefresh,
		AuthIdleTimeout:          authIdleTimeout,
		CommandTimeout:           commandTimeout,
		AbsoluteSessionTimeout:   absoluteSessionTimeout,
		MinBytesPerMinute:        serverConfig.GetMinBytesPerMinute(),
		AuthRateLimit:            authRateLimit,
		RemoteLookup:             serverConfig.RemoteLookup,
		EnableAffinity:           serverConfig.EnableAffinity,
		EnableBackendHealthCheck: serverConfig.GetRemoteHealthChecks(),
		TrustedProxies:           deps.config.Servers.TrustedNetworks,
		MaxConnections:           serverConfig.MaxConnections,
		MaxConnectionsPerIP:      serverConfig.MaxConnectionsPerIP,
		ClusterManager:           deps.clusterManager,
		ClusterRateLimitSync:     deps.config.Cluster.RateLimitSync,
		TrustedNetworks:          deps.config.Servers.TrustedNetworks,
		ListenBacklog:            serverConfig.ListenBacklog,
		Debug:                    serverConfig.Debug,
		SupportedExtensions:      serverConfig.SupportedExtensions,
		LookupCache:              serverConfig.LookupCache,
		MaxAuthErrors:            serverConfig.GetMaxAuthErrors(),
	})
	if err != nil {
		errChan <- fmt.Errorf("failed to create ManageSieve proxy server: %w", err)
		return
	}

	// Set affinity manager on connection manager if cluster is enabled
	if connMgr := server.GetConnectionManager(); connMgr != nil {
		if deps.affinityManager != nil {
			connMgr.SetAffinityManager(deps.affinityManager)
			logger.Info("ManageSieve Proxy: Affinity manager attached to connection manager", "name", serverConfig.Name)
		}

		// Register remotelookup health check if remotelookup is enabled
		if routingLookup := connMgr.GetRoutingLookup(); routingLookup != nil {
			if healthChecker, ok := routingLookup.(health.RemoteLookupHealthChecker); ok {
				deps.healthIntegration.RegisterRemoteLookupCheck(healthChecker, serverConfig.Name)
				logger.Info("Registered remotelookup health check for ManageSieve proxy", "name", serverConfig.Name)
			}
		}
	}

	// Start connection tracker if enabled.
	if tracker, mapKey := startConnectionTrackerForProxy("ManageSieve", serverConfig.Name, deps.hostname, serverConfig.MaxConnectionsPerUser, serverConfig.MaxConnectionsPerUserPerIP, deps.clusterManager, &deps.config.Cluster, deps.authCacheInstance, server); tracker != nil {
		defer tracker.Stop()
		deps.connectionTrackersMux.Lock()
		deps.connectionTrackers[mapKey] = tracker
		deps.connectionTrackersMux.Unlock()
	}

	// ManageSieve sessions are short and lose nothing when cut: they end on their own.
	deps.attachBackendMaintenance(ctx, "ManageSieve-"+serverConfig.Name, server.GetConnectionManager(), nil)

	// Register proxy server for backend health monitoring via Admin API
	deps.proxyServersMux.Lock()
	deps.proxyServers["ManageSieve-"+serverConfig.Name] = server
	deps.proxyServersMux.Unlock()

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down ManageSieve proxy server", "name", serverConfig.Name)
		server.Stop()
	}()

	deps.registerServer(serverConfig.Name, server)

	server.Start()
}

func startDynamicLMTPProxyServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	// max_connections_per_user(_per_ip) are not applied (local-only tracking with limits
	// disabled); WarnUnusedConfigOptions says so at startup.
	connectTimeout := serverConfig.GetConnectTimeoutWithDefault()
	remoteDNSRefresh, err := serverConfig.GetRemoteDNSRefresh()
	if err != nil {
		logger.Warn("LMTP proxy: invalid remote_dns_refresh - using default", "name", serverConfig.Name, "error", err)
	}
	authIdleTimeout := serverConfig.GetAuthIdleTimeoutWithDefault()
	maxMessageSize := serverConfig.GetMaxMessageSizeWithDefault()

	absoluteSessionTimeout := serverConfig.GetAbsoluteSessionTimeoutWithDefault()

	remotePort, err := serverConfig.GetRemotePort()
	if err != nil {
		errChan <- fmt.Errorf("invalid remote_port for LMTP proxy %s: %w", serverConfig.Name, err)
		return
	}

	// Get global TLS config if available and wrap with server-specific default domain
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	server, err := lmtpproxy.New(ctx, deps.resilientDB, deps.hostname, lmtpproxy.ServerOptions{
		Name:                     serverConfig.Name,
		Addr:                     serverConfig.Addr,
		RemoteAddrs:              serverConfig.RemoteAddrs,
		Pools:                    proxy.PoolSpecsFromConfig(deps.config.Pools, config.PoolProtocol(serverConfig.Type)),
		RemotePort:               remotePort,
		TLS:                      serverConfig.TLS,
		TLSUseStartTLS:           serverConfig.TLSUseStartTLS,
		TLSCertFile:              serverConfig.TLSCertFile,
		TLSKeyFile:               serverConfig.TLSKeyFile,
		TLSVerify:                serverConfig.TLSVerify,
		TLSConfig:                tlsConfig,
		RemoteTLS:                serverConfig.RemoteTLS,
		RemoteTLSUseStartTLS:     serverConfig.RemoteTLSUseStartTLS,
		RemoteTLSVerify:          serverConfig.RemoteTLSVerify,
		RemoteTLSCAFile:          serverConfig.RemoteTLSCAFile,
		RemoteUseProxyProtocol:   serverConfig.RemoteUseProxyProtocol,
		RemoteUseXCLIENT:         serverConfig.RemoteUseXCLIENT,
		ProxyProtocol:            serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:     serverConfig.GetProxyProtocolTimeoutWithDefault(),
		ConnectTimeout:           connectTimeout,
		RemoteDNSRefresh:         remoteDNSRefresh,
		AuthIdleTimeout:          authIdleTimeout,
		AbsoluteSessionTimeout:   absoluteSessionTimeout,
		EnableAffinity:           serverConfig.EnableAffinity,
		EnableBackendHealthCheck: serverConfig.GetRemoteHealthChecks(),
		LookupCache:              serverConfig.LookupCache,
		RemoteLookup:             serverConfig.RemoteLookup,
		TrustedProxies:           deps.config.Servers.TrustedNetworks,
		MaxMessageSize:           maxMessageSize,
		MaxConnections:           serverConfig.MaxConnections,
		ListenBacklog:            serverConfig.ListenBacklog,
		Debug:                    serverConfig.Debug,
	})
	if err != nil {
		errChan <- fmt.Errorf("failed to create LMTP proxy server: %w", err)
		return
	}

	// Set affinity manager on connection manager if cluster is enabled
	if connMgr := server.GetConnectionManager(); connMgr != nil {
		if deps.affinityManager != nil {
			connMgr.SetAffinityManager(deps.affinityManager)
			logger.Info("LMTP Proxy: Affinity manager attached to connection manager", "name", serverConfig.Name)
		}

		// Register remotelookup health check if remotelookup is enabled
		if routingLookup := connMgr.GetRoutingLookup(); routingLookup != nil {
			if healthChecker, ok := routingLookup.(health.RemoteLookupHealthChecker); ok {
				deps.healthIntegration.RegisterRemoteLookupCheck(healthChecker, serverConfig.Name)
				logger.Info("Registered remotelookup health check for LMTP proxy", "name", serverConfig.Name)
			}
		}
	}

	// Start connection tracker if enabled.
	if tracker, mapKey := startConnectionTrackerForProxy("LMTP", serverConfig.Name, deps.hostname, serverConfig.MaxConnectionsPerUser, serverConfig.MaxConnectionsPerUserPerIP, deps.clusterManager, &deps.config.Cluster, deps.authCacheInstance, server); tracker != nil {
		defer tracker.Stop()
		deps.connectionTrackersMux.Lock()
		deps.connectionTrackers[mapKey] = tracker
		deps.connectionTrackersMux.Unlock()
	}

	// LMTP sessions re-route at their next transaction instead (lmtpproxy RCPT handling).
	deps.attachBackendMaintenance(ctx, "LMTP-"+serverConfig.Name, server.GetConnectionManager(), nil)

	// Register proxy server for backend health monitoring via Admin API
	deps.proxyServersMux.Lock()
	deps.proxyServers["LMTP-"+serverConfig.Name] = server
	deps.proxyServersMux.Unlock()

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down LMTP proxy server", "name", serverConfig.Name)
		server.Stop()
	}()

	deps.registerServer(serverConfig.Name, server)

	if err := server.Start(); err != nil && ctx.Err() == nil {
		errChan <- fmt.Errorf("LMTP proxy server error: %w", err)
	}
}

func startDynamicHTTPAdminAPIServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	if serverConfig.APIKey == "" {
		logger.Info("HTTP Admin API server enabled but no API key configured - skipping", "name", serverConfig.Name)
		return
	}

	options := buildAdminAPIServerOptions(deps, serverConfig)
	if deps.resilientDB == nil {
		// The node connects to no database: this server's remote_lookup answers for every
		// user (config.ServerConfig.NeedsDatabase).
		if !deps.config.HasPools() {
			logger.Warn("HTTP Admin API: no database on this node; only the endpoints that read this node's memory are served, the others answer 503", "name", serverConfig.Name)
		} else {
			logger.Warn("HTTP Admin API: no database on this node; account endpoints are forwarded to the Admin API on the backends of the account's pool, the other database endpoints answer 503",
				"name", serverConfig.Name, "pools", deps.config.PoolNames(), "backend_port", options.BackendPort)
		}
	} else if options.Uploader == nil {
		logger.Warn("HTTP Admin API: no upload worker on this node (no imap, pop3 or lmtp server), POST /admin/mail/deliver will answer 503", "name", serverConfig.Name)
	}

	// The server's own remote lookup resolves the account an address names for kicks and
	// connection listings, as the proxies resolve it at login.
	accountLookup, err := proxy.InitializeRemoteLookup("admin", serverConfig.RemoteLookup, 0)
	if err != nil {
		errChan <- fmt.Errorf("HTTP Admin API %s: remote_lookup: %w", serverConfig.Name, err)
		return
	}
	if accountLookup != nil {
		options.AccountLookup = accountLookup
		if healthChecker, ok := accountLookup.(health.RemoteLookupHealthChecker); ok {
			deps.healthIntegration.RegisterRemoteLookupCheck(healthChecker, serverConfig.Name)
			logger.Info("Registered remotelookup health check for HTTP Admin API", "name", serverConfig.Name)
		}
	}

	srv, err := adminapi.New(deps.resilientDB, options)
	if err != nil {
		errChan <- fmt.Errorf("failed to create HTTP API server: %w", err)
		return
	}
	// Registered before it serves, as the other servers are: its deliveries count in the
	// node's sessions report (drainSessions) from the first.
	deps.registerServer(serverConfig.Name, srv)
	if err := srv.Run(ctx); err != nil && ctx.Err() == nil {
		errChan <- fmt.Errorf("HTTP API server failed: %w", err)
	}
}

// buildAdminAPIServerOptions maps the running config onto the Admin API server options.
// Split out of the start path so the config -> options threading is exercised on its own:
// several of these are the only line connecting a config section to a behaviour (for
// instance SieveExtensions, which decides what a user's Sieve script compiles against in
// the /admin/mail/deliver path).
func buildAdminAPIServerOptions(deps *serverDependencies, serverConfig config.ServerConfig) adminapi.ServerOptions {
	// Checked by ValidatePools where it is needed; 0 leaves it to remote_ports.admin_api.
	backendPort, _ := serverConfig.AdminAPIBackendPort()

	// Collect valid backends from all configured proxy servers ([[server]] entries).
	validBackends := make(map[string][]string)
	proxyProtocolByType := map[string]string{
		"imap_proxy":        "imap",
		"pop3_proxy":        "pop3",
		"managesieve_proxy": "managesieve",
	}
	for _, srv := range deps.config.DynamicServers {
		if !srv.IsEnabled() {
			continue
		}
		protocol, ok := proxyProtocolByType[srv.Type]
		if !ok {
			continue
		}
		validBackends[protocol] = append(validBackends[protocol], srv.RemoteAddrs...)
		// Named pools: every member of every pool, with this proxy's port (its pool's
		// remote_ports entry, else the proxy's remote_port), as the connection manager
		// keys them.
		if deps.config.HasPools() {
			port, err := srv.GetRemotePort()
			if err != nil {
				port = 0
			}
			for _, pool := range deps.config.Pools {
				for _, backend := range pool.BackendsFor(protocol) {
					validBackends[protocol] = append(validBackends[protocol], proxy.NormalizeBackendAddr(backend, port))
				}
			}
		}
	}

	// Get TLS config from manager if TLS is enabled
	var tlsConfig *tls.Config
	if serverConfig.TLS && deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		if serverConfig.TLSDefaultDomain != "" {
			tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
		}
	}

	redirectRateWindow, err := serverConfig.GetRedirectRateWindow()
	if err != nil {
		logger.Warn("Admin API: Invalid limits.redirect_rate_window - using default (1 hour)", "name", serverConfig.Name, "error", err)
		redirectRateWindow = time.Hour
	}

	// A nil *relayqueue.Worker must stay a nil interface, not one holding a nil pointer.
	var relayWorker adminapi.RelayWorkerNotifier
	if deps.relayWorker != nil {
		relayWorker = deps.relayWorker
	}

	options := adminapi.ServerOptions{
		Name:               serverConfig.Name,
		Addr:               serverConfig.Addr,
		APIKey:             serverConfig.APIKey,
		ReadOnlyAPIKey:     serverConfig.ReadOnlyAPIKey,
		AllowedHosts:       serverConfig.AllowedHosts,
		Cache:              deps.cacheInstance,
		Uploader:           deps.uploadWorker,
		UploadMaxAttempts:  deps.config.Uploader.MaxAttempts,
		Storage:            deps.storage,
		PurgeWorker:        deps.purgeWorker,
		RelayQueue:         deps.relayQueueOption(), // Global relay queue; nil without [relay]
		RelayWorker:        relayWorker,             // woken for redirects and vacation replies, as on LMTP
		MaxMessageSize:     serverConfig.GetMaxMessageSizeWithDefault(),
		MaxConnections:     serverConfig.MaxConnections,
		TLS:                serverConfig.TLS,
		TLSConfig:          tlsConfig, // From TLS manager (if available)
		TLSCertFile:        serverConfig.TLSCertFile,
		TLSKeyFile:         serverConfig.TLSKeyFile,
		TLSVerify:          serverConfig.TLSVerify,
		Hostname:           deps.hostname,
		InstanceID:         deps.instanceID,
		MaintenanceGate:    deps.maintenanceGate,
		FTSRetention:       deps.ftsRetention,
		ValidBackends:      validBackends,
		ConnectionTrackers: deps.connectionTrackersSnapshot,
		ProxyServers:       deps.proxyServersSnapshot,
		RedirectRateLimit:  serverConfig.GetRedirectRateLimit(),
		RedirectRateWindow: redirectRateWindow,
		MaxRedirectHops:    serverConfig.GetMaxRedirectHops(),
		SieveExtensions:    deps.config.Sieve.EnabledExtensions,
		SharedMailboxes:    deps.config.SharedMailboxes,
		Pools:              deps.config.Pools, // without a database, account endpoints go to the Admin API on these backends
		BackendPort:        backendPort,
		Quota:              deps.config.Quota,
		// Incoming PROXY headers, accepted only from trusted_networks.
		ProxyProtocol:        serverConfig.ProxyProtocol,
		ProxyProtocolTimeout: serverConfig.GetProxyProtocolTimeoutWithDefault(),
		TrustedNetworks:      deps.config.Servers.TrustedNetworks,
	}
	options.DeliveryMemoryLimit = deliveryMemoryLimit(serverConfig, "Admin API")
	// Set only when the feature is on: a nil pointer stored in an interface field is a
	// non-nil interface, and the handlers tell "not enabled on this node" by comparing
	// the interface with nil.
	if deps.affinityManager != nil {
		options.AffinityManager = deps.affinityManager
	}
	if deps.authCacheInstance != nil {
		options.AuthCache = deps.authCacheInstance
	}
	return options
}

func startDynamicHTTPUserAPIServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	if serverConfig.JWTSecret == "" {
		logger.Info("HTTP User API server enabled but no JWT secret configured - skipping", "name", serverConfig.Name)
		return
	}

	tokenDuration := serverConfig.GetTokenDurationWithDefault()

	// Get auth rate limit config
	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	// Get TLS config from manager if TLS is enabled
	var tlsConfig *tls.Config
	if serverConfig.TLS && deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		if serverConfig.TLSDefaultDomain != "" {
			tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
		}
	}

	options := mailapi.ServerOptions{
		Name:                        serverConfig.Name,
		Addr:                        serverConfig.Addr,
		JWTSecret:                   serverConfig.JWTSecret,
		TokenDuration:               tokenDuration,
		TokenIssuer:                 serverConfig.TokenIssuer,
		MaxConnections:              serverConfig.MaxConnections,
		AllowedOrigins:              serverConfig.AllowedOrigins,
		AllowedHosts:                serverConfig.AllowedHosts,
		Storage:                     deps.storage,
		Cache:                       deps.cacheInstance,
		Uploader:                    deps.uploadWorker,                // spool reads + pending-upload state for bodies not yet in S3
		UploadMaxAttempts:           deps.config.Uploader.MaxAttempts, // pending-upload state on a node without an uploader
		AuthRateLimit:               authRateLimit,
		LookupCache:                 serverConfig.LookupCache,
		TLS:                         serverConfig.TLS,
		TLSConfig:                   tlsConfig, // From TLS manager (if available)
		TLSCertFile:                 serverConfig.TLSCertFile,
		TLSKeyFile:                  serverConfig.TLSKeyFile,
		TLSVerify:                   serverConfig.TLSVerify,
		ProxyProtocol:               serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:        serverConfig.GetProxyProtocolTimeoutWithDefault(),
		ProxyProtocolTrustedProxies: deps.config.Servers.TrustedNetworks,
		TrustedNetworks:             deps.config.Servers.TrustedNetworks,
		SieveExtensions:             deps.config.Sieve.EnabledExtensions,
		SharedMailboxes:             deps.config.SharedMailboxes,
	}

	srv, err := mailapi.New(deps.resilientDB, options)
	if err != nil {
		errChan <- fmt.Errorf("failed to create HTTP Mail API server: %w", err)
		return
	}
	deps.registerServer(serverConfig.Name, srv)
	if err := srv.Run(ctx); err != nil && ctx.Err() == nil {
		errChan <- fmt.Errorf("HTTP Mail API server failed: %w", err)
	}
}

func startDynamicUserAPIProxyServer(ctx context.Context, deps *serverDependencies, serverConfig config.ServerConfig, errChan chan error) {
	if serverConfig.JWTSecret == "" {
		logger.Info("User API proxy server enabled but no JWT secret configured - skipping", "name", serverConfig.Name)
		return
	}

	connectTimeout := serverConfig.GetConnectTimeoutWithDefault()
	remoteDNSRefresh, err := serverConfig.GetRemoteDNSRefresh()
	if err != nil {
		logger.Warn("User API proxy: invalid remote_dns_refresh - using default", "name", serverConfig.Name, "error", err)
	}

	remotePort, err := serverConfig.GetRemotePort()
	if err != nil {
		errChan <- fmt.Errorf("invalid remote_port for User API proxy %s: %w", serverConfig.Name, err)
		return
	}

	// Get global TLS config if available
	var tlsConfig *tls.Config
	if deps.tlsManager != nil {
		tlsConfig = deps.tlsManager.GetTLSConfig()
		// Wrap with server-specific default domain if specified
		tlsConfig = tlsmanager.WrapTLSConfigWithDefaultDomain(tlsConfig, serverConfig.TLSDefaultDomain)
	}

	// enable_affinity decides, as on every other proxy; nil reads and writes no affinity.
	var userAPIProxyAffinity *server.AffinityManager
	if serverConfig.EnableAffinity {
		userAPIProxyAffinity = deps.affinityManager
	}

	authRateLimit := server.DefaultAuthRateLimiterConfig()
	if serverConfig.AuthRateLimit != nil {
		authRateLimit = *serverConfig.AuthRateLimit
	}

	server, err := userapiproxy.New(ctx, userapiproxy.ServerOptions{
		Name:                     serverConfig.Name,
		Addr:                     serverConfig.Addr,
		RemoteAddrs:              serverConfig.RemoteAddrs,
		Pools:                    proxy.PoolSpecsFromConfig(deps.config.Pools, config.PoolProtocol(serverConfig.Type)),
		RemotePort:               remotePort,
		JWTSecret:                serverConfig.JWTSecret,
		TokenIssuer:              serverConfig.TokenIssuer,
		AllowedOrigins:           serverConfig.AllowedOrigins,
		AllowedHosts:             serverConfig.AllowedHosts,
		TLS:                      serverConfig.TLS,
		TLSCertFile:              serverConfig.TLSCertFile,
		TLSKeyFile:               serverConfig.TLSKeyFile,
		TLSVerify:                serverConfig.TLSVerify,
		TLSConfig:                tlsConfig,
		RemoteTLS:                serverConfig.RemoteTLS,
		RemoteTLSVerify:          serverConfig.RemoteTLSVerify,
		RemoteTLSCAFile:          serverConfig.RemoteTLSCAFile,
		ConnectTimeout:           connectTimeout,
		RemoteDNSRefresh:         remoteDNSRefresh,
		EnableBackendHealthCheck: serverConfig.GetRemoteHealthChecks(),
		MaxConnections:           serverConfig.MaxConnections,
		MaxConnectionsPerIP:      serverConfig.MaxConnectionsPerIP,
		TrustedNetworks:          deps.config.Servers.TrustedNetworks,
		TrustedProxies:           deps.config.Servers.TrustedNetworks,
		RemoteLookup:             serverConfig.RemoteLookup,
		LookupCache:              serverConfig.LookupCache,
		AffinityManager:          userAPIProxyAffinity,
		AuthRateLimit:            authRateLimit,
		ClusterManager:           deps.clusterManager,
		ClusterRateLimitSync:     deps.config.Cluster.RateLimitSync,
		ProxyProtocol:            serverConfig.ProxyProtocol,
		ProxyProtocolTimeout:     serverConfig.GetProxyProtocolTimeoutWithDefault(),
		RemoteUseProxyProtocol:   serverConfig.RemoteUseProxyProtocol,
	})
	if err != nil {
		errChan <- fmt.Errorf("failed to create User API proxy server: %w", err)
		return
	}

	// Register remotelookup health check if remotelookup is enabled
	if routingLookup := server.GetConnectionManager().GetRoutingLookup(); routingLookup != nil {
		if healthChecker, ok := routingLookup.(health.RemoteLookupHealthChecker); ok {
			deps.healthIntegration.RegisterRemoteLookupCheck(healthChecker, serverConfig.Name)
			logger.Info("Registered remotelookup health check for User API proxy", "name", serverConfig.Name)
		}
	}

	// User API requests are routed one by one: nothing to drain.
	deps.attachBackendMaintenance(ctx, "UserAPI-"+serverConfig.Name, server.GetConnectionManager(), nil)

	// Register proxy server for backend health monitoring via Admin API
	deps.proxyServersMux.Lock()
	deps.proxyServers["UserAPI-"+serverConfig.Name] = server
	deps.proxyServersMux.Unlock()

	go func() {
		<-ctx.Done()
		logger.Info("Shutting down User API proxy server", "name", serverConfig.Name)
		server.Stop()
	}()

	deps.registerServer(serverConfig.Name, server)

	if err := server.Start(); err != nil && ctx.Err() == nil {
		errChan <- fmt.Errorf("user API proxy server error: %w", err)
	}
}

// serverLogger implements delivery.Logger interface using the global logger
type serverLogger struct{}

func (l *serverLogger) Log(format string, args ...any) {
	logger.Info(fmt.Sprintf(format, args...))
}

// applySharedMailboxAccess serves other owners' shared mailboxes only with
// [shared_mailboxes] enabled. With it off, grants to other users or to "anyone"
// count for nothing on this node, so it warns when such grants exist: they are
// hidden from their grantees here, and from nowhere else if another node runs with
// sharing on. Every node must use the same setting.
func applySharedMailboxAccess(ctx context.Context, rdb *resilient.ResilientDatabase, shared config.SharedMailboxesConfig) {
	rdb.SetSharedMailboxAccess(shared.Enabled)
	if shared.Enabled {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	exists, err := rdb.GetDatabase().HasForeignSharedGrants(checkCtx)
	if err != nil {
		logger.Warn("Could not check for shared mailbox grants", "err", err)
		return
	}
	if exists {
		logger.Warn("Shared mailboxes are granted to other users, but [shared_mailboxes] enabled = false: this node hides them from those users. Every node must use the same setting")
	}
}
