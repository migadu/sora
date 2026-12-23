package lmtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message"
	"github.com/emersion/go-message/mail"

	"github.com/migadu/go-imap"
	"github.com/migadu/go-smtp"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/delivery"
	"github.com/migadu/sora/server/idgen"
	"github.com/migadu/sora/server/sieveengine"
)

// defaultSieveScript is the built-in script run before the user's own; a variable
// so a test can replace it before New compiles it.
var defaultSieveScript = delivery.DefaultSieveScript

// LMTPSession represents a single LMTP session.
type LMTPSession struct {
	server.Session
	txMu          sync.Mutex // guards inTransaction and loggedOut: go-smtp may run Logout while MAIL is handled
	inTransaction bool       // between a successful MAIL and the end of the transaction (counted for DrainSessions)
	loggedOut     bool       // no transaction begins any more
	backend       *LMTPServerBackend
	sender        *server.Address
	recipientAddr *server.Address // Original recipient address (may include +detail)
	conn          *smtp.Conn
	cancel        context.CancelFunc
	ctx           context.Context
	ownerResolver *resilient.OwnerResolver
	mutex         sync.RWMutex
	mutexHelper   *server.MutexTimeoutHelper
	useMasterDB   bool // Pin session to master DB after a write to ensure consistency
	startTime     time.Time
	traceID       string // X-Mizu-Trace-ID of the message in this transaction; "" until DATA has parsed it

	// smtputf8 marks an internationalized transaction (RFC 6531): the client gave the
	// SMTPUTF8 MAIL parameter, or a non-ASCII address was accepted without it (an MTA
	// that does not negotiate the extension still gets its mail delivered, as with
	// Postfix strict_smtputf8=no). It selects the UTF8LMTP keyword of the Received: trace.
	smtputf8 bool
}

// mizuTraceIDHeader is set by mizu, the SMTP front end, on every message it
// accepts. The same id is logged as trace_id by mizu, the queue and outbound
// delivery, so logging it here joins a delivery to the rest of its path.
const mizuTraceIDHeader = "X-Mizu-Trace-ID"

// traceIDFromHeader returns the header value if it looks like a trace id
// (1-64 of [A-Za-z0-9._-]; mizu writes 16 hex characters), else "". The header
// arrives with the message, so anything else is not logged.
func traceIDFromHeader(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64 {
		return ""
	}
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return ""
		}
	}
	return v
}

// withTrace adds trace_id while the current message's trace id is known.
func (s *LMTPSession) withTrace(keysAndValues []any) []any {
	if s.traceID == "" {
		return keysAndValues
	}
	out := make([]any, 0, len(keysAndValues)+2)
	out = append(out, keysAndValues...)
	return append(out, "trace_id", s.traceID)
}

// The LMTP session's log methods shadow server.Session's so that every line
// about a message, including rejections and internal errors, carries its
// trace_id once DATA has parsed the header.

func (s *LMTPSession) InfoLog(msg string, keysAndValues ...any) {
	s.Session.InfoLog(msg, s.withTrace(keysAndValues)...)
}

func (s *LMTPSession) DebugLog(msg string, keysAndValues ...any) {
	s.Session.DebugLog(msg, s.withTrace(keysAndValues)...)
}

func (s *LMTPSession) WarnLog(msg string, keysAndValues ...any) {
	s.Session.WarnLog(msg, s.withTrace(keysAndValues)...)
}

func (s *LMTPSession) ErrorLog(msg string, keysAndValues ...any) {
	s.Session.ErrorLog(msg, s.withTrace(keysAndValues)...)
}

// errSessionBusy answers a command that could not take the session lock in time. It is a
// temporary failure the session carries on after, not 421: a 421 announces that the server
// closes the connection (RFC 5321 sections 3.8 and 4.2.2), and go-smtp does not close it
// after a reply of the backend. RFC 5321 section 4.3.2 lists 451 for MAIL, RCPT and the
// end of DATA.
var errSessionBusy = &smtp.SMTPError{
	Code:         451,
	EnhancedCode: smtp.EnhancedCode{4, 4, 5},
	Message:      "Server busy, try again later",
}

func (s *LMTPSession) Mail(ctx context.Context, from string, opts *smtp.MailOptions) error {
	start := time.Now()
	recordMetrics := func(status string) {
		metrics.CommandsTotal.WithLabelValues("lmtp", "MAIL", status).Inc()
		metrics.CommandDuration.WithLabelValues("lmtp", "MAIL").Observe(time.Since(start).Seconds())
	}

	s.DebugLog("processing mail from command", "from", from)

	// Handle null sender (MAIL FROM:<>) used for bounce messages
	// Per RFC 5321, empty reverse-path is used for delivery status notifications
	var fromAddress server.Address
	if from == "" {
		// Null sender - create a special empty address
		fromAddress = server.Address{} // Empty address for null sender
		s.DebugLog("null sender accepted (bounce message)")
	} else {
		// Normal sender - validate address, as leniently as go-smtp parsed it (#1907)
		var err error
		fromAddress, err = server.NewReversePath(from)
		if err != nil {
			s.WarnLog("invalid from address", "from", from, "error", err)
			recordMetrics("failure")
			return &smtp.SMTPError{
				Code:         553,
				EnhancedCode: smtp.EnhancedCode{5, 1, 7},
				Message:      "Invalid sender",
			}
		}
		s.DebugLog("mail from accepted", "from", fromAddress.FullAddress())
	}

	// Acquire write lock to update sender
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(ctx)
	if !acquired {
		s.WarnLog("failed to acquire write lock", "command", "MAIL")
		recordMetrics("failure")
		return errSessionBusy
	}
	defer release()

	if !s.beginTransaction() {
		s.InfoLog("transaction refused: this backend is in maintenance", "from", from)
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 2}, // RFC 3463: system not accepting network messages
			Message:      "Server in maintenance, try again later",
		}
	}
	s.sender = &fromAddress
	s.smtputf8 = (opts != nil && opts.UTF8) || !server.IsASCII(from)

	recordMetrics("success")
	return nil
}

// beginTransaction counts a transaction under way for DrainSessions: LMTP stages uploads
// only inside one, from MAIL to the end of DATA (go-smtp then resets the session), RSET,
// or the connection's end. It reports false, counting nothing, when the maintenance gate
// refuses a new transaction.
//
// A MAIL handled after Logout counts nothing (go-smtp logs a session out from Server.Close
// while its commands may still run): no end would ever take that count back.
func (s *LMTPSession) beginTransaction() bool {
	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.inTransaction || s.loggedOut {
		return true // already under way (a repeated MAIL), or the connection is ending
	}
	if beforeAdmit != nil {
		beforeAdmit()
	}
	if !s.backend.maintenanceGate.Admit(&s.backend.transactionsOpen, "lmtp") {
		return false
	}
	s.inTransaction = true
	return true
}

// beforeAdmit, set only by tests, runs in beginTransaction just before the gate admits the
// transaction: where the connection's end must not slip in.
var beforeAdmit func()

// endTransaction ends the transaction under way, if any.
func (s *LMTPSession) endTransaction() {
	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.inTransaction {
		s.inTransaction = false
		s.backend.transactionsOpen.Add(-1)
	}
}

// endSession ends the transaction under way and lets none begin: the connection's end.
func (s *LMTPSession) endSession() {
	s.txMu.Lock()
	s.loggedOut = true
	s.txMu.Unlock()
	s.endTransaction()
}

func (s *LMTPSession) Rcpt(ctx context.Context, to string, opts *smtp.RcptOptions) error {
	start := time.Now()
	recordMetrics := func(status string) {
		metrics.CommandsTotal.WithLabelValues("lmtp", "RCPT", status).Inc()
		metrics.CommandDuration.WithLabelValues("lmtp", "RCPT").Observe(time.Since(start).Seconds())
	}

	s.DebugLog("processing rcpt to command", "to", to)

	toAddress, err := server.NewForwardPath(to)
	if err != nil {
		s.WarnLog("invalid to address", "error", err)
		recordMetrics("failure")
		// RFC 5321 4.2.2: 553 "mailbox name not allowed (e.g., mailbox syntax
		// incorrect)"; RFC 3463 X.1.3 "Bad destination mailbox address syntax".
		return &smtp.SMTPError{
			Code:         553,
			EnhancedCode: smtp.EnhancedCode{5, 1, 3},
			Message:      "Invalid recipient address syntax",
		}
	}
	fullAddress := toAddress.FullAddress()
	lookupAddress := toAddress.BaseAddress()

	// Log if we're using a detail address
	if toAddress.Detail() != "" {
		s.DebugLog("ignoring address detail for lookup", "full_address", fullAddress, "lookup_address", lookupAddress)
	}

	s.DebugLog("looking up user id", "address", lookupAddress)
	// Cap the recipient validation work on top of the library's per-command
	// context (cancelled on client disconnect and server shutdown).
	ctx, cancel := applyCommandTimeout(ctx, "RCPT", s.backend.commandTimeouts)
	defer cancel()

	// Create a context for read operations that respects session pinning
	readCtx := ctx
	if s.useMasterDB {
		readCtx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	}

	// Look up account ID by credential address (excluding deleted accounts)
	AccountID, err := s.backend.rdb.GetActiveAccountIDByAddressWithRetry(readCtx, lookupAddress)
	if err != nil && errors.Is(err, consts.ErrUserNotFound) && !s.useMasterDB {
		// "No such user" is a permanent 550 that makes the sender bounce the message,
		// so it must not be the word of a read replica that has not yet seen the
		// account. Confirm on the master before bouncing.
		AccountID, err = s.backend.rdb.GetActiveAccountIDByAddressWithRetry(context.WithValue(ctx, consts.UseMasterDBKey, true), lookupAddress)
	}
	if err != nil {
		if errors.Is(err, consts.ErrUserNotFound) {
			// User not found or account deleted - permanent failure
			s.DebugLog("user not found", "address", lookupAddress)
			recordMetrics("failure")
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 1, 1},
				Message:      "No such user here",
			}
		}
		if reply := s.rcptContextError(ctx, err, "user lookup"); reply != nil {
			recordMetrics("failure")
			return reply
		}
		// Database error (connection failure, timeout, etc.) - temporary failure
		s.WarnLog("database error during user lookup", "address", lookupAddress, "error", err)
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 3},
			Message:      "Temporary failure, please try again later",
		}
	}

	// This is a potential write operation, so it must not carry the read
	// (master-DB pinning) value. Ensure default mailboxes exist.
	err = s.backend.rdb.CreateDefaultMailboxesWithRetry(ctx, AccountID)
	if err != nil {
		if reply := s.rcptContextError(ctx, err, "mailbox creation"); reply != nil {
			recordMetrics("failure")
			return reply
		}
		recordMetrics("failure")
		// The reply text reaches the sender in a delay or bounce notice: the database
		// error stays in the log.
		s.WarnLog("failed to create default mailboxes", "error", err)
		return s.InternalError("failed to create default mailboxes")
	}

	// Get primary email address for this account
	// User.Address should always be the primary address (not the recipient with +alias)
	primaryAddr, err := s.backend.rdb.GetPrimaryEmailForAccountWithRetry(readCtx, AccountID)
	if err != nil {
		if reply := s.rcptContextError(ctx, err, "primary email fetch"); reply != nil {
			recordMetrics("failure")
			return reply
		}
		s.WarnLog("failed to get primary email", "recipient_account_id", AccountID, "error", err)
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 3},
			Message:      "Temporary failure, please try again later",
		}
	}

	// A full mailbox ([quota] enforce) is refused before the message is sent. DATA checks
	// again with its size.
	if err := s.backend.rdb.CheckQuotaWithRetry(readCtx, AccountID, 1); err != nil {
		recordMetrics("failure")
		if errors.Is(err, consts.ErrQuotaExceeded) {
			s.InfoLog("recipient refused: storage quota used up", "recipient_account_id", AccountID)
			return mailboxFullReply()
		}
		if reply := s.rcptContextError(ctx, err, "storage quota check"); reply != nil {
			return reply
		}
		s.WarnLog("failed to check the recipient's storage quota", "recipient_account_id", AccountID, "error", err)
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 3},
			Message:      "Temporary failure, please try again later",
		}
	}

	// Acquire write lock to update User
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(ctx)
	if !acquired {
		s.WarnLog("failed to acquire write lock", "command", "RCPT")
		recordMetrics("failure")
		return errSessionBusy
	}
	defer release()

	// Process XRCPTFORWARD parameters if present, for the accepted recipient. This supports
	// Dovecot-style per-recipient parameter forwarding. It may set the proxy address, which
	// Logout reads under this lock.
	if opts != nil {
		s.ParseRCPTForward(opts)
	}

	s.User = server.NewUser(primaryAddr, AccountID) // Always use primary address
	if !server.IsASCII(to) {
		s.smtputf8 = true
	}

	// Construct envelope recipient address for Sieve:
	// - If original recipient has +detail, preserve it but use primary address domain
	// - This handles both direct delivery (user+detail@domain) and aliases (alias+detail@otherdomain)
	envelopeRecipient := toAddress
	if toAddress.Detail() != "" && toAddress.BaseAddress() != primaryAddr.BaseAddress() {
		// Alias with +detail: construct primaryUser+detail@primaryDomain
		primaryWithDetail, err := server.NewAddress(primaryAddr.LocalPart() + "+" + toAddress.Detail() + "@" + primaryAddr.Domain())
		if err != nil {
			// Fallback to original if construction fails
			s.WarnLog("failed to construct envelope address with detail", "error", err)
		} else {
			envelopeRecipient = primaryWithDetail
		}
	}
	s.recipientAddr = &envelopeRecipient // Store for Sieve envelope (with +detail preserved on primary address)

	// Pin the session to the master DB to prevent reading stale data from a replica.
	s.useMasterDB = true

	// Log recipient acceptance with alias detection
	if fullAddress != primaryAddr.FullAddress() {
		s.DebugLog("recipient accepted", "to", fullAddress, "primary_address", primaryAddr.FullAddress())
	} else {
		s.DebugLog("recipient accepted", "to", fullAddress)
	}
	recordMetrics("success")
	return nil
}

// rcptContextError answers an RCPT step that failed because the command's context
// ended: the RCPT timeout ran out on a healthy but slow server (451, the MTA retries),
// or the session is ending by server shutdown or client disconnect (421). It returns
// nil for any other error, including a context error of the database layer's own
// per-query timeout while the command's context is still live: that is a database
// failure for the caller's own reply.
func (s *LMTPSession) rcptContextError(ctx context.Context, err error, step string) error {
	if ctx.Err() == nil || !(errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return nil
	}
	if commandTimedOut(ctx) {
		s.WarnLog(step+" timed out", "cap", "rcpt")
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 3},
			Message:      "Recipient validation timed out, please try again later",
		}
	}
	s.InfoLog(step + " cancelled due to server shutdown")
	return &smtp.SMTPError{
		Code:         421,
		EnhancedCode: smtp.EnhancedCode{4, 2, 1},
		Message:      "service shutting down",
	}
}

func (s *LMTPSession) Data(ctx context.Context, r io.Reader) error {
	// Prometheus metrics - start delivery timing
	start := time.Now()
	recordMetrics := func(status string) {
		metrics.CommandsTotal.WithLabelValues("lmtp", "DATA", status).Inc()
		metrics.CommandDuration.WithLabelValues("lmtp", "DATA").Observe(time.Since(start).Seconds())
	}

	// Acquire write lock for accessing session state and potentially updating it (useMasterDB)
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(ctx)
	if !acquired {
		s.WarnLog("failed to acquire write lock", "command", "DATA")
		recordMetrics("failure")
		return errSessionBusy
	}
	defer release()

	// Never carry the previous message's trace id into this one, even if this
	// DATA fails before its header is parsed.
	s.traceID = ""

	// Check if we have a valid sender and recipient
	if s.sender == nil || s.User == nil {
		s.WarnLog("data command without valid sender or recipient")
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         503,
			EnhancedCode: smtp.EnhancedCode{5, 5, 1},
			Message:      "Bad sequence of commands (missing MAIL FROM or RCPT TO)",
		}
	}

	// One copy of the reloadable settings for the whole delivery, however a config
	// reload replaces them meanwhile.
	settings := s.backend.settings.Load()

	// Enforce message size limit BEFORE reading into memory to prevent DoS
	// Default: 50MB (configurable). Without limit, malicious senders could
	// deliver 50+ MB messages × concurrent connections causing memory exhaustion.
	limitToUse := settings.messageSizeLimit()

	// Add 1 byte to detect when limit is exceeded
	reader := io.LimitReader(r, limitToUse+1)

	// The buffer is charged to the delivery memory budget before it grows; what the
	// read charged is held until the delivery ends, on every path.
	data, charged, err := server.ReadAllCharged(reader, s.backend.deliveryMemory)
	defer s.backend.freeDeliveryMemory(charged)
	if errors.Is(err, server.ErrMemoryBudgetExhausted) {
		return s.deliveryMemoryRefusal(recordMetrics, err, len(data))
	}
	// go-smtp's DATA reader stops at the same limit (Server.MaxMessageBytesFunc) with
	// ErrDataTooLarge: the message is too big, which is no read error.
	tooLarge := int64(len(data)) > limitToUse || errors.Is(err, smtp.ErrDataTooLarge)
	if err != nil && !tooLarge {
		// Read errors during DATA command:
		// - unexpected EOF: client disconnected, incomplete transmission, or malformed message stream
		// - context canceled: timeout or shutdown
		// - connection reset: network interruption
		// Note: If connection is truly closed, this error response won't reach the client,
		// but the SMTP library handles failed writes gracefully and we need proper cleanup.
		s.WarnLog("error reading message data", "error", err, "bytes_read", len(data))
		// Bypass metric tracking for client socket timeouts so they don't skew our P99 durations
		return &smtp.SMTPError{
			Code:         421,
			EnhancedCode: smtp.EnhancedCode{4, 4, 2},
			Message:      "Error reading message data",
		}
	}

	// Reset the metric timer NOW. Network transmission from a slow MTA
	// can artificially inflate backend processing latency metrics.
	start = time.Now()

	// Cap the delivery pipeline (SIEVE, spool, DB insert) from this point for
	// the same reason: the body read above is client-paced wire I/O already
	// governed by the server ReadTimeout (per read) and DataTimeout (in total)
	// and must not consume the execution budget. On expiry the pipeline aborts
	// with a 4xx and the upstream MTA requeues the message.
	ctx, cancel := applyCommandTimeout(ctx, "DATA", s.backend.commandTimeouts)
	defer cancel()

	// Check if message exceeds configured limit
	// LimitReader allows reading limitToUse+1 bytes to detect oversized messages
	if tooLarge {
		s.WarnLog("message size exceeds limit", "size", len(data), "limit", limitToUse)
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      fmt.Sprintf("message size exceeds maximum allowed size of %d bytes", limitToUse),
		}
	}

	s.DebugLog("message data read", "size", len(data))

	// Use the full message bytes as received for hashing, size, and header extraction.
	fullMessageBytes := data

	// Reject empty messages — a valid RFC 5322 message always has headers.
	// A 0-byte DATA can occur from buggy MTAs or truncated connections.
	if len(fullMessageBytes) == 0 {
		s.WarnLog("rejecting empty message delivery (0 bytes)")
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 6, 0},
			Message:      "empty message rejected: a message must contain at least headers",
		}
	}

	// Prometheus metrics
	metrics.MessageSizeBytes.WithLabelValues("lmtp").Observe(float64(len(fullMessageBytes)))
	metrics.BytesThroughput.WithLabelValues("lmtp", "in").Add(float64(len(fullMessageBytes)))
	metrics.MessageThroughput.WithLabelValues("lmtp", "received", "success").Inc()

	// Warn if headers are not separated from the body. This might indicate a
	// malformed email or an email with only headers and no separator; the Sieve
	// engine then sees no body at all (RFC 5173 §4). Bare-LF messages are accepted
	// as they are, so a bare-LF blank line counts.
	if !bytes.Contains(fullMessageBytes, []byte("\r\n\r\n")) && !bytes.Contains(fullMessageBytes, []byte("\n\n")) {
		s.WarnLog("could not find header/body separator in message")
	}

	// Identity of the upstream queue entry, used to absorb an MTA retry of a delivery
	// whose 250 was lost. MUST be taken over the bytes exactly as received: before the
	// NUL-part re-encoding below (distinct submissions can be stored alike) and before
	// the trace headers stamped further down, which carry a per-attempt id and
	// timestamp, so anything hashed after them (content_hash included) differs on
	// every attempt.
	deliveryHash := helpers.HashContent(fullMessageBytes)

	// A part holding NUL is stored base64 encoded, as APPEND stores it: FETCH
	// BODY sends ordinary literals, which cannot carry NUL (RFC 9051 §4.3). A
	// re-encoded form too large to store, or one the delivery memory budget cannot
	// hold beside the DATA buffer, is refused before it is allocated.
	encoded, changed, encodedCharged, err := delivery.EncodeNULPartsCharged(fullMessageBytes, s.backend.deliveryMemory)
	defer s.backend.freeDeliveryMemory(encodedCharged)
	if errors.Is(err, server.ErrMemoryBudgetExhausted) {
		return s.deliveryMemoryRefusal(recordMetrics, err, len(fullMessageBytes))
	}
	if err != nil {
		s.WarnLog("re-encoded message too large to store", "size", len(fullMessageBytes), "error", err, "limit", consts.MaxStoredMessageSize)
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      fmt.Sprintf("message size exceeds maximum allowed size of %d bytes", consts.MaxStoredMessageSize),
		}
	}
	if changed {
		s.DebugLog("re-encoded NUL-bearing body parts as base64", "size", len(fullMessageBytes), "encoded_size", len(encoded))
		fullMessageBytes = encoded
	}

	messageContent, err := server.ParseMessage(bytes.NewReader(fullMessageBytes))
	if err != nil {
		recordMetrics("failure")
		return s.InternalError("failed to parse message: %v", err)
	}
	// From here on every log line about this message carries its trace_id.
	// Header.Get returns the first occurrence: mizu prepends its headers, so
	// that is the most recent mizu hop's id.
	s.traceID = traceIDFromHeader(messageContent.Header.Get(mizuTraceIDHeader))

	// Mail-loop detection + Delivered-To stamping (Postfix-style). If this message is in
	// a Sora redirect loop (our X-Sora-Loop marker present AND a Delivered-To for this
	// recipient), it has looped back to us — reject it instead of delivering (and possibly
	// re-redirecting) it again. Otherwise stamp Delivered-To with the account's PRIMARY
	// address (s.User.Address, set in Rcpt) — the same value the Admin API path uses — so
	// loop detection is consistent across aliases and ingress paths, and within-account
	// content dedup (per-account S3 keys) is preserved. Re-parse so downstream header/
	// metadata extraction sees the stamped header. MIME structure is extracted
	// from the final bytes after Sieve's header edits below.
	if s.User != nil {
		deliveredTo := s.User.Address.BaseAddress()
		if helpers.IsRedirectLoop(helpers.HeaderGetter(messageContent.Header.Map()), deliveredTo) {
			s.WarnLog("mail loop detected via Delivered-To, rejecting", "to", deliveredTo)
			recordMetrics("failure")
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 4, 6},
				Message:      "routing loop detected (Delivered-To)",
			}
		}
		// Add our Received: trace for the LMTP delivery hop (the final hop, as an MDA such
		// as Dovecot would add), then put Delivered-To on top so it is the first header of
		// the delivered message.
		//
		// Prefer the forwarded HELO/IP of the real upstream client (carried over XCLIENT by a
		// front proxy) so the trace names the original sender rather than the proxy. s.RemoteIP
		// is already rewritten to the client IP by the XCLIENT/PROXY-protocol handlers; do the
		// same for the HELO here, since s.conn.Hostname() only ever holds the proxy's LHLO name.
		// Falls back to the connection's LHLO name for direct (non-proxied) deliveries.
		helo := ""
		if s.ForwardingParams != nil && s.ForwardingParams.HELO != "" {
			helo = s.ForwardingParams.HELO
		} else if s.conn != nil {
			helo = s.conn.Hostname()
		}
		// RFC 6531 §3.7.3: the trace of an internationalized transaction names UTF8LMTP.
		withProtocol := "LMTP"
		if s.smtputf8 {
			withProtocol = "UTF8LMTP"
		}
		received := helpers.BuildReceivedHeader(
			helpers.ReceivedFrom(helo, s.RemoteIP),
			s.backend.hostname, withProtocol, deliveredTo, idgen.New(), time.Now().Format(time.RFC1123Z))
		// One stamped copy, charged to the delivery memory budget before it is made.
		var traceCharged int64
		stamped, err := helpers.PrependTrace(fullMessageBytes, received, deliveredTo, s.backend.deliveryMemory.Reserver(&traceCharged))
		defer s.backend.freeDeliveryMemory(traceCharged)
		if err != nil {
			return s.deliveryMemoryRefusal(recordMetrics, err, len(fullMessageBytes))
		}
		fullMessageBytes = stamped
		if messageContent, err = server.ParseMessage(bytes.NewReader(fullMessageBytes)); err != nil {
			recordMetrics("failure")
			return s.InternalError("failed to re-parse message after Delivered-To/Received: %v", err)
		}
	}

	contentHash := helpers.HashContent(fullMessageBytes)
	s.DebugLog("message parsed", "content_hash", contentHash)

	// Safety guard: Reject if this node's staging limit is exceeded. Checked before Sieve runs,
	// as on the Admin API path: the MTA retries a 452, and a refused attempt must not have
	// sent a vacation reply or charged redirects to the rate limit first.
	if s.backend.uploader.IsStagingLimitExceeded(int64(len(fullMessageBytes))) {
		s.WarnLog("rejecting delivery due to upload staging size limit exceeded")
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         452,
			EnhancedCode: smtp.EnhancedCode{4, 3, 1},
			Message:      "Insufficient system storage",
		}
	}

	// SIEVE script processing (BEFORE storing locally)
	// We need to run Sieve and apply header edits BEFORE storing the message,
	// so that the stored file has the modified headers

	// Create a context for read operations that respects session pinning
	readCtx := ctx
	if s.useMasterDB {
		readCtx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	}

	// Storage quota ([quota] enforce), now that the size is known. Before Sieve for the
	// same reason as above. What the script adds is checked when it has run.
	quotaRefusal := func(quotaErr error) error {
		recordMetrics("failure")
		if errors.Is(quotaErr, consts.ErrQuotaExceeded) {
			s.InfoLog("message refused: over the recipient's storage quota", "size", len(fullMessageBytes))
			return mailboxFullReply()
		}
		s.WarnLog("failed to check the recipient's storage quota", "error", quotaErr)
		return s.InternalError("failed to check the recipient's storage quota")
	}
	admittedSize := int64(len(fullMessageBytes))
	if quotaErr := s.backend.rdb.CheckQuotaWithRetry(readCtx, s.AccountID(), admittedSize); quotaErr != nil {
		return quotaRefusal(quotaErr)
	}

	activeScript, err := s.backend.rdb.GetActiveScriptWithRetry(readCtx, s.AccountID())
	if err != nil && !errors.Is(err, consts.ErrDBNotFound) {
		// A script that could not be read is not "no script": delivering with the
		// default script alone would skip the user's fileinto, redirect, vacation and
		// discard. Defer the message so the MTA retries once the database answers.
		recordMetrics("failure")
		if ctx.Err() != nil {
			// The DATA cap fired, or the client went away / the server is shutting
			// down: the same replies as a cancelled message save.
			if commandTimedOut(ctx) {
				s.WarnLog("active sieve script load timed out", "cap", "data")
				return &smtp.SMTPError{
					Code:         451,
					EnhancedCode: smtp.EnhancedCode{4, 3, 0},
					Message:      "Message processing timed out, please try again later",
				}
			}
			s.InfoLog("active sieve script load cancelled due to server shutdown")
			return &smtp.SMTPError{
				Code:         421,
				EnhancedCode: smtp.EnhancedCode{4, 2, 1},
				Message:      "service shutting down",
			}
		}
		// The reply text reaches the sender in a delay notice: the error stays in the log.
		s.WarnLog("failed to get active sieve script", "error", err)
		return s.InternalError("failed to load the recipient's Sieve script")
	}
	var result sieveengine.Result

	// Create an adapter for the VacationOracle interface
	sieveVacOracle := &dbVacationOracle{
		rdb: s.backend.rdb,
	}

	// Create the sieve context (used for both default and user scripts)
	// Use recipientAddr (original RCPT TO with +detail) for envelope, not primary address
	envelopeTo := s.User.Address.FullAddress()
	if s.recipientAddr != nil {
		envelopeTo = s.recipientAddr.FullAddress()
	}

	// HeaderMap folds the header names, which compare under i;ascii-casemap
	// (RFC 5228 §2.7), and keeps the fields in message order.
	sieveCtx := sieveengine.Context{
		EnvelopeFrom: s.sender.FullAddress(),
		EnvelopeTo:   envelopeTo,
		Header:       sieveengine.HeaderMap(messageContent.Header),
		Message:      fullMessageBytes,
		MailboxExists: func(ctx context.Context, mailbox string) (bool, error) {
			if s.useMasterDB {
				ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
			}
			return delivery.CanFileInto(ctx, s.backend.rdb, s.backend.sharedMailboxes, s.AccountID(), mailbox)
		},
	}

	// Always run the default script first as a "before script"
	// Share the compiled script, but bind its policy to this delivery's account.
	if s.backend.defaultSieveScript != nil {
		// SIEVE debugging information
		if settings.debug {
			s.DebugLog("sieve message headers for evaluation")
			for key, values := range sieveCtx.Header {
				for _, value := range values {
					s.DebugLog("sieve header", "key", key, "value", value)
				}
			}
		}

		defaultSieveExecutor := s.backend.defaultSieveScript.NewExecutor(
			s.AccountID(),
			sieveVacOracle,
			sieveVacOracle,
			s.backend.redirectRateLimit,
			s.backend.redirectRateWindow,
			s.backend.maxRedirectHops,
		)
		defaultResult, defaultEvalErr := defaultSieveExecutor.Evaluate(readCtx, sieveCtx)
		if defaultEvalErr != nil {
			metrics.SieveExecutions.WithLabelValues("lmtp", "failure").Inc()
			s.WarnLog("default sieve script evaluation error", "error", defaultEvalErr)
			// fallback: default to INBOX
			result = sieveengine.Result{Action: sieveengine.ActionKeep}
		} else {
			metrics.SieveExecutions.WithLabelValues("lmtp", "success").Inc()
			// Set the result from the default script, its spam filing pointed at the
			// account's \Junk mailbox, whatever that is named.
			var junkErr error
			if result, junkErr = delivery.ResolveDefaultJunk(readCtx, s.backend.rdb, s.AccountID(), defaultResult); junkErr != nil {
				recordMetrics("failure")
				s.WarnLog("failed to resolve the default script's Junk mailbox", "error", junkErr)
				return s.InternalError("failed to resolve the target mailbox")
			}

			s.logSieveAction("default", result)
		}
	} else {
		s.DebugLog("no default sieve script available")
		result = sieveengine.Result{Action: sieveengine.ActionKeep}
	}

	// If user has an active script, run it and let it override the resultAction
	if err == nil && activeScript != nil {
		s.DebugLog("using user sieve script", "name", activeScript.Name, "script_id", activeScript.ID, "updated_at", activeScript.UpdatedAt.Format(time.RFC3339))
		// Reuse the compiled script if this version has been parsed before; the executor
		// binding it to this account and its oracles is cheap and must not be shared.
		compiled, userScriptErr := sieveengine.SharedScriptCache().GetOrCompile(activeScript.Script, s.backend.sieveExtensions)
		if userScriptErr != nil {
			s.WarnLog("failed to get/create sieve executor", "error", userScriptErr)
			// Keep the result from the default script
		} else {
			userSieveExecutor := compiled.NewExecutor(
				s.AccountID(),
				sieveVacOracle,
				sieveVacOracle,
				s.backend.redirectRateLimit,
				s.backend.redirectRateWindow,
				s.backend.maxRedirectHops,
			)
			userResult, userEvalErr := userSieveExecutor.Evaluate(readCtx, sieveCtx)
			if userEvalErr != nil {
				metrics.SieveExecutions.WithLabelValues("lmtp", "failure").Inc()
				s.WarnLog("user sieve script evaluation error", "error", userEvalErr)
				// Keep the result from the default script
			} else {
				metrics.SieveExecutions.WithLabelValues("lmtp", "success").Inc()

				var keptDefault bool
				result, keptDefault = delivery.MergeSieveResults(result, userResult)
				if keptDefault {
					s.DebugLog("user sieve keep - merging with default script result", "default_action", result.Action, "vacation", result.Vacation != nil)
				} else {
					s.logSieveAction("user", result)
				}
			}
		}
	} else {
		s.DebugLog("no active script found, using default script result")
	}

	// Apply header edits if any (RFC 5293 - editheader extension)
	if len(result.HeaderEdits) > 0 {
		s.DebugLog("applying header edits", "count", len(result.HeaderEdits))
		// The edited copy is charged to the delivery memory budget before it is made;
		// a refusal comes before any vacation reply or redirect is sent.
		var editCharged int64
		modifiedBytes, err := sieveengine.ApplyHeaderEditsReserved(fullMessageBytes, result.HeaderEdits, s.backend.deliveryMemory.Reserver(&editCharged))
		defer s.backend.freeDeliveryMemory(editCharged)
		if errors.Is(err, server.ErrMemoryBudgetExhausted) {
			return s.deliveryMemoryRefusal(recordMetrics, err, len(fullMessageBytes))
		}
		if err != nil {
			s.WarnLog("failed to apply header edits", "error", err)
			// Continue with original message on error
		} else if reparsed, err := server.ParseMessage(bytes.NewReader(modifiedBytes)); err != nil {
			// Keep bytes, hash, and entity consistent when the edited header cannot be parsed.
			s.WarnLog("failed to re-parse message after header edits", "error", err)
		} else {
			fullMessageBytes = modifiedBytes
			contentHash = helpers.HashContent(fullMessageBytes)
			messageContent = reparsed
			s.DebugLog("message headers updated after edits", "content_hash", contentHash)
		}
	}

	// The vacation reply goes out whatever happens to the message (RFC 5230 §4.7),
	// a discarded one included, and after the header edits, which it has to see
	// (RFC 5293 §7). It waits until the storage quota has room for what is stored: a
	// refused message comes back, and the script runs again.
	sendVacation := func() {
		if result.Vacation == nil {
			return
		}
		if err := s.handleVacationResponse(readCtx, *result.Vacation, messageContent); err != nil {
			s.DebugLog("error handling vacation response", "error", err)
			// Continue processing even if vacation response fails
		}
	}

	// A discard, which an RFC 5429 reject is delivered as, stores nothing: decide
	// it before the body is staged for upload, where the abandoned file would sit
	// until the orphan sweep and count against the staging limit.
	if result.Action == sieveengine.ActionDiscard {
		sendVacation()
		s.InfoLog("sieve message discarded")
		recordMetrics("success")
		return nil
	}

	// Write every redirect to the relay queue now, but hand none to the relay worker
	// before everything this delivery stores is stored: a target the queue cannot take
	// keeps the message in INBOX when nothing else stores it, and a delivery that fails
	// is retried by the sender, so a redirect handed over before the failure would be
	// relayed again by every retry. Whatever is not handed over when this delivery
	// returns is dropped; the retry holds it again. What was handed over is recorded
	// against deliveryHash, so the retry of a delivery whose 250 the MTA did not see
	// does not hand it over a second time (#1912).
	//
	// The hop count is the one the message arrived with, before the script's header
	// edits, which RedirectAllowed checked: an editheader script may delete X-Sora-Loop
	// (RFC 5293 §6 leaves which fields it may delete to local policy), and a count read
	// after its edits would restart on every pass and never reach max_redirect_hops.
	arrivedHops := helpers.RedirectHopCount(helpers.HeaderGetter(sieveCtx.Header))
	commitRedirects, abortRedirects, allHeld := delivery.RedirectHold{
		Records:      s.backend.rdb,
		Queue:        s.backend.relayQueue,
		Notify:       s.notifyRelayWorker,
		Log:          s,
		AccountID:    s.AccountID(),
		DeliveryHash: deliveryHash,
		From:         s.sender,
		Owner:        &s.User.Address,
		MessageBytes: fullMessageBytes,
		ArrivedHops:  arrivedHops,
	}.Hold(ctx, result)
	defer abortRedirects()
	redirectFailed := !allHeld
	if len(result.Destinations(redirectFailed)) == 0 {
		// A redirect without :copy, every target held: there is nothing to store.
		if commitRedirects() {
			sendVacation()
			s.DebugLog("redirect without :copy - skipping local delivery")
			recordMetrics("success")
			return nil
		}
		// A target the queue did not take after all: keep the message.
		redirectFailed = true
	}

	// Room for every copy this delivery stores, with the script's header edits, now that
	// a failed redirect is known.
	admittedSize, quotaErr := delivery.AdmitSieveCopies(readCtx, s.backend.rdb, s.backend.sharedMailboxes, s.AccountID(),
		int64(len(fullMessageBytes)), admittedSize, result, redirectFailed)
	if quotaErr != nil {
		return quotaRefusal(quotaErr)
	}
	sendVacation()

	// The trace headers and header edits above can take a message read at
	// max_message_size past what the database stores: refuse it as too large here
	// rather than answer the failed insert with a 4xx the sender retries.
	if err := delivery.CheckStorableSize(len(fullMessageBytes)); err != nil {
		s.WarnLog("message too large to store", "size", len(fullMessageBytes), "limit", consts.MaxStoredMessageSize)
		recordMetrics("failure")
		return &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      fmt.Sprintf("message size exceeds maximum allowed size of %d bytes", consts.MaxStoredMessageSize),
		}
	}

	// Store message locally for background upload to S3
	// This happens AFTER Sieve processing and header edits, so we store the modified message
	// Check if file already exists to prevent race condition:
	// If a duplicate arrives while uploader is processing the first copy,
	// we don't want to overwrite/delete the file the uploader is reading.
	expectedPath := s.backend.uploader.FilePath(contentHash, s.AccountID())
	var filePath *string
	if info, err := os.Stat(expectedPath); os.IsNotExist(err) || (err == nil && info.Size() != int64(len(fullMessageBytes))) {
		// File doesn't exist, or exists with the wrong size (a leftover that never
		// finished): (re)write it atomically.
		filePath, err = s.backend.uploader.StoreLocally(contentHash, s.AccountID(), fullMessageBytes)
		if err != nil {
			recordMetrics("failure")
			if reply := spoolFullReply(err); reply != nil {
				s.WarnLog("spool disk cannot take the message", "error", err)
				return reply
			}
			// The error names spool files, and the reply text reaches the sending MTA
			// (and can end up in a bounce): log it and answer with the cause only.
			s.WarnLog("failed to save message to disk", "error", err)
			return s.InternalError("failed to save message to disk: %v", helpers.FileErrorCause(err))
		}
		s.DebugLog("message accepted locally", "path", *filePath)
	} else if err == nil {
		// File already exists with the right size (being processed by the uploader, or a
		// concurrent duplicate delivery). Don't overwrite it, and don't set filePath so we
		// won't try to delete it later. Touch it so the orphan sweep's grace period
		// counts from now: this delivery's pending upload has not been committed yet.
		filePath = nil
		if terr := os.Chtimes(expectedPath, time.Now(), time.Now()); terr != nil {
			s.DebugLog("could not refresh staged file mtime", "path", expectedPath, "error", terr)
		}
		s.DebugLog("message file already exists, skipping write (concurrent delivery)", "path", expectedPath)
	} else {
		// Stat error (permission issue, etc.)
		recordMetrics("failure")
		s.WarnLog("failed to check file existence", "error", err)
		return s.InternalError("failed to check file existence: %v", helpers.FileErrorCause(err))
	}

	s.DebugLog("executing sieve action", "action", result.Action)

	// Extract header, recipient, body, and MIME metadata once from the final message
	// (after any Sieve editheader changes, RFC 5293 §7) and reuse across destinations.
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
	// A zero sentDate (no Date: header that parses) is stored as the internal date and
	// reported as absent (db.InsertMessageOptions.SentDate).
	s.DebugLog("message sent date", "sent_date", sentDate)

	plaintextBody, extractErr := helpers.FTSPlaintextBody(messageContent)
	if extractErr != nil {
		// Plaintext extraction had errors but may have succeeded partially.
		// Log the issues for debugging malformed MIME (invalid Content-Type, truncated parts, etc.)
		s.DebugLog("plaintext extraction encountered errors", "error", extractErr)
	}

	recipients := helpers.ExtractRecipients(messageContent.Header)
	headerPresence := helpers.ExtractHeaderPresence(messageContent.Header)
	messageIDRaw := helpers.ExtractMessageIDRaw(messageContent.Header, messageID)

	// Classify and extract the final stored MIME once, after editheader, and
	// reuse both results for every destination. The structure
	// gets the same validation and fallback as APPEND's and the Admin API's:
	// a stored structure that does not serialize panics the FETCH write path.
	bodyStructureVal, bsErr := helpers.SafeBodyStructure(fullMessageBytes)
	if bsErr != nil {
		s.WarnLog("storing a fallback body structure", "error", bsErr)
	}
	bodyStructure := &bodyStructureVal
	attachmentKeyword, attachmentKnown := helpers.AttachmentKeyword(fullMessageBytes)

	// Flags set by the Sieve script via imap4flags (RFC 5232) belong to one stored
	// copy, the one its keep or fileinto stores (Destination.Flags). storedFlags
	// turns them into the flags that copy is stored with, next to the attachment
	// keyword classified above. Sanitize to drop empty values and anything
	// that is not a valid IMAP flag-keyword -- a Sieve script is the one flag
	// source that never passes an IMAP parser, so this is where an unencodable
	// keyword would otherwise enter the system.
	storedFlags := func(dest sieveengine.Destination) []imap.Flag {
		raw := helpers.StringsToFlags(dest.Flags)
		flags := helpers.SanitizeFlags(raw)
		if len(flags) > 0 {
			s.InfoLog("sieve set flags on message", "mailbox", dest.Mailbox, "flags", dest.Flags)
		}
		// Dropping a flag silently would leave the user's script looking like it
		// worked; name the rejected keywords so support can point at the line.
		if rejected := helpers.DroppedFlags(raw, flags); len(rejected) > 0 {
			s.WarnLog("sieve set invalid IMAP keywords, dropped",
				"mailbox", dest.Mailbox,
				"flags", strings.Join(rejected, ","),
				"reason", "not a valid IMAP flag-keyword (RFC 9051 §9: ASCII atom, no specials)")
		}
		return db.WithClassifiedAttachmentKeyword(flags, attachmentKeyword, attachmentKnown, true)
	}

	// Store one copy in every fileinto target, and in INBOX when the message is kept
	// (or a failed redirect left it stored nowhere).
	if result.Action == sieveengine.ActionKeep {
		s.DebugLog("sieve keep action")
	}
	handleStoreError := func(err error, mailbox string) error {
		// Context error: DATA cap timeout vs disconnect/shutdown. In both
		// cases DO NOT delete the file. Even though we wrote it, there's a
		// race window where another concurrent delivery might have seen the
		// file exists and decided not to write it (but might still be trying
		// to create a DB record) — and on a timeout the transaction may have
		// silently committed (commit ambiguity), in which case the upload
		// worker still needs the file. Cleanup is the uploader's
		// cleanupOrphanedFiles job either way.
		//
		// Only when the DATA command's own context has ended: the database layer's
		// per-query timeout (query_timeout) also yields context.DeadlineExceeded, and
		// while the command is still live that is a slow database, answered with the
		// temporary failure below, not "service shutting down".
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			if filePath != nil {
				s.DebugLog("keeping file for cleanup job after cancellation", "content_hash", contentHash)
			}
			recordMetrics("failure")
			if commandTimedOut(ctx) {
				s.WarnLog("message save timed out", "cap", "data")
				metrics.MessageThroughput.WithLabelValues("lmtp", "delivered", "timeout").Inc()
				return &smtp.SMTPError{
					Code:         451,
					EnhancedCode: smtp.EnhancedCode{4, 3, 0},
					Message:      "Message processing timed out, please try again later",
				}
			}
			s.InfoLog("message save cancelled due to server shutdown")
			metrics.MessageThroughput.WithLabelValues("lmtp", "delivered", "shutdown").Inc()
			return &smtp.SMTPError{
				Code:         421,
				EnhancedCode: smtp.EnhancedCode{4, 2, 1},
				Message:      "service shutting down",
			}
		}

		// Never delete the local file on error. The uploader's
		// cleanupOrphanedFiles job (runs every 5 min, 1h grace period)
		// already checks PendingUploadExists before removing any file.
		// Deleting here is dangerous: if the transaction silently
		// committed (e.g. commit ambiguity on timeout), the upload
		// worker still needs this file to complete the S3 upload.
		if filePath != nil {
			s.DebugLog("keeping file for cleanup job after error", "content_hash", contentHash)
		}
		metrics.MessageThroughput.WithLabelValues("lmtp", "delivered", "failure").Inc()
		recordMetrics("failure")
		return s.saveFailedReply(mailbox, err)
	}
	resolvedDestinations, resolveErr := delivery.ResolveSieveDestinations(ctx, s.backend.rdb, s.backend.sharedMailboxes, s.AccountID(), int64(len(fullMessageBytes)), admittedSize, result, redirectFailed, "lmtp", func(format string, args ...any) {
		s.WarnLog(fmt.Sprintf(format, args...))
	})
	if errors.Is(resolveErr, consts.ErrQuotaExceeded) {
		return quotaRefusal(resolveErr)
	}
	if resolveErr != nil {
		return handleStoreError(resolveErr, "")
	}
	mailboxNames := make([]string, 0, len(resolvedDestinations))
	for _, dest := range resolvedDestinations {
		mailboxNames = append(mailboxNames, dest.Target.Name)
		err = s.saveMessageToMailbox(ctx, dest.Target, fullMessageBytes, contentHash, deliveryHash,
			subject, messageID, sentDate, sentDateUnknownZone, inReplyTo, references, bodyStructure, plaintextBody, recipients, headerPresence, messageIDRaw, storedFlags(dest.Destination))
		if err == nil {
			continue
		}
		// Handle duplicate messages (acceptable in LMTP - return success)
		if errors.Is(err, consts.ErrMessageExists) {
			// For duplicates, NEVER delete the file. This prevents a race condition where:
			// 1. Message A arrives, writes file, INSERT succeeds, creates pending_upload
			// 2. Message B (duplicate) arrives, due to TOCTOU race also writes file
			// 3. Message B's INSERT fails as duplicate
			// 4. If Message B deletes the file, Message A's pending upload loses its source file
			//
			// The file will be cleaned up by the uploader's cleanupOrphanedFiles job
			// (runs every 5 minutes with 10-minute grace period) if it's truly orphaned.
			if filePath != nil {
				s.DebugLog("duplicate message detected, keeping file for potential pending upload", "content_hash", contentHash)
			}
			// The copy is already there: this one is delivered, carry on with the next.
			s.DebugLog("duplicate message accepted (already exists), skipping storage", "message_id", messageID, "mailbox", dest.Mailbox)
			continue
		}

		return handleStoreError(err, dest.Mailbox)
	}

	commitRedirects()

	// A duplicate is a delivered message too: the copy is already in the mailbox.
	metrics.MessageThroughput.WithLabelValues("lmtp", "delivered", "success").Inc()

	s.InfoLog("message delivered", "mailboxes", logger.Names(mailboxNames))

	// Track domain and user activity - LMTP delivery is critical!
	if s.User != nil {
		metrics.TrackDomainMessage("lmtp", s.Domain(), "delivered")
		metrics.TrackDomainBytes("lmtp", s.Domain(), "in", int64(len(fullMessageBytes)))
		metrics.TrackUserActivity("lmtp", s.FullAddress(), "command", 1)
	}

	recordMetrics("success")
	return nil
}

// logSieveAction records what the default or the user script decided.
func (s *LMTPSession) logSieveAction(source string, result sieveengine.Result) {
	switch result.Action {
	case sieveengine.ActionFileInto:
		s.InfoLog(source+" sieve fileinto", "mailboxes", logger.Names(result.Mailboxes), "redirect_to", result.RedirectTo, "copy", result.Copy, "create", logger.Names(result.CreateMailboxes))
	case sieveengine.ActionRedirect:
		s.InfoLog(source+" sieve redirect", "redirect_to", result.RedirectTo, "copy", result.Copy)
	case sieveengine.ActionDiscard:
		if result.Rejected {
			action, reason := result.RejectLogFields()
			s.InfoLog(source+" sieve "+action+", discarded without a bounce", "reason", reason)
		} else {
			s.InfoLog(source + " sieve discard")
		}
	case sieveengine.ActionKeep:
		s.DebugLog(source + " sieve keep")
	}
	if result.Vacation != nil {
		s.InfoLog(source + " sieve vacation response triggered")
	}
}

func (s *LMTPSession) Reset() {
	s.endTransaction()
	start := time.Now()
	recordMetrics := func(status string) {
		metrics.CommandsTotal.WithLabelValues("lmtp", "RSET", status).Inc()
		metrics.CommandDuration.WithLabelValues("lmtp", "RSET").Observe(time.Since(start).Seconds())
	}

	// Acquire write lock to reset session state
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(s.ctx)
	if !acquired {
		s.WarnLog("failed to acquire write lock", "command", "RESET")
		recordMetrics("failure")
		return
	}
	defer release()

	s.User = nil
	s.sender = nil
	s.traceID = ""
	s.smtputf8 = false

	s.DebugLog("session reset")
	recordMetrics("success")
}

func (s *LMTPSession) Logout() error {
	s.endSession()
	// go-smtp also logs a session out from Server.Close, on the closing goroutine, while this
	// connection's goroutine may be inside a command writing the user, the trace id or the
	// remote address. Those are written under the session lock and read here only with it.
	// Server.Close cancels the session context first: the helper still takes a free lock,
	// but gives up at once on a held one rather than wait MutexTimeout, since go-smtp closes
	// the connections one by one and a DATA still reading the body would stall the shutdown.
	// Without the lock Logout touches only what NewSession fixed, atomics and the
	// transaction count (under txMu).
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(s.ctx)
	debugLog, infoLog := s.DebugLog, s.InfoLog
	if acquired {
		defer release()
	} else {
		// Continue with logout without the lock. The command holding it may still be
		// writing, so log only what was fixed at session creation.
		debugLog, infoLog = s.fixedFieldsLog(logger.Debug), s.fixedFieldsLog(logger.Info)
		s.fixedFieldsLog(logger.Warn)("failed to acquire write lock", "command", "LOGOUT")
	}

	// Check if this is a normal QUIT command or an abrupt connection close
	if s.conn != nil && s.conn.Conn() != nil {
		debugLog("session logout requested")
	} else {
		debugLog("client dropped connection")
	}

	// The connection limiter slot is released by connectionLimitingConn.Close when go-smtp
	// closes the socket, after Logout.

	metrics.ConnectionDuration.WithLabelValues("lmtp", s.backend.name, s.backend.hostname).Observe(time.Since(s.startTime).Seconds())

	// Decrement active connections (not total - total is cumulative)
	activeCount := s.backend.activeConnections.Add(-1)

	// Prometheus metrics - connection closed
	metrics.ConnectionsCurrent.WithLabelValues("lmtp", s.backend.name, s.backend.hostname).Dec()

	if s.cancel != nil {
		s.cancel()
	}

	infoLog("session logout completed", "active_count", activeCount)

	return &smtp.SMTPError{
		Code:         221,
		EnhancedCode: smtp.EnhancedCode{2, 0, 0},
		Message:      "Closing transmission channel",
	}
}

// fixedFieldsLog logs through logFn with the session's fields that never change after
// NewSession, for Logout when it does not hold the session lock. The remote address is not one
// of them: XCLIENT and XRCPTFORWARD rewrite it.
func (s *LMTPSession) fixedFieldsLog(logFn func(msg string, keysAndValues ...any)) func(msg string, keysAndValues ...any) {
	protocol := s.Protocol
	if s.ServerName != "" {
		protocol += "-" + s.ServerName
	}
	return func(msg string, keysAndValues ...any) {
		logFn(msg, append([]any{"protocol", protocol, "session", s.Id}, keysAndValues...)...)
	}
}

// spoolFullReply is the reply for staging that failed because the spool disk is full or
// read-only: RFC 3463 4.3.1 "mail system full" is the reply MTAs understand as "back off,
// storage", not a server error. It is nil for any other error.
func spoolFullReply(err error) *smtp.SMTPError {
	if !helpers.IsInsufficientStorage(err) {
		return nil
	}
	return &smtp.SMTPError{
		Code:         452,
		EnhancedCode: smtp.EnhancedCode{4, 3, 1},
		Message:      "Insufficient system storage, please try again later",
	}
}

// mailboxFullReply refuses a message for a recipient over their storage quota ([quota]
// enforce). It is temporary, as RFC 3463 says of X.2.2: the MTA keeps the message queued, so
// it still arrives if the recipient makes room.
func mailboxFullReply() *smtp.SMTPError {
	return &smtp.SMTPError{
		Code:         452,
		EnhancedCode: smtp.EnhancedCode{4, 2, 2},
		Message:      "Mailbox full",
	}
}

// saveFailedReply is the reply for a message that could not be stored in mailbox.
func (s *LMTPSession) saveFailedReply(mailbox string, err error) error {
	// Staging the body for a shared mailbox's owner writes to the same spool disk.
	if reply := spoolFullReply(err); reply != nil {
		s.WarnLog("spool disk cannot take the message", "mailbox", mailbox, "error", err)
		return reply
	}
	// The reply text reaches the sender in a delay or bounce notice: the folder the
	// recipient's script files into and the database error stay in the log.
	s.WarnLog("failed to save message", "mailbox", mailbox, "error", err)
	return s.InternalError("failed to save message")
}

// InternalError is the reply for a server-side failure while handling ONE message: a
// database or spool error, a body that could not be parsed. It is 451 4.3.0, a temporary
// per-message failure, so the MTA defers this message and carries on with the next on
// the same connection. It was once 421 4.4.2, which tears the connection down and makes
// the MTA reconnect for every queued message during any database hiccup.
func (s *LMTPSession) InternalError(format string, a ...any) error {
	errorMsg := fmt.Sprintf(format, a...)
	s.InfoLog("internal error", "message", errorMsg)
	return &smtp.SMTPError{
		Code:         451,
		EnhancedCode: smtp.EnhancedCode{4, 3, 0},
		Message:      errorMsg,
	}
}

// lmtpDeliveryLogger adapts an LMTP session to the delivery.Logger interface so the
// shared vacation handler's diagnostics flow through the session's structured logger.
type lmtpDeliveryLogger struct{ s *LMTPSession }

func (l *lmtpDeliveryLogger) Log(format string, args ...any) {
	l.s.DebugLog(fmt.Sprintf(format, args...))
}

// notifyRelayWorker nudges the relay worker to process the queue immediately rather
// than waiting for its next poll.
func (s *LMTPSession) notifyRelayWorker() {
	if s.backend.relayWorker != nil {
		s.backend.relayWorker.NotifyQueued()
	}
}

// handleVacationResponse sends a vacation auto-response by delegating to the shared
// delivery handler (the same path the Admin API uses): RFC 5230 §4.5 suppression, the
// ":from" ownership constraint, RFC 2047 subject encoding, and message construction
// all live there. The send decision and per-sender rate-limiting are handled upstream
// by the Sieve engine's VacationOracle.
func (s *LMTPSession) handleVacationResponse(ctx context.Context, reply sieveengine.VacationReply, originalMessage *message.Entity) error {
	if s.useMasterDB {
		ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	}
	handler := &delivery.StandardVacationHandler{
		Hostname:          s.HostName,
		RelayQueue:        s.backend.relayQueue,
		Logger:            &lmtpDeliveryLogger{s: s},
		IsOwnedAddress:    s.backend.rdb.IsAddressOwnedByAccountWithRetry,
		IsAnyOwnedAddress: s.backend.rdb.IsAnyAddressOwnedByAccountWithRetry,
		RelayNotify:       s.notifyRelayWorker,
	}
	return handler.HandleVacationResponse(ctx, s.AccountID(), reply, s.sender, &s.User.Address, originalMessage)
}

// saveMessageToMailbox saves a message to the specified mailbox.
// flags carries any keywords/flags set by the Sieve script (imap4flags, RFC 5232);
// they are stored on the message (InsertMessage folds keyword case per RFC 9051 §2.3.2).
func (s *LMTPSession) saveMessageToMailbox(ctx context.Context, mailbox *db.DBMailbox,
	fullMessageBytes []byte, contentHash string, deliveryHash string, subject string, messageID string,
	sentDate time.Time, sentDateUnknownZone bool, inReplyTo []string, references []string, bodyStructure *imap.BodyStructure,
	plaintextBody string, recipients []helpers.Recipient, headerPresence *int16, messageIDRaw *string,
	flags []imap.Flag) error {

	// Create a context for read operations that respects session pinning
	readCtx := ctx
	if s.useMasterDB {
		readCtx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	}

	// Determine destination owner
	destAccountID := mailbox.AccountID

	// Lazy-init ownerResolver
	if s.ownerResolver == nil {
		s.ownerResolver = resilient.NewOwnerResolver(s.backend.rdb)
	}

	destS3Domain, destS3Localpart, ownerErr := s.ownerResolver.ResolveDestinationOwner(readCtx, destAccountID, s.AccountID(), s.User.Domain(), s.User.LocalPart())
	if ownerErr != nil {
		return fmt.Errorf("failed to resolve owner for destination mailbox '%s': %v", mailbox.Name, ownerErr)
	}

	if destAccountID != s.AccountID() {
		// The owner's pending upload reads the body only from the owner's staging path;
		// it was staged under s.AccountID() before this. A message stored without it is
		// one whose upload finds no body, so a staging failure fails this delivery.
		if err := s.backend.uploader.LinkStagedOrStore(contentHash, s.AccountID(), destAccountID, fullMessageBytes); err != nil {
			return fmt.Errorf("failed to stage message body for the owner of mailbox '%s': %w", mailbox.Name, err)
		}
	}

	size := int64(len(fullMessageBytes))

	// No need to query - it's already cached in the session
	_, messageUID, err := s.backend.rdb.InsertMessageWithRetry(ctx,
		&db.InsertMessageOptions{
			AccountID:           destAccountID,
			MailboxID:           mailbox.ID,
			S3Domain:            destS3Domain,
			S3Localpart:         destS3Localpart,
			MailboxName:         mailbox.Name,
			ContentHash:         contentHash,
			DeliveryHash:        deliveryHash,
			MessageID:           messageID,
			InternalDate:        time.Now(),
			Size:                size,
			Subject:             subject,
			PlaintextBody:       plaintextBody,
			SentDate:            sentDate,
			SentDateUnknownZone: sentDateUnknownZone,
			InReplyTo:           inReplyTo,
			References:          references,
			BodyStructure:       bodyStructure,
			Recipients:          recipients,
			HeaderPresence:      headerPresence,
			MessageIDRaw:        messageIDRaw,
			Flags:               flags, // Sieve-set flags (imap4flags) plus the attachment keyword; no \Seen -> unread
			FTSRetention:        s.backend.ftsRetention,
		},
		db.PendingUpload{
			ContentHash: contentHash,
			InstanceID:  s.backend.instanceID,
			Size:        size,
			AccountID:   destAccountID,
		})

	if err != nil {
		// The mailbox already has this message.
		if errors.Is(err, consts.ErrMessageExists) {
			s.WarnLog("duplicate message detected, skipping delivery", "content_hash", contentHash, "message_id", messageID)
			return fmt.Errorf("message already exists: %w", err)
		}
		return fmt.Errorf("failed to save message: %v", err)
	}

	// Pin this session to the master DB to ensure read-your-writes consistency
	s.useMasterDB = true

	// Notify uploader that a new upload is queued
	s.backend.uploader.NotifyUploadQueued()
	s.DebugLog("message saved", "uid", messageUID, "mailbox", mailbox.Name)
	return nil
}

// freeDeliveryMemory gives back n bytes charged to the delivery memory budget.
func (b *LMTPServerBackend) freeDeliveryMemory(n int64) {
	if b.deliveryMemory != nil && n > 0 {
		b.deliveryMemory.Free(n)
	}
}

// deliveryMemoryRefusal answers a delivery the delivery memory budget
// (limits.delivery_memory_limit) cannot hold: 452 4.3.1, temporary, so the MTA
// retries once the deliveries holding the budget have ended.
func (s *LMTPSession) deliveryMemoryRefusal(recordMetrics func(string), err error, size int) error {
	s.WarnLog("refusing delivery: delivery memory limit reached", "error", err, "size", size)
	metrics.SessionMemoryLimitExceeded.WithLabelValues("lmtp", s.backend.name, s.backend.hostname).Inc()
	recordMetrics("failure")
	return &smtp.SMTPError{
		Code:         452,
		EnhancedCode: smtp.EnhancedCode{4, 3, 1},
		Message:      "Delivery memory limit reached, please try again later",
	}
}
