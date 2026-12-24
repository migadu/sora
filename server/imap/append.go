package imap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/emersion/go-message/mail"
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"

	_ "github.com/emersion/go-message/charset"
)

// errAppendLiteralTooLarge marks an APPEND refused because the literal does not fit the
// session memory budget. Distinct from a network read failure: the literal is never read.
// A literal larger than the whole budget never gets here (AppendLimit, NO [TOOBIG]), so
// this is one the budget can take once the memory the session holds is freed.
var errAppendLiteralTooLarge = errors.New("append literal exceeds the session memory budget")

// readAppendLiteral reads the APPEND literal into memory. It returns the bytes read
// (partial on error, so the caller can report how far the client got) and a release
// function the caller must call once it is done with them.
//
// The literal's declared size is charged to the session memory tracker BEFORE the read:
// the bytes stay resident for the whole network transfer, which for a slow client is by
// far the longest part of the command, so a budget charged afterwards would never see
// the memory that is actually at risk.
func (s *IMAPSession) readAppendLiteral(r imap.LiteralReader) ([]byte, func(), error) {
	var reserved int64
	release := func() {
		if reserved > 0 {
			s.memTracker.Free(reserved)
		}
	}

	if s.memTracker != nil && r.Size() > 0 {
		if !s.memoryAvailable(r.Size()) {
			return nil, release, fmt.Errorf("%w: %d bytes", errAppendLiteralTooLarge, r.Size())
		}
		if err := s.memTracker.Allocate(r.Size()); err != nil {
			return nil, release, fmt.Errorf("%w: %v", errAppendLiteralTooLarge, err)
		}
		reserved = r.Size()
	}

	var buf bytes.Buffer
	_, err := io.Copy(&buf, r)
	data := buf.Bytes()

	// Settle the reservation against what actually arrived: a short read, or a literal
	// whose size the client did not declare.
	if s.memTracker != nil {
		actual := int64(len(data))
		switch {
		case actual > reserved:
			if allocErr := s.memTracker.Allocate(actual - reserved); allocErr == nil {
				reserved = actual
			}
		case actual < reserved:
			s.memTracker.Free(reserved - actual)
			reserved = actual
		}
	}

	return data, release, err
}

func (s *IMAPSession) Append(ctx context.Context, mboxName string, r imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	start := time.Now()
	// recordMetrics records throughput + latency, classifying the status the same
	// way the meteredSession wrapper does (success / client_error / server_error)
	// so APPEND stays consistent with the rest of sora_commands_total. Pass nil on success.
	recordMetrics := func(err error) {
		metrics.CommandsTotal.WithLabelValues("imap", "APPEND", commandStatus(err)).Inc()
		metrics.CommandDuration.WithLabelValues("imap", "APPEND").Observe(time.Since(start).Seconds())
	}

	if imapErr := s.sharedRootDestinationRefusal("APPEND", mboxName); imapErr != nil {
		s.classifyAndTrackError("APPEND", nil, imapErr)
		recordMetrics(imapErr)
		return nil, imapErr
	}

	// Create a context that signals to use the master DB if the session is pinned.
	readCtx := ctx
	if s.useMasterDB.Load() {
		readCtx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	}

	mailbox, err := s.server.rdb.GetMailboxByNameWithRetry(readCtx, s.AccountID(), mboxName)
	if err != nil {
		if err == consts.ErrMailboxNotFound {
			s.DebugLog("mailbox does not exist", "mailbox", mboxName)
			imapErr := &imap.Error{
				Type: imap.StatusResponseTypeNo,
				Code: imap.ResponseCodeTryCreate,
				Text: fmt.Sprintf("mailbox '%s' does not exist", mboxName),
			}
			s.classifyAndTrackError("APPEND", err, imapErr)
			recordMetrics(imapErr)
			return nil, imapErr
		}
		s.classifyAndTrackError("APPEND", err, nil)
		ierr := s.internalError("failed to fetch mailbox '%s': %v", mboxName, err)
		recordMetrics(ierr)
		return nil, ierr
	}

	// Check ACL permissions - requires 'i' (insert) right
	hasInsertRight, err := s.server.rdb.CheckMailboxPermissionWithRetry(readCtx, mailbox.ID, s.AccountID(), 'i')
	if err != nil {
		s.classifyAndTrackError("APPEND", err, nil)
		ierr := s.internalError("failed to check insert permission: %v", err)
		recordMetrics(ierr)
		return nil, ierr
	}
	if !hasInsertRight {
		s.DebugLog("user does not have insert permission", "mailbox", mboxName)
		imapErr := &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeNoPerm,
			Text: "You do not have permission to append messages to this mailbox",
		}
		s.classifyAndTrackError("APPEND", nil, imapErr)
		recordMetrics(imapErr)
		return nil, imapErr
	}

	// NOTE: Size checking is handled by go-imap library via SessionAppendLimit interface.
	// The library checks r.Size() against AppendLimit() BEFORE calling this handler,
	// and drains oversized LITERAL+ data to prevent command stream corruption.
	// See: imapserver/append.go in github.com/migadu/go-imap

	// Read the entire message into a buffer
	fullMessageBytes, releaseLiteral, err := s.readAppendLiteral(r)
	defer releaseLiteral()
	if errors.Is(err, errAppendLiteralTooLarge) {
		s.WarnLog("rejecting APPEND that does not fit the session memory budget", "error", err)
		metrics.SessionMemoryLimitExceeded.WithLabelValues("imap", s.server.name, s.server.hostname).Inc()
		imapErr := &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeUnavailable,
			Text: "Session memory limit reached, please try again later",
		}
		s.classifyAndTrackError("APPEND", nil, imapErr)
		recordMetrics(imapErr)
		return nil, imapErr
	}
	if err != nil {
		// Network read errors during APPEND are typically a client disconnect,
		// read timeout, or connection reset mid-transmission.
		s.WarnLog("failed to read message data from network", "error", err, "bytes_read", len(fullMessageBytes))

		// Record the metric here (network_error / network_timeout, both client_error).
		// We do NOT call recordMetrics() so slow-client socket timeouts don't skew P99.
		s.classifyAndTrackError("APPEND", err, nil)

		// A network read failure is a client-side condition, not a server bug, so
		// return a plain NO rather than [SERVERBUG] from internalError. Note: go-imap
		// drains the literal after this handler returns (imapserver/append.go), so for
		// a genuinely broken connection that drain fails too and the client never sees
		// this reply — it matters only for the narrow case of a short LITERAL+ send on
		// a still-open connection.
		var netErr net.Error
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &netErr) {
			return nil, &imap.Error{
				Type: imap.StatusResponseTypeNo,
				Text: "failed to read message: connection interrupted mid-transmission",
			}
		}

		// Non-network read failure: keep [SERVERBUG]/[UNAVAILABLE] classification.
		return nil, s.internalError("failed to read message: %v", err)
	}

	// Reset the metric timer NOW. Network transmission from a slow client
	// can take 20+ seconds for a large payload, which artificially inflates
	// backend processing latency metrics.
	start = time.Now()

	// Reject empty messages — a valid RFC 5322 message always has headers.
	// A 0-byte literal can occur from buggy clients or truncated connections
	// where io.Copy returns nil error but reads no data.
	if len(fullMessageBytes) == 0 {
		s.WarnLog("rejecting empty message APPEND (0 bytes)")
		imapErr := &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Text: "empty message rejected: a message must contain at least headers",
		}
		metrics.ProtocolErrors.WithLabelValues("imap", "APPEND", "empty_message", "client_error").Inc()
		recordMetrics(imapErr)
		return nil, imapErr
	}

	// RFC 3516 §§4.4, 6: a literal8 may carry binary MIME bodies, but ordinary
	// BODY and BODYSTRUCTURE must describe a base-IMAP-safe representation.
	// Normalize before deriving any metadata or content hash so every fetch
	// item, size, and stored object refers to the same representation. Any
	// other APPEND gets only its NUL-bearing parts base64 encoded (a UTF8
	// literal8 may carry NUL too); one without NUL is not touched. Either way
	// the encoded copy is reserved in full before it is allocated.
	normalize := s.encodeNULAppend
	if options.Binary {
		normalize = s.normalizeBinaryAppend
	}
	normalized, releaseNormalized, normalizeErr := normalize(fullMessageBytes)
	defer releaseNormalized()
	if normalizeErr != nil {
		s.DebugLog("APPEND normalization failed", "error", normalizeErr, "binary", options.Binary)
		var imapErr *imap.Error
		switch {
		case errors.Is(normalizeErr, errAppendLiteralTooLarge):
			metrics.SessionMemoryLimitExceeded.WithLabelValues("imap", s.server.name, s.server.hostname).Inc()
			imapErr = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeUnavailable,
				Text: "Session memory limit reached, please try again later"}
		case errors.Is(normalizeErr, errAppendBinaryTooLarge):
			imapErr = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeTooBig,
				Text: "Encoded message exceeds maximum stored message size"}
		case errors.Is(normalizeErr, helpers.ErrBinaryAppendUnsafe):
			imapErr = &imap.Error{Type: imap.StatusResponseTypeNo, Code: imap.ResponseCodeUnknownCTE,
				Text: "Binary message cannot be converted to a safe transfer encoding"}
		default:
			imapErr = s.internalError("failed to normalize message: %v", normalizeErr)
		}
		s.classifyAndTrackError("APPEND", nil, imapErr)
		recordMetrics(imapErr)
		return nil, imapErr
	}
	if len(normalized) != len(fullMessageBytes) {
		s.DebugLog("re-encoded APPEND body parts as base64", "size", len(fullMessageBytes), "encoded_size", len(normalized))
	}
	fullMessageBytes = normalized

	messageContent, err := server.ParseMessage(bytes.NewReader(fullMessageBytes))
	if err != nil {
		// ParseMessage can fail for severely malformed MIME (e.g., missing header colons).
		// IMAP APPEND must still accept the message — the raw bytes are stored in S3 as-is.
		// We continue with degraded metadata (empty subject, no FTS, etc.).
		s.DebugLog("failed to parse message, continuing with degraded metadata", "error", err)
	}

	contentHash := helpers.HashContent(fullMessageBytes)

	// Parse message headers (this does not consume the body)
	var subject, messageID string
	var sentDate time.Time
	var sentDateUnknownZone bool
	var inReplyTo []string
	var references []string
	var actualPlaintextBody string
	var recipients []helpers.Recipient
	var headerPresence *int16
	var messageIDRaw *string

	if messageContent != nil {
		mailHeader := mail.Header{Header: messageContent.Header}
		subject, _ = mailHeader.Subject()
		messageID, _ = mailHeader.MessageID()
		sentDate, sentDateUnknownZone, _ = helpers.ParseDateHeaderWithZone(mailHeader.Get("Date"))
		inReplyTo, _ = mailHeader.MsgIDList("In-Reply-To")
		references, _ = mailHeader.MsgIDList("References")

		if len(inReplyTo) == 0 {
			inReplyTo = nil
		}
		if len(references) == 0 {
			references = nil
		}

		var extractErr error
		actualPlaintextBody, extractErr = helpers.FTSPlaintextBody(messageContent)
		if extractErr != nil {
			s.DebugLog("plaintext extraction encountered errors", "error", extractErr)
		}

		recipients = helpers.ExtractRecipients(messageContent.Header)
		headerPresence = helpers.ExtractHeaderPresence(messageContent.Header)
		messageIDRaw = helpers.ExtractMessageIDRaw(messageContent.Header, messageID)
	} else {
		headerPresence = helpers.ExtractRawHeaderPresence(fullMessageBytes)
		messageIDRaw = helpers.ExtractRawMessageIDFromBytes(fullMessageBytes)
	}

	// RFC 9051 §6.3.12: "If a date-time is specified, the internal date SHOULD be
	// set in the resulting message; otherwise, the internal date of the resulting
	// message is set to the current date and time by default." The Date: header
	// never sets INTERNALDATE; it is kept separately as SentDate.
	internalDate := options.Time
	if internalDate.IsZero() {
		internalDate = time.Now()
	}
	// sentDate stays zero without a Date: header that parses: the insert stores the
	// INTERNALDATE as the sent date and the ENVELOPE reports the date as NIL.

	// Extract body structure with panic recovery for malformed messages
	// Attachment classification comes from the same pass, not from the
	// structure, so a synthetic fallback structure cannot assert absence.
	bodyStructure, attachmentKeyword, attachmentKnown, bsErr := helpers.SafeBodyStructureAndAttachment(fullMessageBytes)
	if bsErr != nil {
		s.WarnLog("storing a fallback body structure", "error", bsErr)
	}

	// Store message locally for background upload to S3
	// Check if file already exists to prevent race condition:
	// If a duplicate APPEND arrives while uploader is processing the first copy,
	// we don't want to overwrite/delete the file the uploader is reading.
	if s.server.uploader == nil {
		ierr := s.internalError("uploader not configured - cannot store message")
		recordMetrics(ierr)
		return nil, ierr
	}

	// Safety guard: Reject if this node's staging limit is exceeded
	if s.server.uploader.IsStagingLimitExceeded(int64(len(fullMessageBytes))) {
		s.WarnLog("rejecting APPEND due to upload staging size limit exceeded")
		imapErr := &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeUnavailable,
			Text: "System storage limit reached, please try again later",
		}
		s.classifyAndTrackError("APPEND", nil, imapErr)
		recordMetrics(imapErr)
		return nil, imapErr
	}

	if imapErr := s.checkQuota(readCtx, mailbox.AccountID, int64(len(fullMessageBytes))); imapErr != nil {
		s.classifyAndTrackError("APPEND", nil, imapErr)
		recordMetrics(imapErr)
		return nil, imapErr
	}

	destAccountID := mailbox.AccountID
	destS3Domain := s.Session.User.Domain()
	destS3Localpart := s.Session.User.LocalPart()

	if destAccountID != s.AccountID() {
		domain, localpart, err := s.server.rdb.ResolveAccountS3Owner(readCtx, destAccountID)
		if err != nil {
			ierr := s.internalError("failed to resolve owner for mailbox '%s': %v", mboxName, err)
			recordMetrics(ierr)
			return nil, ierr
		}
		destS3Domain = domain
		destS3Localpart = localpart
	}

	expectedPath := s.server.uploader.FilePath(contentHash, destAccountID)
	var filePath *string
	if info, err := os.Stat(expectedPath); os.IsNotExist(err) || (err == nil && info.Size() != int64(len(fullMessageBytes))) {
		// File doesn't exist, or exists with the wrong size (a leftover that never
		// finished): (re)write it. StoreLocally renames a complete file into place, so
		// an uploader reading the old one keeps its inode.
		filePath, err = s.server.uploader.StoreLocally(contentHash, destAccountID, fullMessageBytes)
		if err != nil {
			// The error names spool files, which mean nothing to the client: log it
			// and answer with the cause only.
			s.WarnLog("failed to save message to disk", "error", err)
			ierr := s.internalError("failed to save message to disk: %v", helpers.FileErrorCause(err))
			recordMetrics(ierr)
			return nil, ierr
		}
		s.DebugLog("message accepted locally", "path", *filePath)
	} else if err == nil {
		// File already exists with the right size (being processed by the uploader, or a
		// concurrent duplicate APPEND). Don't overwrite it, and don't set filePath so we
		// won't try to delete it later. Touch it so the orphan sweep's grace period
		// counts from now: this row's pending upload has not been committed yet.
		filePath = nil
		if terr := os.Chtimes(expectedPath, time.Now(), time.Now()); terr != nil {
			s.DebugLog("could not refresh staged file mtime", "path", expectedPath, "error", terr)
		}
		s.DebugLog("message file already exists, skipping write (concurrent APPEND)", "path", expectedPath)
	} else {
		// Stat error (permission issue, etc.)
		s.WarnLog("failed to check file existence", "error", err)
		ierr := s.internalError("failed to check file existence: %v", helpers.FileErrorCause(err))
		recordMetrics(ierr)
		return nil, ierr
	}

	size := int64(len(fullMessageBytes))

	// User.Address is always the primary address (set during LOGIN)
	// No need to query - it's already cached in the session
	// Sanitize flags to remove values no IMAP response can encode (empty
	// strings, non-atom keywords; see helpers.SanitizeFlags)
	sanitizedFlags := helpers.SanitizeFlags(options.Flags)

	// RFC 3501 §2.3.2: \Recent is a session flag — it must NOT be stored
	// permanently.  It is tracked per-session via lastHighestUID / NumRecent in
	// SELECT.  Storing it in the database bitfield causes every future FETCH
	// FLAGS response to show \Recent, which is a protocol violation.
	//
	// RFC 4314 §4: store only the flags the user has the right to set on the
	// target mailbox (\Seen↔'s', \Deleted↔'t', other flags↔'w'); lacking a flag
	// right must NOT fail the APPEND. The owner holds every right.
	appendRights, err := s.userRightsForMailbox(readCtx, mailbox.ID, mailbox.AccountID)
	if err != nil {
		ierr := s.internalError("failed to get user rights for mailbox '%s': %v", mboxName, err)
		recordMetrics(ierr)
		return nil, ierr
	}
	appendFlags := filterFlagsByRights(sanitizedFlags, appendRights)

	// RFC 5530 [LIMIT]: reject an APPEND carrying more keywords than a single
	// message may hold, rather than storing it and silently dropping the surplus.
	// APPEND is all-or-nothing (no way to report a partial keyword set), so a
	// clean rejection is preferable — the client still holds the source message.
	// (Sieve-set keywords on delivery — imap4flags, RFC 5232 — take the lenient
	// InsertMessage path, which clamps instead, so a runaway addflag can't bounce
	// a delivery. LMTP itself carries no flags.)
	if db.DistinctKeywordCount(appendFlags) > db.MaxCustomKeywordsPerMessage {
		ierr := &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeLimit,
			Text: fmt.Sprintf("Too many keywords on a message (maximum %d)", db.MaxCustomKeywordsPerMessage),
		}
		recordMetrics(ierr)
		return nil, ierr
	}

	// RFC 9979 §4: fill in $hasattachment or $hasnoattachment when the client set
	// neither, as Sent and Drafts copies arrive this way. It is server-set, so no
	// flag right is needed, and it comes after the [LIMIT] check above, so it can
	// never be what fails an APPEND. The raw MIME walk distinguishes a known
	// attachment from an undecidable or synthetic BODYSTRUCTURE.
	appendFlags = db.WithClassifiedAttachmentKeyword(appendFlags, attachmentKeyword, attachmentKnown, false)

	writeCtx, ownMessagesDone := s.beginOwnMessages(ctx, mailbox.ID)
	_, messageUID, err := s.server.rdb.InsertMessageWithRetry(writeCtx,
		&db.InsertMessageOptions{
			AccountID:           destAccountID,
			MailboxID:           mailbox.ID,
			S3Domain:            destS3Domain,
			S3Localpart:         destS3Localpart,
			MailboxName:         mailbox.Name,
			ContentHash:         contentHash,
			MessageID:           messageID,
			Flags:               appendFlags,
			InternalDate:        internalDate, // RFC 9051 §6.3.12: APPEND date-time, else now
			Size:                size,
			Subject:             subject,
			PlaintextBody:       actualPlaintextBody,
			SentDate:            sentDate,
			SentDateUnknownZone: sentDateUnknownZone,
			InReplyTo:           inReplyTo,
			References:          references,
			BodyStructure:       &bodyStructure,
			Recipients:          recipients,
			HeaderPresence:      headerPresence,
			MessageIDRaw:        messageIDRaw,
			FTSRetention:        s.server.ftsRetention,
		},
		db.PendingUpload{
			InstanceID:  s.server.instanceID,
			ContentHash: contentHash,
			Size:        size,
			AccountID:   destAccountID,
		})
	if err != nil {
		// A duplicate is answered with the UID of a message this APPEND did
		// not create, which still gets its NOTIFY MessageNew FETCH.
		ownMessagesDone()

		if errors.Is(err, resilient.ErrCommitOutcomeUnknown) {
			// It may have been stored after all: what this session reads next must
			// not come from a replica that has yet to learn of it.
			s.useMasterDB.Store(true)
		}

		if errors.Is(err, consts.ErrMailboxNotFound) {
			refusal := deletedDestination()
			recordMetrics(refusal)
			return nil, refusal
		}

		// The mailbox already has this very message. ErrMessageExists is the only error
		// that comes with the UID of the stored message; APPENDUID cannot carry a 0
		// (RFC 4315 section 4: uniqueid is an nz-number).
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
			s.DebugLog("duplicate message detected, skipping upload", "messageID", messageID, "existing_uid", messageUID)
			// Return success with existing UID - don't notify uploader
			recordMetrics(nil)
			return &imap.AppendData{
				UID:         imap.UID(messageUID),
				UIDValidity: mailbox.UIDValidity,
			}, nil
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
		ierr := s.internalError("failed to insert message metadata: %v", err)
		recordMetrics(ierr)
		return nil, ierr
	}
	ownMessagesDone(imap.UID(messageUID))

	// Before updating the session state, check if the context is still valid
	// and then update the session state under mutex protection
	if ctx.Err() != nil {
		s.DebugLog("request aborted after message insertion")
		// We've already inserted the message successfully, so still return success
		recordMetrics(nil)
		return &imap.AppendData{
			UID:         imap.UID(messageUID),
			UIDValidity: mailbox.UIDValidity,
		}, nil
	}

	// Notify the uploader BEFORE acquiring the session write lock.
	// NotifyUploadQueued can block in synchronous-upload test mode (EnableSyncUpload),
	// and the poll goroutine must be able to acquire the write lock during that time.
	// If we notified inside the lock, the poll goroutine would time out waiting,
	// return a server-bug error, and the go-imap library would close the connection.
	s.server.uploader.NotifyUploadQueued()

	// Update the session's message count and notify the tracker if needed
	acquired, release := s.mutexHelper.AcquireWriteLockWithTimeout(ctx)
	if !acquired {
		s.DebugLog("failed to acquire write lock within timeout")
		recordMetrics(nil)
		return &imap.AppendData{
			UID:         imap.UID(messageUID),
			UIDValidity: mailbox.UIDValidity,
		}, nil
	}
	defer release()

	// Pin this session to the master DB to ensure read-your-writes consistency.
	s.useMasterDB.Store(true)

	// After re-acquiring the lock, check again if the context is still valid
	if ctx.Err() != nil {
		s.DebugLog("request aborted during mutex acquisition")
		recordMetrics(nil)
		return &imap.AppendData{
			UID:         imap.UID(messageUID),
			UIDValidity: mailbox.UIDValidity,
		}, nil
	}

	// NOTE: We intentionally do NOT update currentNumMessages or the tracker here.
	// The InsertMessageWithRetry call above runs outside the session lock. Between
	// its return and us acquiring the write lock, a concurrent Poll (from the
	// go-imap write goroutine) can run and sync the session count from the DB.
	// If we also Add(1) here, we double-count the message, causing session_count
	// to be 1 ahead of db_count — leading to missed_old_expunges BYE.
	//
	// Instead, we let Poll naturally discover the new message via the DB's
	// mailbox_stats.message_count (updated by the INSERT trigger) and call
	// QueueNumMessages to update the tracker. The EXISTS notification reaches
	// the client during the next Poll cycle (typically immediate, as the
	// go-imap write goroutine polls after each command response).

	metrics.MessageThroughput.WithLabelValues("imap", "appended", "success").Inc()

	// Track domain and user command activity - APPEND is storage intensive!
	if s.IMAPUser != nil {
		metrics.TrackDomainCommand("imap", s.IMAPUser.Address.Domain(), "APPEND")
		metrics.TrackUserActivity("imap", s.IMAPUser.Address.FullAddress(), "command", 1)
		metrics.TrackDomainBytes("imap", s.IMAPUser.Address.Domain(), "in", size)
		metrics.TrackDomainMessage("imap", s.IMAPUser.Address.Domain(), "appended")
	}

	// Track for session summary
	s.messagesAppended.Add(1)

	s.DebugLog("successfully appended message", "mailbox", mboxName, "uid", messageUID, "uidvalidity", mailbox.UIDValidity)

	recordMetrics(nil)
	return &imap.AppendData{
		UID:         imap.UID(messageUID),
		UIDValidity: mailbox.UIDValidity,
	}, nil
}
