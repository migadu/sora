// Package delivery provides common message delivery functionality shared between
// LMTP and Admin API delivery paths.
package delivery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/emersion/go-message"
	"github.com/emersion/go-message/mail"
	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/idgen"
	"github.com/migadu/sora/server/uploader"
)

// DeliveryContext contains the context for message delivery operations.
type DeliveryContext struct {
	Ctx      context.Context
	RDB      *resilient.ResilientDatabase
	Uploader *uploader.UploadWorker
	// Hostname is this node's SMTP-visible name. It is published: the "by" clause of the
	// Received header this delivery stamps, and the domain of vacation Message-IDs.
	Hostname string
	// InstanceID is the upload-lease key written to pending_uploads.instance_id. It is
	// internal and must match what the upload worker heartbeats, or the cleaner reaps this
	// delivery's body before it reaches S3. Empty falls back to Hostname, which is what
	// callers that never split the two identities effectively used.
	InstanceID    string
	ExternalRelay string
	FTSRetention  time.Duration
	MetricsLabel  string // "lmtp" or "http_delivery"
	SieveExecutor SieveExecutor
	Logger        Logger
	OwnerResolver *resilient.OwnerResolver
	// SharedMailboxes is [shared_mailboxes]: Sieve fileinto :create never makes a
	// personal mailbox in its namespace, and neither a fileinto, a target mailbox nor
	// Sieve mailboxexists resolves its root (FileintoTarget). Left zero, sharing
	// counts as disabled.
	SharedMailboxes config.SharedMailboxesConfig
	// Memory is the server's delivery memory budget (limits.delivery_memory_limit),
	// charged for the re-encoded copy of NUL-bearing parts. nil: no budget.
	Memory *server.SessionMemoryTracker
}

// uploadInstanceID is the identity this delivery stamps on the pending_uploads row it
// creates. It falls back to Hostname so that a caller which has only ever had one name
// keeps the behaviour it had before the two were separated - the failure mode of getting
// this wrong is the cleaner deleting a message body that never reached S3, so the fallback
// is a value that is at least self-consistent for a single-node deployment.
func (d *DeliveryContext) uploadInstanceID() string {
	if d.InstanceID != "" {
		return d.InstanceID
	}
	return d.Hostname
}

// Logger interface for logging delivery operations.
type Logger interface {
	Log(format string, args ...any)
}

// DeliveryResult contains the result of a delivery attempt.
type DeliveryResult struct {
	Success      bool
	Discarded    bool
	MailboxName  string
	MessageUID   uint32
	ErrorMessage string
}

// RecipientInfo contains information about the recipient.
type RecipientInfo struct {
	AccountID       int64
	Address         *server.Address // Primary address (for S3 keys, metrics, etc.)
	ToAddress       *server.Address // Recipient address as sent (may include +alias)
	FromAddress     *server.Address // Optional sender address
	PreservedUID    *uint32         // Optional: preserved UID for migration
	PreservedUIDVal *uint32         // Optional: preserved UIDVALIDITY for migration
	TargetMailbox   string          // Optional: target mailbox (bypasses Sieve)
	// DeliveryHash identifies the upstream submission (see db.InsertMessageOptions).
	// Set by DeliverMessage from the bytes as received; callers leave it empty.
	DeliveryHash string
}

// ErrMessageTooLarge is returned for a message larger than consts.MaxStoredMessageSize,
// the largest message sora can store.
var ErrMessageTooLarge = errors.New("message too large to store")

// ErrInsufficientStorage is wrapped into the error DeliverMessage returns when this
// node has no room to stage the message: its staging limit is reached, or the spool
// disk is full or read-only. It is temporary, the condition LMTP answers with 452 4.3.1.
var ErrInsufficientStorage = errors.New("insufficient system storage")

// errStageOwnerCopy is wrapped into the error for a body that could not be staged
// under the owner of a shared mailbox (resolveOwnedTarget).
var errStageOwnerCopy = errors.New("failed to stage message body")

// stagingFailure reports err, a failure (what) to stage the message body on the local
// spool. The error names spool files, which must not reach the client: the caller logs
// the returned error, and ErrorMessage gives the cause only.
func stagingFailure(result *DeliveryResult, what string, err error) error {
	if helpers.IsInsufficientStorage(err) {
		result.ErrorMessage = "Insufficient system storage (spool disk full or read-only)"
		return fmt.Errorf("%w: %w", ErrInsufficientStorage, err)
	}
	result.ErrorMessage = fmt.Sprintf("%s: %v", what, helpers.FileErrorCause(err))
	return err
}

// CheckStorableSize refuses a message of size octets that sora cannot store. A
// delivery's max_message_size is capped at consts.MaxStoredMessageSize, but what it
// stores is larger than what it read: the Received and Delivered-To trace headers and
// any Sieve header edits are added afterwards. Checked on the final bytes, before
// they are staged, so such a message is refused as too large instead of failing at
// the database insert (messages.size is an INTEGER column).
func CheckStorableSize(size int) error {
	if int64(size) > consts.MaxStoredMessageSize {
		return fmt.Errorf("%w: %d bytes (max: %d)", ErrMessageTooLarge, size, consts.MaxStoredMessageSize)
	}
	return nil
}

// deliveryMemoryMessage is the reply text of a delivery the delivery memory budget
// (limits.delivery_memory_limit) cannot hold.
const deliveryMemoryMessage = "Delivery memory limit reached, try again later"

// mailboxFullMessage is the reply text of a delivery the recipient's storage quota has no
// room for ([quota] enforce).
const mailboxFullMessage = "Mailbox full (storage quota exceeded)"

// freeMemory gives back n bytes charged to the delivery memory budget.
func (d *DeliveryContext) freeMemory(n int64) {
	if d.Memory != nil && n > 0 {
		d.Memory.Free(n)
	}
}

// ReserveStorable is CheckStorableSize as the reserve callback of
// helpers.EncodeNULParts: a message whose re-encoded form sora cannot store is
// refused before that form is allocated.
func ReserveStorable(size int64) error {
	return CheckStorableSize(int(size))
}

// EncodeNULPartsCharged is helpers.EncodeNULParts for a delivery (LMTP, Admin API):
// before the encoded copy is allocated it must be storable (ReserveStorable) and is
// charged to budget, the delivery memory budget (nil: none), on top of the message it
// is made from. A refused charge is an error wrapping server.ErrMemoryBudgetExhausted.
// It returns the bytes charged, which the caller frees once done with the copy.
func EncodeNULPartsCharged(data []byte, budget *server.SessionMemoryTracker) ([]byte, bool, int64, error) {
	var charged int64
	encoded, changed, err := helpers.EncodeNULParts(data, func(size int64) error {
		if err := ReserveStorable(size); err != nil {
			return err
		}
		if budget != nil {
			if err := budget.Allocate(size); err != nil {
				return fmt.Errorf("%w: %v", server.ErrMemoryBudgetExhausted, err)
			}
			charged = size
		}
		return nil
	})
	return encoded, changed, charged, err
}

// DeliverMessage is the main entry point for message delivery.
// It handles the complete delivery flow: parsing, Sieve execution, and storage.
func (d *DeliveryContext) DeliverMessage(recipient RecipientInfo, messageBytes []byte) (*DeliveryResult, error) {
	result := &DeliveryResult{
		Success:     false,
		Discarded:   false,
		MailboxName: consts.MailboxInbox,
	}

	// Identity of the upstream submission, used to absorb a retry of a delivery whose
	// acknowledgement was lost. MUST be taken over the bytes exactly as received: before
	// the NUL-part re-encoding below (distinct submissions can be stored alike) and
	// before the trace stamped further down, which carries a per-attempt id and
	// timestamp, so anything hashed after it (content_hash included) differs on every
	// attempt. Only the Sieve path (no TargetMailbox) uses it.
	if recipient.Address != nil && recipient.TargetMailbox == "" {
		recipient.DeliveryHash = helpers.HashContent(messageBytes)
	}

	// A part holding NUL is stored base64 encoded, as APPEND stores it: FETCH
	// BODY sends ordinary literals, which cannot carry NUL (RFC 9051 §4.3).
	messageBytes, _, charged, err := EncodeNULPartsCharged(messageBytes, d.Memory)
	defer d.freeMemory(charged)
	if err != nil {
		result.ErrorMessage = err.Error()
		if errors.Is(err, server.ErrMemoryBudgetExhausted) {
			result.ErrorMessage = deliveryMemoryMessage
		}
		return result, err
	}

	// Parse message
	messageEntity, err := server.ParseMessage(bytes.NewReader(messageBytes))
	if err != nil {
		result.ErrorMessage = fmt.Sprintf("Invalid RFC822 message: %v", err)
		return result, err
	}

	// Collect metrics
	metrics.MessageSizeBytes.WithLabelValues(d.MetricsLabel).Observe(float64(len(messageBytes)))
	metrics.BytesThroughput.WithLabelValues(d.MetricsLabel, "in").Add(float64(len(messageBytes)))
	metrics.MessageThroughput.WithLabelValues(d.MetricsLabel, "received", "success").Inc()

	// Mail-loop detection + Delivered-To stamping (Postfix-style; see the LMTP path).
	// Skipped for the migration/Sieve-bypass path (TargetMailbox set): those imports
	// must preserve the original bytes/UIDs and commonly already carry a Delivered-To.
	// Reject a message in a Sora redirect loop (X-Sora-Loop marker + matching
	// Delivered-To), otherwise stamp the recipient address and re-parse.
	if recipient.Address != nil && recipient.TargetMailbox == "" {
		deliveredTo := recipient.Address.BaseAddress()
		if helpers.IsRedirectLoop(helpers.HeaderGetter(messageEntity.Header.Map()), deliveredTo) {
			result.ErrorMessage = "routing loop detected (Delivered-To)"
			return result, fmt.Errorf("mail loop detected for %s", deliveredTo)
		}
		// Add our Received: trace for this delivery hop, then Delivered-To on top.
		received := helpers.BuildReceivedHeader("", d.Hostname, "HTTP", deliveredTo, idgen.New(), time.Now().Format(time.RFC1123Z))
		// One stamped copy, charged to the delivery memory budget before it is made.
		var traceCharged int64
		stamped, err := helpers.PrependTrace(messageBytes, received, deliveredTo, d.Memory.Reserver(&traceCharged))
		defer d.freeMemory(traceCharged)
		if err != nil {
			result.ErrorMessage = deliveryMemoryMessage
			return result, err
		}
		messageBytes = stamped
		if messageEntity, err = server.ParseMessage(bytes.NewReader(messageBytes)); err != nil {
			result.ErrorMessage = fmt.Sprintf("Invalid RFC822 message after Delivered-To/Received: %v", err)
			return result, err
		}
	}

	// Safety guard: Reject if this node's staging limit is exceeded. Checked before Sieve runs,
	// so a rejected delivery cannot have redirected or auto-replied first.
	if d.Uploader.IsStagingLimitExceeded(int64(len(messageBytes))) {
		d.Logger.Log("Rejecting delivery due to upload staging size limit exceeded")
		result.ErrorMessage = "Insufficient system storage (staging limit reached)"
		return result, fmt.Errorf("%w: staging limit exceeded", ErrInsufficientStorage)
	}

	// Storage quota ([quota] enforce), before Sieve for the same reason.
	if err := d.RDB.CheckQuotaWithRetry(context.WithValue(d.Ctx, consts.UseMasterDBKey, true), recipient.AccountID, int64(len(messageBytes))); err != nil {
		if errors.Is(err, consts.ErrQuotaExceeded) {
			result.ErrorMessage = mailboxFullMessage
			return result, err
		}
		result.ErrorMessage = "Failed to check the storage quota"
		return result, fmt.Errorf("failed to check the storage quota: %w", err)
	}

	// Determine target mailbox. Sieve runs BEFORE the message is hashed and stored, as it
	// does in the LMTP path: an editheader script rewrites the headers, and content_hash
	// (the S3 object key, cache key and upload-dedup key) must describe the bytes that are
	// actually stored.
	var mailboxName string
	var relayAfterStore func() bool
	var copies []SieveCopy       // further Sieve destinations, saved once the body is staged
	var createMailboxes []string // Sieve fileinto :create targets, created if missing
	var resolveDestinations func(context.Context) ([]SieveCopy, error)
	var resolvedTarget *db.DBMailbox
	var sieveFlags []imap.Flag // flags the Sieve script set on the mailboxName copy (imap4flags, RFC 5232)

	// The delivery reads from the writer, as LMTP does once RCPT has looked the
	// recipient up: LookupRecipient creates an account's default mailboxes on first
	// delivery, a fileinto :create target is created below, and a read replica may not
	// have replayed either yet, so INBOX itself could be "not found".
	ctx := context.WithValue(d.Ctx, consts.UseMasterDBKey, true)

	if recipient.TargetMailbox != "" {
		// Use explicit target mailbox (bypasses Sieve - for migrations)
		mailboxName = recipient.TargetMailbox
	} else {
		// Execute Sieve scripts
		outcome, err := d.SieveExecutor.ExecuteSieve(
			ctx,
			recipient,
			messageEntity,
			messageBytes,
		)
		if outcome != nil {
			defer d.freeMemory(outcome.memoryCharged)
		}
		if err != nil {
			result.ErrorMessage = fmt.Sprintf("Sieve execution error: %v", err)
			if errors.Is(err, server.ErrMemoryBudgetExhausted) {
				result.ErrorMessage = deliveryMemoryMessage
			}
			if errors.Is(err, consts.ErrQuotaExceeded) {
				result.ErrorMessage = mailboxFullMessage
			}
			return result, err
		}

		if outcome.Discarded {
			result.Discarded = true
			result.Success = true
			return result, nil
		}

		if outcome.AbortRedirect != nil {
			// A delivery that fails is retried by its caller, which holds the
			// redirects again: drop the ones this attempt has not handed over.
			defer outcome.AbortRedirect()
		}
		if outcome.RedirectOnly {
			if outcome.Redirect() {
				result.Discarded = true
				result.Success = true
				return result, nil
			}
		} else {
			relayAfterStore = outcome.Redirect
		}

		mailboxName = outcome.MailboxName
		copies = outcome.Copies
		resolveDestinations = outcome.resolveDestinations
		createMailboxes = outcome.CreateMailboxes
		sieveFlags = outcome.Flags
		// Adopt any header edits the script made (RFC 5293) before anything is derived
		// from the message.
		messageBytes = outcome.MessageBytes
		messageEntity = outcome.MessageEntity
	}

	if err := CheckStorableSize(len(messageBytes)); err != nil {
		result.ErrorMessage = err.Error()
		return result, err
	}

	// Extract plaintext body for FTS. A message with no text/plain or text/html part
	// (attachment only) is delivered with an empty body; one with a part the
	// extraction had to skip keeps the text of the others, as with LMTP and APPEND.
	bodyText, extractErr := helpers.FTSPlaintextBody(messageEntity)
	if extractErr != nil {
		d.Logger.Log("Plaintext extraction encountered errors: %v", extractErr)
	}
	plaintextBody := &bodyText

	// Parse message metadata
	mailHeader := mail.Header{Header: messageEntity.Header}
	subject, _ := mailHeader.Subject()
	messageID, _ := mailHeader.MessageID()
	sentDate, sentDateUnknownZone, _ := helpers.ParseDateHeaderWithZone(mailHeader.Get("Date")) // zero without a Date: header that parses (db.InsertMessageOptions.SentDate)
	inReplyTo, _ := mailHeader.MsgIDList("In-Reply-To")
	references, _ := mailHeader.MsgIDList("References")

	// Calculate content hash
	contentHash := helpers.HashContent(messageBytes)

	// The stored BODYSTRUCTURE and the attachment classification both describe
	// the final bytes, but classification never uses an extractor fallback.
	bodyStructureVal, bsErr := helpers.SafeBodyStructure(messageBytes)
	if bsErr != nil {
		d.Logger.Log("Invalid body structure detected, using fallback: %v", bsErr)
	}
	bodyStructure := &bodyStructureVal
	// Classified once: every copy gets the keyword next to its own Sieve flags.
	attachmentKeyword, attachmentKnown := helpers.AttachmentKeyword(messageBytes)
	deliveryFlags := db.WithClassifiedAttachmentKeyword(sieveFlags, attachmentKeyword, attachmentKnown, true)

	// Extract recipients
	recipients := helpers.ExtractRecipients(messageEntity.Header)

	// Store message locally for background upload to S3
	// This happens AFTER Sieve processing and header edits, so we store the modified message
	// Check if file already exists to prevent race condition:
	// If a duplicate arrives while uploader is processing the first copy,
	// we don't want to overwrite/delete the file the uploader is reading.
	expectedPath := d.Uploader.FilePath(contentHash, recipient.AccountID)
	var filePath *string
	if info, err := os.Stat(expectedPath); os.IsNotExist(err) || (err == nil && info.Size() != int64(len(messageBytes))) {
		// File doesn't exist, or exists with the wrong size (a leftover that never
		// finished): (re)write it atomically.
		filePath, err = d.Uploader.StoreLocally(contentHash, recipient.AccountID, messageBytes)
		if err != nil {
			return result, stagingFailure(result, "Failed to save message to disk", err)
		}
		d.Logger.Log("Message accepted locally, file written: %s", *filePath)
	} else if err == nil {
		// File already exists with the right size (being processed by the uploader, or a
		// concurrent duplicate delivery). Don't overwrite it, and don't set filePath so we
		// won't try to delete it later. Touch it so the orphan sweep's grace period
		// counts from now: this delivery's pending upload has not been committed yet.
		filePath = nil
		if terr := os.Chtimes(expectedPath, time.Now(), time.Now()); terr != nil {
			d.Logger.Log("Could not refresh staged file mtime %s: %v", expectedPath, terr)
		}
		d.Logger.Log("Message file already exists, skipping write (concurrent delivery): %s", expectedPath)
	} else {
		// Stat error (permission issue, etc.)
		return result, stagingFailure(result, "Failed to check file existence", fmt.Errorf("failed to check file existence: %w", err))
	}

	if resolveDestinations != nil {
		destinations, err := resolveDestinations(ctx)
		if err != nil {
			err = fmt.Errorf("failed to resolve Sieve destinations: %w", err)
			result.ErrorMessage = err.Error()
			if errors.Is(err, consts.ErrQuotaExceeded) {
				result.ErrorMessage = mailboxFullMessage
			}
			return result, err
		}
		if len(destinations) == 0 {
			err = errors.New("Sieve storage plan has no destination")
			result.ErrorMessage = err.Error()
			return result, err
		}
		resolvedTarget = destinations[0].target
		mailboxName = resolvedTarget.Name
		deliveryFlags = db.WithClassifiedAttachmentKeyword(destinations[0].Flags, attachmentKeyword, attachmentKnown, true)
		copies = destinations[1:]
		createMailboxes = nil // the resolver completed every requested :create above
	}

	for _, createMailbox := range createMailboxes {
		if err := d.createMissingMailbox(ctx, recipient, createMailbox); err != nil {
			result.ErrorMessage = fmt.Sprintf("Failed to create Sieve fileinto :create target %s: %v", createMailbox, err)
			return result, err
		}
	}

	// The further copies Sieve asked for: save them now that the body is on disk, so
	// their pending_uploads rows can never name a file that is not staged yet - the
	// uploader treats a missing local file as permanently lost content.
	//
	// A stored copy stays stored if the delivery ends without storing the message itself
	// (another copy or the insert below fails, or the mailbox already has it), so the
	// uploader hears of it on every way out.
	copyStored := false
	defer func() {
		if copyStored {
			d.Uploader.NotifyUploadQueued()
		}
	}()
	for _, c := range copies {
		flags := db.WithClassifiedAttachmentKeyword(c.Flags, attachmentKeyword, attachmentKnown, true)
		err := d.saveMessageToResolvedMailbox(ctx, recipient, c.Mailbox, messageBytes, messageEntity, plaintextBody, flags, contentHash, bodyStructure, c.target)
		// A duplicate copy is an accepted delivery, as it is in LMTP: the copy is
		// already in the mailbox, so a resubmission must not fail the delivery.
		if err != nil && !errors.Is(err, consts.ErrMessageExists) {
			if errors.Is(err, errStageOwnerCopy) {
				return result, stagingFailure(result, fmt.Sprintf("Failed to save Sieve copy to %s", c.Mailbox), err)
			}
			result.ErrorMessage = fmt.Sprintf("Failed to save Sieve copy to %s: %v", c.Mailbox, err)
			return result, err
		}
		if err == nil {
			copyStored = true
		}
	}

	// Resolve the destination mailbox (supporting shared mailboxes owned by another
	// account), enforce the 'i' right, attribute the message to the mailbox owner, and
	// stage the already-saved body under the owner's path. The body was stored locally
	// under recipient.AccountID above.
	mailbox, destAccountID, destS3Domain, destS3Localpart, err := d.resolveOwnedTarget(ctx, recipient, mailboxName, contentHash, messageBytes, resolvedTarget)
	if err != nil {
		if errors.Is(err, errStageOwnerCopy) {
			return result, stagingFailure(result, "Failed to save message to disk", err)
		}
		result.ErrorMessage = fmt.Sprintf("Failed to resolve destination mailbox: %v", err)
		return result, err
	}

	// Save message to mailbox
	size := int64(len(messageBytes))
	_, messageUID, err := d.RDB.InsertMessageWithRetry(ctx,
		&db.InsertMessageOptions{
			AccountID:            destAccountID,
			MailboxID:            mailbox.ID,
			S3Domain:             destS3Domain,
			S3Localpart:          destS3Localpart,
			MailboxName:          mailbox.Name,
			ContentHash:          contentHash,
			DeliveryHash:         recipient.DeliveryHash,
			MessageID:            messageID,
			InternalDate:         time.Now(),
			Size:                 size,
			Subject:              subject,
			PlaintextBody:        *plaintextBody,
			SentDate:             sentDate,
			SentDateUnknownZone:  sentDateUnknownZone,
			InReplyTo:            inReplyTo,
			References:           references,
			BodyStructure:        bodyStructure,
			Recipients:           recipients,
			HeaderPresence:       helpers.ExtractHeaderPresence(messageEntity.Header),
			MessageIDRaw:         helpers.ExtractMessageIDRaw(messageEntity.Header, messageID),
			Flags:                deliveryFlags, // Sieve-set flags (imap4flags) plus the attachment keyword; no \Seen -> unread
			FTSRetention:         d.FTSRetention,
			PreservedUID:         recipient.PreservedUID,
			PreservedUIDValidity: recipient.PreservedUIDVal,
		},
		db.PendingUpload{
			ContentHash: contentHash,
			InstanceID:  d.uploadInstanceID(),
			Size:        size,
			AccountID:   destAccountID,
		})

	if err != nil {
		// The mailbox already has this message.
		if errors.Is(err, consts.ErrMessageExists) {
			// For duplicates, NEVER delete the file. This prevents a race condition where:
			// 1. Message A arrives, writes file, INSERT succeeds, creates pending_upload
			// 2. Message B (duplicate) arrives, due to TOCTOU race also writes file
			// 3. Message B's INSERT fails as duplicate
			// 4. If Message B deletes the file, Message A's pending upload loses its source file
			//
			// The file will be cleaned up by the uploader's cleanupOrphanedFiles job
			// (runs every 5 minutes; [uploader] cleanup_grace_period, default 1h) if it's
			// truly orphaned.
			// This is safer than trying to determine if a pending upload exists, because:
			// - The pending upload might be for a different account with the same content hash
			// - The pending upload check itself could race with upload completion
			if filePath != nil {
				d.Logger.Log("Duplicate message detected, keeping file for potential pending upload: %s", contentHash)
			}
			// A duplicate is an accepted delivery, as it is in LMTP: the message is
			// already in the mailbox, so a resubmission must not be reported as a
			// delivery failure. InsertMessage returns the existing row's UID alongside
			// the error.
			result.Success = true
			result.MailboxName = mailbox.Name
			result.MessageUID = uint32(messageUID)
			if relayAfterStore != nil {
				relayAfterStore()
			}
			// Don't notify uploader for duplicates
			return result, nil
		}
		// DO NOT delete the local file on non-duplicate errors.
		//
		// The DB transaction may have committed before the error was returned to us
		// (e.g. a network timeout during the COMMIT acknowledgment — the server
		// committed but the ACK never reached sora). In that case:
		//   • The pending_uploads record IS in the database.
		//   • If we delete the file here, the uploader will retry 5 times with
		//     "no such file or directory", exhaust max_attempts, and the message
		//     is permanently lost (S3 status: MISSING) — exactly the incident that
		//     was reported (upload id=6197517, hash=66e220f4...).
		//
		// If the transaction truly rolled back (no pending_upload record), the file
		// will be cleaned up by cleanupOrphanedFiles after the 1-hour grace period.
		// That is a safe, conservative outcome — a harmless temporary orphan.
		//
		// Old code deleted the file here:
		//   _ = d.Uploader.RemoveLocalFile(*filePath)
		// That was the proximate cause of permanent message loss on transient DB errors.
		if filePath != nil {
			d.Logger.Log("Keeping local file after DB error (transaction may have committed): %s", *filePath)
		}
		result.ErrorMessage = fmt.Sprintf("Failed to save message: %v", err)
		return result, err
	}

	// Notify uploader, of the copies too
	copyStored = false
	d.Uploader.NotifyUploadQueued()

	if relayAfterStore != nil {
		relayAfterStore()
	}

	// Track metrics
	metrics.MessageThroughput.WithLabelValues(d.MetricsLabel, "delivered", "success").Inc()
	metrics.TrackDomainMessage(d.MetricsLabel, recipient.Address.Domain(), "delivered")
	metrics.TrackDomainBytes(d.MetricsLabel, recipient.Address.Domain(), "in", size)
	metrics.TrackUserActivity(d.MetricsLabel, recipient.Address.FullAddress(), "command", 1)

	result.Success = true
	result.MailboxName = mailbox.Name // resolved mailbox (may be INBOX after an ACL-denied fallback)
	result.MessageUID = uint32(messageUID)
	return result, nil
}

// LookupRecipient looks up a recipient's user ID by email address.
func (d *DeliveryContext) LookupRecipient(ctx context.Context, recipient string) (*RecipientInfo, error) {
	// A recipient is an envelope address, parsed as LMTP RCPT parses it: a master-token
	// suffix (user@domain@SUFFIX) is not delivered to the address before it (#1961).
	toAddress, err := server.NewForwardPath(recipient)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient address: %w", err)
	}

	lookupAddress := toAddress.BaseAddress()

	// Recipient existence is a delivery verdict: a replica may not have replayed
	// a new account or its deletion yet. Read the writer before accepting or
	// permanently refusing the recipient, as the rest of the delivery does.
	ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)

	// Lookup user account and get primary address in one query
	// This finds the account by alias/recipient address, but returns the primary address
	var AccountID int64
	var primaryEmail string
	err = d.RDB.QueryRowWithRetry(ctx, `
		SELECT c.account_id, primary_cred.address
		FROM credentials c
		JOIN accounts a ON c.account_id = a.id
		JOIN credentials primary_cred ON primary_cred.account_id = c.account_id AND primary_cred.primary_identity = TRUE
		WHERE LOWER(c.address) = $1 AND a.deleted_at IS NULL
	`, lookupAddress).Scan(&AccountID, &primaryEmail)

	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("recipient not found: %s", recipient)
		}
		return nil, fmt.Errorf("database error: %w", err)
	}

	// Parse primary email address
	primaryAddr, err := server.NewAddress(primaryEmail)
	if err != nil {
		return nil, fmt.Errorf("invalid primary email format in database: %w", err)
	}

	// Create default mailboxes if needed
	err = d.RDB.CreateDefaultMailboxesWithRetry(ctx, AccountID)
	if err != nil {
		return nil, fmt.Errorf("failed to create default mailboxes: %w", err)
	}

	return &RecipientInfo{
		AccountID: AccountID,
		Address:   &primaryAddr, // Primary address (for S3 keys, metrics, etc.)
		ToAddress: &toAddress,   // Recipient address as sent (may include +alias)
	}, nil
}

// FileintoTarget resolves name, a Sieve fileinto target or a delivery's target
// mailbox, for accountID: one of the account's own mailboxes, or one shared with it.
//
// A name no mailbox can have (helpers.MailboxNameValid: the empty name, an empty, "."
// or ".." level, a trailing delimiter) is not a target and is reported as not found,
// even when a mailbox of that name exists. Accounts have such mailboxes from before
// IMAP CREATE, RENAME and fileinto :create checked the names they make: "" from
// fileinto :create "" or CREATE "/lead", "x/" from CREATE "x//y". No client can open
// one, so a message filed there is lost to its owner. Only delivery refuses them: IMAP
// and sora-admin still find them by name, which is how they are renamed or emptied.
//
// The root of the shared namespace is not a target either: it is a container that
// holds no messages, which IMAP SELECT refuses, so a message filed there could not be
// read. Delivery then keeps the message in INBOX, as for any missing target. RFC 5228
// §4.1: "Implementations MAY place restrictions on mailbox names; use of an invalid
// mailbox name MAY be treated as an error or result in delivery to an
// implementation-defined mailbox."
func FileintoTarget(ctx context.Context, rdb *resilient.ResilientDatabase, shared config.SharedMailboxesConfig, accountID int64, name string) (*db.DBMailbox, error) {
	if !helpers.MailboxNameValid(name) {
		return nil, fmt.Errorf("%w: %q is not a name a mailbox can have", consts.ErrMailboxNotFound, name)
	}
	if shared.IsNamespaceRoot(name) {
		return nil, fmt.Errorf("%w: %q is the shared namespace root", consts.ErrMailboxNotFound, name)
	}
	return rdb.GetMailboxByNameWithRetry(ctx, accountID, name)
}

// CanFileInto reports whether a message for accountID can be filed into the mailbox
// named name: one of the account's own, or one shared with it with the insert right
// (RFC 4314 'i'), resolved the way delivery resolves a fileinto target (FileintoTarget).
// It is the Sieve mailboxexists test (RFC 5490 §3.1): the mailbox exists "and each
// allows the user in whose context the Sieve script runs to "deliver" messages into it".
func CanFileInto(ctx context.Context, rdb *resilient.ResilientDatabase, shared config.SharedMailboxesConfig, accountID int64, name string) (bool, error) {
	mailbox, err := FileintoTarget(ctx, rdb, shared, accountID, name)
	if errors.Is(err, consts.ErrMailboxNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if mailbox.AccountID == accountID {
		return true, nil
	}
	return rdb.CheckMailboxPermissionWithRetry(ctx, mailbox.ID, accountID, db.ACLRightInsert)
}

// createMissingMailbox carries out a Sieve fileinto :create (RFC 5490 §3.2): it
// creates the recipient's mailbox named name "if needed". A mailbox the recipient
// already has by that name, its own or one shared with it, is used as it is ("If the
// mailbox already exists, this argument is ignored"). None is created in the shared
// namespace, where a personal namesake would shadow a shared mailbox in later
// lookups; the message then falls back to INBOX, as for any missing target.
//
// A name the mailstore refuses is no delivery failure either: "Failure to create the
// specified mailbox is considered to be an error" (RFC 5490 §3.2), and on an error
// implementations "do an implicit keep" (RFC 5228 §2.10.6), so the message goes to
// INBOX. The name never becomes valid; failing the delivery would only have it
// retried until it bounces, and through the default script's +detail filing any
// sender can choose the name.
//
// For that reason, too, nothing is created once the account has
// MaxMailboxesForFileintoCreate mailboxes; the message then falls back to INBOX.
func (d *DeliveryContext) createMissingMailbox(ctx context.Context, recipient RecipientInfo, name string) error {
	_, err := FileintoTarget(ctx, d.RDB, d.SharedMailboxes, recipient.AccountID, name)
	if !errors.Is(err, consts.ErrMailboxNotFound) {
		return err // nil: the mailbox exists
	}
	if d.SharedMailboxes.InNamespace(name) {
		d.Logger.Log("Sieve fileinto :create refused in the shared namespace: %s", name)
		return nil
	}
	_, err = d.RDB.GetOrCreateMailboxByNameCappedWithRetry(ctx, recipient.AccountID, name, MaxMailboxesForFileintoCreate)
	if errors.Is(err, consts.ErrMailboxInvalidName) {
		d.Logger.Log("Sieve fileinto :create of an invalid mailbox name %q, keeping the message: %v", name, err)
		return nil
	}
	if errors.Is(err, consts.ErrMailboxLimitReached) {
		noteFileintoCreateCapped(d.MetricsLabel, name, err, d.Logger.Log)
		return nil
	}
	return err
}

// resolveOwnedTarget resolves mailboxName for the recipient, supporting shared
// mailboxes owned by another account. For a cross-account target it enforces the 'i'
// (insert) right (RFC 4314), falling back to the recipient's INBOX on denial, then
// resolves the destination OWNER's account id + S3 domain/localpart (via OwnerResolver)
// so the message is attributed to the mailbox owner rather than the recipient (B2), and
// — for a cross-account target — stages the body (messageBytes) at the owner's staging
// path so the uploader writes it under the owner's S3 path.
//
// The body MUST already be stored locally under recipient.AccountID (e.g. via
// Uploader.StoreLocally) before this is called. DeliverMessage's inline save and
// SaveMessageToMailbox both use this so the two paths cannot drift (e.g. one of them
// skipping the 'i' right check).
func (d *DeliveryContext) resolveOwnedTarget(ctx context.Context, recipient RecipientInfo, mailboxName, contentHash string, messageBytes []byte, target *db.DBMailbox) (mailbox *db.DBMailbox, destAccountID int64, destS3Domain, destS3Localpart string, err error) {
	mailbox = target
	if mailbox == nil {
		mailbox, err = resolveFileintoMailbox(ctx, d.RDB, d.SharedMailboxes, recipient.AccountID, newCopyBudget(d.RDB, recipient.AccountID, int64(len(messageBytes))), mailboxName, false, d.Logger.Log)
		if err != nil {
			return nil, 0, "", "", err
		}
	}

	// Lazy-init OwnerResolver for tests or contexts where it wasn't pre-populated.
	if d.OwnerResolver == nil {
		d.OwnerResolver = resilient.NewOwnerResolver(d.RDB)
	}

	destAccountID = mailbox.AccountID
	destS3Domain, destS3Localpart, err = d.OwnerResolver.ResolveDestinationOwner(ctx, destAccountID, recipient.AccountID, recipient.Address.Domain(), recipient.Address.LocalPart())
	if err != nil {
		return nil, 0, "", "", fmt.Errorf("failed to resolve owner for destination mailbox '%s': %v", mailbox.Name, err)
	}

	// For a cross-account target the body was staged under the recipient's account;
	// stage it under the owner's path too so the uploader writes the body under the
	// owner's S3 path (B2). The owner's pending upload reads only that file, so a
	// message stored without it has no body: a staging failure fails the delivery.
	if destAccountID != recipient.AccountID {
		if err = d.Uploader.LinkStagedOrStore(contentHash, recipient.AccountID, destAccountID, messageBytes); err != nil {
			return nil, 0, "", "", fmt.Errorf("%w for the owner of mailbox '%s': %w", errStageOwnerCopy, mailbox.Name, err)
		}
	}

	return mailbox, destAccountID, destS3Domain, destS3Localpart, nil
}

// SaveMessageToMailbox stores one copy of a message in the named mailbox of the
// recipient, or of the owner of a shared mailbox the recipient may post to. The
// caller computes contentHash and bodyStructure once (helpers.SafeBodyStructure)
// and passes the final flags, Sieve-set ones plus the attachment keyword, so a
// fileinto :copy stores the same metadata in both mailboxes.
func (d *DeliveryContext) SaveMessageToMailbox(ctx context.Context, recipient RecipientInfo, mailboxName string, messageBytes []byte, messageEntity *message.Entity, plaintextBody *string, flags []imap.Flag, contentHash string, bodyStructure *imap.BodyStructure) error {
	return d.saveMessageToResolvedMailbox(ctx, recipient, mailboxName, messageBytes, messageEntity, plaintextBody, flags, contentHash, bodyStructure, nil)
}

func (d *DeliveryContext) saveMessageToResolvedMailbox(ctx context.Context, recipient RecipientInfo, mailboxName string, messageBytes []byte, messageEntity *message.Entity, plaintextBody *string, flags []imap.Flag, contentHash string, bodyStructure *imap.BodyStructure, target *db.DBMailbox) error {
	mailbox, destAccountID, destS3Domain, destS3Localpart, err := d.resolveOwnedTarget(ctx, recipient, mailboxName, contentHash, messageBytes, target)
	if err != nil {
		return err
	}

	// Parse message metadata
	mailHeader := mail.Header{Header: messageEntity.Header}
	subject, _ := mailHeader.Subject()
	messageID, _ := mailHeader.MessageID()
	sentDate, sentDateUnknownZone, _ := helpers.ParseDateHeaderWithZone(mailHeader.Get("Date")) // zero without a Date: header that parses (db.InsertMessageOptions.SentDate)
	inReplyTo, _ := mailHeader.MsgIDList("In-Reply-To")
	references, _ := mailHeader.MsgIDList("References")

	recipients := helpers.ExtractRecipients(messageEntity.Header)

	size := int64(len(messageBytes))

	_, _, err = d.RDB.InsertMessageWithRetry(ctx,
		&db.InsertMessageOptions{
			AccountID:           destAccountID,
			MailboxID:           mailbox.ID,
			S3Domain:            destS3Domain,
			S3Localpart:         destS3Localpart,
			MailboxName:         mailbox.Name,
			ContentHash:         contentHash,
			DeliveryHash:        recipient.DeliveryHash,
			MessageID:           messageID,
			InternalDate:        time.Now(),
			Size:                size,
			Subject:             subject,
			PlaintextBody:       *plaintextBody,
			SentDate:            sentDate,
			SentDateUnknownZone: sentDateUnknownZone,
			InReplyTo:           inReplyTo,
			References:          references,
			BodyStructure:       bodyStructure,
			Recipients:          recipients,
			HeaderPresence:      helpers.ExtractHeaderPresence(messageEntity.Header),
			MessageIDRaw:        helpers.ExtractMessageIDRaw(messageEntity.Header, messageID),
			Flags:               flags,
			FTSRetention:        d.FTSRetention,
		},
		db.PendingUpload{
			ContentHash: contentHash,
			InstanceID:  d.uploadInstanceID(),
			Size:        size,
			AccountID:   destAccountID,
		})

	return err
}

// ParseMessageReader reads and parses a message from an io.Reader.
func ParseMessageReader(r io.Reader) ([]byte, *message.Entity, error) {
	var buf bytes.Buffer
	_, err := io.Copy(&buf, r)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read message: %w", err)
	}

	messageBytes := buf.Bytes()
	messageEntity, err := server.ParseMessage(bytes.NewReader(messageBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse message: %w", err)
	}

	return messageBytes, messageEntity, nil
}
