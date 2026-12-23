package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
)

// Message struct to represent an email message
type Message struct {
	ID                  int64      // ID of the message
	AccountID           int64      // ID of the user who owns the message
	UID                 imap.UID   // Unique identifier for the message
	ContentHash         string     // Hash of the message content
	S3Domain            string     // S3 domain for the message
	S3Localpart         string     // S3 localpart for the message
	MailboxID           int64      // ID of the mailbox the message belongs to
	IsUploaded          bool       // Indicates if the message is uploaded to S3
	Seq                 uint32     // Sequence number of the message in the mailbox
	BitwiseFlags        int        // Bitwise flags for the message (e.g., \Seen, \Flagged)
	CustomFlags         []string   // Custom flags for the message
	FlagsChangedAt      *time.Time // Time when the flags were last changed
	Subject             string     // Subject of the message
	InternalDate        time.Time  // The internal date the message was received
	SentDate            time.Time  // The Date: header in its own zone (sentDateInHeaderZone); its INTERNALDATE when NoDateHeader
	SentDateUnknownZone bool       // Source zone unavailable (NULL sent_utc_offset), independently of NoDateHeader
	NoDateHeader        bool       // No Date: header that parses (sent_date_unknown): the ENVELOPE date is NIL
	Size                int        // Size of the message in bytes
	MessageID           string     // Unique Message-ID from the message headers
	InReplyTo           string
	References          string
	BodyStructure       *imap.BodyStructure
	CreatedModSeq       int64
	UpdatedModSeq       *int64
	RecipientsJSON      []byte
	ExpungedModSeq      *int64
}

// POP3Message is the minimal per-message projection used by the POP3 protocol
// (LIST/UIDL/RETR/TOP/DELE/STAT). POP3 only ever reads these seven fields, so it
// deliberately omits the heavy columns of Message (subject, recipients_json,
// message_id, body structure, flags, modseqs, dates). A session that caches an
// entire INBOX then holds several times less memory, and the listing query can
// skip both the message_state JOIN and the sequence-number hydration that POP3
// never consumes (message numbers are positional, not Seq-based).
type POP3Message struct {
	AccountID   int64
	UID         imap.UID
	ContentHash string
	S3Domain    string
	S3Localpart string
	Size        int
	IsUploaded  bool
}

// POP3MessageMinMemSize is the minimum heap cost of a cached POP3Message: the
// fixed struct overhead with all variable-length string fields empty. It is the
// per-message floor used to derive a pre-materialization row cap from a memory
// budget (a mailbox with more than budget/POP3MessageMinMemSize messages cannot
// fit even in the best case, so it can be rejected without loading the rest).
const POP3MessageMinMemSize = 96 // struct fields + slice element + string headers

// ApproxMemSize estimates the heap bytes retained by this cached entry, for
// charging against the per-session memory limit. It counts a fixed struct
// overhead plus the backing arrays of the variable-length string fields.
func (m POP3Message) ApproxMemSize() int64 {
	return int64(POP3MessageMinMemSize + len(m.ContentHash) + len(m.S3Domain) + len(m.S3Localpart))
}

// SearchMessageResult represents a lightweight slice of message metadata
// used exclusively for IMAP SEARCH/SORT operations to prevent massive
// data serialization over the database wire.
type SearchMessageResult struct {
	ID             int64
	UID            imap.UID
	MailboxID      int64
	ContentHash    string
	CreatedModSeq  int64
	UpdatedModSeq  *int64
	ExpungedModSeq *int64
	Seq            uint32
}

// MessagePart represents a part of an email message (e.g., body, attachments)
type MessagePart struct {
	MessageID  int64  // Reference to the message ID
	PartNumber int    // Part number (e.g., 1 for body, 2 for attachments)
	Size       int    // Size of the part in bytes
	S3Key      string // S3 key to reference the part's storage location
	Type       string // MIME type of the part (e.g., "text/plain", "text/html", "application/pdf")
}

// IMAP message flags as bitwise constants
const (
	FlagSeen     = 1 << iota // 1: 000001
	FlagAnswered             // 2: 000010
	FlagFlagged              // 4: 000100
	FlagDeleted              // 8: 001000
	FlagDraft                // 16: 010000
	FlagRecent               // 32: 100000, no longer written (see FlagToBitwise)
)

func ContainsFlag(flags int, flag int) bool {
	return flags&flag != 0
}

// FlagToBitwise returns the stored bit for a system flag, or 0 for a flag that
// has none: a keyword, an unknown flag-extension, or \Recent. RFC 3501 §2.3.2
// makes \Recent a session flag that "can not be altered by the client", so it
// is neither stored nor searched as a bit; the IMAP session works it out from
// UIDs (see server/imap/recent.go). Rows stored before may still carry
// FlagRecent; IMAP never reads it.
func FlagToBitwise(flag imap.Flag) int {
	switch strings.ToLower(string(flag)) {
	case "\\seen":
		return FlagSeen
	case "\\answered":
		return FlagAnswered
	case "\\flagged":
		return FlagFlagged
	case "\\deleted":
		return FlagDeleted
	case "\\draft":
		return FlagDraft
	}

	return 0
}

// Convert IMAP flags (e.g., "\Seen", "\Answered") to bitwise flags
func FlagsToBitwise(flags []imap.Flag) int {
	var bitwiseFlags int

	for _, flag := range flags {
		bitwiseFlags |= FlagToBitwise(flag)
	}
	return bitwiseFlags
}

// Convert bitwise flags to IMAP flag strings
func BitwiseToFlags(bitwiseFlags int) []imap.Flag {
	var flags []imap.Flag

	if bitwiseFlags&FlagSeen != 0 {
		flags = append(flags, imap.FlagSeen)
	}
	if bitwiseFlags&FlagAnswered != 0 {
		flags = append(flags, imap.FlagAnswered)
	}
	if bitwiseFlags&FlagFlagged != 0 {
		flags = append(flags, imap.FlagFlagged)
	}
	if bitwiseFlags&FlagDeleted != 0 {
		flags = append(flags, imap.FlagDeleted)
	}
	if bitwiseFlags&FlagDraft != 0 {
		flags = append(flags, imap.FlagDraft)
	}
	// \Recent is a session flag (RFC 3501 §2.3.2) and must NOT be served from
	// stored data.  Existing messages may still have the FlagRecent bit (32) set
	// from before the fix that stopped writing it.  We intentionally skip it
	// here so FETCH FLAGS never returns a stale \Recent from the database.

	return flags
}

const defaultFetchChunkSize = 5000

func (db *Database) effectiveFetchChunkSize() int {
	if db.fetchChunkSize > 0 {
		return db.fetchChunkSize
	}
	return defaultFetchChunkSize
}

// MessageStreamCallback is invoked sequentially for each chunk of messages fetched from the database.
type MessageStreamCallback func(chunk []Message) error

// MessageStreamDBRunner executes a single bounded database read step of a chunked
// message stream (such as resolving a sequence set to UIDs or querying and hydrating
// one chunk of messages). Implementations can apply per-step query timeouts, retries,
// circuit-breaker accounting, and read-pool selection without wrapping the consumer
// callback.
type MessageStreamDBRunner func(ctx context.Context, step func(stepCtx context.Context, db *Database) error) error

func (db *Database) StreamMessagesByNumSet(ctx context.Context, mailboxID int64, numSet imap.NumSet, cb MessageStreamCallback, includeBodyStructure ...bool) error {
	run := func(ctx context.Context, step func(context.Context, *Database) error) error {
		return step(ctx, db)
	}
	return StreamMessagesByNumSetWithRunner(ctx, run, mailboxID, numSet, cb, includeBodyStructure...)
}

func StreamMessagesByNumSetWithRunner(ctx context.Context, run MessageStreamDBRunner, mailboxID int64, numSet imap.NumSet, cb MessageStreamCallback, includeBodyStructure ...bool) error {
	includeBS := len(includeBodyStructure) > 0 && includeBodyStructure[0]
	if uidSet, ok := numSet.(imap.UIDSet); ok {
		return streamMessagesByUIDSet(ctx, run, mailboxID, uidSet, cb, includeBS)
	}

	if seqSet, ok := numSet.(imap.SeqSet); ok {
		return streamMessagesBySeqSet(ctx, run, mailboxID, seqSet, cb, includeBS)
	}

	return fmt.Errorf("unsupported NumSet type: %T", numSet)
}

func (db *Database) GetMessagesByNumSet(ctx context.Context, mailboxID int64, numSet imap.NumSet, includeBodyStructure ...bool) ([]Message, error) {
	var allMessages []Message
	err := db.StreamMessagesByNumSet(ctx, mailboxID, numSet, func(chunk []Message) error {
		allMessages = append(allMessages, chunk...)
		return nil
	}, includeBodyStructure...)
	if err != nil {
		return nil, err
	}
	return allMessages, nil
}

func streamMessagesByUIDSet(ctx context.Context, run MessageStreamDBRunner, mailboxID int64, uidSet imap.UIDSet, cb MessageStreamCallback, includeBodyStructure bool) error {
	if uidSet.Dynamic() {
		var resolved imap.UIDSet
		if err := run(ctx, func(stepCtx context.Context, db *Database) error {
			var err error
			resolved, err = db.resolveUIDSet(stepCtx, mailboxID, uidSet)
			return err
		}); err != nil {
			return err
		}
		uidSet = resolved
	}
	if len(uidSet) == 0 {
		return nil
	}

	whereClause, args := uidSetCondition(mailboxID, uidSet)

	// Large result sets are chunked to prevent RAM spikes. We do not cap max results for streams.
	logger.Debug("Database: Streaming UID fetch", "mailbox_id", mailboxID)
	return streamMessagesWhereChunked(ctx, run, "uid_set", mailboxID, whereClause, args, cb, includeBodyStructure)
}

func streamMessagesWhereChunked(ctx context.Context, run MessageStreamDBRunner, metricType string, mailboxID int64, whereClause string, args []any, cb MessageStreamCallback, includeBodyStructure bool) error {
	bsColInner := ""
	if includeBodyStructure {
		bsColInner = "m.body_structure, "
	}

	query := fmt.Sprintf(`
		SELECT
			m.id, m.account_id, m.uid, m.mailbox_id, m.content_hash, m.s3_domain, m.s3_localpart, m.uploaded, COALESCE(ms.flags, 0) as flags, COALESCE(ms.custom_flags, '[]'::jsonb) as custom_flags,
			m.internal_date, m.size, %sm.created_modseq, ms.updated_modseq, m.expunged_modseq,
			0 as seqnum,
			ms.flags_changed_at, m.subject, m.sent_date, m.sent_utc_offset, m.sent_date_unknown IS TRUE, m.message_id, m.in_reply_to, m.recipients_json
		FROM messages m
		LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
		WHERE m.mailbox_id = $1 AND m.expunged_at IS NULL
		  AND (%s)
		  AND m.uid > $%d
		ORDER BY m.uid ASC
		LIMIT $%d`, bsColInner, whereClause, len(args)+1, len(args)+2)

	return StreamMessageChunksWithRunner(ctx, run, metricType, func(stepCtx context.Context, db *Database, afterUID imap.UID, afterSeq uint32) ([]Message, int, error) {
		chunkSize := db.effectiveFetchChunkSize()
		argsWithLimit := make([]any, 0, len(args)+2)
		argsWithLimit = append(argsWithLimit, args...)
		argsWithLimit = append(argsWithLimit, int64(afterUID), chunkSize)

		rows, err := db.GetReadPoolWithContext(stepCtx).Query(stepCtx, query, argsWithLimit...)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to query messages chunk after uid %d: %w", afterUID, err)
		}

		messages, err := scanMessages(rows, includeBodyStructure)
		if err != nil {
			return nil, 0, err
		}
		if len(messages) == 0 {
			return nil, chunkSize, nil
		}

		if err := stepCtx.Err(); err != nil {
			return nil, 0, fmt.Errorf("chunked fetch cancelled: %w", err)
		}

		// The previous chunk's last message anchors this one: every UID here is above it.
		if err := db.hydrateChunkSequences(stepCtx, mailboxID, messages, uint32(afterUID), afterSeq); err != nil {
			return nil, 0, err
		}
		return messages, chunkSize, nil
	}, cb)
}

// MessageChunkFetcher reads the next chunk of a message stream: the messages whose
// UIDs follow afterUID, in ascending UID order and with Seq populated (afterSeq is the
// sequence number of the message at afterUID; both are zero for the first chunk). It
// also returns the row limit it applied, so a short chunk can end the stream. It runs
// inside a MessageStreamDBRunner step and may run again if that step is retried.
type MessageChunkFetcher func(stepCtx context.Context, db *Database, afterUID imap.UID, afterSeq uint32) (messages []Message, limit int, err error)

// StreamMessageChunksWithRunner drives a chunked message stream: every fetch runs as
// its own step of run, and cb receives each chunk outside that step. The cursor only
// advances once a step has succeeded, so a retried step never replays a delivered chunk.
func StreamMessageChunksWithRunner(ctx context.Context, run MessageStreamDBRunner, metricType string, fetch MessageChunkFetcher, cb MessageStreamCallback) error {
	metrics.MessageFetchChunked.WithLabelValues(metricType).Inc()

	var lastUID imap.UID
	var lastSeq uint32
	chunkCount := 0

	defer func() {
		if chunkCount > 0 {
			metrics.MessageFetchChunks.WithLabelValues(metricType).Observe(float64(chunkCount))
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			if chunkCount > 0 {
				return fmt.Errorf("chunked fetch cancelled: %w", err)
			}
			return err
		}

		var messages []Message
		var limit int
		if err := run(ctx, func(stepCtx context.Context, db *Database) error {
			fetched, fetchLimit, err := fetch(stepCtx, db, lastUID, lastSeq)
			if err != nil {
				return err
			}
			messages, limit = fetched, fetchLimit
			return nil
		}); err != nil {
			return err
		}

		if len(messages) == 0 {
			return nil
		}

		lastUID = messages[len(messages)-1].UID
		lastSeq = messages[len(messages)-1].Seq
		chunkCount++

		if err := cb(messages); err != nil {
			return err
		}

		if len(messages) < limit {
			return nil
		}
	}
}

// uidSetCondition returns the condition on m.uid that selects uidSet's messages, as one
// WHERE clause however fragmented the set (e.g. Apple Mail), and its arguments, which
// start with mailboxID as $1.
func uidSetCondition(mailboxID int64, uidSet imap.UIDSet) (string, []any) {
	var conditions []string
	args := []any{mailboxID}
	for _, uidRange := range uidSet {
		if uidRange.Stop == imap.UID(0) {
			args = append(args, int64(uidRange.Start))
			conditions = append(conditions, fmt.Sprintf("m.uid >= $%d", len(args)))
		} else {
			args = append(args, int64(uidRange.Start), int64(uidRange.Stop))
			conditions = append(conditions, fmt.Sprintf("(m.uid >= $%d AND m.uid <= $%d)", len(args)-1, len(args)))
		}
	}
	return strings.Join(conditions, " OR "), args
}

func streamMessagesBySeqSet(ctx context.Context, run MessageStreamDBRunner, mailboxID int64, seqSet imap.SeqSet, cb MessageStreamCallback, includeBodyStructure bool) error {
	if len(seqSet) == 0 {
		return nil
	}
	// Without a view 1:* names every live message, numbered by counting them. In a view
	// (WithSeqView) the held messages are counted too and "*" is the view's last
	// message, so the set goes through uidsBySeqNum. (A session never sends "*".)
	if len(seqSet) == 1 && seqSet[0].Start == 1 && (seqSet[0].Stop == 0) && seqViewOf(ctx) == 0 {
		logger.Debug("Database: Streaming SeqSet 1:* fetch", "mailbox_id", mailboxID)
		return streamAllActiveMessagesRawChunked(ctx, run, mailboxID, cb, includeBodyStructure)
	}

	// Map the set to the UIDs it names now, every sequence number in one statement
	// (uidsBySeqNum), so that a FETCH naming many sequence numbers costs one pass over
	// the mailbox rather than two index scans into it per range (#111).
	seqNums := appendSeqSetNums(nil, seqSet)
	if len(seqNums) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var uidSet imap.UIDSet
	if err := run(ctx, func(stepCtx context.Context, db *Database) error {
		uidBySeq, err := db.uidsBySeqNum(stepCtx, mailboxID, seqNums)
		if err != nil {
			return err
		}
		uidSet = seqSetToUIDSet(seqSet, uidBySeq)
		return nil
	}); err != nil {
		return err
	}
	if len(uidSet) == 0 {
		// No valid sequences requested
		return nil
	}

	whereClause, args := uidSetCondition(mailboxID, uidSet)

	// Large result sets are chunked to prevent RAM spikes. We do not cap max results for streams.
	logger.Debug("Database: Streaming Seq fetch", "mailbox_id", mailboxID)
	return streamMessagesWhereChunked(ctx, run, "seq_set", mailboxID, whereClause, args, cb, includeBodyStructure)
}

func streamAllActiveMessagesRawChunked(ctx context.Context, run MessageStreamDBRunner, mailboxID int64, cb MessageStreamCallback, includeBodyStructure bool) error {
	bsCol := ""
	if includeBodyStructure {
		bsCol = "m.body_structure, "
	}

	query := fmt.Sprintf(`
		SELECT
			m.id, m.account_id, m.uid, m.mailbox_id, m.content_hash, m.s3_domain, m.s3_localpart, m.uploaded, COALESCE(ms.flags, 0) as flags, COALESCE(ms.custom_flags, '[]'::jsonb) as custom_flags,
			m.internal_date, m.size, %sm.created_modseq, ms.updated_modseq, m.expunged_modseq, 0 as seqnum,
			ms.flags_changed_at, m.subject, m.sent_date, m.sent_utc_offset, m.sent_date_unknown IS TRUE, m.message_id, m.in_reply_to, m.recipients_json
		FROM messages m
		LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
		WHERE m.mailbox_id = $1 AND m.expunged_at IS NULL
		  AND m.uid > $2
		ORDER BY m.uid ASC
		LIMIT $3
	`, bsCol)

	return StreamMessageChunksWithRunner(ctx, run, "all_messages", func(stepCtx context.Context, db *Database, afterUID imap.UID, afterSeq uint32) ([]Message, int, error) {
		chunkSize := db.effectiveFetchChunkSize()
		rows, err := db.GetReadPoolWithContext(stepCtx).Query(stepCtx, query, mailboxID, int64(afterUID), chunkSize)
		if err != nil {
			return nil, 0, fmt.Errorf("fetchAllActiveMessagesRaw: failed to query chunk after uid %d: %w", afterUID, err)
		}

		messages, err := scanMessages(rows, includeBodyStructure)
		if err != nil {
			return nil, 0, err
		}

		// Every active message is read in UID order from the start, so sequence
		// numbers simply continue from the previous chunk without a DB query.
		for i := range messages {
			messages[i].Seq = afterSeq + uint32(i) + 1
		}
		return messages, chunkSize, nil
	}, cb)
}

func scanMessages(rows pgx.Rows, includeBodyStructure bool) ([]Message, error) {
	defer rows.Close()

	var messages []Message
	for rows.Next() {
		var msg Message
		var customFlagsJSON []byte
		var recipientsJSON []byte
		var bodyStructureBytes []byte
		var sentUTCOffset *int32

		// Build scan args dynamically — body_structure is only present when includeBodyStructure is true.
		scanArgs := []any{
			&msg.ID, &msg.AccountID, &msg.UID, &msg.MailboxID, &msg.ContentHash,
			&msg.S3Domain, &msg.S3Localpart, &msg.IsUploaded, &msg.BitwiseFlags, &customFlagsJSON,
			&msg.InternalDate, &msg.Size,
		}
		if includeBodyStructure {
			scanArgs = append(scanArgs, &bodyStructureBytes)
		}
		scanArgs = append(scanArgs,
			&msg.CreatedModSeq, &msg.UpdatedModSeq,
			&msg.ExpungedModSeq, &msg.Seq, &msg.FlagsChangedAt, &msg.Subject, &msg.SentDate, &sentUTCOffset, &msg.NoDateHeader, &msg.MessageID,
			&msg.InReplyTo, &recipientsJSON,
		)

		if err := rows.Scan(scanArgs...); err != nil {
			return nil, fmt.Errorf("failed to scan message: %w", err)
		}
		msg.SentDate = sentDateInHeaderZone(msg.SentDate, sentUTCOffset)
		msg.SentDateUnknownZone = sentUTCOffset == nil && !msg.NoDateHeader && !msg.SentDate.IsZero()

		if includeBodyStructure {
			msg.BodyStructure = deserializeBodyStructure(bodyStructureBytes, msg.Size, msg.AccountID, msg.MailboxID, msg.UID, msg.ContentHash)
		}
		// When !includeBodyStructure, msg.BodyStructure remains nil.
		// Callers that need it (e.g. FETCH BODYSTRUCTURE) will lazy-fetch via GetMessageBodyStructure.

		if err := json.Unmarshal(customFlagsJSON, &msg.CustomFlags); err != nil {
			logger.Error("Database: failed to unmarshal custom_flags", "uid", msg.UID, "mailbox_id", msg.MailboxID, "err", err, "json", string(customFlagsJSON))
		}
		msg.RecipientsJSON = recipientsJSON
		messages = append(messages, msg)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error scanning rows: %w", err)
	}

	return messages, nil
}

func scanSearchMessages(rows pgx.Rows) ([]SearchMessageResult, error) {
	defer rows.Close()

	var messages []SearchMessageResult
	for rows.Next() {
		var msg SearchMessageResult

		// Scan ONLY the subset of columns required for SEARCH / SORT / CONDSTORE
		if err := rows.Scan(
			&msg.ID, &msg.UID, &msg.MailboxID, &msg.ContentHash,
			&msg.CreatedModSeq, &msg.UpdatedModSeq, &msg.ExpungedModSeq, &msg.Seq,
		); err != nil {
			return nil, fmt.Errorf("failed to scan search message: %w", err)
		}

		messages = append(messages, msg)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error scanning search rows: %w", err)
	}

	return messages, nil
}

// deserializeBodyStructure deserializes and validates a body_structure blob, returning a fallback on any error.
func deserializeBodyStructure(data []byte, msgSize int, accountID, mailboxID int64, uid imap.UID, contentHash string) *imap.BodyStructure {
	if len(data) > 0 {
		bs, err := helpers.DeserializeBodyStructureGob(data)
		if err != nil {
			logger.Warn("Database: failed to deserialize body_structure", "account_id", accountID, "mailbox_id", mailboxID,
				"uid", uid, "content_hash", contentHash, "err", err)
		} else if validateErr := helpers.ValidateBodyStructure(bs); validateErr != nil {
			logger.Warn("Database: invalid body_structure", "account_id", accountID, "mailbox_id", mailboxID,
				"uid", uid, "content_hash", contentHash, "err", validateErr)
		} else {
			return bs
		}
	}

	// Fallback: safe default with Extended populated for BODYSTRUCTURE compatibility.
	defaultBS := &imap.BodyStructureSinglePart{
		Type:     "text",
		Subtype:  "plain",
		Size:     uint32(msgSize),
		Extended: &imap.BodyStructureSinglePartExt{},
		Text:     &imap.BodyStructureText{}, // body-fld-lines is mandatory for a text part
	}
	var bs imap.BodyStructure = defaultBS
	return &bs
}

// GetMessageBodyStructure fetches the body structure of a single message individually.
func (db *Database) GetMessageBodyStructure(ctx context.Context, uid imap.UID, mailboxID int64) (*imap.BodyStructure, error) {
	var bodyStructureBytes []byte
	var size int
	var accountID int64
	var contentHash string

	err := db.GetReadPoolWithContext(ctx).QueryRow(ctx, `
		SELECT body_structure, size, account_id, content_hash
		FROM messages
		WHERE mailbox_id = $1 AND uid = $2
	`, mailboxID, int64(uid)).Scan(&bodyStructureBytes, &size, &accountID, &contentHash)

	if err != nil {
		return nil, fmt.Errorf("failed to retrieve body_structure: %w", err)
	}

	return deserializeBodyStructure(bodyStructureBytes, size, accountID, mailboxID, uid, contentHash), nil
}

func (db *Database) GetMessagesByFlag(ctx context.Context, mailboxID int64, flag imap.Flag) ([]Message, error) {
	// Convert the IMAP flag to its corresponding bitwise value
	bitwiseFlag := FlagToBitwise(flag)

	// Use a unified ROW_NUMBER() CTE instead of a correlated COUNT(*) subquery.
	// While a correlated count is fast for 1-2 rows, fetching 50,000 flagged messages
	// forces Postgres to execute COUNT(*) 50,000 times, causing massive O(N^2) timeouts.
	rows, err := db.GetReadPoolWithContext(ctx).Query(ctx, `
		SELECT
			m.id, m.account_id, m.uid, m.mailbox_id, m.content_hash, m.s3_domain, m.s3_localpart, m.uploaded, COALESCE(ms.flags, 0) as flags, COALESCE(ms.custom_flags, '[]'::jsonb) as custom_flags,
			m.internal_date, m.size, m.created_modseq, ms.updated_modseq, m.expunged_modseq,
			0 as seqnum,
			ms.flags_changed_at, m.subject, m.sent_date, m.sent_utc_offset, m.sent_date_unknown IS TRUE, m.message_id, m.in_reply_to, m.recipients_json
		FROM messages m
		LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
		WHERE m.mailbox_id = $1 AND (ms.flags & $2) != 0 AND m.expunged_at IS NULL
		ORDER BY m.uid
	`, mailboxID, bitwiseFlag)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// Use scanMessages helper which correctly handles all fields including custom_flags
	messages, err := scanMessages(rows, false)
	if err != nil {
		return nil, fmt.Errorf("GetMessagesByFlag: failed to scan messages: %w", err)
	}

	if err := db.HydrateMessageSequences(ctx, mailboxID, messages); err != nil {
		return nil, err
	}
	return messages, nil
}

// MessageUIDSeq holds the UID and sequence number of a message, used for
// lightweight operations like EXPUNGE that do not need full message data.
type MessageUIDSeq struct {
	UID imap.UID
	Seq uint32
}

// GetDeletedMessageUIDsAndSeqs efficiently retrieves only UIDs and sequence numbers
// for messages with the \Deleted flag, optimized for EXPUNGE operations.
// This avoids fetching unnecessary columns like body_structure and recipients_json.
// A non-nil restrict limits the result to that UID set (UID EXPUNGE); nil means
// every \Deleted message (EXPUNGE). Its wildcards use the highest live UID from the
// same snapshot as the deleted messages, including an undeleted tail.
func (db *Database) GetDeletedMessageUIDsAndSeqs(ctx context.Context, mailboxID int64, restrict *imap.UIDSet) ([]MessageUIDSeq, error) {
	var uidSet imap.UIDSet
	if restrict != nil {
		uidSet = *restrict
		if len(uidSet) == 0 {
			return nil, nil
		}
	}
	dynamic := uidSet.Dynamic()
	lastUIDCol := ""
	if dynamic {
		lastUIDCol = `, (SELECT uid FROM messages
			WHERE mailbox_id = $1 AND expunged_at IS NULL
			ORDER BY uid DESC LIMIT 1)`
	}
	// Use unified ROW_NUMBER() CTE instead of a correlated subquery for sequence mapping
	// to prevent massive O(N^2) timeouts if a user attempts to bulk-delete thousands of messages.
	rows, err := db.GetReadPoolWithContext(ctx).Query(ctx, `
		WITH numbered AS (
			SELECT uid, ROW_NUMBER() OVER(ORDER BY uid) as seqnum
			FROM messages
			WHERE mailbox_id = $1 AND expunged_at IS NULL
		)
		SELECT m.uid, n.seqnum`+lastUIDCol+`
		FROM messages m
		JOIN numbered n ON m.uid = n.uid
		LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
		WHERE m.mailbox_id = $1 AND (ms.flags & $2) != 0 AND m.expunged_at IS NULL
		ORDER BY m.uid
	`, mailboxID, FlagToBitwise(imap.FlagDeleted))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []MessageUIDSeq
	resolved := false
	for rows.Next() {
		var entry MessageUIDSeq
		var err error
		if dynamic {
			var lastUID imap.UID
			err = rows.Scan(&entry.UID, &entry.Seq, &lastUID)
			if err == nil && !resolved {
				uidSet = resolveUIDSetWildcards(uidSet, lastUID)
				resolved = true
			}
		} else {
			err = rows.Scan(&entry.UID, &entry.Seq)
		}
		if err != nil {
			return nil, err
		}
		if restrict != nil && !uidSet.Contains(entry.UID) {
			continue
		}
		results = append(results, entry)
	}

	return results, rows.Err()
}

// WarmupObject is a body the cache warmup may fetch: the S3 object its message row points
// at, and the message's size, so the warmup can pass over a body the cache would refuse
// without downloading it.
type WarmupObject struct {
	ContentObject
	Size int64
}

// GetRecentMessagesForWarmup fetches the most recent messages from specified mailboxes for cache warming.
// Returns a map of mailboxName -> the bodies of up to messageCount of its most recent uploaded messages.
// Each body is the S3 object its message row points at, under the address it was stored with, which is
// not the account's primary address once that has changed. A message whose upload is still pending is
// left out: its body is not in S3 yet, and the uploader moves it into its node's cache once uploaded.
func (db *Database) GetRecentMessagesForWarmup(ctx context.Context, AccountID int64, mailboxNames []string, messageCount int) (map[string][]WarmupObject, error) {
	if messageCount <= 0 {
		return make(map[string][]WarmupObject), nil
	}

	// Check if account has any mailboxes - skip warmup for new accounts to avoid noise
	mailboxCount, err := db.GetMailboxesCount(ctx, AccountID)
	if err != nil {
		return nil, fmt.Errorf("failed to count mailboxes: %w", err)
	}
	if mailboxCount == 0 {
		// New account with no mailboxes yet - skip warmup silently
		return make(map[string][]WarmupObject), nil
	}

	result := make(map[string][]WarmupObject)

	for _, mailboxName := range mailboxNames {
		mailbox, err := db.GetMailboxByName(ctx, AccountID, mailboxName)
		if err != nil {
			logger.Debug("WarmUp: failed to get mailbox", "mailbox", mailboxName, "account_id", AccountID, "err", err)
			continue // Skip this mailbox if not found
		}

		// The most recent uploaded messages by UID, which the (mailbox_id, uid) index
		// returns in order, instead of sorting the mailbox by internal_date.
		rows, err := db.GetReadPoolWithContext(ctx).Query(ctx, `
			SELECT s3_domain, s3_localpart, content_hash, size
			FROM messages
			WHERE mailbox_id = $1 AND expunged_at IS NULL AND uploaded = TRUE
			ORDER BY uid DESC
			LIMIT $2`, mailbox.ID, messageCount)
		if err != nil {
			logger.Debug("WarmUp: failed to get recent messages", "mailbox", mailboxName, "account_id", AccountID, "err", err)
			continue
		}
		objects, err := pgx.CollectRows(rows, pgx.RowToStructByPos[WarmupObject])
		if err != nil {
			logger.Debug("WarmUp: failed to read recent messages", "mailbox", mailboxName, "account_id", AccountID, "err", err)
			continue
		}

		if len(objects) > 0 {
			result[mailboxName] = objects
			logger.Debug("WarmUp: prepared cache objects", "mailbox", mailboxName, "account_id", AccountID, "count", len(objects))
		}
	}

	return result, nil
}

// HydrateMessageSequences takes a slice of messages and dynamically maps their IMAP sequence numbers (Seq)
// using a highly optimized O(1) Index-Only streaming pass through the database, rather than O(K*N) subqueries.
func (db *Database) HydrateMessageSequences(ctx context.Context, mailboxID int64, messages []Message) error {
	return hydrateSequencesCore(ctx, db, mailboxID, messages,
		func(m *Message) uint32 { return uint32(m.UID) },
		func(m *Message, seq uint32) { m.Seq = seq },
	)
}

// HydrateSearchMessageSequences works the same as HydrateMessageSequences but operates
// on the lightweight SearchMessageResult struct.
func (db *Database) HydrateSearchMessageSequences(ctx context.Context, mailboxID int64, messages []SearchMessageResult) error {
	return hydrateSequencesCore(ctx, db, mailboxID, messages,
		func(m *SearchMessageResult) uint32 { return uint32(m.UID) },
		func(m *SearchMessageResult, seq uint32) { m.Seq = seq },
	)
}

// hydrateChunkSequences assigns sequence numbers to one chunk of a chunked scan.
// anchorSeq is the sequence number of anchorUID, the last message of the preceding
// chunk; it is 0 for the first chunk, which has nothing to count from and so falls back
// to a full hydration.
//
// A sequence number is a rank, so deriving one always means counting the live messages
// that precede it. Counting from the start of the mailbox for every chunk makes a
// whole-mailbox fetch O(N^2/chunk). Counting from the previous chunk instead confines
// each scan to the UIDs that chunk spans: the windows are disjoint, so the chunks
// together cost a single pass over the mailbox.
//
// Carrying the anchor forward also keeps one FETCH response internally consistent. A
// concurrent expunge no longer renumbers the chunks still to come, which is what
// RFC 3501 §7.4.1 requires when it forbids reporting expunges during a fetch. In a
// view (WithSeqView) the count includes the messages the view still holds.
func (db *Database) hydrateChunkSequences(ctx context.Context, mailboxID int64, messages []Message, anchorUID, anchorSeq uint32) error {
	if anchorSeq == 0 {
		return db.HydrateMessageSequences(ctx, mailboxID, messages)
	}

	wanted := make(map[uint32]*Message, len(messages))
	var maxUID uint32
	for i := range messages {
		uid := uint32(messages[i].UID)
		if uid > maxUID {
			maxUID = uid
		}
		wanted[uid] = &messages[i]
	}

	args := []any{mailboxID, int64(anchorSeq), int64(anchorUID), int64(maxUID)}
	viewParam := ""
	if view := seqViewOf(ctx); view > 0 {
		args = append(args, int64(view))
		viewParam = "$5"
	}
	rows, err := db.GetReadPoolWithContext(ctx).Query(ctx, `
		SELECT uid, $2::bigint + ROW_NUMBER() OVER(ORDER BY uid)
		FROM `+seqCountedRows("$1", viewParam, "uid > $3 AND uid <= $4", "ASC", "")+` counted
	`, args...)
	if err != nil {
		return fmt.Errorf("failed to query sequence window after uid %d: %w", anchorUID, err)
	}
	defer rows.Close()

	for rows.Next() {
		var uid, seq int64
		if err := rows.Scan(&uid, &seq); err != nil {
			return fmt.Errorf("failed to scan sequence window: %w", err)
		}
		// The window also covers messages this chunk did not ask for; they are only
		// here to be counted.
		if msg, ok := wanted[uint32(uid)]; ok {
			msg.Seq = uint32(seq)
		}
	}

	return rows.Err()
}

func hydrateSequencesCore[T any](
	ctx context.Context,
	db *Database,
	mailboxID int64,
	messages []T,
	getUID func(*T) uint32,
	setSeq func(*T, uint32),
) error {
	if len(messages) == 0 {
		return nil
	}

	interestedUIDs := make(map[uint32]*T, len(messages))
	var uids []int64
	var minUID, maxUID uint32 = 0xFFFFFFFF, 0

	for i := range messages {
		uid := getUID(&messages[i])
		if uid < minUID {
			minUID = uid
		}
		if uid > maxUID {
			maxUID = uid
		}
		interestedUIDs[uid] = &messages[i]
		uids = append(uids, int64(uid))
	}

	var uidNext uint32

	// Fetch mailbox stats for bidirectional sweep decision.
	// On deadlock/lock timeout, gracefully fall back to forward sweep.
	err := InReadSavepoint(ctx, func(spCtx context.Context) error {
		return db.readQuerier(spCtx).QueryRow(spCtx, `
			SELECT COALESCE(highest_uid, 1)
			FROM mailboxes
			WHERE id = $1
		`, mailboxID).Scan(&uidNext)
	})

	useForwardSweep := true // Default to forward sweep
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Mailbox doesn't exist - this is a real error
			return fmt.Errorf("mailbox %d not found for sequence hydration", mailboxID)
		}
		if errors.Is(err, ErrReadSnapshotAborted) {
			return err
		}
		// On deadlock or other transient errors, fall back to forward sweep
		// This prevents test flakiness during concurrent execution
		uidNext = maxUID + 1
	} else {
		// Bidirectional Sweep Sequence Hydration
		// Determine whether a forward sweep or backward sweep is more efficient
		// by estimating which boundary the requested UIDs are closer to.
		// We compare the UID range position against the mailbox midpoint.
		midpoint := uidNext / 2

		// Use the minimum requested UID to determine direction:
		// If min requested UID is in first half, scan forward; otherwise scan backward
		useForwardSweep = minUID <= midpoint
	}

	// $3 bounds the sweep's UIDs. In a view (WithSeqView) the messages it still holds
	// are counted too.
	args := []any{mailboxID, uids, int64(maxUID)}
	viewParam := ""
	if view := seqViewOf(ctx); view > 0 {
		args = append(args, int64(view))
		viewParam = "$4"
	}

	var query string
	if useForwardSweep {
		// Forward Sweep (Faster for older messages)
		query = `
			WITH all_uids AS (
				SELECT uid, ROW_NUMBER() OVER(ORDER BY uid) as seqnum
				FROM ` + seqCountedRows("$1", viewParam, "uid <= $3", "ASC", "") + ` counted
			)
			SELECT a.uid, a.seqnum
			FROM all_uids a
			JOIN unnest($2::bigint[]) t(uid) ON a.uid = t.uid
		`
	} else {
		// Backward Sweep (Faster for recent messages, utilizing exact live count)
		query = `
			WITH counted_total AS (
				SELECT COUNT(*)::int as cnt
				FROM ` + seqCountedRows("$1", viewParam, "", "", "") + ` counted
			),
			all_uids AS (
				SELECT uid, (SELECT cnt FROM counted_total) - ROW_NUMBER() OVER(ORDER BY uid DESC) + 1 as seqnum
				FROM ` + seqCountedRows("$1", viewParam, "uid >= $3", "DESC", "") + ` counted
			)
			SELECT a.uid, a.seqnum
			FROM all_uids a
			JOIN unnest($2::bigint[]) t(uid) ON a.uid = t.uid
		`
		args[2] = int64(minUID)
	}

	rows, err := db.readQuerier(ctx).Query(ctx, query, args...)

	if err != nil {
		return fmt.Errorf("failed to query sequence streams: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var uid int64
		var seq int64
		if err := rows.Scan(&uid, &seq); err != nil {
			return fmt.Errorf("failed to scan sequence stream: %w", err)
		}
		if msgPtr, ok := interestedUIDs[uint32(uid)]; ok {
			setSeq(msgPtr, uint32(seq))
		}
	}

	return rows.Err()
}

// CountMessageIDsPresent returns how many of the given message ids currently exist in the
// messages table. It backs the resolution of an ambiguous commit of a COPY, MOVE or insert:
// the new rows carry BIGSERIAL primary keys, which are present if and only if the inserting
// transaction committed and are never reissued to a concurrent writer, so the count answers
// "did that write land?" exactly. Callers compare the count against len(ids): equal means committed,
// zero means rolled back (the INSERT is atomic, so a partial count cannot occur for a
// single operation).
func (db *Database) CountMessageIDsPresent(ctx context.Context, ids []int64) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var count int
	err := db.GetReadPoolWithContext(ctx).QueryRow(ctx,
		`SELECT count(*) FROM messages WHERE id = ANY($1)`, ids).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count message ids: %w", err)
	}
	return count, nil
}
