package db

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migadu/go-imap"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/metrics"
)

const (
	// MaxSearchResults is the default limit for SEARCH/SORT operations returning message metadata
	// This includes full Message structs (subjects, recipients, body_structure, etc) but NOT message bodies
	// Estimated ~2KB per message: 100k messages = ~200MB of memory for results
	// IMAP FETCH is NOT limited by this - it uses GetMessagesByNumSet() which has no limit
	// SEARCH ALL is also exempted from this limit to avoid breaking clients like imapsync
	MaxSearchResults = 100000
)

// ErrSearchTooManyResults means a complete SEARCH/SORT result exceeds the
// default safety cap. Explicit caller limits are pages and do not return it.
var ErrSearchTooManyResults = errors.New("search matches too many messages")

// buildSearchCriteria builds the SQL WHERE clause for the search criteria
func (db *Database) buildSearchCriteria(criteria *imap.SearchCriteria, paramPrefix string, paramCounter *int) (string, pgx.NamedArgs, error) {
	return db.buildSearchCriteriaWithPrefix(criteria, paramPrefix, paramCounter, "m")
}

// isCriteriaSearchAll checks if the search criteria is effectively a "SEARCH ALL" command,
// i.e., it has no filtering conditions and will match all messages in the mailbox.
func isCriteriaSearchAll(criteria *imap.SearchCriteria) bool {
	if criteria == nil {
		return true
	}

	// Check if all fields are empty/default
	return len(criteria.SeqNum) == 0 &&
		len(criteria.UID) == 0 &&
		criteria.Since.IsZero() &&
		criteria.Before.IsZero() &&
		criteria.SentSince.IsZero() &&
		criteria.SentBefore.IsZero() &&
		len(criteria.Header) == 0 &&
		len(criteria.Body) == 0 &&
		len(criteria.Text) == 0 &&
		len(criteria.Flag) == 0 &&
		len(criteria.NotFlag) == 0 &&
		criteria.Larger == 0 &&
		criteria.Smaller == 0 &&
		len(criteria.Not) == 0 &&
		len(criteria.Or) == 0 &&
		criteria.ModSeq == nil
}

// buildSearchCriteriaWithPrefix builds the SQL WHERE clause with configurable table prefix
func (db *Database) buildSearchCriteriaWithPrefix(criteria *imap.SearchCriteria, paramPrefix string, paramCounter *int, tablePrefix string) (string, pgx.NamedArgs, error) {
	return db.buildSearchCriteriaTree(criteria, paramPrefix, paramCounter, tablePrefix, nil)
}

// buildSearchCriteriaTree is buildSearchCriteriaWithPrefix with a choice of how full-text
// leaves are tested. With hits nil they test the per-message messages_fts_v2 join
// (ftsScopedJoin); with hits set they test a precomputed match set instead (see ftsHitSets),
// and the query must join hits' sets in place of the FTS table.
func (db *Database) buildSearchCriteriaTree(criteria *imap.SearchCriteria, paramPrefix string, paramCounter *int, tablePrefix string, hits *ftsHitSets) (string, pgx.NamedArgs, error) {
	var conditions []string
	args := pgx.NamedArgs{}

	nextParam := func() string {
		*paramCounter++
		return fmt.Sprintf("%s%d", paramPrefix, *paramCounter)
	}

	// For SeqNum - use seqnum column with appropriate prefix
	seqColumn := "seqnum"
	if tablePrefix != "" {
		seqColumn = tablePrefix + ".seqnum"
	}
	for _, seqSet := range criteria.SeqNum {
		seqCond, seqArgs, err := buildNumSetCondition(seqSet, seqColumn, paramPrefix, paramCounter)
		if err != nil {
			return "", nil, fmt.Errorf("failed to build SeqNum condition: %w", err)
		}
		maps.Copy(args, seqArgs)
		conditions = append(conditions, seqCond)
	}

	// For UID
	uidColumn := fmt.Sprintf("%s.uid", tablePrefix)
	if tablePrefix == "" {
		uidColumn = "uid"
	}
	for _, uidSet := range criteria.UID {
		uidCond, uidArgs, err := buildNumSetCondition(uidSet, uidColumn, paramPrefix, paramCounter)
		if err != nil {
			return "", nil, fmt.Errorf("failed to build UID condition: %w", err)
		}
		maps.Copy(args, uidArgs)
		conditions = append(conditions, uidCond)
	}

	// Date filters
	datePrefix := tablePrefix
	if tablePrefix == "" {
		datePrefix = ""
	} else {
		datePrefix = tablePrefix + "."
	}

	// go-imap passes a search <date> as midnight UTC of that day, and ON / SENTON d as
	// Since = d, Before = d + 24h. RFC 9051 §6.4.4: SINCE is "within or later than the
	// specified date" (>= its midnight), BEFORE "earlier than the specified date" (< its
	// midnight: a message at exactly that midnight is within the day, not before it).
	if !criteria.Since.IsZero() {
		param := nextParam()
		args[param] = criteria.Since
		conditions = append(conditions, fmt.Sprintf("%sinternal_date >= @%s", datePrefix, param))
	}
	if !criteria.Before.IsZero() {
		param := nextParam()
		args[param] = criteria.Before
		conditions = append(conditions, fmt.Sprintf("%sinternal_date < @%s", datePrefix, param))
	}
	// SENTSINCE / SENTBEFORE compare the day of the Date: header in its own zone (#867), and
	// match only a message that has one (#1118). The test looks the row up by its id, which
	// is ambiguous unqualified in the legacy seqnum statement (message_seqs has one too);
	// that statement passes no prefix, but it too names its messages row m.
	sentAlias := tablePrefix
	if sentAlias == "" {
		sentAlias = "m"
	}
	if !criteria.SentSince.IsZero() {
		conditions = append(conditions, sentDayCond(sentAlias, ">=", criteria.SentSince, args, nextParam))
	}
	if !criteria.SentBefore.IsZero() {
		conditions = append(conditions, sentDayCond(sentAlias, "<", criteria.SentBefore, args, nextParam))
	}
	if !criteria.SentSince.IsZero() || !criteria.SentBefore.IsZero() {
		conditions = append(conditions, sentDateKnownCond(sentAlias))
	}

	// Message size
	if criteria.Larger > 0 {
		param := nextParam()
		args[param] = criteria.Larger
		conditions = append(conditions, fmt.Sprintf("%ssize > @%s", datePrefix, param))
	}
	if criteria.Smaller > 0 {
		param := nextParam()
		args[param] = criteria.Smaller
		conditions = append(conditions, fmt.Sprintf("%ssize < @%s", datePrefix, param))
	}

	// Body full-text search
	// Note: text_body_tsv is in messages_fts_v2, which is only joined in the complex query paths
	for _, bodyCriteria := range criteria.Body {
		if hits != nil {
			conditions = append(conditions, hits.leaf(bodyCriteria, args, nextParam))
			continue
		}
		param := nextParam()
		args[param] = bodyCriteria
		// Handle case where FTS data may be cleaned up (text_body_tsv is NULL)
		// This ensures search still works but returns no results for cleaned messages
		// Note: This column is in messages_fts_v2, only joined in complex query
		conditions = append(conditions, fmt.Sprintf("text_body_tsv IS NOT NULL AND text_body_tsv @@ plainto_tsquery('simple', @%s)", param))
	}
	// Text search - searches both headers and body (RFC 3501: TEXT matches header or body)
	// We search:
	//   1. text_body_tsv (FTS index on message body in messages_fts_v2)
	//   2. Dedicated columns: subject, from/to/cc sort columns (indexed in messages table)
	//
	// Note: headers_tsv was removed in migration 000030 because all searchable headers
	// (From/To/Cc/Subject) have dedicated indexed columns. The headers_tsv index was
	// 7.5 GB (vs text_body_tsv at 1.2 GB) and caused 12+ second UPDATE queries.
	for _, textCriteria := range criteria.Text {
		var bodyCond string
		if hits != nil {
			bodyCond = hits.leaf(textCriteria, args, nextParam)
		} else {
			param := nextParam()
			args[param] = textCriteria
			bodyCond = fmt.Sprintf("text_body_tsv IS NOT NULL AND text_body_tsv @@ plainto_tsquery('simple', @%s)", param)
		}
		termParam := nextParam()
		args[termParam] = strings.ToLower(textCriteria)

		// Search across: body FTS, subject column, and recipient sort columns
		// Note: text_body_tsv is in messages_fts_v2 (complex query only)
		conditions = append(conditions, fmt.Sprintf("((%s) OR %s)",
			bodyCond, headerSubstringCond(datePrefix, "@"+termParam)))
	}

	// State prefix for fields moved to message_state
	statePrefix := ""
	if tablePrefix == "m" {
		statePrefix = "ms."
	} else if tablePrefix != "" {
		statePrefix = tablePrefix + "."
	}

	// Flags - inline the flag bitmasks to allow Postgres to use partial indexes natively
	// (e.g. idx_message_state_first_unseen) instead of parameterized variables that defeat the query planner
	for _, flag := range criteria.Flag {
		bitwise := FlagToBitwise(flag)
		if bitwise != 0 {
			conditions = append(conditions, fmt.Sprintf("(%sflags & %d) != 0", statePrefix, bitwise))
		} else {
			param := nextParam()
			args[param] = string(flag)
			conditions = append(conditions, fmt.Sprintf("%scustom_flags @> jsonb_build_array(@%s::text)", statePrefix, param))
		}
	}
	// message_state is LEFT JOINed, and a message an older build left without a state row
	// has no flags and no keywords (every read returns it as COALESCE(ms.flags, 0)), so the
	// negated forms must match it: a bare (ms.flags & N) = 0 is NULL for it and would drop
	// the message (#1899). The positive forms stay strict, NULL acting as FALSE in WHERE,
	// and the NOT below turns a NULL operand into FALSE before negating it.
	for _, flag := range criteria.NotFlag {
		bitwise := FlagToBitwise(flag)
		if bitwise != 0 {
			conditions = append(conditions, fmt.Sprintf("(%[1]sflags IS NULL OR (%[1]sflags & %[2]d) = 0)", statePrefix, bitwise))
		} else {
			param := nextParam()
			args[param] = string(flag)
			conditions = append(conditions, fmt.Sprintf("(%[1]scustom_flags IS NULL OR NOT (%[1]scustom_flags @> jsonb_build_array(@%[2]s::text)))", statePrefix, param))
		}
	}

	// MODSEQ filtering (CONDSTORE extension - RFC 7162)
	// Search for messages with MODSEQ >= specified value
	if criteria.ModSeq != nil {
		param := nextParam()
		args[param] = criteria.ModSeq.ModSeq
		// MODSEQ is the maximum of created_modseq, updated_modseq, and expunged_modseq
		// GREATEST returns the largest non-NULL value
		conditions = append(conditions, fmt.Sprintf(
			"GREATEST(%screated_modseq, COALESCE(%supdated_modseq, 0), COALESCE(%sexpunged_modseq, 0)) >= @%s",
			datePrefix, statePrefix, datePrefix, param))
	}

	// Header conditions
	for _, header := range criteria.Header {
		lowerValue := strings.ToLower(header.Value)
		// A field name is printable US-ASCII (RFC 5322 §2.2): fold its ASCII
		// letters only. strings.ToLower maps U+0130 to "i" and U+212A to "k",
		// turning a name no message can have into Message-ID or In-Reply-To.
		lowerKey := lowerASCII(header.Key)
		if header.Value == "" {
			// RFC 9051 §6.4.4 / §7.5.2: an absent Subject: header makes the ENVELOPE
			// SUBJECT member NIL, whereas a present Subject: (even empty) is a string.
			// SUBJECT "" (IsHeader == false) therefore shares Subject: header presence.
			if bit, supported := helpers.HeaderPresenceBit(lowerKey); supported && (header.IsHeader || lowerKey == "subject") {
				param := nextParam()
				args[param] = ""
				old := emptyHeaderLegacyCond(datePrefix, lowerKey, "@"+param)
				conditions = append(conditions, fmt.Sprintf("CASE WHEN %sheader_presence IS NULL THEN (%s) ELSE (%sheader_presence & %d) <> 0 END", datePrefix, old, datePrefix, bit))
				continue
			}
			if lowerKey == "from" || lowerKey == "to" || lowerKey == "cc" {
				param := nextParam()
				args[param] = ""
				old := addressHeaderCond(datePrefix, lowerKey, "@"+param)
				known := nonEmptyAddressHeaderCond(datePrefix, lowerKey, "@"+param)
				conditions = append(conditions, fmt.Sprintf("CASE WHEN %sheader_presence IS NULL THEN (%s) ELSE (%s) END", datePrefix, old, known))
				continue
			}
		}
		switch lowerKey {
		case "subject":
			param := nextParam()
			args[param] = lowerValue
			conditions = append(conditions, substringCond(fmt.Sprintf("LOWER(%ssubject)", datePrefix), "@"+param))
		case "message-id":
			// Canonical single-ID messages store NULL in message_id_raw and serve whole
			// bracketed-ID searches via idx_messages_message_id; messages with comments,
			// empty/malformed values, quoted local-parts, domain-literal brackets, or
			// multiple Message-ID fields store unfolded field text in message_id_raw
			// (indexed via idx_messages_mailbox_message_id_raw) (#529).
			if strings.ContainsAny(lowerValue, "\r\n") {
				conditions = append(conditions, "FALSE")
				break
			}
			if id, ok := wholeMessageIDTerm(lowerValue); ok {
				eqParam := nextParam()
				args[eqParam] = id
				rawParam := nextParam()
				args[rawParam] = lowerValue
				conditions = append(conditions, fmt.Sprintf(
					"((%smessage_id_raw IS NULL AND LOWER(%smessage_id) = @%s) OR (%smessage_id_raw IS NOT NULL AND %s))",
					datePrefix, datePrefix, eqParam,
					datePrefix, substringCond(fmt.Sprintf("LOWER(%smessage_id_raw)", datePrefix), "@"+rawParam)))
				break
			}
			param := nextParam()
			args[param] = lowerValue
			rawOrNormalized := fmt.Sprintf("COALESCE(LOWER(%smessage_id_raw), %s)", datePrefix, messageIDFieldExpr(datePrefix+"message_id"))
			// Absent headers (message_id_raw IS NULL and synthetic message_id) yield NULL; turn into FALSE before NOT/OR.
			conditions = append(conditions, "COALESCE("+substringCond(rawOrNormalized, "@"+param)+", FALSE)")
		case "in-reply-to", "references":
			// Both headers hold message IDs, which threading clients search with
			// the angle brackets they are written with. The columns store the IDs
			// without brackets, separated by single spaces (in_reply_to from
			// migration 000001, "references" from 000036), so the term is matched
			// against the bracketed list rebuilt from them (msgIDListExpr).
			column := datePrefix + "in_reply_to"
			if lowerKey == "references" {
				column = datePrefix + `"references"`
			}
			param := nextParam()
			args[param] = lowerValue
			// An absent header yields NULL; turn it into FALSE before NOT/OR.
			conditions = append(conditions, "COALESCE("+substringCond(msgIDListExpr(column), "@"+param)+", FALSE)")
		case "from", "to", "cc":
			// Match the first address's sort columns and this header's extra section.
			param := nextParam()
			args[param] = lowerValue
			conditions = append(conditions, addressHeaderCond(datePrefix, lowerKey, "@"+param))
		case "bcc", "reply-to", "sender":
			// No dedicated columns: recipients_json holds every address of these
			// headers, typed by header name and in its original case. The term is a
			// substring of one address, display name or group name of that header,
			// compared case-insensitively. JSONB containment compared the whole address,
			// case-sensitively. These are rare searches; like References they are
			// filtered from the mailbox's rows (recipients_json is deliberately
			// not in idx_messages_mailbox_headers_v2).
			typeParam := nextParam()
			args[typeParam] = lowerKey
			param := nextParam()
			args[param] = lowerValue
			conditions = append(conditions, fmt.Sprintf(
				"EXISTS (SELECT 1 FROM jsonb_array_elements(%srecipients_json) r WHERE r->>'type' = @%s AND (%s OR %s OR %s))",
				datePrefix, typeParam,
				substringCond("LOWER(r->>'email')", "@"+param),
				substringCond("LOWER(r->>'name')", "@"+param),
				substringCond("LOWER(r->>'group')", "@"+param)))
		default:
			// HEADER search on a header without a dedicated, indexed column
			// (e.g. List-ID, X-*). Sora stores no raw-header representation to
			// query, so these match nothing. All commonly-searched headers
			// (From/To/Cc/Subject/Message-ID/In-Reply-To/References) are handled
			// above via dedicated columns. Return FALSE to match nothing.
			conditions = append(conditions, "FALSE")
			logger.Debug("HEADER search on non-indexed header returns no results",
				"header", lowerKey, "value", lowerValue)
		}
	}

	// Recursive NOT
	for _, notCriteria := range criteria.Not {
		subCond, subArgs, err := db.buildSearchCriteriaTree(&notCriteria, paramPrefix, paramCounter, tablePrefix, hits)
		if err != nil {
			return "", nil, err
		}
		maps.Copy(args, subArgs)
		// A criterion is matched or not: a leaf that is NULL for a message (a flag of a
		// message without a state row, an absent header) does not match it, so NOT must
		// match it rather than propagate the NULL.
		conditions = append(conditions, fmt.Sprintf("NOT COALESCE((%s), FALSE)", subCond))
	}

	// Recursive OR
	for _, orPair := range criteria.Or {
		leftCond, leftArgs, err := db.buildSearchCriteriaTree(&orPair[0], paramPrefix, paramCounter, tablePrefix, hits)
		if err != nil {
			return "", nil, err
		}
		rightCond, rightArgs, err := db.buildSearchCriteriaTree(&orPair[1], paramPrefix, paramCounter, tablePrefix, hits)
		if err != nil {
			return "", nil, err
		}

		maps.Copy(args, leftArgs)
		maps.Copy(args, rightArgs)

		conditions = append(conditions, fmt.Sprintf("(%s OR %s)", leftCond, rightCond))
	}

	finalCondition := "1=1"
	if len(conditions) > 0 {
		finalCondition = strings.Join(conditions, " AND ")
	}

	return finalCondition, args, nil
}

// SORT and THREAD collate strings with i;unicode-casemap (RFC 5256 §7, RFC 5957 §7): each
// string is prepared by titlecasing every code point and then fully decomposing it
// ("effectively Normalization Form KD"), and the prepared strings are compared as i;octet
// (RFC 5051 §2). The string keys are therefore sorted on a prepared expression under
// octetCollation, never under the database's default collation, which may ignore
// punctuation or rank "É" next to "E". The expressions only read the stored columns, so
// the WHERE side and its indexes are unchanged; SORT already sorts a mailbox's rows in
// memory.

// octetCollation compares UTF-8 strings octet by octet, which is code point order.
const octetCollation = ` COLLATE "C"`

// subjectCasemapKey is the i;unicode-casemap form of a subject_sort column. That column
// holds the base subject uppercased by strings.ToUpper (helpers.NormalizeSubjectForSort),
// and the titlecase of an uppercase letter is the letter itself except for the four
// digraphs DŽ, LJ, NJ and DZ, which the translate maps to their titlecase forms (RFC 5051's
// own example: U+01C4 becomes U+0044 U+007A U+030C). The only letters the stored key
// cannot reproduce are the Georgian Mkhedruli ones: they are their own titlecase, but
// strings.ToUpper stored them as Mtavruli. THREAD reads the same expression, so SORT
// (SUBJECT) and THREAD agree on which subjects are equal. addressCasemapKey finishes its
// uppercased value the same way.
func subjectCasemapKey(col string) string {
	return fmt.Sprintf("normalize(translate(%s, '%s', '%s'), NFKD)", col, upperDigraphs, titleDigraphs)
}

// The code points strings.ToUpper can return whose titlecase is another code point, and
// that titlecase, in the same order.
const (
	upperDigraphs = "\u01C4\u01C7\u01CA\u01F1" // DŽ LJ NJ DZ
	titleDigraphs = "\u01C5\u01C8\u01CB\u01F2" // Dž Lj Nj Dz
)

// addressCasemapKey is the i;unicode-casemap form of an expression over the lowercased
// name and address columns (sortColumnsFor). PostgreSQL has no per-code-point titlecase, so
// upper() stands in for it, in RFC 5051's order: case mapping before the compatibility
// decomposition.
//
//   - normalize(NFD) first splits canonical decompositions only, so a precomposed letter
//     is uppercased through its base letter, which even an ASCII-only upper() (a database
//     with LC_CTYPE C) gets right.
//   - upper(), then subjectCasemapKey's digraph translate, so DŽ-type digraphs end up in
//     titlecase.
//   - normalize(NFKD) last, so a compatibility character that decomposes to lowercase
//     letters ("ª", "ℓ", "㎏", mathematical letters) keeps them lowercase, as RFC 5051
//     does. Decomposing it before upper() would uppercase them.
//
// Where upper() is not the titlecase, it follows LC_CTYPE: ICU's full case mapping turns
// "ß" into "SS" and "ﬁ"-type ligatures into two letters, upper() maps the iota subscript
// that NFD splits off Greek vowels to a capital iota and Georgian Mkhedruli to Mtavruli,
// and an ASCII-only upper() leaves lowercase every letter without a canonical
// decomposition (Ø, Ł, Cyrillic, Greek, fullwidth Latin).
func addressCasemapKey(expr string) string {
	return subjectCasemapKey(fmt.Sprintf("upper(normalize(%s, NFD))", expr))
}

// sentDayCond is the SENTSINCE (op ">=") or SENTBEFORE (op "<") test of the Date: header
// "disregarding time and timezone" (RFC 9051 §6.4.4) against day, the searched date as
// midnight UTC. The day meant is the one the header names in its own zone: its wall-clock
// time, sent_date shifted by sent_utc_offset, compared with day as if both were UTC. A row
// without an offset (written before migration 000060) counts as UTC, as it always was.
//
// sent_utc_offset is deliberately not in idx_messages_mailbox_headers_v2, and naming it on
// the messages row would turn every date search back into a heap filter over the whole
// mailbox (the 38 s case in substringCond). No stored offset exceeds maxSentUTCOffset, so a
// message sent further than that from day is decided by sent_date alone, from the index;
// the offset is read by primary key, through message_sent_utc_offset (migration 000060, which
// says why not a subquery), only for the messages in between.
func sentDayCond(alias, op string, day time.Time, args pgx.NamedArgs, nextParam func() string) string {
	band := time.Duration(maxSentUTCOffset) * time.Second
	// Every zone agrees on a match where sent_date op sure holds, and on no match where
	// sent_date op edge fails; only in between does the zone decide.
	sure, edge := day.Add(band), day.Add(-band)
	if op == "<" {
		sure, edge = edge, sure
	}
	dayParam, sureParam, edgeParam := nextParam(), nextParam(), nextParam()
	args[dayParam], args[sureParam], args[edgeParam] = day, sure, edge
	headerTime := fmt.Sprintf("%[1]s.sent_date + make_interval(secs => COALESCE(message_sent_utc_offset(%[1]s.id), 0))", alias)
	return fmt.Sprintf("(%[1]s.sent_date %[2]s @%[3]s OR (%[1]s.sent_date %[2]s @%[4]s AND %[5]s %[2]s @%[6]s))",
		alias, op, sureParam, edgeParam, headerTime, dayParam)
}

// sentDateKnownCond holds for a message that has a Date: header, the only kind the SENTBEFORE,
// SENTON and SENTSINCE keys can match (RFC 9051 §6.4.4: "Messages whose [RFC5322] Date: header
// field ..."). A message without one that parses keeps its INTERNALDATE in sent_date, as SORT
// and THREAD need (RFC 5256 §2.2), and is marked sent_date_unknown (migration 000061); a row
// written before that migration cannot be told apart and still counts as dated.
//
// Like sent_utc_offset (see sentDayCond), sent_date_unknown is not in the header covering
// index, so the test must not read it from the messages row. The partial index (migration
// 000062) permits an anti-join or an indexed lookup. NOT IN can instead rescan a materialized
// ID list per candidate when that set outgrows work_mem. It names the mailbox @mailboxID,
// which every statement that takes search criteria binds.
func sentDateKnownCond(alias string) string {
	return "NOT EXISTS (SELECT 1 FROM messages nd WHERE nd.mailbox_id = @mailboxID AND nd.id = " + alias + ".id AND nd.sent_date_unknown AND nd.expunged_at IS NULL)"
}

// buildSortOrderClause builds an SQL ORDER BY clause from IMAP sort criteria
func (db *Database) buildSortOrderClause(sortCriteria []imap.SortCriterion) string {
	return db.buildSortOrderClauseWithPrefix(sortCriteria, "m")
}

// buildSortOrderClauseWithPrefix builds an SQL ORDER BY clause from IMAP sort criteria with configurable table prefix
func (db *Database) buildSortOrderClauseWithPrefix(sortCriteria []imap.SortCriterion, tablePrefix string) string {
	// Determine column prefix (empty for CTE queries, "m." for regular queries)
	var colPrefix string
	if tablePrefix == "" {
		colPrefix = ""
	} else {
		colPrefix = tablePrefix + "."
	}

	if len(sortCriteria) == 0 {
		return fmt.Sprintf("ORDER BY %suid", colPrefix)
	}

	var orderClauses []string

	for _, criterion := range sortCriteria {
		var direction string
		if criterion.Reverse {
			direction = "DESC"
		} else {
			direction = "ASC"
		}

		var orderField string
		switch criterion.Key {
		case imap.SortKeyArrival:
			orderField = fmt.Sprintf("%sinternal_date", colPrefix)
		case imap.SortKeyDate:
			orderField = fmt.Sprintf("%ssent_date", colPrefix)
		case imap.SortKeySubject:
			orderField = subjectCasemapKey(colPrefix+"subject_sort") + octetCollation
		case imap.SortKeySize:
			orderField = fmt.Sprintf("%ssize", colPrefix)
		case imap.SortKeyDisplayFrom:
			// DISPLAYFROM: the display name, or the address when the name is empty (RFC 5957
			// §3). sortColumnsFor stores a missing name as '', not NULL, hence the NULLIF;
			// the COALESCE also covers a NULL name.
			orderField = addressCasemapKey(fmt.Sprintf("COALESCE(NULLIF(%sfrom_name_sort, ''), %sfrom_email_sort)", colPrefix, colPrefix)) + octetCollation
		case imap.SortKeyFrom:
			// FROM: sort by addr-mailbox (the local part) per RFC 5256 §3, not the
			// full local@domain address. The stored column keeps the full email
			// (DISPLAYFROM needs it); take the local part before the last '@' at sort time.
			orderField = addressCasemapKey(groupAwareAddrMailboxExpr(colPrefix+"from_email_sort", colPrefix+"from_name_sort")) + octetCollation
		case imap.SortKeyDisplayTo:
			// DISPLAYTO: as DISPLAYFROM. to_name_sort is also NULL on rows written before
			// migration 000006.
			orderField = addressCasemapKey(fmt.Sprintf("COALESCE(NULLIF(%sto_name_sort, ''), %sto_email_sort)", colPrefix, colPrefix)) + octetCollation
		case imap.SortKeyTo:
			// TO: sort by addr-mailbox (local part) per RFC 5256 §3.
			orderField = addressCasemapKey(groupAwareAddrMailboxExpr(colPrefix+"to_email_sort", colPrefix+"to_name_sort")) + octetCollation
		case imap.SortKeyCc:
			// CC: sort by addr-mailbox (local part) per RFC 5256 §3.
			// A Cc group's name heads the Cc section of extra_addresses (sortColumnsFor).
			ccGroup := fmt.Sprintf(`split_part(split_part(%sextra_addresses, E'\n', %d), E'\t', 1)`, colPrefix, addressHeaderSection["cc"])
			orderField = addressCasemapKey(groupAwareAddrMailboxExpr(colPrefix+"cc_email_sort", ccGroup)) + octetCollation
		default:
			// If the sort key is not supported, default to uid
			orderField = fmt.Sprintf("%suid", colPrefix)
		}

		orderClauses = append(orderClauses, fmt.Sprintf("%s %s", orderField, direction))
	}
	// The implicit last criterion is the sequence number, ascending, which UIDs follow:
	// "REVERSE only reverses a single criterion, and does not affect the implicit
	// "sequence number" sort criterion" (RFC 5256 §3).
	orderClauses = append(orderClauses, colPrefix+"uid ASC")

	return "ORDER BY " + strings.Join(orderClauses, ", ")
}

// addrMailboxExpr extracts RFC 5256 §3 addr-mailbox (everything preceding the last '@')
// from a stored email sort column so quoted local-parts containing '@' stay intact.
func addrMailboxExpr(col string) string {
	return fmt.Sprintf("CASE WHEN strpos(%[1]s, '@') > 0 THEN left(%[1]s, length(%[1]s) - strpos(reverse(%[1]s), '@')) ELSE %[1]s END", col)
}

// groupAwareAddrMailboxExpr is the RFC 5256 §3 FROM/TO/CC sort key of a header's first
// address: addrMailboxExpr of its email column, or, when that column is empty, the group
// name a leading group start leaves in groupName (see sortColumnsFor; RFC 3501 §7.4.2
// makes the whole name the group start's addr-mailbox). An address always has a non-empty
// email column, and a header without addresses has an empty groupName too, so its key is
// still the empty string. groupName is NULL on rows written before its column existed,
// hence the COALESCE: such rows never stored a group.
func groupAwareAddrMailboxExpr(emailCol, groupName string) string {
	return fmt.Sprintf("CASE WHEN %[1]s = '' THEN COALESCE(%[2]s, '') ELSE %[3]s END", emailCol, groupName, addrMailboxExpr(emailCol))
}

func buildNumSetCondition(numSet imap.NumSet, columnName string, paramPrefix string, paramCounter *int) (string, pgx.NamedArgs, error) {
	args := pgx.NamedArgs{}
	var conditions []string

	nextParam := func() string {
		*paramCounter++
		return fmt.Sprintf("%s%d", paramPrefix, *paramCounter)
	}

	switch s := numSet.(type) {
	case imap.SeqSet:
		for _, r := range s {
			if r.Start == r.Stop {
				param := nextParam()
				args[param] = r.Start
				conditions = append(conditions, fmt.Sprintf("%s = @%s", columnName, param))
			} else {
				startParam := nextParam()
				stopParam := nextParam()
				args[startParam] = r.Start
				args[stopParam] = r.Stop
				conditions = append(conditions, fmt.Sprintf("%s BETWEEN @%s AND @%s", columnName, startParam, stopParam))
			}
		}
	case imap.UIDSet:
		for _, r := range s {
			if r.Start == r.Stop {
				param := nextParam()
				args[param] = r.Start
				conditions = append(conditions, fmt.Sprintf("%s = @%s", columnName, param))
			} else {
				startParam := nextParam()
				stopParam := nextParam()
				args[startParam] = r.Start

				// Handle * wildcard: Stop=0 means "highest UID in mailbox"
				stopValue := r.Stop
				if r.Stop == 0 {
					// For UID ranges, * should be the highest possible UID (MaxUint32)
					// This ensures the range includes all UIDs from Start to the actual highest UID
					stopValue = 4294967295 // MaxUint32
				}
				args[stopParam] = stopValue

				conditions = append(conditions, fmt.Sprintf("%s BETWEEN @%s AND @%s", columnName, startParam, stopParam))
			}
		}
	default:
		return "", nil, fmt.Errorf("unsupported NumSet type: %T", numSet)
	}

	// If no conditions were generated (empty set), return a condition that matches nothing
	if len(conditions) == 0 {
		return "1=0", args, nil
	}

	finalCondition := strings.Join(conditions, " OR ")
	if len(conditions) > 1 {
		finalCondition = "(" + finalCondition + ")"
	}

	return finalCondition, args, nil
}

// needsComplexQuery determines if the search criteria requires one of the full-text
// query shapes (messages_fts_v2), or if we can use the optimized simple query
func (db *Database) needsComplexQuery(criteria *imap.SearchCriteria, orderByClause string) bool {
	// Need complex query for full-text search
	if len(criteria.Body) > 0 || len(criteria.Text) > 0 {
		return true
	}

	// Note: Generic header searches no longer need complex query after headers_tsv removal.
	// They will return FALSE (no matches) per the buildSearchCriteria logic above.
	// All commonly-searched headers have dedicated columns (from/to/cc/subject/etc.)

	// Need complex query for sequence number searches (requires seqnum calculation)
	for _, seqSet := range criteria.SeqNum {
		if len(seqSet) > 0 {
			return true
		}
	}

	// Check nested criteria for Body/Text (in OR and NOT clauses)
	for _, notCriteria := range criteria.Not {
		if db.needsComplexQuery(&notCriteria, orderByClause) {
			return true
		}
	}
	for _, orPair := range criteria.Or {
		if db.needsComplexQuery(&orPair[0], orderByClause) || db.needsComplexQuery(&orPair[1], orderByClause) {
			return true
		}
	}

	// Check if ORDER BY clause requires sequence number complex operations
	// We do NOT check for 'coalesce' or 'json' operations since the Simple Query syntax natively supports them
	if strings.Contains(strings.ToLower(orderByClause), "seqnum") {
		return true
	}

	return false
}

// needsIndexScanBiasBuster checks if the target query contains unstructured text filters
// (header substring tests or FTS) that benefit from Postgres's bitmap heap scanning over
// falling back to a naive backward streaming index scan.
func (db *Database) needsIndexScanBiasBuster(criteria *imap.SearchCriteria) bool {
	if criteria == nil {
		return false
	}
	if len(criteria.Text) > 0 || len(criteria.Body) > 0 || len(criteria.Header) > 0 {
		return true
	}
	for _, notCriteria := range criteria.Not {
		if db.needsIndexScanBiasBuster(&notCriteria) {
			return true
		}
	}
	for _, orPair := range criteria.Or {
		if db.needsIndexScanBiasBuster(&orPair[0]) || db.needsIndexScanBiasBuster(&orPair[1]) {
			return true
		}
	}
	return false
}

// hasNestedFTS reports whether any OR/NOT subtree of the criteria contains a
// full-text (Body/Text) condition. The TEXT UNION rewrite can only split an FTS
// term that appears as a single top-level AND factor; an FTS term buried inside
// OR/NOT cannot be lifted into a UNION branch without changing semantics, so its
// presence disqualifies the rewrite.
func hasNestedFTS(c *imap.SearchCriteria) bool {
	if c == nil {
		return false
	}
	for i := range c.Not {
		if criteriaContainsFTS(&c.Not[i]) {
			return true
		}
	}
	for i := range c.Or {
		if criteriaContainsFTS(&c.Or[i][0]) || criteriaContainsFTS(&c.Or[i][1]) {
			return true
		}
	}
	return false
}

// criteriaContainsFTS reports whether the criteria contains a Body/Text condition
// anywhere (top level or nested).
func criteriaContainsFTS(c *imap.SearchCriteria) bool {
	if c == nil {
		return false
	}
	if len(c.Body) > 0 || len(c.Text) > 0 {
		return true
	}
	return hasNestedFTS(c)
}

// canUseTextUnion reports whether a search is eligible for the TEXT UNION rewrite.
//
// IMAP TEXT search expands to an OR that mixes messages_fts_v2.text_body_tsv (reachable
// only through the content_hash join) with substring filters on messages.* columns. A
// single OR spanning two tables cannot be driven by any one index, so on a large
// mailbox the planner degrades to a full mailbox scan with a per-row probe into
// the FTS table (measured at 24s vs 13.6s for the UNION form). The rewrite splits the
// term into a header branch (an index-only scan of the mailbox's rows on
// idx_messages_mailbox_headers_v2; see substringCond) UNION an indexable body branch (FTS GIN
// on messages_fts_v2) that can be prefiltered per account.
//
// Eligibility is intentionally conservative — exactly one top-level TEXT term, no
// BODY term, and no FTS nested in OR/NOT — so the decomposition is a simple two-branch
// UNION with no disjunction cross-product. Everything else falls back to the existing
// complex-fast path unchanged.
func (db *Database) canUseTextUnion(criteria *imap.SearchCriteria, orderByClause string) bool {
	if criteria == nil {
		return false
	}
	if len(criteria.Text) != 1 || len(criteria.Body) != 0 {
		return false
	}
	if hasNestedFTS(criteria) {
		return false
	}
	if strings.Contains(strings.ToLower(orderByClause), "seqnum") {
		return false
	}
	return true
}

// buildTextSearchBranches binds the arguments for a single IMAP TEXT term, split for the
// UNION rewrite. It returns the header predicate, which matches the messages.* subject and
// sort columns, and the name of the tsquery parameter, from which buildTextUnionQuery builds
// the body branch in whichever shape the mailbox size calls for. Together the two branches
// are semantically identical to the combined OR produced for criteria.Text.
func buildTextSearchBranches(text string, args pgx.NamedArgs, paramPrefix string, paramCounter *int) (headerCond, tsParam string) {
	next := func() string {
		*paramCounter++
		return fmt.Sprintf("%s%d", paramPrefix, *paramCounter)
	}
	tsParam = next()
	args[tsParam] = text
	termParam := next()
	args[termParam] = strings.ToLower(text)

	return headerSubstringCond("m.", "@"+termParam), tsParam
}

// substringCond returns the predicate testing that expr contains the term bound at
// placeholder as a literal substring, which is what IMAP header matching is (RFC 3501
// §6.4.4). It is written as strpos() and never as LIKE, on purpose:
//
// LIKE on these columns is served by the corpus-wide trigram GINs from migration 000034, and
// the planner's GIN cost model is off by three orders of magnitude for them. Measured on the
// production primary on 2026-10-01, cold cache:
//
//	                                   777-row mailbox          534k-row mailbox
//	LIKE via trigram GIN, common term  452,581 pages, 70 s      worse
//	LIKE via trigram GIN, rare term    fast                     3,159 pages, 0.45 s
//	strpos, heap filter                744 pages, 0.26 s        230,370 pages, 38 s
//
// A trigram probe costs cluster-wide matches times trigrams in the pattern (~20 for an
// address) and does not depend on the mailbox at all, so it can never be bounded by the
// owner's data. strpos is not indexable, which forces the planner onto a mailbox index.
// Filtering the heap that way reads ~3.5 KB of row per message, which is the 38 s above;
// idx_messages_mailbox_headers_v2 (migration 000059, replacing 000052's
// idx_messages_mailbox_headers) carries every column the lightweight
// search projection and these predicates reference, so the same statement runs as an Index
// Only Scan over ~200 bytes per message instead (TestHeaderSearchIsIndexOnly). Keep it that
// way: a messages.* column referenced by the lightweight search that is not in the index
// silently turns every header search back into the heap filter
// (TestHeaderIndexCoversLightweightSearch).
//
// strpos also compares literally. LIKE treated % and _ in the term as wildcards and the terms
// were never escaped, so SEARCH SUBJECT "100%" matched every message.
//
// expr must already be lowercased (the *_sort columns are stored lowercased; wrap anything
// else in LOWER()) and the caller binds the lowercased term. A NULL expr yields NULL, which
// WHERE treats as false, exactly as LIKE did.
func substringCond(expr, placeholder string) string {
	return fmt.Sprintf("strpos(%s, %s) > 0", expr, placeholder)
}

// msgIDListExpr rebuilds a message-ID header field from a column that stores its IDs
// without angle brackets, separated by single spaces ("a0@x b1@y" becomes
// "<a0@x> <b1@y>"), lowercased, so a search term written the way the field is, with
// brackets and possibly several IDs, is a substring of it (RFC 3501 §6.4.4). An empty
// column (the header was absent) yields NULL, which matches nothing; an empty term
// then tests for the header's presence, as RFC 9051 §6.4.4 describes.
//
// An id may open with a quoted string holding spaces (helpers.SplitMessageIDs, whose
// rule this is), so a column containing a quote is split with msgIDListTokenRE
// instead; no other column pays for the regex.
func msgIDListExpr(column string) string {
	return fmt.Sprintf(`CASE WHEN strpos(%[1]s, '"') > 0 `+
		`THEN '<' || array_to_string(ARRAY(SELECT t.m[1] FROM regexp_matches(LOWER(%[1]s), '%[2]s', 'g') WITH ORDINALITY AS t(m, n) ORDER BY t.n), '> <') || '>' `+
		`ELSE '<' || replace(LOWER(NULLIF(%[1]s, '')), ' ', '> <') || '>' END`, column, msgIDListTokenRE)
}

// msgIDListTokenRE matches one id of a space-joined list: a quoted string with the
// rest of the id, or a run of non-spaces. An RE with alternation takes the longest
// match, so a quote that never closes is an ordinary character, as in Go.
const msgIDListTokenRE = `"(?:[^"\\]|\\.)*"[^ ]*|[^ ]+`

// messageIDFieldExpr brackets the normalized ID stored by go-message's Header.MessageID.
// The current ingress parser cannot return an ID beginning with '<'; synthetic IDs
// retain their brackets (InsertMessage, syntheticMessageID) and yield NULL here.
// This represents parseable IDs, not raw header presence: CFWS is discarded, and absent,
// empty or unparseable fields all become synthetic IDs. Those remaining RFC 9051 §6.4.4
// search limitations are tracked in #529.
func messageIDFieldExpr(column string) string {
	return fmt.Sprintf(`CASE WHEN left(%[1]s, 1) <> '<' THEN '<' || LOWER(%[1]s) || '>' END`, column)
}

// wholeMessageIDTerm reports whether the lowercased term is one whole msg-id in angle
// brackets, and returns the ID inside them. This preserves the existing indexed lookup
// for ordinary whole-ID terms. A term containing brackets inside a domain literal
// ("<a@[...]>", RFC 5322 §3.6.4) uses substring matching instead. A bracketed term inside
// another ID's domain literal still misses on the equality path, as it did before this
// change; #529 tracks that remaining limitation.
func wholeMessageIDTerm(term string) (string, bool) {
	if len(term) < 3 || term[0] != '<' || term[len(term)-1] != '>' {
		return "", false
	}
	id := term[1 : len(term)-1]
	if strings.ContainsAny(id, "<>[]") {
		return "", false
	}
	return id, true
}

// headerSubstringCond is the TEXT header predicate: the bound term as a substring of any
// searchable header column (subject, the from/to/cc sort columns and every other From/To/Cc
// address in extra_addresses). prefix is the messages table alias with its trailing dot, or
// "" when the columns are unqualified. The result is never NULL (see anyOf).
func headerSubstringCond(prefix, placeholder string) string {
	return anyOf([]string{
		substringCond(fmt.Sprintf("LOWER(%ssubject)", prefix), placeholder),
		substringCond(prefix+"from_email_sort", placeholder),
		substringCond(prefix+"from_name_sort", placeholder),
		substringCond(prefix+"to_email_sort", placeholder),
		substringCond(prefix+"to_name_sort", placeholder),
		substringCond(prefix+"cc_email_sort", placeholder),
		substringCond(prefix+"extra_addresses", placeholder),
	})
}

// anyOf ORs the header predicates and turns a NULL result into FALSE. The columns they read
// are nullable, and a NULL column makes its strpos() NULL: extra_addresses on every row
// written before migration 000059, to_name_sort on every row written before migration
// 000006 (added without a backfill). WHERE drops a NULL just like FALSE, but NOT NULL is
// NULL too, so without this NOT TO and NOT TEXT dropped those rows instead of returning
// them; a NULL column must simply not match.
func anyOf(conds []string) string {
	return "COALESCE(" + strings.Join(conds, " OR ") + ", FALSE)"
}

// addressHeaderSortColumns are the first-address columns of each address header, and
// addressHeaderSection its section of extra_addresses (see extraAddressesSectionSep).
var (
	addressHeaderSortColumns = map[string][]string{
		"from": {"from_email_sort", "from_name_sort"},
		"to":   {"to_email_sort", "to_name_sort"},
		"cc":   {"cc_email_sort"},
	}
	addressHeaderSection = map[string]int{"from": 1, "to": 2, "cc": 3}
)

// addressHeaderCond is the FROM/TO/CC predicate: the bound term as a substring of the
// header's first name or address, or of any other one in its extra_addresses section.
// header is "from", "to" or "cc"; prefix as for headerSubstringCond. A NULL column (see
// anyOf) does not match, so NOT FROM/TO/CC keeps rows written before those columns existed.
func addressHeaderCond(prefix, header, placeholder string) string {
	var conds []string
	for _, col := range addressHeaderSortColumns[header] {
		conds = append(conds, substringCond(prefix+col, placeholder))
	}
	section := fmt.Sprintf(`split_part(%sextra_addresses, E'\n', %d)`, prefix, addressHeaderSection[header])
	conds = append(conds, substringCond(section, placeholder))
	return anyOf(conds)
}

// Sort columns carried through the UNION CTE (in addition to the branch's data
// projection) so the outer ORDER BY, which references the CTE alias f, can sort by
// them. They are not returned to the caller. The lightweight projection omits the
// non-name columns from its data set, so it must carry them here too. Each must appear
// EXACTLY ONCE across (branchSelect + sortColumns) or the CTE gets a duplicate column.
const textUnionSortColumnsLight = "m.internal_date, m.sent_date, m.size, m.subject_sort, m.from_name_sort, m.from_email_sort, m.to_name_sort, m.to_email_sort, m.cc_email_sort, m.extra_addresses"

// buildTextUnionQuery builds the validated TEXT UNION query for an eligible search
// (see canUseTextUnion). branchSelect is the per-branch data projection from messages m
// / message_state ms; sortColumns are the additional messages.* columns the outer ORDER
// BY needs (see textUnionSortColumnsLight); outerSelect is the final projection over the
// deduped CTE alias f (and is where "0 as seqnum" lives). All non-Text criteria are
// built once and replicated into both branches so combined searches (TEXT +
// flags/dates/etc.) stay correct.
//
// prefilterBody selects the body branch's shape, exactly as for a BODY search (see
// ftsCTEThreshold): a large mailbox evaluates the account's matches for the term once and
// joins them in, a small one probes the FTS table per message. Neither wins everywhere.
func (db *Database) buildTextUnionQuery(criteria *imap.SearchCriteria, mailboxID, accountID int64, branchSelect, sortColumns, outerSelect, orderByClause string, resultLimit int, prefilterBody bool, paramCounter *int) (string, pgx.NamedArgs, error) {
	// Base (non-Text) conditions, replicated into both branches. A shallow copy with
	// Text cleared is sufficient: buildSearchCriteriaWithPrefix only reads the criteria.
	base := *criteria
	base.Text = nil
	baseCond, args, err := db.buildSearchCriteriaWithPrefix(&base, paramPrefix, paramCounter, "m")
	if err != nil {
		return "", nil, err
	}

	headerCond, tsParam := buildTextSearchBranches(criteria.Text[0], args, paramPrefix, paramCounter)

	if orderByClause == "" {
		orderByClause = "ORDER BY m.uid DESC"
	}
	// The outer query sorts the (small) deduped CTE, so the bias-buster is applied for
	// parity with the validated query; it is harmless on a CTE with no index to scan.
	outerOrder := orderByClause
	if db.needsIndexScanBiasBuster(criteria) {
		outerOrder = strings.ReplaceAll(outerOrder, "ORDER BY m.uid", "ORDER BY m.uid + 0")
		if outerOrder == orderByClause {
			outerOrder = strings.ReplaceAll(outerOrder, "ORDER BY uid", "ORDER BY uid + 0")
		}
	}
	outerOrder = strings.ReplaceAll(outerOrder, "m.", "f.")

	args["mailboxID"] = mailboxID
	args["accountID"] = accountID

	limitClause := ""
	if resultLimit > 0 {
		limitClause = fmt.Sprintf("LIMIT %d", resultLimit)
	}

	withClause := "WITH "
	bodyJoin := ftsScopedJoin
	bodyCond := fmt.Sprintf("text_body_tsv IS NOT NULL AND text_body_tsv @@ plainto_tsquery('simple', @%s)", tsParam)
	if prefilterBody {
		withClause = "WITH " + ftsHitsCTE("fts_hits", tsParam) + ",\n"
		bodyJoin = "JOIN fts_hits ON fts_hits.content_hash = m.content_hash"
		bodyCond = "TRUE"
	}

	query := fmt.Sprintf(`
		%[9]smatched AS (
			SELECT %[1]s, %[2]s
			FROM messages m
			LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
			WHERE m.mailbox_id = @mailboxID AND m.expunged_at IS NULL AND (%[3]s) AND (%[4]s)
			UNION
			SELECT %[1]s, %[2]s
			FROM messages m
			%[10]s
			LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
			WHERE m.mailbox_id = @mailboxID AND m.expunged_at IS NULL AND (%[3]s) AND (%[5]s)
		)
		SELECT %[6]s
		FROM matched f
		%[7]s
		%[8]s`,
		branchSelect, sortColumns, baseCond, headerCond, bodyCond, outerSelect, outerOrder, limitClause, withClause, bodyJoin)

	return query, args, nil
}

// Projections shared by the two query-shape rewrites (TEXT UNION and the large-mailbox
// FTS prefilter). Both wrap the messages/message_state scan in a CTE and project from it,
// so they need the same pair of column lists; keeping one copy stops them drifting.
//
// Each *_sort column must appear EXACTLY ONCE across (branch select + sort columns) or the
// CTE gets a duplicate column. The branch omits internal_date/sent_date/size from its data
// set, so textUnionSortColumnsLight carries them instead.
const (
	ftsLightBranchSelect = `m.id, m.uid, m.mailbox_id, m.content_hash, m.created_modseq, ms.updated_modseq, m.expunged_modseq`
	ftsLightOuterSelect  = `f.id, f.uid, f.mailbox_id, f.content_hash, f.created_modseq, f.updated_modseq, f.expunged_modseq, 0 as seqnum`
)

// ftsCTEThreshold is the mailbox size at which a body search switches from probing the FTS
// table once per message to evaluating the account's match set once, up front.
//
// Neither shape wins everywhere, and the gap is large in both directions. Measured
// 2026-09-07 on a 1M-body corpus (tasks/fts-per-account-composite-gin.md 5.5), in buffers:
//
//	mailbox 20,000 msgs, common term:  per-message probe 80,418   prefilter 15,517
//	mailbox    525 msgs, common term:  per-message probe     98   prefilter 15,105
//
// The crossover sits roughly where the mailbox's size approaches the account's matching-row
// count. PostgreSQL cannot find it on its own: it does not cost TOAST detoasting inside a
// filter, so it reliably picks the per-message probe -- which is the same plan shape that
// measured 24 s on a large mailbox before this work (see canUseTextUnion).
//
// Only the order of magnitude matters, so a stale cached message count is a fine input, and
// a caller that has no count at all (User API, MULTISEARCH) passes 0 and gets the probe.
const ftsCTEThreshold = 10000

// canUseFTSPrefilter reports whether a search should be rewritten to evaluate its full-text
// terms once each, account-scoped, instead of probing the FTS table per message. See
// ftsCTEThreshold for why the choice is made by mailbox size, and buildFTSPrefilterQuery for
// the shape.
func (db *Database) canUseFTSPrefilter(criteria *imap.SearchCriteria, orderByClause string, mailboxMessageCount int) bool {
	if mailboxMessageCount < ftsCTEThreshold {
		return false
	}
	if strings.Contains(strings.ToLower(orderByClause), "seqnum") {
		return false
	}
	return criteriaContainsFTS(criteria)
}

// ftsHitsCTE renders one account-scoped match set: the content hashes of the account's bodies
// that match every given tsquery parameter. MATERIALIZED is load-bearing: without it
// PostgreSQL inlines the subquery and is free to fall back to the per-message probe this
// rewrite exists to avoid. "text_body_tsv IS NOT NULL" is what makes the PARTIAL composite GIN
// usable, and a bound @accountID (int8, like the column) is what lets it scope by account.
func ftsHitsCTE(name string, tsParams ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `%s AS MATERIALIZED (
			SELECT content_hash
			FROM messages_fts_v2
			WHERE account_id = @accountID
			  AND text_body_tsv IS NOT NULL`, name)
	for _, p := range tsParams {
		fmt.Fprintf(&b, "\n\t\t\t  AND text_body_tsv @@ plainto_tsquery('simple', @%s)", p)
	}
	b.WriteString("\n\t\t)")
	return b.String()
}

// ftsHitSets gives each full-text leaf that is not a required AND factor its own match set:
// a term inside OR or NOT, and every TEXT term, which ORs the body with the headers. Such a
// leaf cannot be an inner join, so its set is LEFT JOINed and the leaf tests whether the
// message's body was in it.
//
// That test is two-valued, exactly like the per-message form it replaces: a message whose
// body did not match, or has no FTS row at all, gets FALSE and never NULL, so NOT keeps its
// true negatives and TEXT keeps its header-only matches. A set holds at most one row per
// content_hash (the table's key is (content_hash, account_id) and a set is one account's), so
// the joins never duplicate a message. A term repeated in the tree reuses its set.
type ftsHitSets struct {
	byTerm map[string]string
	ctes   []string
	joins  []string
}

// leaf registers term's match set if it is new, binding its tsquery argument into args, and
// returns the leaf's predicate.
func (h *ftsHitSets) leaf(term string, args pgx.NamedArgs, nextParam func() string) string {
	name, ok := h.byTerm[term]
	if !ok {
		if h.byTerm == nil {
			h.byTerm = map[string]string{}
		}
		param := nextParam()
		args[param] = term
		name = fmt.Sprintf("fts_hits_%d", len(h.ctes)+1)
		h.byTerm[term] = name
		h.ctes = append(h.ctes, ftsHitsCTE(name, param))
		h.joins = append(h.joins, fmt.Sprintf("LEFT JOIN %[1]s ON %[1]s.content_hash = m.content_hash", name))
	}
	return name + ".content_hash IS NOT NULL"
}

// buildFTSPrefilterQuery builds the large-mailbox form of a full-text search: every term is
// evaluated once against the account's rows through the composite GIN, rather than the
// mailbox being scanned and every message's vector detoasted and tested.
//
//   - Top-level BODY terms are required AND factors. They share one set, fts_hits, which
//     the GIN intersects before touching the heap, and it is INNER joined.
//   - Every other full-text leaf gets its own LEFT JOINed set (see ftsHitSets).
//
// The FTS table itself is never joined per message. Every non-FTS criterion is built as usual
// and applied to the messages side, so combined searches (BODY + flags/dates/etc.) stay
// correct.
func (db *Database) buildFTSPrefilterQuery(criteria *imap.SearchCriteria, mailboxID, accountID int64, innerSelect, outerSelect, orderByClause string, resultLimit int, paramCounter *int) (string, pgx.NamedArgs, error) {
	if !criteriaContainsFTS(criteria) {
		return "", nil, fmt.Errorf("buildFTSPrefilterQuery: criteria have no full-text term")
	}

	// A shallow copy with the required terms cleared is enough: buildSearchCriteriaTree only
	// reads the criteria.
	base := *criteria
	base.Body = nil
	hits := &ftsHitSets{}
	baseCond, args, err := db.buildSearchCriteriaTree(&base, paramPrefix, paramCounter, "m", hits)
	if err != nil {
		return "", nil, err
	}

	var ctes, joins []string
	if len(criteria.Body) > 0 {
		params := make([]string, len(criteria.Body))
		for i, term := range criteria.Body {
			*paramCounter++
			params[i] = fmt.Sprintf("%s%d", paramPrefix, *paramCounter)
			args[params[i]] = term
		}
		ctes = append(ctes, ftsHitsCTE("fts_hits", params...))
		joins = append(joins, "JOIN fts_hits ON fts_hits.content_hash = m.content_hash")
	}
	ctes = append(ctes, hits.ctes...)
	joins = append(joins, hits.joins...)

	args["mailboxID"] = mailboxID
	args["accountID"] = accountID

	if orderByClause == "" {
		orderByClause = "ORDER BY m.uid DESC"
	}
	innerOrder := orderByClause
	if db.needsIndexScanBiasBuster(criteria) {
		innerOrder = strings.ReplaceAll(orderByClause, "ORDER BY m.uid", "ORDER BY m.uid + 0")
		if innerOrder == orderByClause {
			innerOrder = strings.ReplaceAll(orderByClause, "ORDER BY uid", "ORDER BY uid + 0")
		}
	}
	outerOrder := strings.ReplaceAll(orderByClause, "m.", "f.")

	limitClause := ""
	if resultLimit > 0 {
		limitClause = fmt.Sprintf("LIMIT %d", resultLimit)
	}

	query := fmt.Sprintf(`
		WITH %s,
		filtered_messages AS (
			SELECT %s
			FROM messages m
			%s
			LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
			WHERE m.mailbox_id = @mailboxID AND m.expunged_at IS NULL AND (%s)
			%s
			%s
		)
		SELECT %s
		FROM filtered_messages f
		%s`, strings.Join(ctes, ",\n\t\t"), innerSelect, strings.Join(joins, "\n\t\t\t"), baseCond, innerOrder, limitClause, outerSelect, outerOrder)

	return query, args, nil
}

// ftsScopedJoin is the only correct way to bring messages_fts_v2 into a search query.
//
// The account scope MUST sit in the JOIN ON clause and never in the WHERE clause. These
// queries LEFT JOIN the FTS table, and several do so unconditionally: THREAD joins it for
// every search including THREAD ALL, and the User API mailbox search ORs the FTS predicate
// with header substring predicates. A WHERE-side "mc.account_id = @accountID" is NULL for a
// message that has no FTS row at all, which silently degrades the LEFT JOIN to an inner
// join and drops that message from the result.
//
// Messages with no FTS row are ordinary, not exceptional: empty bodies are never staged,
// nor are messages already older than fts_retention, and PruneOldMessageVectors deletes
// rows once fts_retention expires. A negated FTS criterion (NOT BODY "x") is TRUE for
// exactly those messages, so the WHERE placement would also discard every true negative.
//
// The scope is written as a constant rather than as "mc.account_id = m.account_id" because
// the composite GIN on (account_id, text_body_tsv) needs a constant to build a scan key
// from; an equality with another column is not one.
const ftsScopedJoin = `LEFT JOIN messages_fts_v2 mc ON mc.content_hash = m.content_hash AND mc.account_id = @accountID`

// paramPrefix is the named-argument prefix used across the search query builders.
const paramPrefix = "p"

// resolveResultLimit selects the row cap for a search query: a caller's explicit
// page, no cap for ALL, and MaxSearchResults otherwise. Every sort key orders by
// an indexed column now (the JSONB subselects that once earned DISPLAYFROM and
// DISPLAYTO a 500-row cap are gone), so the query shape does not change the cap.
func resolveResultLimit(explicitLimit int, isSearchAll bool) int {
	if explicitLimit > 0 {
		// Caller specified an explicit limit - use it
		return explicitLimit
	}
	if isSearchAll {
		// SEARCH ALL should return all messages to avoid breaking clients like imapsync.
		// This is safe because SEARCH only returns UIDs/sequence numbers (4 bytes each);
		// even 1 million messages would only be ~4MB of UIDs.
		return 0 // No limit for SEARCH ALL
	}
	return MaxSearchResults
}

// mapSeqNumCriteriaToUID rewrites every sequence-set search key in c, nested ones
// included, into the UID set those sequence numbers name now, so a query can filter on
// m.uid instead of materialising ROW_NUMBER() over the whole mailbox.
//
// Every sequence number in the tree is resolved by one statement, which ranks the
// mailbox only as far as the largest of them. Resolving each range on its own took two
// index scans into the mailbox per range, so a search naming a few hundred sequence
// numbers read millions of rows. c is left as it was if the statement fails.
func (db *Database) mapSeqNumCriteriaToUID(ctx context.Context, mailboxID int64, c *imap.SearchCriteria) error {
	var seqNums []int64
	collectSeqNums(c, &seqNums)
	uidBySeq := map[uint32]imap.UID{}
	var liveLastUID imap.UID
	var hasLiveLast bool
	if len(seqNums) > 0 {
		var err error
		if uidBySeq, liveLastUID, hasLiveLast, err = db.uidsBySeqNumAndLiveLast(ctx, mailboxID, seqNums); err != nil {
			return err
		}
	}
	rewriteSeqNumCriteria(c, uidBySeq, liveLastUID, hasLiveLast)
	return nil
}

// uidsBySeqNum returns the UID at each of the given sequence numbers, in ctx's view
// (WithSeqView). A sequence number past the last message is missing from the result.
// Key zero always contains the last UID (of a live message, or in a view of the view's
// last message), for sequence wildcard resolution and clipping out-of-bounds range ends.
func (db *Database) uidsBySeqNum(ctx context.Context, mailboxID int64, seqNums []int64) (map[uint32]imap.UID, error) {
	uidBySeq, _, _, err := db.uidsBySeqNumAndLiveLast(ctx, mailboxID, seqNums)
	return uidBySeq, err
}

// uidsBySeqNumAndLiveLast is uidsBySeqNum plus the mailbox's highest live UID from the
// same MVCC snapshot, used to resolve '*' in UID <sequence-set> criteria (RFC 9051
// §6.4.4, §9) independently of ctx's sequence-number view.
func (db *Database) uidsBySeqNumAndLiveLast(ctx context.Context, mailboxID int64, seqNums []int64) (map[uint32]imap.UID, imap.UID, bool, error) {
	args := []any{mailboxID, slices.Max(seqNums), seqNums}
	view := seqViewOf(ctx)
	viewParam := ""
	liveLast := `SELECT uid FROM messages
			WHERE mailbox_id = $1 AND expunged_at IS NULL
			ORDER BY uid DESC LIMIT 1`
	last := liveLast
	if view > 0 {
		args = append(args, int64(view))
		viewParam = "$4"
		// The view's last message is its last live one or a later one it still
		// holds; a message created since the view is past it.
		last = `SELECT GREATEST(
				(SELECT uid FROM messages
				 WHERE mailbox_id = $1 AND expunged_at IS NULL AND created_modseq <= $4
				 ORDER BY uid DESC LIMIT 1),
				(SELECT MAX(m.uid) FROM messages m WHERE m.mailbox_id = $1 AND ` + heldExpungedCond("m", "$4") + `)
			) AS uid`
	}
	query := `
		SELECT ranked.seqnum, ranked.uid
		FROM (
			SELECT uid, ROW_NUMBER() OVER (ORDER BY uid) AS seqnum
			FROM ` + seqCountedRows("$1", viewParam, "", "ASC", "$2") + ` counted
			ORDER BY uid
			LIMIT $2
		) ranked
		WHERE ranked.seqnum = ANY($3)
	`
	// Both endpoints must use one MVCC snapshot: an append/expunge between
	// a ranked read and a separate last-UID read can create a range that
	// names the wrong messages in every possible mailbox state.
	query += ` UNION ALL
		SELECT 0 AS seqnum, last.uid FROM (` + last + `) last
		WHERE last.uid IS NOT NULL`
	if view > 0 {
		query += ` UNION ALL
		SELECT -1::bigint AS seqnum, live.uid FROM (` + liveLast + `) live
		WHERE live.uid IS NOT NULL`
	}
	rows, err := db.GetReadPoolWithContext(ctx).Query(ctx, query, args...)
	if err != nil {
		return nil, 0, false, fmt.Errorf("failed to map sequence numbers to UIDs: %w", err)
	}
	defer rows.Close()

	uidBySeq := make(map[uint32]imap.UID, len(seqNums))
	var liveLastUID imap.UID
	var hasLiveLast bool
	for rows.Next() {
		var seq int64
		var uid int64
		if err := rows.Scan(&seq, &uid); err != nil {
			return nil, 0, false, fmt.Errorf("failed to scan sequence number mapping: %w", err)
		}
		if seq < 0 {
			liveLastUID = imap.UID(uid)
			hasLiveLast = true
			continue
		}
		uidBySeq[uint32(seq)] = imap.UID(uid)
	}
	// An error the server raises while the statement runs (a statement timeout, a
	// dropped connection) arrives here rather than from Query.
	if err := rows.Err(); err != nil {
		return nil, 0, false, fmt.Errorf("failed to map sequence numbers to UIDs: %w", err)
	}
	if view == 0 {
		liveLastUID, hasLiveLast = uidBySeq[0]
	}
	return uidBySeq, liveLastUID, hasLiveLast, nil
}

// appendSeqSetNums includes zero as a marker for a target-mailbox '*' lookup.
func appendSeqSetNums(seqNums []int64, set imap.SeqSet) []int64 {
	for _, r := range set {
		for _, n := range []uint32{r.Start, r.Stop} {
			seqNums = append(seqNums, int64(n))
		}
	}
	return seqNums
}

// seqSetToUIDSet maps set to the UID set it names according to uidBySeq (see
// uidsBySeqNum): a range starting past the last message is dropped, one ending past it
// runs to the snapshot's last message, and range ends may come in either order.
func seqSetToUIDSet(set imap.SeqSet, uidBySeq map[uint32]imap.UID) imap.UIDSet {
	var uidSet imap.UIDSet
	for _, seqRange := range set {
		startUID, ok := uidBySeq[seqRange.Start]
		if !ok {
			if seqRange.Stop == 0 {
				if lastUID, exists := uidBySeq[0]; exists {
					uidSet = append(uidSet, imap.UIDRange{Start: lastUID, Stop: lastUID})
				}
			}
			continue // Out of bounds or invalid
		}
		uidRange := imap.UIDRange{Start: startUID} // Stop 0 is "*"
		if stopUID, ok := uidBySeq[seqRange.Stop]; ok {
			uidRange.Start = min(startUID, stopUID)
			uidRange.Stop = max(startUID, stopUID)
		} else if lastUID, ok := uidBySeq[0]; ok {
			// A fixed endpoint beyond the mailbox ends at the snapshot's tail,
			// not an open UID range that could admit later arrivals past it.
			uidRange.Start = min(startUID, lastUID)
			uidRange.Stop = max(startUID, lastUID)
		}
		uidSet = append(uidSet, uidRange)
	}
	return uidSet
}

// collectSeqNums appends every sequence number c's sequence sets name as a range end,
// nested criteria included; zero also requests the target mailbox's last UID.
func collectSeqNums(c *imap.SearchCriteria, seqNums *[]int64) {
	if c == nil {
		return
	}
	for _, seqSet := range c.SeqNum {
		*seqNums = appendSeqSetNums(*seqNums, seqSet)
	}
	for _, uidSet := range c.UID {
		for _, r := range uidSet {
			if r.Start == 0 || r.Stop == 0 {
				*seqNums = append(*seqNums, 0) // resolve UID '*' in this mailbox too
			}
		}
	}
	for i := range c.Not {
		collectSeqNums(&c.Not[i], seqNums)
	}
	for i := range c.Or {
		collectSeqNums(&c.Or[i][0], seqNums)
		collectSeqNums(&c.Or[i][1], seqNums)
	}
}

// rewriteSeqNumCriteria resolves '*' in c's UID sets against liveLastUID (when
// hasLiveLast holds) and replaces c's sequence sets, nested ones included, with the
// UID sets they name according to uidBySeq (see seqSetToUIDSet). A sequence set naming
// no message at all becomes UID 0, which matches nothing.
func rewriteSeqNumCriteria(c *imap.SearchCriteria, uidBySeq map[uint32]imap.UID, liveLastUID imap.UID, hasLiveLast bool) {
	if c == nil {
		return
	}
	// UID '*' denotes the last live UID in the mailbox (RFC 9051 §6.4.4, §9), not
	// the session view's last slot and not MaxUint32. Resolve it before appending
	// sequence rewrites, whose UID 0 sentinel deliberately matches none.
	if !hasLiveLast {
		liveLastUID = 0
	}
	for i, set := range c.UID {
		c.UID[i] = resolveUIDSetWildcards(set, liveLastUID)
	}

	for _, seqSet := range c.SeqNum {
		if mappedUIDSet := seqSetToUIDSet(seqSet, uidBySeq); len(mappedUIDSet) > 0 {
			c.UID = append(c.UID, mappedUIDSet)
		} else if len(seqSet) > 0 {
			c.UID = append(c.UID, []imap.UIDRange{{Start: 0, Stop: 0}})
		}
	}
	// Clear the SeqNum criteria since we moved them to UID
	c.SeqNum = nil
	for i := range c.Not {
		rewriteSeqNumCriteria(&c.Not[i], uidBySeq, liveLastUID, hasLiveLast)
	}
	for i := range c.Or {
		rewriteSeqNumCriteria(&c.Or[i][0], uidBySeq, liveLastUID, hasLiveLast)
		rewriteSeqNumCriteria(&c.Or[i][1], uidBySeq, liveLastUID, hasLiveLast)
	}
}

func (db *Database) getSearchMessagesQueryExecutor(ctx context.Context, mailboxID, accountID int64, criteria *imap.SearchCriteria, orderByClause string, limit, mailboxMessageCount int, withSeqNums bool) ([]SearchMessageResult, error) {
	criteria = cloneSearchCriteria(criteria)
	dropEmptyTextTerms(criteria)
	isSearchAll := isCriteriaSearchAll(criteria)
	// Sequence-set keys and UID '*' are resolved to the UIDs they name now, so every
	// query shape below filters on m.uid and none has to number the mailbox. If that
	// fails, so does the search.
	if err := db.mapSeqNumCriteriaToUID(ctx, mailboxID, criteria); err != nil {
		return nil, err
	}
	if err := db.canonicalizeSearchCriteriaKeywords(ctx, nil, mailboxID, criteria); err != nil {
		return nil, err
	}
	paramCounter := 0

	var finalQueryString string
	var metricsLabel string
	var resultLimit int
	var whereCondition string
	var whereArgs pgx.NamedArgs
	var err error

	isComplexQuery := db.needsComplexQuery(criteria, orderByClause)

	resultLimit = resolveResultLimit(limit, isSearchAll)
	// Read one extra row to distinguish a complete result at the cap from an
	// overflow. Caller-requested pages keep their exact limit; ALL is exempt.
	defaultLimit := 0
	if limit <= 0 && resultLimit > 0 {
		defaultLimit = resultLimit
		resultLimit++
	}

	// Use optimized query path when possible
	if !isComplexQuery {
		// Fast path: Simple query with table aliases
		whereCondition, whereArgs, err = db.buildSearchCriteriaWithPrefix(criteria, "p", &paramCounter, "m")
		if err != nil {
			return nil, err
		}
		whereArgs["mailboxID"] = mailboxID
		whereArgs["accountID"] = accountID

		// For simple queries, ensure ORDER BY uses "m." prefix
		if orderByClause == "" {
			orderByClause = "ORDER BY m.uid DESC"
		}

		// Dynamic sequence optimization: Sequence numbers are computed natively downstream
		// via db.HydrateSearchMessageSequences in Go, completely bypassing Postgres' O(N^2) constraints.
		simpleQueryTemplate := `
				SELECT
					m.id, m.uid, m.mailbox_id, m.content_hash, m.created_modseq, ms.updated_modseq, m.expunged_modseq, 0 as seqnum
				FROM messages m
				LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
				WHERE m.mailbox_id = @mailboxID AND m.expunged_at IS NULL AND (%s)
				%s
				LIMIT %d`

		// Neutralize the "Limit + Order By" backward index scan bias for non-FTS queries.
		// A memory sort of a single mailbox's rows takes <30ms, but streaming the mailbox
		// backward to find a massive needle-in-haystack (e.g. Header searches) times out at 5s.
		innerOrderByClause := orderByClause
		if db.needsIndexScanBiasBuster(criteria) {
			innerOrderByClause = strings.ReplaceAll(orderByClause, "ORDER BY m.uid", "ORDER BY m.uid + 0")
			if innerOrderByClause == orderByClause {
				innerOrderByClause = strings.ReplaceAll(orderByClause, "ORDER BY uid", "ORDER BY uid + 0")
			}
		}

		if resultLimit > 0 {
			finalQueryString = fmt.Sprintf(simpleQueryTemplate, whereCondition, innerOrderByClause, resultLimit)
		} else {
			// No limit for SEARCH ALL - build query without LIMIT clause
			noLimitTemplate := `
				SELECT
					m.id, m.uid, m.mailbox_id, m.content_hash, m.created_modseq, ms.updated_modseq, m.expunged_modseq, 0 as seqnum
				FROM messages m
				LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
				WHERE m.mailbox_id = @mailboxID AND m.expunged_at IS NULL AND (%s)
				%s`
			finalQueryString = fmt.Sprintf(noLimitTemplate, whereCondition, innerOrderByClause)
		}
		metricsLabel = "search_messages_simple"

	} else if db.canUseTextUnion(criteria, orderByClause) {
		// TEXT UNION path: split the single mixed-table TEXT OR into an index-only
		// header branch UNION an indexable body branch (FTS GIN on messages_fts_v2),
		// avoiding the full-mailbox-scan + per-row probe the combined OR forces on large
		// mailboxes. See canUseTextUnion.
		prefilterBody := mailboxMessageCount >= ftsCTEThreshold
		finalQueryString, whereArgs, err = db.buildTextUnionQuery(criteria, mailboxID, accountID, ftsLightBranchSelect, textUnionSortColumnsLight, ftsLightOuterSelect, orderByClause, resultLimit, prefilterBody, &paramCounter)
		if err != nil {
			return nil, err
		}
		metricsLabel = "search_messages_complex_text_union"
		if prefilterBody {
			metricsLabel = "search_messages_complex_text_union_prefilter"
		}

	} else if db.canUseFTSPrefilter(criteria, orderByClause, mailboxMessageCount) {
		// LARGE-MAILBOX path: evaluate the account's body matches once instead of probing
		// the FTS table per message. See ftsCTEThreshold for the measured crossover.
		finalQueryString, whereArgs, err = db.buildFTSPrefilterQuery(criteria, mailboxID, accountID, ftsLightBranchSelect+", "+textUnionSortColumnsLight, ftsLightOuterSelect, orderByClause, resultLimit, &paramCounter)
		if err != nil {
			return nil, err
		}
		metricsLabel = "search_messages_complex_prefilter"

	} else {
		// Per-message probe path: the body terms are tested against each message's
		// account-scoped FTS row (see ftsCTEThreshold for when this is the cheaper form).
		whereCondition, whereArgs, err = db.buildSearchCriteriaWithPrefix(criteria, "p", &paramCounter, "m")
		if err != nil {
			return nil, err
		}
		whereArgs["mailboxID"] = mailboxID
		whereArgs["accountID"] = accountID

		if orderByClause == "" {
			orderByClause = "ORDER BY m.uid DESC"
		}

		// Dynamic sequence optimization: Sequence numbers are computed natively downstream
		// via db.HydrateSearchMessageSequences in Go, completely bypassing Postgres' O(N^2) constraints.
		complexQueryTemplate := `
				SELECT
					m.id, m.uid, m.mailbox_id, m.content_hash, m.created_modseq, ms.updated_modseq, m.expunged_modseq, 0 as seqnum
				FROM messages m
				` + ftsScopedJoin + `
				LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
				WHERE m.mailbox_id = @mailboxID AND m.expunged_at IS NULL AND (%s)
				%s
				LIMIT %d`

		innerOrderByClause := orderByClause
		if db.needsIndexScanBiasBuster(criteria) {
			innerOrderByClause = strings.ReplaceAll(orderByClause, "ORDER BY m.uid", "ORDER BY m.uid + 0")
			if innerOrderByClause == orderByClause {
				innerOrderByClause = strings.ReplaceAll(orderByClause, "ORDER BY uid", "ORDER BY uid + 0")
			}
		}

		if resultLimit > 0 {
			finalQueryString = fmt.Sprintf(complexQueryTemplate, whereCondition, innerOrderByClause, resultLimit)
		} else {
			// No limit for SEARCH ALL - build query without LIMIT clause
			noLimitTemplate := `
				SELECT
					m.id, m.uid, m.mailbox_id, m.content_hash, m.created_modseq, ms.updated_modseq, m.expunged_modseq, 0 as seqnum
				FROM messages m
				` + ftsScopedJoin + `
				LEFT JOIN message_state ms ON ms.message_id = m.id AND ms.mailbox_id = m.mailbox_id
				WHERE m.mailbox_id = @mailboxID AND m.expunged_at IS NULL AND (%s)
				%s`
			finalQueryString = fmt.Sprintf(noLimitTemplate, whereCondition, innerOrderByClause)
		}
		metricsLabel = "search_messages_complex_fast"

	}

	start := time.Now()
	rows, err := db.GetReadPoolWithContext(ctx).Query(ctx, finalQueryString, whereArgs)

	// Record metrics
	status := "success"
	if err != nil {
		status = "error"
	}
	metrics.DBQueryDuration.WithLabelValues(metricsLabel, "read").Observe(time.Since(start).Seconds())
	metrics.DBQueriesTotal.WithLabelValues(metricsLabel, status, "read").Inc()

	if err != nil {
		logger.Error("Database: failed executing query", "query", finalQueryString, "args", whereArgs, "err", err, "duration", time.Since(start))
		return nil, fmt.Errorf("failed to execute query: %w", err)
	}
	defer rows.Close()

	scanStart := time.Now()
	messages, err := scanSearchMessages(rows)
	scanDuration := time.Since(scanStart)
	if err != nil {
		logger.Error("Database: failed scanning messages", "err", err, "scan_duration", scanDuration, "query_duration", time.Since(start), "mailbox_id", mailboxID, "query", finalQueryString, "args", whereArgs)
		return nil, fmt.Errorf("getSearchMessagesQueryExecutor: failed to scan messages: %w", err)
	}
	if scanDuration > 5*time.Second {
		logger.Warn("Database: slow message scan detected", "scan_duration", scanDuration, "row_count", len(messages), "mailbox_id", mailboxID, "query_type", metricsLabel, "query", finalQueryString, "args", whereArgs)
	}

	if defaultLimit > 0 && len(messages) > defaultLimit {
		return nil, fmt.Errorf("%w (maximum %d)", ErrSearchTooManyResults, defaultLimit)
	}

	// Dynamic sequence hydration (O(1) mapped iteration rather than PostgreSQL quadratic windowing)
	if withSeqNums && len(messages) > 0 {
		if err := db.HydrateSearchMessageSequences(ctx, mailboxID, messages); err != nil {
			return nil, fmt.Errorf("failed to hydrate sequences dynamically: %w", err)
		}
	}

	return messages, nil
}

// cloneSearchCriteria isolates mailbox-specific keyword and sequence rewrites
// from the caller, which may reuse the same criteria for other mailboxes or retries.
func cloneSearchCriteria(c *imap.SearchCriteria) *imap.SearchCriteria {
	if c == nil {
		return nil
	}
	out := *c
	out.SeqNum = slices.Clone(c.SeqNum)
	for i := range out.SeqNum {
		out.SeqNum[i] = slices.Clone(c.SeqNum[i])
	}
	out.UID = slices.Clone(c.UID)
	for i := range out.UID {
		out.UID[i] = slices.Clone(c.UID[i])
	}
	out.Flag = slices.Clone(c.Flag)
	out.NotFlag = slices.Clone(c.NotFlag)
	out.Not = slices.Clone(c.Not)
	for i := range out.Not {
		out.Not[i] = *cloneSearchCriteria(&c.Not[i])
	}
	out.Or = slices.Clone(c.Or)
	for i := range out.Or {
		for j := range out.Or[i] {
			out.Or[i][j] = *cloneSearchCriteria(&c.Or[i][j])
		}
	}
	return &out
}

// dropEmptyTextTerms removes empty BODY and TEXT terms from criteria and from its
// nested NOT and OR criteria. "Note that the empty string is a substring" (RFC 9051
// §6.4.4), so such a term matches every message, which is what leaving it out of
// the conjunction does: an empty criteria node builds as 1=1. Searched as written
// it would match none, since plainto_tsquery of an empty string has no lexemes.
// The slices are replaced, not edited, so a shallow clone's caller is untouched.
func dropEmptyTextTerms(c *imap.SearchCriteria) {
	if c == nil {
		return
	}
	nonEmpty := func(terms []string) []string {
		if !slices.Contains(terms, "") {
			return terms
		}
		out := make([]string, 0, len(terms))
		for _, term := range terms {
			if term != "" {
				out = append(out, term)
			}
		}
		return out
	}
	c.Body = nonEmpty(c.Body)
	c.Text = nonEmpty(c.Text)
	for i := range c.Not {
		dropEmptyTextTerms(&c.Not[i])
	}
	for i := range c.Or {
		dropEmptyTextTerms(&c.Or[i][0])
		dropEmptyTextTerms(&c.Or[i][1])
	}
}

// SearchMessagesWithCriteria retrieves only lightweight message metadata needed for IMAP SEARCH requests.
//
// withSeqNums, true when left out, fills in each message's sequence number. A caller
// that answers with UIDs passes false: numbering reads the UIDs of the whole mailbox,
// however few messages matched. Seq is 0 then.
func (db *Database) SearchMessagesWithCriteria(ctx context.Context, mailboxID, accountID int64, criteria *imap.SearchCriteria, limit, mailboxMessageCount int, withSeqNums ...bool) ([]SearchMessageResult, error) {
	messages, err := db.getSearchMessagesQueryExecutor(ctx, mailboxID, accountID, criteria, "", limit, mailboxMessageCount, len(withSeqNums) == 0 || withSeqNums[0]) // Empty string triggers default sort
	if err != nil {
		return nil, fmt.Errorf("SearchMessagesWithCriteria: %w", err)
	}
	return messages, nil
}

// SearchMessagesSorted retrieves lightweight message metadata that matches the search criteria, sorted.
// withSeqNums is as in SearchMessagesWithCriteria.
func (db *Database) SearchMessagesSorted(ctx context.Context, mailboxID, accountID int64, criteria *imap.SearchCriteria, sortCriteria []imap.SortCriterion, limit, mailboxMessageCount int, withSeqNums ...bool) ([]SearchMessageResult, error) {
	// Every query path in getSearchMessagesQueryExecutor aliases the messages table
	// as "m". The complex paths additionally LEFT JOIN messages_fts_v2 (which also has
	// a sent_date column), so an unqualified ORDER BY column would be ambiguous
	// (SQLSTATE 42702).
	// Always qualify sort columns with "m.".
	orderBy := db.buildSortOrderClauseWithPrefix(sortCriteria, "m")

	messages, err := db.getSearchMessagesQueryExecutor(ctx, mailboxID, accountID, criteria, orderBy, limit, mailboxMessageCount, len(withSeqNums) == 0 || withSeqNums[0])
	if err != nil {
		return nil, fmt.Errorf("SearchMessagesSorted: %w", err)
	}
	return messages, nil
}

// canonicalizeSearchCriteriaKeywords folds keywords in criteria.Flag and criteria.NotFlag
// (including nested Not and Or search criteria) onto the canonical case established for the mailbox.
func (db *Database) canonicalizeSearchCriteriaKeywords(ctx context.Context, tx pgx.Tx, mailboxID int64, criteria *imap.SearchCriteria) error {
	if criteria == nil {
		return nil
	}

	// Read canonical map once if there are any custom flags in this criteria tree.
	var checkCustomFlags func(*imap.SearchCriteria) bool
	checkCustomFlags = func(c *imap.SearchCriteria) bool {
		if c == nil {
			return false
		}
		for _, f := range c.Flag {
			if FlagToBitwise(f) == 0 {
				return true
			}
		}
		for _, f := range c.NotFlag {
			if FlagToBitwise(f) == 0 {
				return true
			}
		}
		for i := range c.Not {
			if checkCustomFlags(&c.Not[i]) {
				return true
			}
		}
		for i := range c.Or {
			if checkCustomFlags(&c.Or[i][0]) || checkCustomFlags(&c.Or[i][1]) {
				return true
			}
		}
		return false
	}

	if !checkCustomFlags(criteria) {
		return nil
	}

	canonical, err := db.mailboxKeywordCanonicalMap(ctx, tx, mailboxID)
	if err != nil {
		return err
	}

	var rewrite func(*imap.SearchCriteria)
	rewrite = func(c *imap.SearchCriteria) {
		if c == nil {
			return
		}
		for i, f := range c.Flag {
			if FlagToBitwise(f) == 0 {
				key := foldKeyword(string(f))
				if canon, ok := canonical[key]; ok {
					c.Flag[i] = imap.Flag(canon)
				}
			}
		}
		for i, f := range c.NotFlag {
			if FlagToBitwise(f) == 0 {
				key := foldKeyword(string(f))
				if canon, ok := canonical[key]; ok {
					c.NotFlag[i] = imap.Flag(canon)
				}
			}
		}
		for i := range c.Not {
			rewrite(&c.Not[i])
		}
		for i := range c.Or {
			rewrite(&c.Or[i][0])
			rewrite(&c.Or[i][1])
		}
	}

	rewrite(criteria)
	return nil
}

// emptyHeaderLegacyCond is the accepted pre-presence empty-term predicate. NULL
// masks retain these historical results exactly; no old bodies are read/backfilled.
func emptyHeaderLegacyCond(prefix, key, term string) string {
	switch key {
	case "from", "to", "cc":
		return addressHeaderCond(prefix, key, term)
	case "subject":
		return substringCond("LOWER("+prefix+"subject)", term)
	case "message-id":
		return "COALESCE(" + substringCond(messageIDFieldExpr(prefix+"message_id"), term) + ", FALSE)"
	case "in-reply-to", "references":
		col := prefix + "in_reply_to"
		if key == "references" {
			col = prefix + `"references"`
		}
		return "COALESCE(" + substringCond(msgIDListExpr(col), term) + ", FALSE)"
	case "bcc", "sender", "reply-to":
		// These names come from the fixed internal set, not user SQL.
		return fmt.Sprintf("EXISTS (SELECT 1 FROM jsonb_array_elements(%srecipients_json) r WHERE r->>'type' = '%s' AND (%s OR %s))", prefix, key, substringCond("LOWER(r->>'email')", term), substringCond("LOWER(r->>'name')", term))
	default:
		panic("unsupported header presence key")
	}
}

func nonEmptyAddressHeaderCond(prefix, key, term string) string {
	var conds []string
	for _, col := range addressHeaderSortColumns[key] {
		conds = append(conds, substringCond("NULLIF("+prefix+col+", '')", term))
	}
	section := fmt.Sprintf(`split_part(%sextra_addresses, E'\n', %d)`, prefix, addressHeaderSection[key])
	conds = append(conds, substringCond("NULLIF("+section+", '')", term))
	return anyOf(conds)
}
