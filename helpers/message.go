package helpers

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime/quotedprintable"
	"strings"
	"unicode/utf8"

	"github.com/emersion/go-message"
	"github.com/k3a/html2text"
	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapserver"
	"golang.org/x/net/html"
	"lukechampine.com/blake3"
)

// The search index takes the first 64 KB of a message's text (see db.InsertMessage), so a
// text part is read only as far as that can need, however large it is.
const (
	// maxPlainTextForFTS is above 64 KB because undecodable and NUL bytes are dropped later,
	// and so that the database still sees, logs and counts that a text was cut.
	maxPlainTextForFTS = 256 * 1024
	// maxHTMLForFTS counts the HTML without its embedded images. Markup takes most of it.
	maxHTMLForFTS = 1024 * 1024
)

// readPlainTextForFTS returns the first maxPlainTextForFTS bytes of r, cut at a character
// boundary. An error after them is not seen.
func readPlainTextForFTS(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxPlainTextForFTS))
	if err != nil {
		return "", err
	}
	if len(b) == maxPlainTextForFTS {
		for range utf8.UTFMax - 1 {
			if c, size := utf8.DecodeLastRune(b); c != utf8.RuneError || size != 1 {
				break
			}
			b = b[:len(b)-1]
		}
	}
	return string(b), nil
}

// readHTMLForFTS returns the first maxHTMLForFTS bytes that r holds besides embedded images.
// The images are dropped while reading: text after them is still found, and they are never
// held in memory.
func readHTMLForFTS(r io.Reader) (string, error) {
	return readWithoutDataURIs(r, maxHTMLForFTS)
}

const (
	embeddedImage = "[embedded-image]"
	// minDataURIBase64 is the shortest base64 that is dropped (roughly 37 bytes of data).
	minDataURIBase64 = 50
	// dataURILookahead is how far past its limit readWithoutDataURIs reads, to tell whether
	// text before the limit starts a data URI: room for its media type and parameters.
	dataURILookahead = 1024
)

// readWithoutDataURIs returns the first limit bytes of r after replacing base64 data URIs with
// a placeholder. Newsletters embed images that way: <img src="data:image/png;base64,iVBORw0KG...">.
// It replaces what the regular expression data:[^;]+;base64,[A-Za-z0-9+/=]{50,} matches, a
// match that runs over the limit too: the placeholder is shorter, so text after it fits.
func readWithoutDataURIs(r io.Reader, limit int) (string, error) {
	in := bufio.NewReaderSize(r, 32*1024)
	var out []byte
	// Where the text after the last two semicolons (or after the last placeholder) starts.
	beforeSemicolon, afterSemicolon := 0, 0
	uri := -1      // where the data URI whose base64 is being read starts, or -1
	base64Len := 0 // how much of its base64 was read
	for len(out) < limit+dataURILookahead || (uri >= 0 && base64Len < minDataURIBase64) {
		c, err := in.ReadByte()
		if err == io.EOF || (err != nil && len(out) >= limit) {
			break
		}
		if err != nil {
			return "", err
		}
		if uri >= 0 {
			if isBase64Byte(c) {
				base64Len++
				if base64Len < minDataURIBase64 {
					out = append(out, c)
				} else if base64Len == minDataURIBase64 {
					out = append(out[:uri], embeddedImage...)
					beforeSemicolon, afterSemicolon = len(out), len(out)
				}
				continue
			}
			uri = -1
		}
		out = append(out, c)
		switch c {
		case ';':
			beforeSemicolon, afterSemicolon = afterSemicolon, len(out)
		case ',':
			if string(out[afterSemicolon:]) != "base64," || afterSemicolon == beforeSemicolon {
				continue
			}
			beforeBase64 := out[beforeSemicolon : afterSemicolon-1]
			if i := bytes.Index(beforeBase64, []byte("data:")); i >= 0 && i+len("data:") < len(beforeBase64) {
				uri, base64Len = beforeSemicolon+i, 0
			}
		}
	}
	return string(out[:min(len(out), limit)]), nil
}

func isBase64Byte(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '='
}

const maxFTSMIMEDepth = 32

func ExtractPlaintextBody(msg *message.Entity) (*string, error) {
	if msg == nil {
		return nil, fmt.Errorf("nil message entity")
	}

	type multipartFrame struct {
		reader          message.MultipartReader
		mediaType       string
		relatedStart    string
		hasRelatedStart bool
		relatedRootSeen bool
	}
	var readers []multipartFrame
	defer func() {
		for i := len(readers) - 1; i >= 0; i-- {
			readers[i].reader.Close()
		}
	}()

	var plaintextBody, htmlBody *string
	// Text parts whose Content-Type parameters do not parse, read without
	// their charset: the text of last resort, used only without any
	// well-formed text part.
	var lenientPlain, lenientHTML *string
	var skippedParts []string // Track reasons for skipped parts (for debugging)

	next := msg
	parts := 0
	for plaintextBody == nil {
		var part *message.Entity
		var parent *multipartFrame
		var err error
		if next != nil {
			part = next
			next = nil
		} else {
			if len(readers) == 0 {
				break
			}
			parent = &readers[len(readers)-1]
			part, err = parent.reader.NextPart()
			if err == io.EOF {
				parent.reader.Close()
				readers = readers[:len(readers)-1]
				continue
			} else if part != nil && (message.IsUnknownCharset(err) || message.IsUnknownEncoding(err)) {
				// The part still comes with its header (and, for an unknown
				// charset, its transfer-decoded body). Container/disposition
				// rules and the leaf Content-Transfer-Encoding check below
				// handle it uniformly with single-part messages and PREVIEW.
			} else if err != nil {
				// A broken multipart (malformed part header, missing boundary or
				// missing close delimiter) cannot yield more parts of its own, but
				// popping it lets its parent advance to later sibling parts, matching
				// MessagePreview.
				skippedParts = append(skippedParts, fmt.Sprintf("NextPart error: %v", err))
				parent.reader.Close()
				readers = readers[:len(readers)-1]
				continue
			}
		}

		if parts++; parts > MaxMIMEParts {
			skippedParts = append(skippedParts, fmt.Sprintf("all after the first %d parts", MaxMIMEParts))
			break
		}

		header := part.Header
		relatedRoot := parent != nil && parent.mediaType == "multipart/related"
		if relatedRoot {
			// RFC 2387 §3.2 selects the root by Content-ID when start is
			// present, otherwise by the first child. Other children are
			// resources, not alternative message bodies, even if textual.
			if parent.relatedRootSeen || (parent.hasRelatedStart &&
				(parent.relatedStart == "" || mimeContentID(header.Get("Content-ID")) != parent.relatedStart)) {
				continue
			}
			parent.relatedRootSeen = true
		}

		disp, _, _ := header.ContentDisposition()
		// RFC 2183 §2.8 assigns attachment semantics to unknown dispositions.
		// Fail closed on malformed values too, while retaining a usable inline
		// type when only its parameters were malformed.
		// Related processing takes precedence over its direct children's
		// disposition (RFC 2387 §4). Attachment ancestors remain excluded.
		if !relatedRoot && header.Get("Content-Disposition") != "" && !strings.EqualFold(disp, "inline") {
			continue
		}

		// go-message keeps the media type when only the parameters are
		// malformed. Such a text part is still text (RFC 2045 §5.2 even
		// recommends assuming text/plain for an invalid field), so it is
		// not dropped, but it is read without its charset: a well-formed
		// alternative, if there is one, is the better text.
		mediaType, params, typeErr := header.ContentType()
		if parent != nil && parent.mediaType == "multipart/digest" && header.Get("Content-Type") == "" {
			// RFC 2046 §5.1.5 changes the default for direct digest children.
			mediaType = "message/rfc822"
		}
		if mediaType == "multipart/encrypted" {
			continue
		}
		if strings.HasPrefix(mediaType, "multipart/") {
			if len(readers) < maxFTSMIMEDepth {
				if mr := part.MultipartReader(); mr != nil {
					start, hasStart := params["start"]
					readers = append(readers, multipartFrame{
						reader:          mr,
						mediaType:       mediaType,
						relatedStart:    mimeContentID(start),
						hasRelatedStart: hasStart,
					})
				}
			}
			continue
		}

		// A single-part entity arrives without a NextPart error, and go-message
		// reports only the charset error when both charset and encoding are
		// unknown. Check every leaf so undecoded bytes are never indexed.
		switch transferEncodingMechanism(header.Get("Content-Transfer-Encoding")) {
		case "", "7bit", "8bit", "binary", "quoted-printable", "base64":
		default:
			skippedParts = append(skippedParts, fmt.Sprintf("unsupported Content-Transfer-Encoding: %q", header.Get("Content-Transfer-Encoding")))
			continue
		}

		if mediaType != "text/plain" && mediaType != "text/html" {
			if typeErr != nil {
				skippedParts = append(skippedParts, fmt.Sprintf("invalid Content-Type: %v", typeErr))
			}
			continue
		}

		var body **string
		switch {
		case typeErr != nil && mediaType == "text/plain":
			body = &lenientPlain
		case typeErr != nil:
			body = &lenientHTML
		case mediaType == "text/plain":
			body = &plaintextBody
		default:
			body = &htmlBody
		}
		if *body != nil || (typeErr != nil && htmlBody != nil) {
			continue // Its text would not be used, so it is not read.
		}

		var s string
		if mediaType == "text/plain" {
			s, err = readPlainTextForFTS(part.Body)
		} else {
			s, err = readHTMLForFTS(part.Body)
		}
		if err != nil {
			// Malformed MIME part body (e.g., unexpected EOF, truncated data).
			// Skip this part and continue - plaintext extraction is best-effort for FTS.
			skippedParts = append(skippedParts, fmt.Sprintf("read %s part: %v", mediaType, err))
			continue
		}
		*body = &s
	}
	if plaintextBody == nil && htmlBody == nil {
		plaintextBody, htmlBody = lenientPlain, lenientHTML
	}

	// If we don't have a plaintext body but we have an HTML body, convert it to plaintext
	if plaintextBody == nil && htmlBody != nil {
		// html2text mistakes a raw '<' in text for a tag and an apostrophe
		// in an unquoted attribute for the start of a quoted value. Let the
		// HTML5 tokenizer escape text and quote attributes before conversion,
		// preserving the rest of a malformed HTML-only message for FTS.
		z := html.NewTokenizer(strings.NewReader(*htmlBody))
		var normalized strings.Builder
		for token := z.Next(); token != html.ErrorToken; token = z.Next() {
			normalized.WriteString(z.Token().String())
		}
		plaintext := html2text.HTML2Text(normalized.String())
		plaintextBody = &plaintext
	}

	// If we skipped any parts due to errors, return an error with context.
	// The caller can still use the extracted text (partial success) while logging the issues.
	if len(skippedParts) > 0 {
		return plaintextBody, fmt.Errorf("extracted text with %d skipped part(s): %s",
			len(skippedParts), strings.Join(skippedParts, "; "))
	}

	return plaintextBody, nil
}

// decodeToBinary decodes the MIME-encoded content (e.g., Base64, Quoted-Printable) into raw binary.
func DecodeToBinary(part *message.Entity) (io.Reader, error) {
	// Get the Content-Transfer-Encoding from the headers
	encodingType := transferEncodingMechanism(part.Header.Get("Content-Transfer-Encoding"))

	// Based on the encoding type, decode the content
	switch encodingType {
	case "base64":
		// Decode base64 content
		return base64.NewDecoder(base64.StdEncoding, part.Body), nil
	case "quoted-printable":
		// Decode quoted-printable content
		return quotedprintable.NewReader(part.Body), nil
	case "", "7bit", "8bit", "binary":
		// For these encodings, no decoding is necessary; return the body directly
		return part.Body, nil
	default:
		// Unknown encoding
		return nil, fmt.Errorf("unsupported encoding: %s", encodingType)
	}
}

// HashContent returns the content hash of a message: the hex BLAKE3-256 digest that names
// its S3 object and is stored as messages.content_hash.
func HashContent(content []byte) string {
	sum := blake3.Sum256(content)
	return fmt.Sprintf("%x", sum)
}

// ContentHasDigest reports whether digest, the name content is stored under, is one content
// may have: its HashContent, or its SHA-256 digest, under which older versions of
// `sora-admin import maildir` stored bodies (`sora-admin import rekey` moves those).
func ContentHasDigest(content []byte, digest string) bool {
	if HashContent(content) == digest {
		return true
	}
	return fmt.Sprintf("%x", sha256.Sum256(content)) == digest
}

// NewContentHasher returns a streaming HashContent: the hex encoding of its Sum is
// HashContent of the bytes written to it.
func NewContentHasher() hash.Hash {
	return blake3.New(32, nil)
}

// ValidateBodyStructure checks if a body structure is valid and returns an error for malformed structures.
// This prevents panics in the IMAP server when serving FETCH BODYSTRUCTURE responses.
func ValidateBodyStructure(bs *imap.BodyStructure) error {
	if bs == nil {
		return nil // nil is handled elsewhere
	}

	switch v := (*bs).(type) {
	case *imap.BodyStructureMultiPart:
		// go-imap's writeBodyTypeMpart panics if there are no children.
		// While RFC 2046 technically allows empty multipart (though unusual),
		// we must reject it here because the IMAP server cannot serialize it.
		if len(v.Children) == 0 {
			return fmt.Errorf("multipart structure has no children (go-imap cannot serialize this)")
		}

		// Recursively validate children
		for i, child := range v.Children {
			if err := ValidateBodyStructure(&child); err != nil {
				return fmt.Errorf("invalid child %d: %w", i, err)
			}
		}
	case *imap.BodyStructureSinglePart:
		// Check if it contains an embedded message/rfc822
		if v.MessageRFC822 != nil && v.MessageRFC822.BodyStructure != nil {
			childBS := v.MessageRFC822.BodyStructure
			if err := ValidateBodyStructure(&childBS); err != nil {
				return fmt.Errorf("invalid embedded message body structure: %w", err)
			}
		}
	}

	return nil
}

// extractOptions reads the Date: of an attached message/rfc822 or message/global part,
// whose envelope the body structure stores, with ParseDateHeaderWithZone like the message's own.
// go-imap's default is net/mail, which reads an obsolete zone such as PDT in time.Local.
var extractOptions = &imapserver.ExtractOptions{ParseDateWithZone: ParseDateHeaderWithZone}

// SafeBodyStructure returns the BODYSTRUCTURE to store for a raw message. Every
// ingestion path (LMTP, APPEND, Admin API delivery, importers) stores one and FETCH later
// serializes it, and a nil or malformed structure panics the FETCH write path,
// so the result is never nil: a panic in the extractor, a nil result, a
// structure that fails ValidateBodyStructure (such as a multipart with no
// children) or one that takes too much memory to serialize is replaced by a
// text/plain fallback. The error says why the fallback was used, for the
// caller to log with its own logger.
func SafeBodyStructure(data []byte) (imap.BodyStructure, error) {
	bs, _, _, err := SafeBodyStructureAndAttachment(data)
	return bs, err
}

// SafeBodyStructureAndAttachment is SafeBodyStructure and AttachmentKeyword in one pass
// over the message. A fallback structure does not affect the keyword.
func SafeBodyStructureAndAttachment(data []byte) (bs imap.BodyStructure, keyword imap.Flag, known bool, err error) {
	bs, attachment, err := extractedStructure(data)
	if err != nil {
		bs = fallbackBodyStructure(len(data))
	}
	keyword, known = attachment.keyword()
	return bs, keyword, known, err
}

func extractedStructure(data []byte) (bs imap.BodyStructure, attachment attachmentResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			attachment, err = attachmentInMessage(data), fmt.Errorf("body structure extraction panicked: %v", r)
		}
	}()
	bs, attachment = walkStructure(data)
	if bs == nil {
		return nil, attachment, errors.New("body structure extraction returned no structure")
	}
	if err := ValidateBodyStructure(&bs); err != nil {
		return bs, attachment, err
	}
	return bs, attachment, checkStructureCopies(bs)
}

// fallbackBodyStructure stands in for a message whose real structure could not
// be produced. Extended is always populated to match imapserver.ExtractBodyStructure,
// and Text because body-fld-lines is mandatory for a text part (RFC 9051
// body-type-text): without it FETCH emits a structure clients reject outright,
// failing the whole response.
func fallbackBodyStructure(size int) imap.BodyStructure {
	return &imap.BodyStructureSinglePart{
		Type:     "text",
		Subtype:  "plain",
		Params:   map[string]string{"charset": "utf-8"},
		Size:     uint32(size),
		Extended: &imap.BodyStructureSinglePartExt{},
		Text:     &imap.BodyStructureText{},
	}
}
