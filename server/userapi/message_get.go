package userapi

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strconv"
	"strings"

	"github.com/emersion/go-message"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/logger"
)

// handleGetMessage retrieves a message in JSON format
func (s *Server) handleGetMessage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	accountID, err := getAccountIDFromContext(ctx)
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Extract message ID from path: /user/messages/{id}
	messageIDStr := extractLastPathSegment(r.URL.Path)
	messageID, err := strconv.ParseInt(messageIDStr, 10, 64)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid message ID")
		return
	}

	// Get message metadata from database
	message, err := s.rdb.GetMessageByIDWithRetry(ctx, accountID, messageID)
	if err != nil {
		if errors.Is(err, consts.ErrDBNotFound) {
			s.writeError(w, http.StatusNotFound, "Message not found")
			return
		}
		logger.Warn("HTTP Mail API: Error retrieving message", "name", s.name, "error", err)
		s.writeError(w, http.StatusInternalServerError, "Failed to retrieve message")
		return
	}

	// Return message metadata as JSON
	s.writeJSON(w, http.StatusOK, message)
}

// handleGetMessageBody retrieves the message body (text or HTML)
func (s *Server) handleGetMessageBody(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	accountID, err := getAccountIDFromContext(ctx)
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Extract message ID from path: /user/messages/{id}/body
	messageIDStr := extractPathParam(r.URL.Path, "/user/messages/", "/body")
	messageID, err := strconv.ParseInt(messageIDStr, 10, 64)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid message ID")
		return
	}

	// Get message metadata from database
	message, err := s.rdb.GetMessageByIDWithRetry(ctx, accountID, messageID)
	if err != nil {
		if errors.Is(err, consts.ErrDBNotFound) {
			s.writeError(w, http.StatusNotFound, "Message not found")
			return
		}
		logger.Warn("HTTP Mail API: Error retrieving message metadata", "name", s.name, "error", err)
		s.writeError(w, http.StatusInternalServerError, "Failed to retrieve message")
		return
	}

	// Resolve the body like IMAP/POP3 do (see loadMessageBody).
	bodyData, status, err := s.loadMessageBody(ctx, message)
	if status != bodyAvailable {
		s.writeBodyUnavailable(w, status, err, messageID)
		return
	}

	s.writeMessageBody(w, bodyData)
}

// setUntrustedContentHeaders keeps a browser from acting on content a sender chose, should
// it ever render the response as a page: no scripts, no requests to other servers, an
// origin of its own, and no guessing at another type than Content-Type names.
func setUntrustedContentHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
}

// writeMessageBody answers with what follows the header block of the RFC822 message raw,
// under the message's own Content-Type. HTTP has no Content-Transfer-Encoding, so the
// message's is undone.
func (s *Server) writeMessageBody(w http.ResponseWriter, raw []byte) {
	// Parse the RFC822 message
	parsedMsg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		logger.Warn("HTTP Mail API: Error parsing RFC822 message", "name", s.name, "error", err)
		s.writeError(w, http.StatusInternalServerError, "Failed to parse message")
		return
	}

	// Read the body
	body, err := io.ReadAll(parsedMsg.Body)
	if err != nil {
		logger.Warn("HTTP Mail API: Error reading message body", "name", s.name, "error", err)
		s.writeError(w, http.StatusInternalServerError, "Failed to read message body")
		return
	}

	// Determine content type
	contentType := parsedMsg.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "text/plain; charset=utf-8"
	}

	// Return the body
	setUntrustedContentHeaders(w.Header())
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	w.Write(undoTransferEncoding(contentType, parsedMsg.Header.Get("Content-Transfer-Encoding"), body))
}

// undoTransferEncoding returns body without the transfer encoding, as leniently as the
// rest of Sora reads mail (go-message). A body it cannot decode, of an encoding it does not
// know or broken partway, is returned as it is stored, so nothing is lost. A multipart
// body has no encoding of its own (RFC 2045 section 6.4); its parts keep theirs.
func undoTransferEncoding(contentType, encoding string, body []byte) []byte {
	if encoding == "" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "multipart/") {
		return body
	}
	var h message.Header
	// Not the message's own type: go-message would convert its text to UTF-8, and the
	// Content-Type answered names the original character set.
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Transfer-Encoding", encoding)
	entity, err := message.New(h, bytes.NewReader(body))
	if err != nil {
		return body
	}
	decoded, err := io.ReadAll(entity.Body)
	if err != nil {
		return body
	}
	return decoded
}

// handleGetMessageRaw retrieves the raw RFC822 message
func (s *Server) handleGetMessageRaw(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	accountID, err := getAccountIDFromContext(ctx)
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Extract message ID from path: /user/messages/{id}/raw
	messageIDStr := extractPathParam(r.URL.Path, "/user/messages/", "/raw")
	messageID, err := strconv.ParseInt(messageIDStr, 10, 64)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid message ID")
		return
	}

	// Get message metadata from database
	message, err := s.rdb.GetMessageByIDWithRetry(ctx, accountID, messageID)
	if err != nil {
		if errors.Is(err, consts.ErrDBNotFound) {
			s.writeError(w, http.StatusNotFound, "Message not found")
			return
		}
		logger.Warn("HTTP Mail API: Error retrieving message metadata", "name", s.name, "error", err)
		s.writeError(w, http.StatusInternalServerError, "Failed to retrieve message")
		return
	}

	// Resolve the body like IMAP/POP3 do: cache, S3 (retried, breaker-guarded), this
	// node's staging spool, and the pending-upload state for a body still on its way.
	bodyData, status, err := s.loadMessageBody(ctx, message)
	if status != bodyAvailable {
		s.writeBodyUnavailable(w, status, err, messageID)
		return
	}

	// Return the raw RFC822 message
	setUntrustedContentHeaders(w.Header())
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"message-%d.eml\"", messageID))
	w.Header().Set("Content-Length", strconv.Itoa(len(bodyData)))
	w.WriteHeader(http.StatusOK)
	w.Write(bodyData)
}
