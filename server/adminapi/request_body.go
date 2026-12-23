package adminapi

import (
	"encoding/json"
	"errors"
	"net/http"
)

const (
	// maxJSONBody bounds a JSON request body. The endpoints take small objects.
	maxJSONBody = 1 << 20
	// maxRestoreBody bounds the body of a message restore, whose message_ids can name
	// every deleted message of an account: room for about 1.5 million IDs of 10 digits.
	maxRestoreBody = 16 << 20
)

// decodeJSONBody decodes the JSON value of r's body into dst, reading at most limit bytes,
// so that no request makes the decoder buffer more than that.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return json.NewDecoder(r.Body).Decode(dst)
}

// writeBodyError answers a request whose body decodeJSONBody refused with err: 413 for a
// body over the limit, 400 with invalid for anything else.
func (s *Server) writeBodyError(w http.ResponseWriter, err error, invalid string) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		s.writeError(w, http.StatusRequestEntityTooLarge, "Request body too large")
		return
	}
	s.writeError(w, http.StatusBadRequest, invalid)
}
