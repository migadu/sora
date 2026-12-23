package adminapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

const (
	// maxJSONBody bounds a JSON request body. The endpoints take small objects.
	maxJSONBody = 1 << 20
	// maxRestoreBody bounds the body of a message restore, whose message_ids can name
	// every deleted message of an account: room for about 1.5 million IDs of 10 digits.
	maxRestoreBody = 16 << 20
)

// decodeJSONBody decodes the first JSON value of r's body into dst, reading at most limit
// bytes, so that no request makes the decoder buffer more than that.
//
// The limit is on the whole body, as on the User API: the rest of it is read and discarded,
// no further than the limit, so a small value followed by enough data to pass the limit is a
// http.MaxBytesError too, and the caller does not act on the value. Data after the value
// within the limit is ignored, as json.Decoder ignores it.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decodeErr := json.NewDecoder(r.Body).Decode(dst)
	_, drainErr := io.Copy(io.Discard, r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(drainErr, &tooLarge) {
		return drainErr
	}
	return decodeErr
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
