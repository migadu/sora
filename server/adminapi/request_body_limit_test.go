package adminapi

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type countingReader struct {
	r    io.Reader
	read int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

// TestAdminJSONHandlersEnforceMaxBodyBytes: no JSON handler reads a request body past its
// limit into memory, and each says that the body is too large rather than malformed.
func TestAdminJSONHandlersEnforceMaxBodyBytes(t *testing.T) {
	s := &Server{}
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		limit   int64
	}{
		"create account":    {s.handleCreateAccount, maxJSONBody},
		"update account":    {s.handleUpdateAccount, maxJSONBody},
		"set account quota": {s.handleSetAccountQuota, maxJSONBody},
		"add credential":    {s.handleAddCredential, maxJSONBody},
		"kick connections":  {s.handleKickConnections, maxJSONBody},
		"restore messages":  {s.handleRestoreMessages, maxRestoreBody},
		"grant ACL":         {s.handleACLGrant, maxJSONBody},
		"revoke ACL":        {s.handleACLRevoke, maxJSONBody},
		"set affinity":      {s.handleAffinitySet, maxJSONBody},
	} {
		t.Run(name, func(t *testing.T) {
			body := &countingReader{r: strings.NewReader(`{"mailbox":"` + strings.Repeat("a", int(4*tc.limit)) + `"}`)}
			rec := httptest.NewRecorder()
			tc.handler(rec, httptest.NewRequest(http.MethodPost, "/", body))

			if body.read > tc.limit+4096 {
				t.Errorf("read %d bytes, want at most about %d", body.read, tc.limit)
			}
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("status %d %s, want 413", rec.Code, rec.Body)
			}
		})
	}
}

// The limit is on the whole body. The decoder stops at the end of the first value, so a
// complete value with too much after it was acted on instead of refused.
func TestDecodeJSONBodyLimitsTheWholeBody(t *testing.T) {
	for _, limit := range []int{maxJSONBody, maxRestoreBody} {
		for _, tc := range []struct {
			name, value, fill string
			size              int
			tooLarge, invalid bool
		}{
			{"spaces up to the limit", `{"a":1}`, " ", limit, false, false},
			{"spaces past the limit", `{"a":1}`, " ", limit + 1, true, false},
			{"data within the limit", `{"a":1}`, "x", limit, false, false},
			{"data past the limit", `{"a":1}`, "x", limit + 1, true, false},
			{"malformed within the limit", `{"a":}`, " ", limit, false, true},
			{"malformed past the limit", `{"a":}`, " ", 4 * limit, true, false},
		} {
			body := &countingReader{r: strings.NewReader(tc.value + strings.Repeat(tc.fill, tc.size-len(tc.value)))}
			r := httptest.NewRequest(http.MethodPost, "/", body)
			r.ContentLength = -1
			var dst map[string]any
			err := decodeJSONBody(httptest.NewRecorder(), r, int64(limit), &dst)

			var tooLarge *http.MaxBytesError
			if got := errors.As(err, &tooLarge); got != tc.tooLarge {
				t.Errorf("limit %d, %s: too large = %v (%v), want %v", limit, tc.name, got, err, tc.tooLarge)
			}
			if !tc.tooLarge && (err != nil) != tc.invalid {
				t.Errorf("limit %d, %s: error %v, want one: %v", limit, tc.name, err, tc.invalid)
			}
			if body.read > int64(limit)+4096 {
				t.Errorf("limit %d, %s: read %d bytes", limit, tc.name, body.read)
			}
		}
	}
}
