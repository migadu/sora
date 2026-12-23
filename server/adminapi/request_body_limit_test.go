package adminapi

import (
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
