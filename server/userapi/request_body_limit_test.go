package userapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// jsonBodyLimit is the documented cap on a User API JSON request body other than a
// Sieve script: logins and refreshes (as on the User API proxy), mailbox creation and
// flag changes.
const jsonBodyLimit = 64 << 10

// paddedJSONBody is a JSON object of exactly size bytes whose one field no handler
// knows, so a body under the cap reaches each handler's "field missing" check.
func paddedJSONBody(size int) string {
	const envelope = `{"pad":""}`
	return `{"pad":"` + strings.Repeat("a", size-len(envelope)) + `"}`
}

// Every JSON body the User API reads is bounded before it is decoded: a body over the
// cap is 413 whether the client announced its length or sent it chunked, and json.Decoder
// never buffers more of it than the cap. A body at the cap is still decoded and reaches
// the handler's own checks.
func TestJSONRequestBodiesAreBounded(t *testing.T) {
	s := &Server{name: "user-api"}
	for _, tc := range []struct {
		name    string
		method  string
		path    string
		handler http.HandlerFunc
		// smallReply is what the handler answers a decodable body without its fields.
		smallReply string
	}{
		{"login", http.MethodPost, "/user/auth/login", s.handleLogin, "Email and password are required"},
		{"refresh", http.MethodPost, "/user/auth/refresh", s.handleRefreshToken, "Token is required"},
		{"create mailbox", http.MethodPost, "/user/mailboxes", s.handleCreateMailbox, "Mailbox name is required"},
		{"update message", http.MethodPatch, "/user/messages/1", s.handleUpdateMessage, "At least one of add_flags or remove_flags must be specified"},
	} {
		var mu sync.Mutex
		var sawContentLength int64
		var sawChunked bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			sawContentLength = r.ContentLength
			sawChunked = len(r.TransferEncoding) > 0 && r.TransferEncoding[0] == "chunked"
			mu.Unlock()
			// What the auth middleware sets for an authenticated route.
			r = r.WithContext(context.WithValue(r.Context(), contextKeyAccountID, int64(1)))
			tc.handler(w, r)
		}))

		for _, chunked := range []bool{false, true} {
			mode := "content-length"
			if chunked {
				mode = "chunked"
			}
			for _, size := range []struct {
				name   string
				bytes  int
				status int
				reply  string
			}{
				{"over the cap", jsonBodyLimit + 1, http.StatusRequestEntityTooLarge, "Request body exceeds maximum size"},
				{"at the cap", jsonBodyLimit, http.StatusBadRequest, tc.smallReply},
				{"small", len(`{"pad":""}`), http.StatusBadRequest, tc.smallReply},
			} {
				t.Run(tc.name+"/"+mode+"/"+size.name, func(t *testing.T) {
					var body io.Reader = strings.NewReader(paddedJSONBody(size.bytes))
					if chunked {
						// A reader of unknown length: the client sends it chunked.
						body = io.MultiReader(body)
					}
					req, err := http.NewRequest(tc.method, srv.URL+tc.path, body)
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", "application/json")
					resp, err := srv.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
					reply, _ := io.ReadAll(resp.Body)

					mu.Lock()
					gotLength, gotChunked := sawContentLength, sawChunked
					mu.Unlock()
					if chunked != gotChunked || chunked != (gotLength == -1) {
						t.Fatalf("request not sent as %s: ContentLength=%d chunked=%v", mode, gotLength, gotChunked)
					}
					if resp.StatusCode != size.status {
						t.Fatalf("status = %d, want %d; body %s", resp.StatusCode, size.status, reply)
					}
					if want := `{"error":"` + size.reply + `"}`; strings.TrimSpace(string(reply)) != want {
						t.Fatalf("body = %s, want %s", reply, want)
					}
				})
			}
		}
		srv.Close()
	}
}
