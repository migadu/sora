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

// bodyTooLargeReply is the documented 413 text, the one the User API proxy sends for a
// login or refresh body over the same cap (docs/USER_API.md, sections 4 and 12).
const bodyTooLargeReply = "Request body too large"

// paddedJSONBody is a JSON object of exactly size bytes whose one field no handler
// knows, so a body under the cap reaches each handler's "field missing" check.
func paddedJSONBody(size int) string {
	const envelope = `{"pad":""}`
	return `{"pad":"` + strings.Repeat("a", size-len(envelope)) + `"}`
}

// jsonEndpoint is a handler that decodes a JSON body, and what it answers a decodable
// body without any of its fields.
type jsonEndpoint struct {
	name       string
	method     string
	path       string
	handler    http.HandlerFunc
	smallReply string
}

func jsonEndpoints(s *Server) []jsonEndpoint {
	return []jsonEndpoint{
		{"login", http.MethodPost, "/user/auth/login", s.handleLogin, "Email and password are required"},
		{"refresh", http.MethodPost, "/user/auth/refresh", s.handleRefreshToken, "Token is required"},
		{"create mailbox", http.MethodPost, "/user/mailboxes", s.handleCreateMailbox, "Mailbox name is required"},
		{"update message", http.MethodPatch, "/user/messages/1", s.handleUpdateMessage, "At least one of add_flags or remove_flags must be specified"},
	}
}

// bodyCase is a request body and the answer it must get.
type bodyCase struct {
	name   string
	body   string
	status int
	reply  string
}

// checkBodies sends each body to ep through a real HTTP server, once with a
// Content-Length and once chunked, and checks the answer.
func checkBodies(t *testing.T, ep jsonEndpoint, cases []bodyCase) {
	t.Helper()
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
		ep.handler(w, r)
	}))
	defer srv.Close()

	for _, chunked := range []bool{false, true} {
		mode := "content-length"
		if chunked {
			mode = "chunked"
		}
		for _, tc := range cases {
			t.Run(ep.name+"/"+mode+"/"+tc.name, func(t *testing.T) {
				var body io.Reader = strings.NewReader(tc.body)
				if chunked {
					// A reader of unknown length: the client sends it chunked.
					body = io.MultiReader(body)
				}
				req, err := http.NewRequest(ep.method, srv.URL+ep.path, body)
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
				if resp.StatusCode != tc.status {
					t.Fatalf("status = %d, want %d; body %s", resp.StatusCode, tc.status, reply)
				}
				if want := `{"error":"` + tc.reply + `"}`; strings.TrimSpace(string(reply)) != want {
					t.Fatalf("body = %s, want %s", reply, want)
				}
			})
		}
	}
}

// Every JSON body the User API reads is bounded before it is decoded: a body over the
// cap is 413 whether the client announced its length or sent it chunked, and json.Decoder
// never buffers more of it than the cap. A body at the cap is still decoded and reaches
// the handler's own checks.
func TestJSONRequestBodiesAreBounded(t *testing.T) {
	s := &Server{name: "user-api"}
	for _, ep := range jsonEndpoints(s) {
		checkBodies(t, ep, []bodyCase{
			{"over the cap", paddedJSONBody(jsonBodyLimit + 1), http.StatusRequestEntityTooLarge, bodyTooLargeReply},
			{"at the cap", paddedJSONBody(jsonBodyLimit), http.StatusBadRequest, ep.smallReply},
			{"small", paddedJSONBody(len(`{"pad":""}`)), http.StatusBadRequest, ep.smallReply},
		})
	}
}

// The cap is on the whole body, not on its JSON value: a small value followed by enough
// whitespace or garbage to take the body over the cap is 413, as the User API proxy
// answers a login or refresh body over the same cap however its JSON ends. So is a body
// over the cap that is not JSON at all. Data after the value that keeps the body within
// the cap is left alone, as before.
func TestJSONRequestBodyCapCountsTrailingData(t *testing.T) {
	s := &Server{name: "user-api"}
	const value = `{"pad":""}`
	fill := func(b byte, n int) string { return strings.Repeat(string(b), n) }
	for _, ep := range jsonEndpoints(s) {
		checkBodies(t, ep, []bodyCase{
			{"trailing whitespace over the cap", value + fill(' ', jsonBodyLimit+1-len(value)), http.StatusRequestEntityTooLarge, bodyTooLargeReply},
			{"trailing garbage over the cap", value + fill('x', jsonBodyLimit+1-len(value)), http.StatusRequestEntityTooLarge, bodyTooLargeReply},
			{"not JSON, over the cap", fill('x', jsonBodyLimit+1), http.StatusRequestEntityTooLarge, bodyTooLargeReply},
			{"trailing garbage at the cap", value + fill('x', jsonBodyLimit-len(value)), http.StatusBadRequest, ep.smallReply},
			{"a few bytes of trailing whitespace", value + " \r\n\t\n", http.StatusBadRequest, ep.smallReply},
			{"not JSON, small", "x", http.StatusBadRequest, "Invalid request body"},
		})
	}
}
