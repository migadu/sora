package userapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The spec described five operations differently from their handlers (#689): the
// login and refresh answers with expires_at as a date-time (LoginResponse sends Unix
// seconds) and without email; refresh as a bearer-authenticated call without a body
// (the route is public and handleRefreshToken reads {"token": ...} from the body, so a
// client generated from the spec got 400 "Invalid request body"); a mailbox key in the
// create answer (it is name); a format parameter for /body (none is read); and a
// DELETE answer without the id it sends.

func TestOpenAPITokenEndpointsMatchHandlers(t *testing.T) {
	wire := filledWireShapes[LoginResponse](t)
	for _, path := range []string{"/auth/login", "/auth/refresh"} {
		resp := openAPIResponse(t, path, "post", "200")
		assertShapes(t, "POST "+path+" 200", openAPIBodyShapes(t, path, resp, 14), wire)
	}

	refresh := openAPIOperation(t, "/auth/refresh", "post")
	if _, ok := yamlSection(refresh, 6, "security:"); ok {
		t.Error("POST /auth/refresh requires a security scheme, but the route is public")
	}
	if body, ok := yamlSection(refresh, 6, "requestBody:"); !ok {
		t.Error(`POST /auth/refresh documents no request body, but handleRefreshToken reads {"token": ...}`)
	} else {
		assertShapes(t, "POST /auth/refresh request", openAPIBodyShapes(t, "/auth/refresh", body, 12), filledWireShapes[RefreshTokenRequest](t))
	}

	// The route itself: a refresh without an Authorization header reaches the handler,
	// which reads the token from the body.
	s, _ := openAPITestServer(t)
	w := httptest.NewRecorder()
	s.SetupRoutes().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/user/auth/refresh", strings.NewReader(`{"token":""}`)))
	var answer map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &answer)
	if w.Code != http.StatusBadRequest || answer["error"] != "Token is required" {
		t.Errorf("refresh without Authorization header: %d %q, want 400 Token is required from the handler", w.Code, w.Body.String())
	}
}

// handleCreateMailbox answers {"message", "name"} with the name as created.
func TestOpenAPICreateMailboxResponse(t *testing.T) {
	resp := openAPIResponse(t, "/mailboxes", "post", "201")
	assertShapes(t, "POST /mailboxes 201", openAPIBodyShapes(t, "/mailboxes", resp, 14), []string{"message: string", "name: string"})
}

// handleGetMessageBody reads no query parameter and answers with the message's own
// top-level Content-Type, whatever it is.
func TestOpenAPIMessageBodyOperation(t *testing.T) {
	op := openAPIOperation(t, "/messages/{id}/body", "get")
	params, _ := yamlSection(op, 6, "parameters:")
	var documented []string
	for _, m := range regexp.MustCompile(`(?m)^        - (?:\$ref: '#/components/parameters/|name: )([A-Za-z_]+)`).FindAllStringSubmatch(params, -1) {
		documented = append(documented, m[1])
	}
	if !slices.Equal(documented, []string{"MessageId"}) {
		t.Errorf("GET /messages/{id}/body parameters %v, but handleGetMessageBody reads only the path id", documented)
	}
	content, _ := yamlSection(openAPIResponse(t, "/messages/{id}/body", "get", "200"), 10, "content:")
	if types := yamlKeys(content, 12); !slices.Equal(types, []string{"'*/*'"}) {
		t.Errorf("GET /messages/{id}/body 200 content types %v, want '*/*' (the message's own Content-Type)", types)
	}
}

// handleDeleteMessage only adds \Deleted, answers {"message", "id"}, and refuses with
// 403 in a shared mailbox without the right.
func TestOpenAPIDeleteMessageResponse(t *testing.T) {
	resp := openAPIResponse(t, "/messages/{id}", "delete", "200")
	assertShapes(t, "DELETE /messages/{id} 200", openAPIBodyShapes(t, "/messages/{id}", resp, 14), []string{"id: integer", "message: string"})
	if _, ok := yamlSection(openAPIOperation(t, "/messages/{id}", "delete"), 8, "'403':"); !ok {
		t.Error("DELETE /messages/{id} does not list 403")
	}
}

// The statuses the token handlers answer, but 500 (which no operation in the spec
// lists): login a bad body (400), bad credentials (401), a body over the cap (413), a
// full delay queue (429) and an account it cannot check (503); refresh the same but 429. The spec listed neither
// 429 nor 503 for login.
func TestOpenAPITokenEndpointStatuses(t *testing.T) {
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/auth/login", []string{"'200'", "'400'", "'401'", "'413'", "'429'", "'503'"}},
		{"/auth/refresh", []string{"'200'", "'400'", "'401'", "'413'", "'503'"}},
	} {
		if got := openAPIStatuses(t, tc.path, "post"); !slices.Equal(got, tc.want) {
			t.Errorf("POST %s lists %v, want %v", tc.path, got, tc.want)
		}
	}
}

// handleDeleteMailbox refuses INBOX, and a shared mailbox without the 'x' right, with
// 403 (#992), and a mailbox with child mailboxes with 409. The INBOX refusal comes
// before the database, so it is driven through the routes here.
func TestOpenAPIDeleteMailboxResponse(t *testing.T) {
	s, token := openAPITestServer(t)
	r := httptest.NewRequest(http.MethodDelete, "/user/mailboxes/INBOX", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.SetupRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("DELETE /user/mailboxes/INBOX: %d %s, want 403", w.Code, w.Body.String())
	}

	op := openAPIOperation(t, "/mailboxes/{name}", "delete")
	if resp, ok := yamlSection(op, 8, "'403':"); !ok || !strings.Contains(resp, "INBOX") {
		t.Error("DELETE /mailboxes/{name} does not document the 403 for INBOX")
	}
	if _, ok := yamlSection(op, 8, "'409':"); !ok {
		t.Error("DELETE /mailboxes/{name} does not list 409 (child mailboxes)")
	}
	if resp, ok := yamlSection(op, 8, "'400':"); ok && strings.Contains(resp, "INBOX") {
		t.Errorf("DELETE /mailboxes/{name} documents the INBOX refusal as 400; it is 403:\n%s", resp)
	}
}

// /body and /raw refuse an ID that is not a number with 400 before they ask the
// database, and answer a body they cannot serve as writeBodyUnavailable does: 410, or
// 503 with Retry-After (USER_API.md section 7.5). The spec listed none of these.
func TestOpenAPIBodyUnavailableResponses(t *testing.T) {
	s, token := openAPITestServer(t)
	handler := s.SetupRoutes()
	for _, path := range []string{"/messages/{id}/body", "/messages/{id}/raw"} {
		op := openAPIOperation(t, path, "get")

		r := httptest.NewRequest(http.MethodGet, "/user"+strings.Replace(path, "{id}", "x", 1), nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("GET %s with id x: %d, want 400", path, w.Code)
		}
		if _, ok := yamlSection(op, 8, "'400':"); !ok {
			t.Errorf("GET %s does not list 400", path)
		}

		for _, status := range []bodyStatus{bodyPending, bodyTransient, bodyGone} {
			w := httptest.NewRecorder()
			s.writeBodyUnavailable(w, status, errors.New("test"), 1)
			resp, ok := yamlSection(op, 8, fmt.Sprintf("'%d':", w.Code))
			if !ok {
				t.Errorf("GET %s does not list %d (%s)", path, w.Code, w.Body.String())
				continue
			}
			if w.Header().Get("Retry-After") != "" && !slices.Contains(openAPIResponseHeaders(t, resp), "Retry-After") {
				t.Errorf("GET %s %d does not document its Retry-After header", path, w.Code)
			}
		}
	}
}

// jwtAuthMiddleware binds every token to its account in the database before the
// handler runs, so every operation behind bearerAuth answers 401 for a token no longer
// bound to its account and 503 when the account cannot be checked. The spec must list
// both on each of them, and the 503 must be the shared ServiceUnavailable answer (or,
// for /body and /raw, BodyUnavailable, which documents it).
func TestOpenAPIAuthenticatedOperationsListAccountCheckStatuses(t *testing.T) {
	spec, err := os.ReadFile("user_api_openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	paths, ok := yamlSection(string(spec), 0, "paths:")
	if !ok {
		t.Fatal("no paths in user_api_openapi.yaml")
	}
	checked := 0
	for _, path := range yamlKeys(paths, 2) {
		ops, _ := yamlSection(paths, 2, path+":")
		for _, method := range yamlKeys(ops, 4) {
			op := openAPIOperation(t, path, method)
			if !strings.Contains(op, "- bearerAuth: []") {
				continue
			}
			checked++
			statuses := openAPIStatuses(t, path, method)
			if !slices.Contains(statuses, "'401'") {
				t.Errorf("%s %s does not list 401", method, path)
			}
			resp, ok := yamlSection(op, 8, "'503':")
			if !ok {
				t.Errorf("%s %s does not list 503 (account check failed)", method, path)
				continue
			}
			if !strings.Contains(resp, "#/components/responses/ServiceUnavailable'") && !strings.Contains(resp, "#/components/responses/BodyUnavailable'") {
				t.Errorf("%s %s 503 is neither ServiceUnavailable nor BodyUnavailable:\n%s", method, path, resp)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no operation behind bearerAuth found in user_api_openapi.yaml")
	}

	components, _ := yamlSection(string(spec), 0, "components:")
	responses, _ := yamlSection(components, 2, "responses:")
	shared, ok := yamlSection(responses, 4, "ServiceUnavailable:")
	if !ok {
		t.Fatal("components/responses/ServiceUnavailable not found")
	}
	if body, _ := yamlSection(responses, 4, "BodyUnavailable:"); !strings.Contains(body, "account could not be checked") {
		t.Error("BodyUnavailable does not document the 503 of an account check that failed")
	}
	if unauthorized, _ := yamlSection(responses, 4, "Unauthorized:"); !strings.Contains(unauthorized, "account_id") {
		t.Error("Unauthorized does not describe the binding of the token to its account")
	}

	// What the middleware answers when the account cannot be checked.
	s, token := openAPITestServer(t)
	s.activeAccountID = func(context.Context, string) (int64, time.Time, error) {
		return 0, time.Time{}, errors.New("database unavailable")
	}
	r := httptest.NewRequest(http.MethodGet, "/user/mailboxes", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.SetupRoutes().ServeHTTP(w, r)
	var answer map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &answer)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(shared, "example: "+answer["error"]+"\n") {
		t.Errorf("account check failed: %d %q, want 503 with the error ServiceUnavailable documents", w.Code, w.Body.String())
	}
}

// openAPITestServer is a server without a database, and a token it accepts.
func openAPITestServer(t *testing.T) (*Server, string) {
	t.Helper()
	s, err := New(nil, ServerOptions{Name: "openapi", JWTSecret: "openapi-endpoints-test-secret-32-bytes"})
	if err != nil {
		t.Fatal(err)
	}
	acceptTokensFor(s, "user@example.com", 1)
	token, _, err := s.generateToken("user@example.com", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	return s, token
}

// openAPIStatuses returns the status codes the operation lists, quoted as in the
// file, sorted.
func openAPIStatuses(t *testing.T, path, method string) []string {
	t.Helper()
	responses, ok := yamlSection(openAPIOperation(t, path, method), 6, "responses:")
	if !ok {
		t.Fatalf("%s %s has no responses in user_api_openapi.yaml", method, path)
	}
	codes := yamlKeys(responses, 8)
	slices.Sort(codes)
	return codes
}

// openAPIResponseHeaders returns the header names of resp, an operation's response
// (its keys indented by 10), following a $ref to a shared response.
func openAPIResponseHeaders(t *testing.T, resp string) []string {
	t.Helper()
	if m := regexp.MustCompile(`(?m)^ {10}\$ref: '#/components/responses/([A-Za-z]+)'$`).FindStringSubmatch(resp); m != nil {
		spec, err := os.ReadFile("user_api_openapi.yaml")
		if err != nil {
			t.Fatal(err)
		}
		components, _ := yamlSection(string(spec), 0, "components:")
		responses, _ := yamlSection(components, 2, "responses:")
		shared, ok := yamlSection(responses, 4, m[1]+":")
		if !ok {
			t.Fatalf("components/responses/%s not found in user_api_openapi.yaml", m[1])
		}
		headers, _ := yamlSection(shared, 6, "headers:")
		return yamlKeys(headers, 8)
	}
	headers, _ := yamlSection(resp, 10, "headers:")
	return yamlKeys(headers, 12)
}

func assertShapes(t *testing.T, what string, documented, wire []string) {
	t.Helper()
	if spec, got := strings.Join(documented, ", "), strings.Join(wire, ", "); spec != got {
		t.Errorf("%s properties do not match the handler\n  spec: %s\n  wire: %s", what, spec, got)
	}
}

// openAPIOperation returns the lines of the method's operation under path in
// user_api_openapi.yaml.
func openAPIOperation(t *testing.T, path, method string) string {
	t.Helper()
	spec, err := os.ReadFile("user_api_openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ops, ok := yamlSection(string(spec), 2, path+":")
	if !ok {
		t.Fatalf("%s not found in user_api_openapi.yaml", path)
	}
	op, ok := yamlSection(ops, 4, method+":")
	if !ok {
		t.Fatalf("%s %s not found in user_api_openapi.yaml", method, path)
	}
	return op
}

// openAPIResponse returns the lines of the operation's response with the status code.
func openAPIResponse(t *testing.T, path, method, code string) string {
	t.Helper()
	resp, ok := yamlSection(openAPIOperation(t, path, method), 8, "'"+code+"':")
	if !ok {
		t.Fatalf("%s %s has no %s response in user_api_openapi.yaml", method, path, code)
	}
	return resp
}

// openAPIBodyShapes returns "name: type" for each property of the JSON schema in
// section (a request body or a response), whose schema: key is indented by indent,
// and nothing when there is no schema. A $ref to a schema is followed.
func openAPIBodyShapes(t *testing.T, what, section string, indent int) []string {
	t.Helper()
	schema, ok := yamlSection(section, indent, "schema:")
	if !ok {
		return nil
	}
	ref := regexp.MustCompile(fmt.Sprintf(`(?m)^ {%d}\$ref: '#/components/schemas/([A-Za-z]+)'$`, indent+2))
	if m := ref.FindStringSubmatch(schema); m != nil {
		return openAPIPropertyShapes(t, m[1])
	}
	props, ok := yamlSection(schema, indent+2, "properties:")
	if !ok {
		t.Fatalf("%s: schema without properties", what)
	}
	return propertyShapes(t, props, indent+4)
}

// yamlSection returns the lines under the line holding key at the given indentation,
// up to the next line indented as much or less.
func yamlSection(block string, indent int, key string) (string, bool) {
	_, section, ok := strings.Cut("\n"+block, "\n"+strings.Repeat(" ", indent)+key+"\n")
	if !ok {
		return "", false
	}
	if end := regexp.MustCompile(fmt.Sprintf(`(?m)^ {0,%d}[^ \n]`, indent)).FindStringIndex(section); end != nil {
		section = section[:end[0]]
	}
	return section, true
}

// yamlKeys returns the keys in block at the given indentation, in order.
func yamlKeys(block string, indent int) []string {
	var keys []string
	for _, m := range regexp.MustCompile(fmt.Sprintf(`(?m)^ {%d}([^ \n][^:\n]*):`, indent)).FindAllStringSubmatch(block, -1) {
		keys = append(keys, m[1])
	}
	return keys
}
