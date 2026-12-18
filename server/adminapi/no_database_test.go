package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/migadu/sora/pkg/lookupcache"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
)

// unusedDatabase stands for a node's database in tests whose requests are answered
// before the database is used (a malformed address, a missing field). It has no
// connection: a request that reaches it fails the test.
var unusedDatabase = &resilient.ResilientDatabase{}

// fakeAccountLookup answers route-only lookups as a remote lookup service does: the
// address an address belongs to, or a result without one.
type fakeAccountLookup struct {
	answers map[string]string // asked address -> answered address (AuthSuccess)
	result  proxy.AuthResult  // for an address not in answers
	err     error             // returned for every lookup when set
	asked   []string
}

func (f *fakeAccountLookup) LookupUserRouteWithOptions(_ context.Context, email, password string, routeOnly bool) (*proxy.UserRoutingInfo, proxy.AuthResult, error) {
	f.asked = append(f.asked, email)
	if !routeOnly || password != "" {
		return nil, proxy.AuthFailed, errors.New("the Admin API must send route-only lookups without a password")
	}
	if f.err != nil {
		return nil, proxy.AuthTemporarilyUnavailable, f.err
	}
	if answer, ok := f.answers[email]; ok {
		return &proxy.UserRoutingInfo{ActualEmail: answer, AccountID: proxy.DeriveAccountIDFromEmail(answer), IsRemoteLookupAccount: true}, proxy.AuthSuccess, nil
	}
	return nil, f.result, nil
}

// On a node without a database (an Admin API whose remote lookup answers for every
// user), an endpoint that needs the database answers 503 with a JSON error, after its
// method has been checked; the endpoints that read this node's memory are served.
func TestAdminAPIWithoutDatabaseAnswers503ForDatabaseEndpoints(t *testing.T) {
	s, err := New(nil, ServerOptions{Name: "no-db", APIKey: rwKey, AccountLookup: &fakeAccountLookup{result: proxy.AuthUserNotFound}})
	if err != nil {
		t.Fatal(err)
	}
	h := s.setupRoutes()

	needDatabase := []struct{ method, path string }{
		{http.MethodPost, "/admin/accounts"},
		{http.MethodGet, "/admin/accounts/anna@example.com"},
		{http.MethodPut, "/admin/accounts/anna@example.com"},
		{http.MethodDelete, "/admin/accounts/anna@example.com"},
		{http.MethodDelete, "/admin/accounts/anna@example.com?purge=true"},
		{http.MethodGet, "/admin/accounts/anna@example.com/exists"},
		{http.MethodGet, "/admin/accounts/anna@example.com/quota"},
		{http.MethodPut, "/admin/accounts/anna@example.com/quota"},
		{http.MethodPost, "/admin/accounts/anna@example.com/restore"},
		{http.MethodGet, "/admin/accounts/anna@example.com/credentials"},
		{http.MethodPost, "/admin/accounts/anna@example.com/credentials"},
		{http.MethodGet, "/admin/accounts/anna@example.com/messages/deleted"},
		{http.MethodPost, "/admin/accounts/anna@example.com/messages/restore"},
		{http.MethodGet, "/admin/domains/example.com/accounts"},
		{http.MethodGet, "/admin/usage/accounts"},
		{http.MethodGet, "/admin/credentials/anna@example.com"},
		{http.MethodDelete, "/admin/credentials/anna@example.com"},
		{http.MethodGet, "/admin/cache/metrics"},
		{http.MethodGet, "/admin/uploader/status"},
		{http.MethodGet, "/admin/uploader/failed"},
		{http.MethodGet, "/admin/health/overview"},
		{http.MethodGet, "/admin/health/servers/node1"},
		{http.MethodGet, "/admin/health/servers/node1/components/database"},
		{http.MethodPost, "/admin/mail/deliver"},
		{http.MethodPost, "/admin/mailboxes/acl/grant"},
		{http.MethodPost, "/admin/mailboxes/acl/revoke"},
		{http.MethodGet, "/admin/mailboxes/acl"},
	}
	for _, tc := range needDatabase {
		rec := serveAdminRequest(t, h, tc.method, tc.path, nil)
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s: status %d, want 503; body=%s", tc.method, tc.path, rec.Code, rec.Body)
			continue
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "Not available on this node: no database" {
			t.Errorf("%s %s: body %s, want the no-database error", tc.method, tc.path, rec.Body)
		}
		if ra := rec.Header().Get("Retry-After"); ra != "" {
			t.Errorf("%s %s: Retry-After %q: the node gets no database by waiting", tc.method, tc.path, ra)
		}
	}

	// The route's own answers come first: a method it does not serve, and OPTIONS.
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/admin/accounts", http.StatusMethodNotAllowed},
		{http.MethodPost, "/admin/health/overview", http.StatusMethodNotAllowed},
		{http.MethodPost, "/admin/domains/example.com/accounts", http.StatusMethodNotAllowed},
		{http.MethodOptions, "/admin/accounts/anna@example.com", http.StatusOK},
		{http.MethodGet, "/admin/domains/example.com/aliases", http.StatusNotFound},
	} {
		if rec := serveAdminRequest(t, h, tc.method, tc.path, nil); rec.Code != tc.status {
			t.Errorf("%s %s: status %d, want %d; body=%s", tc.method, tc.path, rec.Code, tc.status, rec.Body)
		}
	}

	for _, path := range []string{
		"/admin/connections",
		"/admin/connections/stats",
		"/admin/connections/user/anna@example.com",
		"/admin/auth/stats",
		"/admin/auth/blocked",
		"/admin/auth-cache/stats",
		"/admin/proxy/backends",
		"/admin/config",
	} {
		if rec := serveAdminRequest(t, h, http.MethodGet, path, nil); rec.Code != http.StatusOK {
			t.Errorf("GET %s: status %d, want 200; body=%s", path, rec.Code, rec.Body)
		}
	}

	// GET /admin/config says which features the node serves.
	rec := serveAdminRequest(t, h, http.MethodGet, "/admin/config", nil)
	var cfg struct {
		Features map[string]bool `json:"features_enabled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	for _, feature := range []string{"account_management", "health_monitoring", "uploader_monitoring", "message_restoration"} {
		if cfg.Features[feature] {
			t.Errorf("features_enabled.%s = true on a node without a database", feature)
		}
	}
	if !cfg.Features["connection_management"] {
		t.Error("features_enabled.connection_management = false; it needs no database")
	}
}

// Without a database the Admin API asks its remote lookup which account an address
// belongs to, as a proxy does at login, and adds the ID a proxy derives from the
// answered address: a kick by an alias reaches the sessions a proxy keyed by the
// account's address.
func TestResolveSessionAccountAsksTheRemoteLookup(t *testing.T) {
	alias, account := "alias@example.com", "anna@example.com"
	aliasID, accountID := proxy.DeriveAccountIDFromEmail(alias), proxy.DeriveAccountIDFromEmail(account)

	tests := []struct {
		name    string
		lookup  *fakeAccountLookup
		want    []int64
		wantErr bool
	}{
		{"no remote lookup", nil, []int64{aliasID}, false},
		{"lookup answers the account", &fakeAccountLookup{answers: map[string]string{alias: account}}, []int64{accountID, aliasID}, false},
		{"lookup does not know the address", &fakeAccountLookup{result: proxy.AuthUserNotFound}, nil, true},
		{"lookup refuses the account", &fakeAccountLookup{result: proxy.AuthFailed}, nil, true},
		{"lookup unavailable", &fakeAccountLookup{err: errors.New("503 from the lookup service")}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{name: "no-db"}
			if tt.lookup != nil {
				s.accountLookup = tt.lookup
			}
			a, err := newSessionAccount(alias)
			if err != nil {
				t.Fatal(err)
			}
			err = s.resolveSessionAccount(context.Background(), &a, nil)
			ids := a.ids()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("account IDs = %v, want an error: the derived ID alone would leave the account's sessions open", ids)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range tt.want {
				if !slices.Contains(ids, id) {
					t.Errorf("account IDs = %v, missing %d", ids, id)
				}
			}
			if len(ids) != len(tt.want) {
				t.Errorf("account IDs = %v, want %v", ids, tt.want)
			}
			if tt.lookup != nil && !slices.Equal(tt.lookup.asked, []string{alias}) {
				t.Errorf("lookup asked about %v, want [%s]", tt.lookup.asked, alias)
			}
		})
	}
}

// POST /admin/connections/kick and GET /admin/connections/user/{email} on a node
// without a database: the session a proxy keyed by the account's address is reached
// through an alias the remote lookup resolves.
func TestKickAndUserConnectionsResolveAliasThroughRemoteLookup(t *testing.T) {
	const key = "IMAP-node-1-imap-proxy"
	const alias, account = "alias@example.com", "anna@example.com"
	accountID := proxy.DeriveAccountIDFromEmail(account)

	newServer := func(t *testing.T, lookup AccountLookup) (http.Handler, *server.ConnectionTracker) {
		t.Helper()
		tracker := server.NewConnectionTracker("IMAP", "imap-proxy", "host", "node-1-imap-proxy", nil, 0, 0, 0, true)
		t.Cleanup(tracker.Stop)
		// A proxy registers a login the lookup answered under the answered address.
		if err := tracker.RegisterConnection(context.Background(), accountID, account, "IMAP", "192.0.2.1:50000"); err != nil {
			t.Fatal(err)
		}
		s, err := New(nil, ServerOptions{
			Name:          "no-db",
			APIKey:        rwKey,
			AccountLookup: lookup,
			ConnectionTrackers: func() map[string]*server.ConnectionTracker {
				return map[string]*server.ConnectionTracker{key: tracker}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return s.setupRoutes(), tracker
	}

	t.Run("user connections by alias", func(t *testing.T) {
		h, _ := newServer(t, &fakeAccountLookup{answers: map[string]string{alias: account}})
		rec := serveAdminRequest(t, h, http.MethodGet, "/admin/connections/user/"+alias, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		var body struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Count != 1 {
			t.Errorf("listed %d entries for %s, want the 1 created under %s: %s", body.Count, alias, account, rec.Body)
		}
	})

	t.Run("user connections with the lookup down lists what it can", func(t *testing.T) {
		h, _ := newServer(t, &fakeAccountLookup{err: errors.New("lookup down")})
		rec := serveAdminRequest(t, h, http.MethodGet, "/admin/connections/user/"+account, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		var body struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Count != 1 {
			t.Errorf("listed %d entries for %s, want its own 1: %s", body.Count, account, rec.Body)
		}
	})

	t.Run("kick by alias", func(t *testing.T) {
		h, tracker := newServer(t, &fakeAccountLookup{answers: map[string]string{alias: account}})
		kicked := tracker.RegisterSession(accountID)
		rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: alias})
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
		case <-time.After(2 * time.Second):
			t.Fatalf("the session keyed by %s was not kicked through %s", account, alias)
		}
	})

	for _, result := range []proxy.AuthResult{proxy.AuthFailed, proxy.AuthUserNotFound} {
		t.Run(result.String()+" after a cached alias login", func(t *testing.T) {
			h, tracker := newServer(t, &fakeAccountLookup{result: result})
			cache := lookupcache.New("IMAP", "imap-proxy", time.Minute, time.Minute, 10, time.Minute, time.Second)
			t.Cleanup(func() { cache.Stop(context.Background()) })
			tracker.SetLookupCache(cache)
			cache.Set("imap-proxy", alias, &lookupcache.CacheEntry{
				AccountID: accountID, ActualEmail: account, FromRemoteLookup: true, Result: lookupcache.AuthSuccess,
				PasswordDigest: lookupcache.NewPasswordDigest("old-password"),
			})
			kicked := tracker.RegisterSession(accountID)
			other := tracker.RegisterSession(proxy.DeriveAccountIDFromEmail("other@example.com"))

			rec := serveAdminRequest(t, h, http.MethodGet, "/admin/connections/user/"+alias, nil)
			var body struct{ Count int }
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Count != 1 {
				t.Fatalf("listing missed the prior login: %d %s", rec.Code, rec.Body)
			}
			rec = serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: alias})
			if rec.Code != http.StatusOK {
				t.Fatalf("kick: %d %s", rec.Code, rec.Body)
			}
			if _, ok := cache.Get("imap-proxy", alias); ok {
				t.Error("positive login survived the kick")
			}
			select {
			case <-kicked:
			default:
				t.Error("the session under the previously answered address stayed open")
			}
			select {
			case <-other:
				t.Error("the kick ended another account's session")
			default:
			}
		})
	}

	t.Run("refused alias without a mapping cannot report success", func(t *testing.T) {
		h, tracker := newServer(t, &fakeAccountLookup{result: proxy.AuthFailed})
		kicked := tracker.RegisterSession(accountID)
		rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: alias})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("unresolved alias: %d %s", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
			t.Fatal("unresolved kick ended a session")
		default:
		}

		// The canonical address still names a tracked session directly.
		rec = serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: account})
		if rec.Code != http.StatusOK {
			t.Fatalf("canonical kick: %d %s", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
		default:
			t.Error("directly tracked session stayed open")
		}
	})

	t.Run("kick with the lookup down fails", func(t *testing.T) {
		h, tracker := newServer(t, &fakeAccountLookup{err: errors.New("lookup down")})
		kicked := tracker.RegisterSession(accountID)
		rec := serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: alias})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status %d, want 500: %s", rec.Code, rec.Body)
		}
		select {
		case <-kicked:
			t.Fatal("a session was kicked although the account could not be resolved")
		default:
		}
	})
}

// Two proxies can have different cached answers for the same alias. Do not
// guess which account to kick or let a protocol filter kick the other one.
func TestKickRefusedAliasRespectsProtocol(t *testing.T) {
	const alias = "alias@example.com"
	trackers := make(map[string]*server.ConnectionTracker)
	session := func(protocol, address string) <-chan struct{} {
		name := protocol + "-proxy"
		tracker := server.NewProxyConnectionTracker(protocol, name, "host", name, nil, 0, 0, 0, false)
		t.Cleanup(tracker.Stop)
		trackers[name] = tracker
		cache := lookupcache.New(protocol, name, time.Minute, time.Minute, 10, time.Minute, time.Second)
		t.Cleanup(func() { cache.Stop(context.Background()) })
		tracker.SetLookupCache(cache)
		id := proxy.DeriveAccountIDFromEmail(address)
		cache.Set(name, alias, &lookupcache.CacheEntry{AccountID: id, ActualEmail: address, FromRemoteLookup: true, Result: lookupcache.AuthSuccess})
		return tracker.RegisterSession(id)
	}
	imap := session("IMAP", "anna@example.com")
	pop := session("POP3", "other@example.com")
	s, err := New(nil, ServerOptions{
		Name: "no-db", APIKey: rwKey, AccountLookup: &fakeAccountLookup{result: proxy.AuthFailed},
		ConnectionTrackers: func() map[string]*server.ConnectionTracker { return trackers },
	})
	if err != nil {
		t.Fatal(err)
	}
	h := s.setupRoutes()
	kick := func(protocol string) int {
		return serveAdminRequest(t, h, http.MethodPost, "/admin/connections/kick", KickConnectionsRequest{UserEmail: alias, Protocol: protocol}).Code
	}
	if code := kick(""); code != http.StatusInternalServerError {
		t.Fatalf("conflicting mappings: got %d, want 500", code)
	}
	select {
	case <-imap:
		t.Fatal("ambiguous alias kicked IMAP")
	case <-pop:
		t.Fatal("ambiguous alias kicked POP3")
	default:
	}
	if code := kick("imap"); code != http.StatusOK {
		t.Fatalf("IMAP only: got %d, want 200", code)
	}
	select {
	case <-imap:
	default:
		t.Error("IMAP session stayed open")
	}
	select {
	case <-pop:
		t.Error("IMAP kick ended POP3 session")
	default:
	}
}
