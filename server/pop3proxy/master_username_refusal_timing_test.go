package pop3proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/lookupcache"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
	"github.com/migadu/sora/testutils"
	"golang.org/x/crypto/bcrypt"
)

const testMasterUsername, testMasterPassword = "masteruser", "master-secret"

// refuseTwiceAs logs in twice as username with password, each on a fresh session of srv,
// and returns what that leaves behind (lookups is the caller's). A refusal is recorded as
// the reply the client gets: every error that is not a temporary failure is answered
// "Authentication failed", whatever it wraps.
func refuseTwiceAs(t *testing.T, srv *POP3ProxyServer, username, password string) lookupRefusal {
	t.Helper()
	limiter := &successKeyLimiter{}
	srv.authLimiter = limiter

	var out lookupRefusal
	for i := range out.errs {
		client, remote := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		sess := &POP3ProxySession{server: srv, clientConn: remote, listenerConn: remote, ctx: ctx, cancel: cancel}
		before := testutils.PasswordVerifications()
		err := sess.authenticate(username, password)
		out.verifications[i] = testutils.PasswordVerifications() - before
		cancel()
		out.errs[i] = fmt.Sprint(err)
		if errors.Is(err, consts.ErrAuthenticationFailed) {
			out.errs[i] = consts.ErrAuthenticationFailed.Error()
		}
		client.Close()
		remote.Close()
	}
	out.failures = limiter.failures.Load()
	out.successKeys = strings.Join(limiter.successKeys, ",")
	_, out.cached = srv.lookupCache.Get(srv.name, username)
	return out
}

// successKeyLimiter is verdictlessLimiter that also keeps the key of every success
// recorded.
type successKeyLimiter struct {
	verdictlessLimiter
	mu          sync.Mutex
	successKeys []string
}

func (l *successKeyLimiter) RecordAuthAttemptWithProxy(ctx context.Context, conn net.Conn, proxyInfo *server.ProxyProtocolInfo, key string, success bool) {
	l.verdictlessLimiter.RecordAuthAttemptWithProxy(ctx, conn, proxyInfo, key, success)
	if success {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.successKeys = append(l.successKeys, key)
	}
}

func (l *successKeyLimiter) RecordAuthAttemptKeysWithProxy(ctx context.Context, conn net.Conn, proxyInfo *server.ProxyProtocolInfo, keys []string, success bool) {
	l.verdictlessLimiter.RecordAuthAttemptKeysWithProxy(ctx, conn, proxyInfo, keys, success)
	if success {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.successKeys = append(l.successKeys, keys...)
	}
}

// TestPOP3ProxyWrongMasterPasswordLooksLikeAnotherSuffix (#801): a wrong password in the
// master username form "user@domain.com@MASTERUSER" is refused like a wrong password
// under any other suffix: after one lookup and one password verification, cached, and
// answered from the cache when repeated. The proxy used to compare the master password
// and refuse at once, so the response time confirmed a guessed master username. The
// account's own password logs in through the master form as through any other suffix,
// with the same rate-limit accounting as under any other suffix (#949).
// Verifications are counted, not timed (#782).
func TestPOP3ProxyWrongMasterPasswordLooksLikeAnotherSuffix(t *testing.T) {
	origCost := db.BcryptCost
	db.BcryptCost = bcrypt.MinCost
	t.Cleanup(func() { db.BcryptCost = origCost })

	hash, err := db.GenerateBcryptHash("own-password")
	if err != nil {
		t.Fatalf("GenerateBcryptHash: %v", err)
	}

	for _, lookup := range []struct {
		name   string
		answer http.HandlerFunc
		work   [2]int
	}{
		{"known_address", func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]string{"address": "anna@example.com", "password_hash": hash})
		}, [2]int{1, 0}},
		{"unknown_address", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, [2]int{1, 0}},
		{"suffix_specific_refusal", func(w http.ResponseWriter, r *http.Request) {
			if strings.Count(r.URL.Query().Get("email"), "@") > 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"address": "anna@example.com", "password_hash": hash})
		}, [2]int{1, 0}},
		{"suffix_specific_unavailable", func(w http.ResponseWriter, r *http.Request) {
			if strings.Count(r.URL.Query().Get("email"), "@") > 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"address": "anna@example.com", "password_hash": hash})
		}, [2]int{0, 0}},
	} {
		t.Run(lookup.name, func(t *testing.T) {
			refuse := func(username, password string) lookupRefusal {
				var lookups atomic.Int32
				lookupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					lookups.Add(1)
					lookup.answer(w, r)
				}))
				defer lookupSrv.Close()

				// lookup_local_users is off: the lookup service is authoritative.
				srv, err := New(context.Background(), "localhost", "127.0.0.1:0", &resilient.ResilientDatabase{}, POP3ProxyServerOptions{
					Name: "master-refusal", RemoteAddrs: []string{"127.0.0.1:1"}, ConnectTimeout: time.Second,
					InsecureAuth:   true,
					MasterUsername: testMasterUsername,
					MasterPassword: testMasterPassword,
					RemoteLookup:   &config.RemoteLookupConfig{Enabled: true, URL: lookupSrv.URL + "/lookup?email=$email", Timeout: "2s"},
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				defer srv.Stop()

				out := refuseTwiceAs(t, srv, username, password)
				out.lookups = lookups.Load()
				return out
			}

			other := refuse("anna@example.com@other", "wrong-password")
			wantLookups, wantCached, wantFailures := int32(1), true, int32(2)
			if lookup.name == "suffix_specific_unavailable" {
				wantLookups, wantCached, wantFailures = 2, false, 0
			}
			if other.verifications != lookup.work || other.lookups != wantLookups || other.cached != wantCached || other.failures != wantFailures {
				t.Fatalf("wrong password under another suffix: %+v; want work=%v lookups=%d cached=%v failures=%d", other, lookup.work, wantLookups, wantCached, wantFailures)
			}
			if got := refuse("anna@example.com@"+testMasterUsername, "wrong-password"); got != other {
				t.Errorf("wrong password under the master suffix: %+v\nunder another suffix: %+v", got, other)
			}

			// The account's own password, accepted by the lookup service for a known
			// address, logs in under the master suffix as under any other (#949). The
			// lookup answered for the suffixed name, so the success clears the suffix's
			// rate-limit key as well as the account's, the same for every suffix: whether
			// a success clears it must not depend on whether the suffix is the master
			// username. (This lookup accepts any suffix; a lookup with tokens refuses one
			// it does not know, see docs/PROXY.md section 4.)
			own := refuse("anna@example.com@other", "own-password")
			if lookup.name == "known_address" && own.successKeys != "anna@example.com,sfx:other,anna@example.com,sfx:other" {
				t.Fatalf("own password under another suffix: %+v; want two successes recorded under the account's key and the suffix's", own)
			}
			got := refuse("anna@example.com@"+testMasterUsername, "own-password")
			got.successKeys = strings.ReplaceAll(got.successKeys, server.SuffixAuthRateLimitKey(testMasterUsername), server.SuffixAuthRateLimitKey("other"))
			if got != own {
				t.Errorf("own password under the master suffix: %+v\nunder another suffix: %+v", got, own)
			}
		})
	}
}

// TestPOP3ProxyMasterFormPasswordsShareTheLookupCache (#949): two passwords log in under
// the master username form, the master password (a master login) and the account's own,
// and the lookup cache keeps one entry for the submitted name. The entry either leaves
// must not refuse the other as a wrong password, in either order: a fresh positive entry
// answers any other password as a wrong one, which refused support's master login after
// the account's own login, and the account's own login after a master one. A wrong
// password is still answered from the account's entry exactly as under another suffix.
// This proxy dials the backend inside authenticate and drops the entry when that fails,
// so the entry a login leaves is written here, as the login writes it.
func TestPOP3ProxyMasterFormPasswordsShareTheLookupCache(t *testing.T) {
	origCost := db.BcryptCost
	db.BcryptCost = bcrypt.MinCost
	t.Cleanup(func() { db.BcryptCost = origCost })

	hash, err := db.GenerateBcryptHash("own-password")
	if err != nil {
		t.Fatalf("GenerateBcryptHash: %v", err)
	}
	var lookups atomic.Int32
	lookupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lookups.Add(1)
		json.NewEncoder(w).Encode(map[string]string{"address": "anna@example.com", "password_hash": hash})
	}))
	defer lookupSrv.Close()

	srv, err := New(context.Background(), "localhost", "127.0.0.1:0", &resilient.ResilientDatabase{}, POP3ProxyServerOptions{
		Name: "master-form-cache", RemoteAddrs: []string{"127.0.0.1:1"}, ConnectTimeout: time.Second,
		InsecureAuth:   true,
		MasterUsername: testMasterUsername,
		MasterPassword: testMasterPassword,
		RemoteLookup:   &config.RemoteLookupConfig{Enabled: true, URL: lookupSrv.URL + "/lookup?email=$email", Timeout: "2s"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Stop()
	limiter := &successKeyLimiter{}
	srv.authLimiter = limiter
	successes := func() int {
		limiter.mu.Lock()
		defer limiter.mu.Unlock()
		return len(limiter.successKeys)
	}

	// cached writes the entry a successful login of username with password leaves.
	cached := func(username, password string) {
		entry := &lookupcache.CacheEntry{
			PasswordDigest: lookupcache.NewPasswordDigest(password),
			ActualEmail:    "anna@example.com",
			Result:         lookupcache.AuthSuccess,
		}
		proxy.CacheRoute(entry, &proxy.UserRoutingInfo{AccountID: 1, IsRemoteLookupAccount: true})
		srv.lookupCache.Set(srv.name, username, entry)
	}
	// login reports whether the login authenticated: a success recorded, whatever happens
	// after it (the backend is not reachable here).
	login := func(username, password string) (bool, error) {
		before := successes()
		client, remote := net.Pipe()
		defer client.Close()
		defer remote.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		err := (&POP3ProxySession{server: srv, clientConn: remote, listenerConn: remote, ctx: ctx, cancel: cancel}).authenticate(username, password)
		return successes() > before, err
	}

	masterForm := "anna@example.com@" + testMasterUsername
	for _, order := range [][2]string{{"own-password", testMasterPassword}, {testMasterPassword, "own-password"}} {
		cached(masterForm, order[0])
		if ok, err := login(masterForm, order[1]); !ok {
			t.Errorf("%q, then %q under the master suffix: %q refused: %v", order[0], order[1], order[1], err)
		}
	}

	// After the account's own login, a wrong password is answered from its entry without a
	// lookup under the master suffix exactly as under another one.
	for _, username := range []string{"anna@example.com@other", masterForm} {
		cached(username, "own-password")
		before := lookups.Load()
		if ok, err := login(username, "wrong-password"); ok || !errors.Is(err, consts.ErrAuthenticationFailed) {
			t.Errorf("%s with a wrong password: %v, want %v", username, err, consts.ErrAuthenticationFailed)
		}
		if n := lookups.Load() - before; n != 0 {
			t.Errorf("%s: a wrong password after the account's own login reached the lookup service %d times, want 0 (answered from the cache)", username, n)
		}
	}
}
