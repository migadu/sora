package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/migadu/sora/tlsmanager"
	"golang.org/x/crypto/acme"
)

// challengeStore is a versioned stub that refuses conditional PUTs, as Backblaze B2 does,
// and sends the Last-Modified set for an object. afterGet runs once, after the first GET
// of the object it is set for.
type challengeStore struct {
	*tlsStubS3
	mu       sync.Mutex
	modified map[string]time.Time
	afterGet map[string]func()
}

func newChallengeStore(t *testing.T) (*challengeStore, AdminConfig) {
	t.Helper()
	stub, _ := newVersionedTLSStubS3(t)
	stub.conditionalPutStatus = http.StatusNotImplemented
	s := &challengeStore{tlsStubS3: stub, modified: map[string]time.Time{}, afterGet: map[string]func(){}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, tlsTestConfig(srv.URL)
}

func (s *challengeStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	modified, dated := s.modified[r.URL.Path]
	var after func()
	if r.Method == http.MethodGet {
		after = s.afterGet[r.URL.Path]
		delete(s.afterGet, r.URL.Path)
	}
	s.mu.Unlock()
	if dated {
		w.Header().Set("Last-Modified", modified.UTC().Format(http.TimeFormat))
	}
	s.tlsStubS3.ServeHTTP(w, r)
	if after != nil {
		after()
	}
}

// putAged stores data under the cache name name, written age ago, and returns its path.
func (s *challengeStore) putAged(name string, data []byte, age time.Duration) string {
	key := tlsmanager.S3ObjectKey(name)
	path := "/certs/" + key
	s.put("certs", key, data)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modified[path] = time.Now().Add(-age)
	return path
}

// http01Entry and tlsALPN01Entry are what autocert caches for a challenge.
func http01Entry(t *testing.T, token string) []byte {
	t.Helper()
	response, err := testACMEClient(t).HTTP01ChallengeResponse(token)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(response)
}

func tlsALPN01Entry(t *testing.T, domain string, notAfter time.Time) []byte {
	t.Helper()
	cert, err := testACMEClient(t).TLSALPN01ChallengeCert("token", domain, acme.WithTemplate(&x509.Certificate{
		NotBefore: notAfter.Add(-24 * time.Hour), NotAfter: notAfter,
	}))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	return append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})...)
}

func testACMEClient(t *testing.T) *acme.Client {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &acme.Client{Key: key}
}

const testChallengeToken = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"

func runClean(t *testing.T, cfg AdminConfig, dryRun bool) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() error {
		err = cleanTLSCertificates(context.Background(), cfg, t.TempDir(), dryRun, true)
		return nil
	})
	return out, err
}

// clean deletes the challenge objects of old orders, also on a store without conditional
// writes, and leaves everything else.
func TestTLSCleanDeletesLeftoverChallenges(t *testing.T) {
	store, cfg := newChallengeStore(t)
	const old = 35 * 24 * time.Hour
	store.putAged(testChallengeToken+"+http-01", http01Entry(t, testChallengeToken), old)
	// Of a domain that is configured, and of one that is not.
	store.putAged("mail.example.com+token", tlsALPN01Entry(t, "mail.example.com", time.Now().Add(-34*24*time.Hour)), old)
	store.putAged("gone.example.com+token", tlsALPN01Entry(t, "gone.example.com", time.Now().Add(-34*24*time.Hour)), old)
	want := []string{
		store.putAged("mail.example.com", validAutocertEntry(t, "mail.example.com"), old),
		store.putAged("acme_account+key", tlsCleanECPrivateKeyPEM(t), old),
	}
	slices.Sort(want)

	out, err := runClean(t, cfg, true)
	if err != nil {
		t.Errorf("dry run: %v", err)
	}
	if got := store.keys(); len(got) != 5 {
		t.Errorf("a dry run left %d objects of 5", len(got))
	}
	for _, line := range []string{"Found 3 leftover challenge object(s)", "(HTTP-01 challenge) - stored 35 days ago", "(TLS-ALPN-01 challenge for gone.example.com)"} {
		if !strings.Contains(out, line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
	if strings.Contains(out, testChallengeToken) || strings.Contains(out, "expired certificate(s)") {
		t.Errorf("output names the token or an expired certificate:\n%s", out)
	}

	out, err = runClean(t, cfg, false)
	if err != nil {
		t.Errorf("clean: %v", err)
	}
	if !strings.Contains(out, "Deleted 3 leftover challenge object(s) from S3") {
		t.Errorf("output:\n%s", out)
	}
	// Neither a deletion barrier nor a deletion marker takes their place.
	if got := store.keys(); !slices.Equal(got, want) {
		t.Errorf("objects after clean = %v, want %v", got, want)
	}
	if out, err := runClean(t, cfg, false); err != nil || !strings.Contains(out, "No expired certificates found.") {
		t.Errorf("second clean: err = %v, output:\n%s", err, out)
	}
}

// A challenge that an order may still use is neither deleted nor an error, and neither is
// one the store gives no time for.
func TestTLSCleanKeepsRecentChallenges(t *testing.T) {
	store, cfg := newChallengeStore(t)
	store.putAged(testChallengeToken+"+http-01", http01Entry(t, testChallengeToken), time.Hour)
	store.putAged("mail.example.com+token", tlsALPN01Entry(t, "mail.example.com", time.Now().Add(23*time.Hour)), time.Hour)
	store.put("certs", tlsmanager.S3ObjectKey("undated+http-01"), http01Entry(t, "undated"))
	before := store.keys()
	if out, err := runClean(t, cfg, false); err != nil {
		t.Errorf("clean: %v\n%s", err, out)
	}
	if got := store.keys(); !slices.Equal(got, before) {
		t.Errorf("objects after clean = %v, want %v", got, before)
	}
}

// A new order for the domain stores its challenge under the leftover's name while clean
// runs: clean leaves it alone.
func TestTLSCleanKeepsAChallengeStoredMeanwhile(t *testing.T) {
	store, cfg := newChallengeStore(t)
	path := store.putAged("mail.example.com+token", tlsALPN01Entry(t, "mail.example.com", time.Now().Add(-time.Hour)), 48*time.Hour)
	current := tlsALPN01Entry(t, "mail.example.com", time.Now().Add(24*time.Hour))
	store.afterGet[path] = func() { store.putAged("mail.example.com+token", current, 0) }

	out, err := runClean(t, cfg, false)
	if err != nil {
		t.Errorf("clean: %v", err)
	}
	if !strings.Contains(out, "Found 1 leftover") || !strings.Contains(out, "Deleted 0 leftover") {
		t.Errorf("output:\n%s", out)
	}
	store.tlsStubS3.mu.Lock()
	defer store.tlsStubS3.mu.Unlock()
	if !bytes.Equal(store.objects[path], current) {
		t.Error("clean deleted the challenge of the new order")
	}
}

// Contents that look like a challenge do not make an object one: its key must be the hash
// of the challenge's name. Such an object stays, and clean still reports it.
func TestTLSCleanKeepsUnprovenObjects(t *testing.T) {
	for name, data := range map[string][]byte{
		"token under another name": http01Entry(t, testChallengeToken),
		"private key":              tlsCleanECPrivateKeyPEM(t),
		"empty":                    {},
	} {
		t.Run(name, func(t *testing.T) {
			store, cfg := newChallengeStore(t)
			store.putAged("other.example.com", data, 100*24*time.Hour)
			if _, err := runClean(t, cfg, false); err == nil || !strings.Contains(err.Error(), "no CERTIFICATE PEM block found") {
				t.Errorf("err = %v, want the object reported", err)
			}
			if got := store.keys(); len(got) != 1 {
				t.Errorf("clean deleted the object: %v", got)
			}
		})
	}
}

// A failed deletion fails clean and names the object.
func TestTLSCleanReportsAFailedChallengeDeletion(t *testing.T) {
	store, cfg := newChallengeStore(t)
	store.deleteStatus = http.StatusForbidden
	path := store.putAged(testChallengeToken+"+http-01", http01Entry(t, testChallengeToken), 48*time.Hour)
	out, err := runClean(t, cfg, false)
	if err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(path, "/certs/")) {
		t.Errorf("err = %v, want it to name the object", err)
	}
	if !strings.Contains(out, "Deleted 0 leftover") {
		t.Errorf("output:\n%s", out)
	}
}
