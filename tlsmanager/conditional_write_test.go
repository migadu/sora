package tlsmanager

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/logger"
)

const writeTestDomain = "mail.example.com"

// noConditionS3 is a store like Backblaze B2: it answers 501 to a PUT that carries
// If-Match or If-None-Match, and stores any other. The hooks run once each, around the
// next PUT of an entry, to place another writer's change exactly there. answer replaces
// the status of that PUT, whatever became of it.
type noConditionS3 struct {
	*stubS3
	mu        sync.Mutex
	puts      int
	refused   int
	beforePut func()
	afterPut  func()
	answer    int
}

func newNoConditionS3(t *testing.T) (*noConditionS3, string) {
	t.Helper()
	stub, _ := newStubS3(t)
	s := &noConditionS3{stubS3: stub}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv.URL
}

func (s *noConditionS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		s.stubS3.ServeHTTP(w, r)
		return
	}
	s.mu.Lock()
	if r.Header.Get("If-Match") != "" || r.Header.Get("If-None-Match") != "" {
		s.refused++
		s.mu.Unlock()
		writeNotImplemented(w)
		return
	}
	s.puts++
	before, after, answer := s.beforePut, s.afterPut, s.answer
	s.beforePut, s.afterPut, s.answer = nil, nil, 0
	s.mu.Unlock()

	if before != nil {
		before()
	}
	// The hook must land before the client hears of its own write.
	rec := httptest.NewRecorder()
	s.stubS3.ServeHTTP(rec, r)
	if after != nil {
		after()
	}
	if answer == 0 {
		answer = rec.Code
	}
	w.WriteHeader(answer)
}

func writeNotImplemented(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNotImplemented)
	io.WriteString(w, `<Error><Code>NotImplemented</Code><Message>A header you provided implies functionality that is not implemented</Message></Error>`)
}

func (s *noConditionS3) counts() (puts, refused int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts, s.refused
}

func (s *noConditionS3) entry() []byte {
	s.stubS3.mu.Lock()
	defer s.stubS3.mu.Unlock()
	return bytes.Clone(s.objects["/certs/"+S3ObjectKey(writeTestDomain)])
}

func (s *noConditionS3) setEntry(raw []byte) {
	s.stubS3.mu.Lock()
	defer s.stubS3.mu.Unlock()
	s.objects["/certs/"+S3ObjectKey(writeTestDomain)] = raw
}

func newWriteTestCache(t *testing.T, endpoint string, conditional *bool) *S3Cache {
	t.Helper()
	cache, err := OpenS3Cache(config.TLSLetsEncryptS3Config{
		Bucket: "certs", Endpoint: endpoint, DisableTLS: true, AccessKey: "test", SecretKey: "test",
		ConditionalWrites: conditional,
	})
	if err != nil {
		t.Fatalf("OpenS3Cache: %v", err)
	}
	return cache
}

func writeTestCertificate(t *testing.T, notBefore, notAfter time.Duration, serial int64) []byte {
	t.Helper()
	data, err := generateTestCertificate(time.Now().Add(notBefore), time.Now().Add(notAfter), serial)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const day = 24 * time.Hour

func unconditional() *bool { v := false; return &v }

// A renewal ordered by one node reaches the others through a store without conditional
// writes. With the default setting it stays on the node that ordered it.
func TestUnconditionalWritesShareARenewal(t *testing.T) {
	for _, tt := range []struct {
		name    string
		setting *bool
		shared  bool
	}{
		{"default", nil, false},
		{"conditional_writes = false", unconditional(), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			store, endpoint := newNoConditionS3(t)
			old := writeTestCertificate(t, -60*day, 30*day, 1)
			renewed := writeTestCertificate(t, -time.Hour, 89*day, 2)
			store.setEntry(old)

			newNode := func() (*Manager, *FallbackCache) {
				dir := filepath.Join(t.TempDir(), "certs")
				m, _ := newTestLetsEncryptManager(t, endpoint, func(c *config.TLSLetsEncryptConfig) {
					c.FallbackDir = dir
					c.S3.ConditionalWrites = tt.setting
				})
				if err := m.syncCertificateFromS3(ctx, writeTestDomain); err != nil {
					t.Fatal(err)
				}
				return m, extractFallbackCache(m.autocertMgr.Cache)
			}
			_, leader := newNode()
			otherManager, other := newNode()

			if err := leader.Put(ctx, writeTestDomain, renewed); err != nil {
				t.Fatalf("Put: %v", err)
			}
			if err := otherManager.syncCertificateFromS3(ctx, writeTestDomain); err != nil {
				t.Fatal(err)
			}
			got, _, err := other.localSnapshot(ctx, writeTestDomain)
			if err != nil {
				t.Fatal(err)
			}
			if shared := bytes.Equal(got, renewed); shared != tt.shared {
				t.Errorf("the other node has the renewal = %v, want %v", shared, tt.shared)
			}
			if puts, refused := store.counts(); tt.shared && refused != 0 {
				t.Errorf("sent %d conditional PUTs with conditional_writes = false", refused)
			} else if !tt.shared && puts != 0 {
				t.Errorf("sent %d unconditional PUTs of a certificate by default", puts)
			}
		})
	}
}

// Another writer's change is found whether it lands before the write or on top of it.
func TestUnconditionalWritesFindConcurrentChanges(t *testing.T) {
	ctx := context.Background()
	store, endpoint := newNoConditionS3(t)
	cache := newWriteTestCache(t, endpoint, unconditional())
	key := S3ObjectKey(writeTestDomain)

	store.setEntry([]byte("read"))
	_, etag, err := cache.getObjectETag(ctx, key)
	if err != nil {
		t.Fatal(err)
	}

	store.setEntry([]byte("changed"))
	if err := cache.putObjectIfUnchanged(ctx, key, []byte("mine"), etag, true); !objectConflict(err) {
		t.Errorf("replacing an object changed since it was read: err = %v, want a conflict", err)
	}
	if err := cache.putObjectIfUnchanged(ctx, key, []byte("mine"), "", false); !objectConflict(err) {
		t.Errorf("creating an object that exists by now: err = %v, want a conflict", err)
	}
	if got := store.entry(); string(got) != "changed" {
		t.Errorf("object = %q, want the other writer's", got)
	}

	_, etag, err = cache.getObjectETag(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	store.afterPut = func() { store.setEntry([]byte("on top")) }
	if err := cache.putObjectIfUnchanged(ctx, key, []byte("mine"), etag, true); !objectConflict(err) {
		t.Errorf("write overwritten at once: err = %v, want a conflict", err)
	}

	store.setEntry(nil)
	store.stubS3.mu.Lock()
	delete(store.objects, "/certs/"+key)
	store.stubS3.mu.Unlock()
	if err := cache.putObjectIfUnchanged(ctx, key, []byte("mine"), etag, true); !objectConflict(err) {
		t.Errorf("replacing an object deleted since it was read: err = %v, want a conflict", err)
	}
	if err := cache.putObjectIfUnchanged(ctx, key, []byte("mine"), "", false); err != nil {
		t.Errorf("creating an absent object: %v", err)
	}
}

// A failed write is repeated only after another look at the object: the S3 client would
// send it again over a change another writer made in the meantime.
func TestUnconditionalWriteReadsBeforeItRetries(t *testing.T) {
	const unavailable = http.StatusServiceUnavailable
	for _, tt := range []struct {
		name     string
		prepare  func(store *noConditionS3)
		conflict bool
		fails    bool
		object   string
		puts     int
	}{
		{"unavailable once", func(s *noConditionS3) {
			s.failPuts(unavailable)
			s.afterPut = func() { s.failPuts(0) }
		}, false, false, "mine", 2},
		{"changed while unavailable", func(s *noConditionS3) {
			s.failPuts(unavailable)
			s.afterPut = func() { s.failPuts(0); s.setEntry([]byte("other")) }
		}, true, true, "other", 1},
		{"stored but reported as failed", func(s *noConditionS3) { s.answer = unavailable }, false, false, "mine", 1},
		{"stored, reported as failed and replaced", func(s *noConditionS3) {
			s.answer = unavailable
			s.afterPut = func() { s.setEntry([]byte("other")) }
		}, true, true, "other", 1},
		{"unavailable for good", func(s *noConditionS3) { s.failPuts(unavailable) }, false, true, "read", 2},
		{"refused", func(s *noConditionS3) { s.failPuts(http.StatusForbidden) }, false, true, "read", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AWS_MAX_ATTEMPTS", "2")
			ctx := context.Background()
			store, endpoint := newNoConditionS3(t)
			cache := newWriteTestCache(t, endpoint, unconditional())
			key := S3ObjectKey(writeTestDomain)
			store.setEntry([]byte("read"))
			_, etag, err := cache.getObjectETag(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			tt.prepare(store)
			err = cache.putObjectIfUnchanged(ctx, key, []byte("mine"), etag, true)
			if (err != nil) != tt.fails || objectConflict(err) != tt.conflict {
				t.Errorf("err = %v, want an error = %v, a conflict = %v", err, tt.fails, tt.conflict)
			}
			if got := store.entry(); string(got) != tt.object {
				t.Errorf("object = %q, want %q", got, tt.object)
			}
			if puts, _ := store.counts(); puts != tt.puts {
				t.Errorf("sent %d PUTs, want %d", puts, tt.puts)
			}
		})
	}
}

// A write that cannot be read back may have been overwritten, so it is no success.
func TestUnconditionalWriteReportsAFailedVerification(t *testing.T) {
	store, endpoint := newNoConditionS3(t)
	cache := newWriteTestCache(t, endpoint, unconditional())
	store.afterPut = func() { store.failGets(http.StatusForbidden) }
	err := cache.putObjectIfUnchanged(context.Background(), S3ObjectKey(writeTestDomain), []byte("mine"), "", false)
	if err == nil || objectConflict(err) {
		t.Errorf("err = %v, want a failure that is not a conflict", err)
	}
}

// A deletion and a publication that overwrite each other settle on the deletion.
func TestUnconditionalWritesKeepADeletion(t *testing.T) {
	ctx := context.Background()
	key := S3ObjectKey(writeTestDomain)

	checkDeleted := func(t *testing.T, store *noConditionS3, revoked []byte) {
		t.Helper()
		data, state, err := decodeCertificateState(store.entry())
		if err != nil {
			t.Fatal(err)
		}
		if len(data) != 0 || !state.Deleted || state.Generation == "legacy" {
			t.Errorf("entry holds %d bytes, state = %+v, want a deletion barrier", len(data), state)
		}
		cache := newWriteTestCache(t, storeURL(t, store), unconditional())
		if err := cache.Put(ctx, writeTestDomain, revoked); !errors.Is(err, ErrCertificateRevoked) {
			t.Errorf("storing the deleted certificate again: err = %v, want ErrCertificateRevoked", err)
		}
	}

	t.Run("deletion lands on a publication", func(t *testing.T) {
		store, endpoint := newNoConditionS3(t)
		cache := newWriteTestCache(t, endpoint, unconditional())
		cert := writeTestCertificate(t, -time.Hour, 89*day, 1)
		store.afterPut = func() {
			if err := cache.MarkDeleted(ctx, key, time.Now()); err != nil {
				t.Errorf("MarkDeleted: %v", err)
			}
		}
		if err := cache.Put(ctx, writeTestDomain, cert); !errors.Is(err, ErrCertificateRevoked) {
			t.Errorf("Put: err = %v, want ErrCertificateRevoked", err)
		}
		checkDeleted(t, store, cert)
	})

	t.Run("deletion during a failed renewal", func(t *testing.T) {
		t.Setenv("AWS_MAX_ATTEMPTS", "2")
		store, endpoint := newNoConditionS3(t)
		cache := newWriteTestCache(t, endpoint, unconditional())
		cert := writeTestCertificate(t, -60*day, 30*day, 1)
		if err := cache.Put(ctx, writeTestDomain, cert); err != nil {
			t.Fatal(err)
		}
		store.failPuts(http.StatusServiceUnavailable)
		store.afterPut = func() {
			store.failPuts(0)
			if err := cache.MarkDeleted(ctx, key, time.Now()); err != nil {
				t.Errorf("MarkDeleted: %v", err)
			}
		}
		if err := cache.Put(ctx, writeTestDomain, writeTestCertificate(t, -time.Hour, 89*day, 2)); !errors.Is(err, ErrCertificateRevoked) {
			t.Errorf("Put: err = %v, want ErrCertificateRevoked", err)
		}
		checkDeleted(t, store, cert)
	})

	t.Run("publication lands on a deletion", func(t *testing.T) {
		store, endpoint := newNoConditionS3(t)
		cache := newWriteTestCache(t, endpoint, unconditional())
		cert := writeTestCertificate(t, -60*day, 30*day, 1)
		renewed := writeTestCertificate(t, -time.Hour, 89*day, 2)
		if err := cache.Put(ctx, writeTestDomain, cert); err != nil {
			t.Fatal(err)
		}
		// What a node that read the entry before the deletion writes after it.
		_, state, err := decodeCertificateState(store.entry())
		if err != nil {
			t.Fatal(err)
		}
		fp, _ := certificateFingerprint(renewed)
		state.Seen = append(state.Seen, fp)
		stale, err := encodeCertificateState(renewed, state)
		if err != nil {
			t.Fatal(err)
		}
		store.afterPut = func() { store.setEntry(stale) }
		if err := cache.MarkDeleted(ctx, key, time.Now()); err != nil {
			t.Fatalf("MarkDeleted: %v", err)
		}
		checkDeleted(t, store, renewed)
	})
}

func storeURL(t *testing.T, store http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(store)
	t.Cleanup(srv.Close)
	return srv.URL
}

// An expired certificate cleaned at the moment it is renewed: the renewal stays, or the
// node that ordered it stores it again at its next sync.
func TestUnconditionalCleanLosesNoRenewal(t *testing.T) {
	ctx := context.Background()
	key := S3ObjectKey(writeTestDomain)
	expired := writeTestCertificate(t, -91*day, -time.Hour, 1)
	renewed := writeTestCertificate(t, -time.Hour, 89*day, 2)

	t.Run("renewal lands on the clean", func(t *testing.T) {
		store, endpoint := newNoConditionS3(t)
		cache := newWriteTestCache(t, endpoint, unconditional())
		store.setEntry(expired)
		_, etag, err := cache.getObjectETag(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		store.afterPut = func() { store.setEntry(renewed) }
		if gone, err := cache.ExpireObject(ctx, key, etag, time.Now()); err != nil || gone {
			t.Errorf("ExpireObject = %v, %v, want false, nil", gone, err)
		}
		if !bytes.Equal(store.entry(), renewed) {
			t.Error("clean removed the renewal")
		}
	})

	t.Run("clean lands on the renewal", func(t *testing.T) {
		store, endpoint := newNoConditionS3(t)
		store.setEntry(expired)
		m, _ := newTestLetsEncryptManager(t, endpoint, func(c *config.TLSLetsEncryptConfig) {
			c.FallbackDir = filepath.Join(t.TempDir(), "certs")
			c.S3.ConditionalWrites = unconditional()
		})
		node := extractFallbackCache(m.autocertMgr.Cache)
		cache := newWriteTestCache(t, endpoint, unconditional())
		_, etag, err := cache.getObjectETag(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		// The renewal is stored after clean's last look at the object.
		store.beforePut = func() {
			if err := node.Put(ctx, writeTestDomain, renewed); err != nil {
				t.Errorf("Put: %v", err)
			}
		}
		if _, err := cache.ExpireObject(ctx, key, etag, time.Now()); err != nil {
			t.Fatal(err)
		}
		if data, _, _ := decodeCertificateState(store.entry()); len(data) != 0 {
			t.Fatal("clean did not overwrite the renewal, so this tests nothing")
		}
		if err := m.syncCertificateFromS3(ctx, writeTestDomain); err != nil {
			t.Fatal(err)
		}
		if data, _, _ := decodeCertificateState(store.entry()); !bytes.Equal(data, renewed) {
			t.Error("the node did not store its renewal again")
		}
	})
}

// A refused conditional write names the setting that helps.
func TestRefusedConditionalWriteNamesTheSetting(t *testing.T) {
	_, endpoint := newNoConditionS3(t)
	cache := newWriteTestCache(t, endpoint, nil)
	err := cache.Put(context.Background(), writeTestDomain, writeTestCertificate(t, -time.Hour, 89*day, 1))
	if err == nil || !strings.Contains(err.Error(), "conditional_writes = false") {
		t.Errorf("err = %v, want it to name conditional_writes = false", err)
	}
}

// The startup check tells a store that refuses the condition from one that refuses the
// encryption header, and leaves nothing in the bucket.
func TestCheckConditionalWrites(t *testing.T) {
	conditional := func(r *http.Request) bool { return r.Header.Get("If-Match") != "" }
	encrypted := func(r *http.Request) bool { return r.Header.Get("X-Amz-Server-Side-Encryption") != "" }

	tests := []struct {
		name    string
		setting *bool
		put     func(w http.ResponseWriter, r *http.Request, next http.Handler)
		want    []string // each in the log; none: nothing at WARN or above
		not     string
		noPuts  bool
	}{
		{name: "supported", put: func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(w, r) }},
		{name: "supported, 404 for a missing object", put: func(w http.ResponseWriter, r *http.Request, _ http.Handler) {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
		}},
		{name: "refused", put: func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if conditional(r) {
				writeNotImplemented(w)
				return
			}
			next.ServeHTTP(w, r)
		}, want: []string{"level=ERROR", "conditional_writes = false"}, not: "server_side_encryption in"},
		{name: "encryption refused", put: func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if encrypted(r) {
				writeNotImplemented(w)
				return
			}
			next.ServeHTTP(w, r)
		}, want: []string{"level=ERROR", "Set server_side_encryption in"}, not: "conditional_writes = false"},
		{name: "ignored", put: func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			r.Header.Del("If-Match")
			next.ServeHTTP(w, r)
		}, want: []string{"level=WARN", "ignores If-Match", "conditional_writes = false"}, not: "level=ERROR"},
		{name: "inconclusive", put: func(w http.ResponseWriter, r *http.Request, _ http.Handler) {
			w.WriteHeader(http.StatusForbidden)
		}, want: []string{"level=WARN", "Could not check"}, not: "conditional_writes = false"},
		{name: "turned off", setting: unconditional(), put: func(w http.ResponseWriter, r *http.Request, _ http.Handler) {
			writeNotImplemented(w)
		}, noPuts: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stub, _ := newStubS3(t)
			var mu sync.Mutex
			puts := 0
			endpoint := storeURL(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut {
					stub.ServeHTTP(w, r)
					return
				}
				mu.Lock()
				puts++
				mu.Unlock()
				tt.put(w, r, stub)
			}))

			var log bytes.Buffer
			previous := logger.Swap(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
			t.Cleanup(func() { logger.Swap(previous) })
			newWriteTestCache(t, endpoint, tt.setting).checkConditionalWrites(context.Background())

			if len(tt.want) == 0 && log.Len() > 0 {
				t.Errorf("logged %s", log.String())
			}
			for _, want := range tt.want {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log lacks %q:\n%s", want, log.String())
				}
			}
			if tt.not != "" && strings.Contains(log.String(), tt.not) {
				t.Errorf("log has %q:\n%s", tt.not, log.String())
			}
			mu.Lock()
			defer mu.Unlock()
			if (puts == 0) != tt.noPuts {
				t.Errorf("sent %d PUTs, want none = %v", puts, tt.noPuts)
			}
			stub.mu.Lock()
			defer stub.mu.Unlock()
			if len(stub.objects) != 0 {
				t.Errorf("the check left %d objects in the bucket", len(stub.objects))
			}
		})
	}
}

// A store that ignores the condition writes the probe, so the check must not name an object
// that can exist: not one of a certificate, nor the probe of another node.
func TestConditionalWriteProbeUsesANewName(t *testing.T) {
	stub, _ := newStubS3(t)
	var mu sync.Mutex
	touched := map[string][]string{}
	endpoint := storeURL(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodDelete {
			mu.Lock()
			touched[r.Method] = append(touched[r.Method], r.URL.Path)
			mu.Unlock()
		}
		r.Header.Del("If-Match")
		stub.ServeHTTP(w, r)
	}))
	cache := newWriteTestCache(t, endpoint, nil)
	cache.checkConditionalWrites(context.Background())
	cache.checkConditionalWrites(context.Background())

	mu.Lock()
	defer mu.Unlock()
	puts, deletes := touched[http.MethodPut], touched[http.MethodDelete]
	if len(puts) != 2 || puts[0] == puts[1] || !slices.Equal(puts, deletes) {
		t.Errorf("wrote %q and deleted %q, want two different objects, each deleted", puts, deletes)
	}
	for _, path := range puts {
		if !strings.HasPrefix(path, "/certs/"+writeProbePrefix) {
			t.Errorf("wrote %q", path)
		}
	}
}

// The check runs when a server starts.
func TestStartupReportsRefusedConditionalWrites(t *testing.T) {
	store, endpoint := newNoConditionS3(t)
	newTestLetsEncryptManager(t, endpoint)
	if _, refused := store.counts(); refused == 0 {
		t.Error("startup sent no conditional probe")
	}
}

func TestConditionalWritesSetting(t *testing.T) {
	for body, want := range map[string]bool{
		`bucket = "certs"`:           true,
		`conditional_writes = true`:  true,
		`conditional_writes = false`: false,
	} {
		if got := decodeS3Config(t, body).CertificateConditionalWrites(); got != want {
			t.Errorf("%s: conditional writes = %v, want %v", body, got, want)
		}
	}
}
