package userapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/cache"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/storage"
)

// A stored object whose size is not the message's was cached all the same. The next read
// found the cached copy too short, evicted it and downloaded it again, and so on. It is
// still what S3 has, so the client gets it, but only a whole body goes to the cache.
func TestS3BodyIsCachedOnlyWhenWhole(t *testing.T) {
	const body = "Subject: Stored\r\n\r\nHello\r\n"
	s3Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer s3Server.Close()
	s3, err := storage.New(strings.TrimPrefix(s3Server.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	bodies, err := cache.New(t.TempDir(), 1<<20, 1<<20, time.Hour, time.Hour, nil)
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	defer bodies.Close()
	s := &Server{rs3: resilient.NewResilientS3Storage(s3), cache: bodies}

	for _, tc := range []struct {
		name   string
		hash   string
		size   int
		cached bool
	}{
		{"whole", strings.Repeat("a", 64), len(body), true},
		{"shorter than the message", strings.Repeat("b", 64), len(body) + 1, false},
		{"longer than the message", strings.Repeat("c", 64), len(body) - 1, false},
		{"message without a recorded size", strings.Repeat("d", 64), 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, status, err := s.loadMessageBody(t.Context(), &db.DBMessage{
				Uploaded: true, S3Domain: "example.com", S3Localpart: "user",
				ContentHash: tc.hash, Size: tc.size,
			})
			if status != bodyAvailable || err != nil {
				t.Fatalf("loadMessageBody: status %v, %v", status, err)
			}
			if string(data) != body {
				t.Errorf("got %q, want what S3 has", data)
			}
			if cached, err := bodies.Get(tc.hash); (err == nil && cached != nil) != tc.cached {
				t.Errorf("cached = %q, %v; want it cached: %v", cached, err, tc.cached)
			}
		})
	}
}
