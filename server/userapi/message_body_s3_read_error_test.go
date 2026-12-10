package userapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/storage"
)

// An encrypted response's checksum fails while GetContext is reading it internally.
// The API must see permanent corruption (410), not a transient retrieval error (503).
func TestLoadMessageBodyEncryptedChecksumMismatch(t *testing.T) {
	body := "From: a@example.com\r\nSubject: Exists\r\n\r\nHello\r\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("x-amz-checksum-crc32", "AAAAAA==")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	s3, err := storage.New(strings.TrimPrefix(srv.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	if err := s3.EnableEncryption(strings.Repeat("00", 32)); err != nil {
		t.Fatalf("EnableEncryption: %v", err)
	}
	s := &Server{rs3: resilient.NewResilientS3Storage(s3)}
	message := &db.DBMessage{
		Uploaded:    true,
		S3Domain:    "example.com",
		S3Localpart: "user",
		ContentHash: "hash",
		Size:        len(body),
	}

	data, status, err := s.loadMessageBody(t.Context(), message)
	if status != bodyGone || !errors.Is(err, storage.ErrCorruptObject) {
		t.Fatalf("loadMessageBody = %q, status %v, error %v; want corrupt bodyGone", data, status, err)
	}
	if len(data) != 0 {
		t.Fatalf("loadMessageBody returned %d bytes of a corrupt object", len(data))
	}
}
