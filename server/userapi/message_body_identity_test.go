package userapi

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/migadu/sora/cache"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/storage"
)

// Every encrypted object opens with the same key, so an object somebody with write access
// to the bucket put over another decrypts. It must reach neither the reader nor the body
// cache, which all accounts share, and is permanent: read once, never retried.
func TestLoadMessageBody_RefusesAnotherMessagesObject(t *testing.T) {
	theirs := []byte("From: a@example.com\r\nSubject: Private\r\n\r\nNot for you\r\n")
	mine := []byte("From: a@example.com\r\nSubject: Mine\r\n\r\nHello\r\n")

	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	object := gcm.Seal(nonce, nonce, theirs, nil)

	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gets.Add(1)
		_, _ = w.Write(object)
	}))
	defer srv.Close()
	s3, err := storage.New(strings.TrimPrefix(srv.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := s3.EnableEncryption(strings.Repeat("00", 32)); err != nil {
		t.Fatal(err)
	}
	bodyCache, err := cache.New(t.TempDir(), 1<<20, 1<<20, time.Hour, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bodyCache.Close()
	s := &Server{rs3: resilient.NewResilientS3Storage(s3), cache: bodyCache}
	load := func(body []byte) ([]byte, bodyStatus, error) {
		return s.loadMessageBody(t.Context(), &db.DBMessage{
			Uploaded: true, S3Domain: "example.com", S3Localpart: "user",
			ContentHash: helpers.HashContent(body), Size: len(body),
		})
	}

	data, status, err := load(mine)
	if len(data) != 0 || status != bodyGone || !errors.Is(err, storage.ErrCorruptObject) {
		t.Fatalf("loadMessageBody = %q, status %v, error %v; want corrupt bodyGone", data, status, err)
	}
	if n := gets.Load(); n != 1 {
		t.Errorf("S3 was asked %d times, want 1", n)
	}
	if cached, err := bodyCache.Get(helpers.HashContent(mine)); err == nil && len(cached) != 0 {
		t.Errorf("another message's body was cached: %q", cached)
	}

	// The same object under its own key is served.
	if data, status, err := load(theirs); err != nil || status != bodyAvailable || string(data) != string(theirs) {
		t.Fatalf("loadMessageBody of the object's own message = %q, status %v, error %v", data, status, err)
	}
}
