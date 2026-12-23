package storage

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/helpers"
)

// objectsServer serves objects, by key, as a bucket would.
func objectsServer(t *testing.T, objects map[string][]byte, encryptionKey string) *S3Storage {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		object, ok := objects[strings.TrimPrefix(r.URL.Path, "/test-bucket/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(object)
	}))
	t.Cleanup(srv.Close)
	s, err := New(strings.TrimPrefix(srv.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if encryptionKey != "" {
		if err := s.EnableEncryption(encryptionKey); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// One key encrypts every object and nothing in an object names it, so one user's
// ciphertext put under another user's key decrypts. Reading it as a message body must
// fail as a corrupt object: a body's key ends in the digest of its content, and this is
// not that content. The tools that inspect objects still get what is stored.
func TestGetBodyContext_RefusesAnotherObjectsBody(t *testing.T) {
	encryptionKey := strings.Repeat("a1", 32)
	bodyA := []byte("Subject: For Alice\r\n\r\nAlice's body\r\n")
	bodyB := []byte("Subject: For Bob\r\n\r\nBob's body\r\n")
	keyA := helpers.NewS3Key("example.com", "alice", helpers.HashContent(bodyA))
	keyB := helpers.NewS3Key("example.org", "bob", helpers.HashContent(bodyB))
	// The key an older `sora-admin import maildir` gave a body: its SHA-256 digest.
	keyLegacy := helpers.NewS3Key("example.com", "alice", fmt.Sprintf("%x", sha256.Sum256(bodyA)))
	keyEmptied := helpers.NewS3Key("example.com", "alice", helpers.HashContent([]byte("emptied")))

	objects := map[string][]byte{}
	s := objectsServer(t, objects, encryptionKey)
	seal := func(body []byte) []byte {
		t.Helper()
		sealed, err := s.encryptData(body)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	objects[keyA] = seal(bodyA)
	objects[keyLegacy] = seal(bodyA)
	objects[keyB] = objects[keyA] // Alice's object over Bob's
	objects[keyEmptied] = seal(nil)

	for name, key := range map[string]string{"own object": keyA, "legacy SHA-256 key": keyLegacy} {
		r, err := s.GetBodyContext(t.Context(), key)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || string(got) != string(bodyA) {
			t.Fatalf("%s: read %q, %v", name, got, err)
		}
	}

	for name, key := range map[string]string{"another user's object": keyB, "an empty body": keyEmptied} {
		if _, err := s.GetBodyContext(t.Context(), key); !errors.Is(err, ErrCorruptObject) || errors.Is(err, ErrRetrieveFailed) {
			t.Errorf("%s: error %v, want ErrCorruptObject alone", name, err)
		}
	}

	r, err := s.GetContext(t.Context(), keyB)
	if err != nil {
		t.Fatalf("GetContext: %v, want the stored object for the tools that classify it", err)
	}
	r.Close()
}

// Without encryption a body streams from S3 unchecked, as before.
func TestGetBodyContext_UnencryptedStreams(t *testing.T) {
	key := helpers.NewS3Key("example.com", "alice", strings.Repeat("0", 64))
	s := objectsServer(t, map[string][]byte{key: []byte("Subject: Plain\r\n\r\n")}, "")
	r, err := s.GetBodyContext(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, ok := r.(*cancelOnCloseReader); !ok {
		t.Errorf("an unencrypted body does not stream (%T)", r)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != "Subject: Plain\r\n\r\n" {
		t.Fatalf("read %q, %v", got, err)
	}
}
