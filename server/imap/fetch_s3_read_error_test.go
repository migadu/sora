package imap

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/storage"
)

const s3ReadTestBody = "From: a@example.com\r\nSubject: Exists\r\n\r\nHello\r\n"

// newS3ReadTestSession returns a session whose server reads message bodies from a fake
// S3 that answers every GET with handler. It has no cache and no uploader, so an
// uploaded message's body can come only from S3.
func newS3ReadTestSession(t *testing.T, handler http.HandlerFunc, encrypted ...bool) *IMAPSession {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	s3, err := storage.New(strings.TrimPrefix(srv.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	if len(encrypted) > 0 && encrypted[0] {
		if err := s3.EnableEncryption(strings.Repeat("00", 32)); err != nil {
			t.Fatalf("EnableEncryption: %v", err)
		}
	}
	return &IMAPSession{server: &IMAPServer{s3: resilient.NewResilientS3Storage(s3)}}
}

// An uploaded message whose S3 body stops partway was served as an empty message: the
// read error was classified as permanent loss, and the FETCH degraded to empty sections.
// Thunderbird shows that as a message with no subject, no sender and an empty source,
// and keeps it. The object exists, so the FETCH must fail with NO [UNAVAILABLE] for the
// client to retry, as it does when the GET itself fails.
func TestFetchSectionS3ReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		// wantCode is the FETCH's NO code; empty for a FETCH answered with empty
		// sections (the body is permanently unreadable).
		wantCode  imap.ResponseCode
		encrypted bool
	}{
		{
			name: "body cut short is transient",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(s3ReadTestBody)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(s3ReadTestBody[:10])) // then the connection closes
			},
			wantCode: imap.ResponseCodeUnavailable,
		},
		{
			name: "checksum mismatch is corrupt",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(s3ReadTestBody)))
				w.Header().Set("x-amz-checksum-crc32", "AAAAAA==") // not the body's
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(s3ReadTestBody))
			},
		},
		{
			name: "encrypted checksum mismatch is corrupt",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(s3ReadTestBody)))
				w.Header().Set("x-amz-checksum-crc32", "AAAAAA==") // not the body's
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(s3ReadTestBody))
			},
			encrypted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newS3ReadTestSession(t, tc.handler, tc.encrypted)
			msg := &db.Message{
				UID:         7,
				IsUploaded:  true,
				S3Domain:    "example.com",
				S3Localpart: "user",
				ContentHash: "hash",
				Size:        len(s3ReadTestBody),
			}

			var bodyData []byte
			var fetched bool
			err := s.loadSectionBody(t.Context(), msg, &bodyData, &fetched, 0)

			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("loadSectionBody = %v; want empty sections for an unreadable object", err)
				}
				if bodyData != nil {
					t.Fatalf("loadSectionBody loaded %d bytes of a corrupt object", len(bodyData))
				}
				return
			}
			imapErr, ok := err.(*imap.Error)
			if !ok || imapErr.Type != imap.StatusResponseTypeNo || imapErr.Code != tc.wantCode {
				t.Fatalf("loadSectionBody = %v (body %q); want NO [%s]", err, bodyData, tc.wantCode)
			}
		})
	}
}
