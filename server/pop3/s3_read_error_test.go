package pop3

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/storage"
)

// An uploaded message whose S3 body stops partway was answered "-ERR Message not
// available", as if it were lost: the read error was classified as permanent. The
// object exists, so RETR/TOP must answer -ERR [SYS/TEMP] for the client to retry,
// as they do when the GET itself fails. A body that fails its checksum is the stored
// object itself, and stays permanent.
func TestLoadMessageBodyS3ReadFailure(t *testing.T) {
	const body = "From: a@example.com\r\nSubject: Exists\r\n\r\nHello\r\n"
	for _, tc := range []struct {
		name      string
		handler   http.HandlerFunc
		want      error
		encrypted bool
	}{
		{
			name: "body cut short is transient",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body[:10])) // then the connection closes
			},
			want: errBodyTransientlyUnavailable,
		},
		{
			name: "checksum mismatch is not available",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.Header().Set("x-amz-checksum-crc32", "AAAAAA==") // not the body's
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			},
			want: consts.ErrMessageNotAvailable,
		},
		{
			name: "encrypted checksum mismatch is not available",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.Header().Set("x-amz-checksum-crc32", "AAAAAA==") // not the body's
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			},
			want:      consts.ErrMessageNotAvailable,
			encrypted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			t.Cleanup(srv.Close)
			s3, err := storage.New(strings.TrimPrefix(srv.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
			if err != nil {
				t.Fatalf("storage.New: %v", err)
			}
			if tc.encrypted {
				if err := s3.EnableEncryption(strings.Repeat("00", 32)); err != nil {
					t.Fatalf("EnableEncryption: %v", err)
				}
			}
			// No cache and no uploader: an uploaded message's body can come only from S3.
			s := &POP3Session{server: &POP3Server{s3: resilient.NewResilientS3Storage(s3)}}
			msg := &db.POP3Message{
				UID:         7,
				IsUploaded:  true,
				S3Domain:    "example.com",
				S3Localpart: "user",
				ContentHash: "hash",
				Size:        len(body),
			}

			data, err := s.loadMessageBody(t.Context(), msg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("loadMessageBody = %q, %v; want %v", data, err, tc.want)
			}
		})
	}
}
