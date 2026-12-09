package storage

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readGotObject GETs an object from a fake S3 that answers with handler, and returns
// the error from reading its body. Without encryption GetContext streams it, so the
// failure surfaces at the caller's ReadAll; with encryption GetContext reads it itself.
func readGotObject(t *testing.T, handler http.HandlerFunc, encrypted ...bool) error {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	s, err := New(strings.TrimPrefix(srv.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if len(encrypted) > 0 && encrypted[0] {
		if err := s.EnableEncryption(strings.Repeat("00", 32)); err != nil {
			t.Fatalf("EnableEncryption: %v", err)
		}
	}
	reader, err := s.GetContext(context.Background(), "example.com/user/hash")
	if err != nil {
		if len(encrypted) > 0 && encrypted[0] {
			return err
		}
		t.Fatalf("GetContext: %v; want the GET to succeed and the read to fail", err)
	}
	defer reader.Close()
	_, err = io.ReadAll(reader)
	if err == nil {
		t.Fatal("ReadAll succeeded; want it to fail")
	}
	return err
}

// A body that stops short of its Content-Length (the connection dropped, a proxy cut
// it) is S3 failing to deliver an object that exists: transient, never corrupt.
func TestBodyReadError_TruncatedBodyIsTransient(t *testing.T) {
	err := readGotObject(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("From: a@example.com\r\n")) // then the server closes the connection
	})

	got := BodyReadError(err)
	if !errors.Is(got, ErrRetrieveFailed) {
		t.Fatalf("BodyReadError(%v) = %v; want it to wrap ErrRetrieveFailed", err, got)
	}
	if errors.Is(got, ErrCorruptObject) {
		t.Fatalf("BodyReadError(%v) = %v; a truncated read must not read as a corrupt object", err, got)
	}
	if !errors.Is(got, io.ErrUnexpectedEOF) {
		t.Fatalf("BodyReadError(%v) = %v; want the cause kept", err, got)
	}
}

// A body that arrives whole but does not match the checksum S3 stored with it is the
// object itself: permanent. This goes through the real SDK client, so it also fails if
// the SDK changes the text BodyReadError recognises the mismatch by.
func TestBodyReadError_ChecksumMismatchIsCorrupt(t *testing.T) {
	err := readGotObject(t, func(w http.ResponseWriter, r *http.Request) {
		body := "From: a@example.com\r\n\r\nHello\r\n"
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("x-amz-checksum-crc32", "AAAAAA==") // CRC32 0, not the body's
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})

	got := BodyReadError(err)
	if !errors.Is(got, ErrCorruptObject) {
		t.Fatalf("BodyReadError(%v) = %v; want it to wrap ErrCorruptObject", err, got)
	}
	if errors.Is(got, ErrRetrieveFailed) {
		t.Fatalf("BodyReadError(%v) = %v; a checksum mismatch must not read as transient", err, got)
	}
}

// Encrypted objects are read inside GetContext, not by the protocol caller. Their
// checksum and transport failures must receive the same classification there.
func TestBodyReadError_EncryptedReadFailures(t *testing.T) {
	t.Run("checksum mismatch is corrupt", func(t *testing.T) {
		got := readGotObject(t, func(w http.ResponseWriter, r *http.Request) {
			body := "From: a@example.com\r\n\r\nHello\r\n"
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.Header().Set("x-amz-checksum-crc32", "AAAAAA==")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		}, true)
		if !errors.Is(got, ErrCorruptObject) {
			t.Fatalf("encrypted checksum error = %v; want ErrCorruptObject", got)
		}
		if errors.Is(got, ErrRetrieveFailed) {
			t.Fatalf("encrypted checksum error = %v; must not be transient", got)
		}
	})

	t.Run("truncated body is transient", func(t *testing.T) {
		got := readGotObject(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("From: a@example.com\r\n"))
		}, true)
		if !errors.Is(got, ErrRetrieveFailed) || !errors.Is(got, io.ErrUnexpectedEOF) {
			t.Fatalf("encrypted truncated read = %v; want transient ErrUnexpectedEOF", got)
		}
		if errors.Is(got, ErrCorruptObject) {
			t.Fatalf("encrypted truncated read = %v; must not be corrupt", got)
		}
	})
}
