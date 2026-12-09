//go:build integration

package imap_test

import (
	"testing"
	"time"

	imap "github.com/migadu/go-imap"
	"github.com/migadu/sora/integration_tests/common"
)

// A message marked uploaded whose object is gone from S3 (NoSuchKey) is still answered
// with empty sections, so a batch FETCH goes on, and the loss is recorded in
// missing_bodies for sora-admin verify missing-bodies to clean up.
func TestIMAP_FetchMissingBodyIsRecorded(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	server, account, fake := common.SetupIMAPServerWithRealS3(t)
	defer server.Close()

	c := loginSelectInbox(t, server.Address, account.Email, account.Password)
	defer c.Logout()

	msg := "From: sender@example.com\r\n" +
		"To: " + account.Email + "\r\n" +
		"Subject: Lost in S3\r\n" +
		"Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"\r\n" +
		"Body whose object S3 no longer has.\r\n"
	uid := appendMessage(t, c, msg)
	server.WaitForUploads(t) // uploaded=true; the harness keeps no local copy

	keys := fake.Keys("")
	if len(keys) != 1 {
		t.Fatalf("expected the body as the one object in S3, found %v", keys)
	}
	fake.Remove(keys[0])

	got := fetchBodySection(t, c, uid, &imap.FetchItemBodySection{Peek: true})
	if len(got) != 0 {
		t.Fatalf("expected empty sections for a body gone from S3, got %d bytes", len(got))
	}
	// Fetched again, as a client does: the record counts both misses.
	fetchBodySection(t, c, uid, &imap.FetchItemBodySection{Peek: true})

	accountID, err := server.ResilientDB.GetAccountIDByEmailWithRetry(t.Context(), account.Email)
	if err != nil {
		t.Fatalf("lookup account id: %v", err)
	}
	bodies, err := server.ResilientDB.ListMissingBodiesWithRetry(t.Context(), accountID)
	if err != nil {
		t.Fatalf("ListMissingBodies: %v", err)
	}
	if len(bodies) != 1 {
		t.Fatalf("expected one recorded missing body, got %+v", bodies)
	}
	b := bodies[0]
	if b.Object.Key() != keys[0] || b.SeenCount != 2 {
		t.Fatalf("recorded %s seen %d times, want %s seen 2 times", b.Object.Key(), b.SeenCount, keys[0])
	}
	if len(b.Messages) != 1 || b.Messages[0].UID != uid || b.Messages[0].Mailbox != "INBOX" || b.Messages[0].Subject != "Lost in S3" {
		t.Fatalf("recorded messages %+v, want INBOX uid %d %q", b.Messages, uid, "Lost in S3")
	}
}
