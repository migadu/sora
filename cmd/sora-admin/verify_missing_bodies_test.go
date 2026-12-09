package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/db"
)

// fakeMissingBodyStore is a missingBodyStore over a fixed list. Its guarded expunge asks
// exists, as db.ExpungeMessagesIfAbsent does under the object lock, and reports pending
// for the objects in pendingKeys.
type fakeMissingBodyStore struct {
	bodies      []db.MissingBody
	pendingKeys map[string]bool
	expunged    []string // keys whose messages were expunged
	deleted     []string // keys whose record was dropped
}

func (f *fakeMissingBodyStore) ListMissingBodiesWithRetry(_ context.Context, accountID int64) ([]db.MissingBody, error) {
	var out []db.MissingBody
	for _, b := range f.bodies {
		if accountID == 0 || b.AccountID == accountID {
			out = append(out, b)
		}
	}
	return out, nil
}

func (f *fakeMissingBodyStore) DeleteMissingBodyWithRetry(_ context.Context, _ int64, obj db.ContentObject) error {
	f.deleted = append(f.deleted, obj.Key())
	return nil
}

func (f *fakeMissingBodyStore) ExpungeMessagesIfAbsentWithRetry(ctx context.Context, _ int64, obj db.ContentObject, exists func(context.Context) (bool, error)) (db.AbsentObjectRepair, error) {
	if f.pendingKeys[obj.Key()] {
		return db.AbsentObjectRepair{Pending: true}, nil
	}
	present, err := exists(ctx)
	if err != nil {
		return db.AbsentObjectRepair{}, err
	}
	if present {
		return db.AbsentObjectRepair{Present: true}, nil
	}
	f.expunged = append(f.expunged, obj.Key())
	for _, b := range f.bodies {
		if b.Object == obj {
			return db.AbsentObjectRepair{Changed: int64(len(b.Messages))}, nil
		}
	}
	return db.AbsentObjectRepair{}, nil
}

// fakeObjectHeader answers HEAD from a map of key to existence; keys in failing fail.
type fakeObjectHeader struct {
	exists  map[string]bool
	failing map[string]bool
}

func (f *fakeObjectHeader) ExistsContext(_ context.Context, key string) (bool, string, error) {
	if f.failing[key] {
		return false, "", errors.New("connection refused")
	}
	return f.exists[key], "", nil
}

func missingBodyFixture(hash string, messages int) db.MissingBody {
	b := db.MissingBody{
		AccountID:   4,
		Address:     "user@example.com",
		Object:      db.ContentObject{S3Domain: "example.com", S3Localpart: "user", ContentHash: hash},
		FirstSeenAt: time.Date(2026, 12, 9, 11, 34, 31, 0, time.UTC),
		LastSeenAt:  time.Date(2026, 12, 9, 11, 34, 33, 0, time.UTC),
		SeenCount:   3,
	}
	for i := range messages {
		b.Messages = append(b.Messages, db.MissingBodyMessage{Mailbox: "INBOX", UID: imap.UID(1119 + i), Subject: "Lost " + hash, Size: 1234})
	}
	return b
}

func TestCheckMissingBodies(t *testing.T) {
	const (
		gone    = "example.com/user/gone"
		back    = "example.com/user/back"
		pending = "example.com/user/pending"
		unknown = "example.com/user/unknown"
	)
	newStore := func() *fakeMissingBodyStore {
		return &fakeMissingBodyStore{
			bodies: []db.MissingBody{
				missingBodyFixture("gone", 2),
				missingBodyFixture("back", 1),
				missingBodyFixture("pending", 1),
				missingBodyFixture("unknown", 1),
			},
			pendingKeys: map[string]bool{pending: true},
		}
	}
	s3 := &fakeObjectHeader{exists: map[string]bool{back: true}, failing: map[string]bool{unknown: true}}

	t.Run("read-only by default", func(t *testing.T) {
		store := newStore()
		var out bytes.Buffer
		err := checkMissingBodies(t.Context(), &out, store, s3, 0, false)
		if err == nil {
			t.Fatalf("a body whose HEAD failed must fail the command:\n%s", out.String())
		}
		if len(store.expunged) != 0 || len(store.deleted) != 0 {
			t.Fatalf("read-only run changed something: expunged %v, dropped %v", store.expunged, store.deleted)
		}
		for _, want := range []string{
			"user@example.com " + gone + " first=2026-12-09T11:34:31Z last=2026-12-09T11:34:33Z seen=3 messages=2: missing",
			`  INBOX uid=1119 0001-01-01 "Lost gone" (1234 bytes)`,
			back + " first=2026-12-09T11:34:31Z last=2026-12-09T11:34:33Z seen=3 messages=1: in S3 again",
			unknown + " first=2026-12-09T11:34:31Z last=2026-12-09T11:34:33Z seen=3 messages=1: HEAD failed, not checked: connection refused",
			"4 recorded missing bodies: 2 missing, 1 in S3 again, 1 failed; none modified",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("fix", func(t *testing.T) {
		store := newStore()
		var out bytes.Buffer
		err := checkMissingBodies(t.Context(), &out, store, s3, 0, true)
		if err == nil {
			t.Fatalf("a body whose HEAD failed must fail the command:\n%s", out.String())
		}
		// Only the body still missing is expunged; a pending upload and a failed HEAD
		// change nothing; the record of a body found in S3 is dropped with its messages
		// left alone.
		if strings.Join(store.expunged, ",") != gone {
			t.Errorf("expunged %v, want only %s", store.expunged, gone)
		}
		if strings.Join(store.deleted, ",") != gone+","+back {
			t.Errorf("dropped records %v, want %s and %s", store.deleted, gone, back)
		}
		for _, want := range []string{
			"  [OK] expunged 2 message(s)",
			"  [OK] the object exists; messages left alone",
			"  [SKIP] an upload of this body is pending; record kept",
			"; expunged 2 message(s), dropped 2 record(s), skipped 1 with an upload pending",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("one account", func(t *testing.T) {
		store := newStore()
		store.bodies[1].AccountID = 5
		var out bytes.Buffer
		if err := checkMissingBodies(t.Context(), &out, store, s3, 5, true); err != nil {
			t.Fatalf("checkMissingBodies: %v\n%s", err, out.String())
		}
		if len(store.expunged) != 0 || strings.Join(store.deleted, ",") != back {
			t.Fatalf("expunged %v, dropped %v; want only account 5's record of %s dropped", store.expunged, store.deleted, back)
		}
	})
}
