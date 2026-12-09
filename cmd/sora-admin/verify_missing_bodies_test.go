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
	other       map[int64]db.ContentObject
	otherErr    error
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

func (f *fakeMissingBodyStore) OldestOtherUploadedObjectWithRetry(_ context.Context, accountID int64, _ db.ContentObject) (db.ContentObject, bool, error) {
	if f.otherErr != nil {
		return db.ContentObject{}, false, f.otherErr
	}
	obj, ok := f.other[accountID]
	return obj, ok, nil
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
	exists    map[string]bool
	failing   map[string]bool
	bucketErr error
	heads     []string
}

func (f *fakeObjectHeader) ValidateBucketContext(context.Context) error {
	return f.bucketErr
}

func (f *fakeObjectHeader) ExistsContext(_ context.Context, key string) (bool, string, error) {
	f.heads = append(f.heads, key)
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
		healthy = "example.com/user/healthy"
	)
	healthyObject := db.ContentObject{S3Domain: "example.com", S3Localpart: "user", ContentHash: "healthy"}
	newStore := func() *fakeMissingBodyStore {
		return &fakeMissingBodyStore{
			bodies: []db.MissingBody{
				missingBodyFixture("gone", 2),
				missingBodyFixture("back", 1),
				missingBodyFixture("pending", 1),
				missingBodyFixture("unknown", 1),
			},
			pendingKeys: map[string]bool{pending: true},
			other:       map[int64]db.ContentObject{4: healthyObject},
		}
	}
	s3 := &fakeObjectHeader{exists: map[string]bool{back: true, healthy: true}, failing: map[string]bool{unknown: true}}

	t.Run("read-only by default", func(t *testing.T) {
		store := newStore()
		var out bytes.Buffer
		err := checkMissingBodies(t.Context(), &out, store, s3, 0, false, false)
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
		err := checkMissingBodies(t.Context(), &out, store, s3, 0, true, false)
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
		if err := checkMissingBodies(t.Context(), &out, store, s3, 5, true, false); err != nil {
			t.Fatalf("checkMissingBodies: %v\n%s", err, out.String())
		}
		if len(store.expunged) != 0 || strings.Join(store.deleted, ",") != back {
			t.Fatalf("expunged %v, dropped %v; want only account 5's record of %s dropped", store.expunged, store.deleted, back)
		}
	})
}

func TestCheckMissingBodiesRefusesUnprovenRepair(t *testing.T) {
	other := db.ContentObject{S3Domain: "example.com", S3Localpart: "user", ContentHash: "healthy"}
	newStore := func() *fakeMissingBodyStore {
		return &fakeMissingBodyStore{
			bodies: []db.MissingBody{missingBodyFixture("gone", 1)},
			other:  map[int64]db.ContentObject{4: other},
		}
	}

	t.Run("wrong bucket changes nothing", func(t *testing.T) {
		store := newStore()
		s3 := &fakeObjectHeader{bucketErr: errors.New("404 NoSuchBucket")}
		var out bytes.Buffer
		err := checkMissingBodies(t.Context(), &out, store, s3, 0, true, false)
		if err == nil || !strings.Contains(err.Error(), "validating the configured bucket") {
			t.Fatalf("checkMissingBodies error = %v; want bucket-validation refusal", err)
		}
		if len(s3.heads) != 0 || len(store.expunged) != 0 || len(store.deleted) != 0 {
			t.Fatalf("wrong-bucket repair did work: HEADs %v, expunged %v, deleted %v", s3.heads, store.expunged, store.deleted)
		}
	})

	for _, tc := range []struct {
		name       string
		noOther    bool
		otherError bool
		wantError  bool
	}{
		{name: "account has no other body", noOther: true},
		{name: "other body is missing too"},
		{name: "other body HEAD fails", otherError: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newStore()
			if tc.noOther {
				delete(store.other, 4)
			}
			s3 := &fakeObjectHeader{exists: map[string]bool{}, failing: map[string]bool{}}
			if tc.otherError {
				s3.failing[other.Key()] = true
			}
			var out bytes.Buffer
			err := checkMissingBodies(t.Context(), &out, store, s3, 0, true, false)
			if (err != nil) != tc.wantError {
				t.Fatalf("checkMissingBodies error = %v, wantError %v", err, tc.wantError)
			}
			if len(store.expunged) != 0 || len(store.deleted) != 0 {
				t.Fatalf("unproven repair changed data: expunged %v, deleted %v", store.expunged, store.deleted)
			}
			if !tc.wantError && !strings.Contains(out.String(), "--allow-account-wide-loss") {
				t.Fatalf("skip does not tell the operator about the scoped override:\n%s", out.String())
			}
		})
	}

	t.Run("account-wide override still validates bucket and repairs", func(t *testing.T) {
		store := newStore()
		delete(store.other, 4)
		s3 := &fakeObjectHeader{exists: map[string]bool{}, failing: map[string]bool{}}
		var out bytes.Buffer
		if err := checkMissingBodies(t.Context(), &out, store, s3, 4, true, true); err != nil {
			t.Fatalf("account-wide repair: %v", err)
		}
		if len(store.expunged) != 1 || len(store.deleted) != 1 {
			t.Fatalf("override expunged %v, deleted %v; want one of each", store.expunged, store.deleted)
		}
	})
}

func TestVerifyMissingBodiesAccountWideLossFlagIsScoped(t *testing.T) {
	if err := verifyMissingBodies(t.Context(), AdminConfig{}, "", true, true); err == nil ||
		!strings.Contains(err.Error(), "requires --email") {
		t.Fatalf("all-account override error = %v; want --email requirement", err)
	}
	if err := verifyMissingBodies(t.Context(), AdminConfig{}, "user@example.com", false, true); err == nil ||
		!strings.Contains(err.Error(), "requires --fix") {
		t.Fatalf("read-only override error = %v; want --fix requirement", err)
	}
}
