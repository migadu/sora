package storage

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A destructive caller must not confuse a bucket-level 404 with proof that every
// object in the configured bucket is absent.
func TestValidateBucketContext(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		wantErr bool
	}{
		{name: "bucket accessible", status: http.StatusOK},
		{name: "wrong bucket", status: http.StatusNotFound, wantErr: true},
		{name: "bucket access denied", status: http.StatusForbidden, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodHead {
					t.Errorf("ValidateBucketContext used %s, want HEAD", r.Method)
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			s, err := New(strings.TrimPrefix(srv.URL, "http://"), "test", "test", "test-bucket", false, false, 5*time.Second)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = s.ValidateBucketContext(t.Context())
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateBucketContext = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
