package db

import (
	"math"
	"testing"
)

func TestAccountQuotaExceeded(t *testing.T) {
	limit := func(n int64) *int64 { return &n }
	for _, tt := range []struct {
		name  string
		quota AccountQuota
		size  int64
		want  bool
	}{
		{"unlimited", AccountQuota{StorageUsed: math.MaxInt64}, math.MaxInt64, false},
		{"room left", AccountQuota{limit(100), 50}, 49, false},
		{"reaches the limit", AccountQuota{limit(100), 50}, 50, false},
		{"passes the limit", AccountQuota{limit(100), 50}, 51, true},
		{"full", AccountQuota{limit(100), 100}, 1, true},
		{"over already", AccountQuota{limit(100), 500}, 1, true},
		{"usage drifted below zero", AccountQuota{limit(100), -50}, 101, true},
		{"no overflow", AccountQuota{limit(100), math.MaxInt64}, math.MaxInt64, true},
	} {
		if got := tt.quota.Exceeded(tt.size); got != tt.want {
			t.Errorf("%s: Exceeded(%d) = %v, want %v", tt.name, tt.size, got, tt.want)
		}
	}
}
