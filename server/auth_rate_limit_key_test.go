package server

import (
	"reflect"
	"strings"
	"testing"
)

// TestAuthRateLimitKey pins the contract every protocol relies on: the same key for
// every submitted form of one account, and a stable, NON-EMPTY key for identities
// that are not addresses (an empty key would merge every unparseable identity — the
// master SASL username among them — into one shared bucket).
func TestAuthRateLimitKey(t *testing.T) {
	tests := []struct {
		name     string
		username string
		want     string
	}{
		{"plain address", "user@example.com", "user@example.com"},
		{"upper case", "USER@EXAMPLE.COM", "user@example.com"},
		{"mixed case", "User@Example.Com", "user@example.com"},
		{"plus detail", "user+tag@example.com", "user@example.com"},
		{"plus detail and case", "User+Tag@Example.COM", "user@example.com"},
		{"master username suffix", "user@example.com@admin", "user@example.com"},
		{"suffix and detail", "user+tag@example.com@TOKEN", "user@example.com"},
		{"surrounding space", "  user@example.com  ", "user@example.com"},
		// Not addresses: they keep a bucket of their own, in their own namespace.
		{"master sasl username", "proxyuser", "name:proxyuser"},
		{"master sasl username cased", "ProxyUser", "name:proxyuser"},
		{"other non-address", "not an address", "name:not an address"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AuthRateLimitKey(tt.username); got != tt.want {
				t.Errorf("AuthRateLimitKey(%q) = %q, want %q", tt.username, got, tt.want)
			}
		})
	}
}

// TestAuthRateLimitKeys: a suffixed name is counted under its base address and its
// suffix, whatever the suffix is; any other name under its one key.
func TestAuthRateLimitKeys(t *testing.T) {
	tests := []struct {
		username string
		want     []string
	}{
		{"user@example.com", []string{"user@example.com"}},
		{"User+tag@Example.com", []string{"user@example.com"}},
		{"user@example.com@admin", []string{"user@example.com", "sfx:admin"}},
		{"someone.else@example.com@admin", []string{"someone.else@example.com", "sfx:admin"}},
		{"user+tag@example.com@ADMIN", []string{"user@example.com", "sfx:admin"}},
		{"user@example.com@TOKEN", []string{"user@example.com", "sfx:token"}},
		{"user@example.com@a@b", []string{"user@example.com", "sfx:a@b"}},
		{"proxyuser", []string{"name:proxyuser"}},
		{"master:admin", []string{"name:master:admin"}},
		{"sfx:admin", []string{"name:sfx:admin"}},
	}
	for _, tt := range tests {
		if got := AuthRateLimitKeys(tt.username); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("AuthRateLimitKeys(%q) = %q, want %q", tt.username, got, tt.want)
		}
	}
}

// TestAuthRateLimitKeys_NamespacesAreDisjoint: no submitted name may produce a key of
// another class. A suffix's key is reachable only by submitting that suffix; a name
// that does not parse, however it is spelled, cannot reach it, and no address can.
// When an unparseable name was keyed on itself, "master:GUESS" reached the master
// username's bucket exactly when GUESS was the master username.
func TestAuthRateLimitKeys_NamespacesAreDisjoint(t *testing.T) {
	suffixKey := SuffixAuthRateLimitKey("admin")
	hostile := []string{
		"sfx:admin", "SFX:Admin", " sfx:admin ", "master:admin", "name:sfx:admin",
		"sfx:admin@example.com", "admin", "sfx:", "name:", ":admin",
		"user@example.com", "user@example.com@sfx:admin", "user@example.com@name:x",
	}
	for _, name := range hostile {
		for _, key := range AuthRateLimitKeys(name) {
			if key == suffixKey {
				t.Errorf("AuthRateLimitKeys(%q) contains %q, the key of the suffix \"admin\"", name, key)
			}
		}
	}

	// Every key carries its class: an address key has no ':' at all, every other key
	// starts with its namespace.
	for _, name := range append(hostile, "user@example.com@admin", "proxyuser") {
		addr, err := NewAddress(name)
		for i, key := range AuthRateLimitKeys(name) {
			switch {
			case err != nil:
				if !strings.HasPrefix(key, unparseableKeyNamespace) {
					t.Errorf("unparseable %q keyed %q, outside %q", name, key, unparseableKeyNamespace)
				}
			case i == 0:
				if strings.Contains(key, ":") || key != addr.BaseAddress() {
					t.Errorf("address %q keyed %q, want its base address, which has no ':'", name, key)
				}
			default:
				if !strings.HasPrefix(key, suffixKeyNamespace) {
					t.Errorf("suffix of %q keyed %q, outside %q", name, key, suffixKeyNamespace)
				}
			}
		}
	}
}

// TestAuthSuccessRateLimitKeys: a success clears the suffix's key only when the
// suffix's credential authorized it.
func TestAuthSuccessRateLimitKeys(t *testing.T) {
	tests := []struct {
		username string
		bySuffix bool
		want     []string
	}{
		{"user@example.com@admin", false, []string{"user@example.com"}},
		{"user@example.com@admin", true, []string{"user@example.com", "sfx:admin"}},
		{"user@example.com@TOKEN", true, []string{"user@example.com", "sfx:token"}},
		{"user@example.com", true, []string{"user@example.com"}},
		{"proxyuser", true, []string{"name:proxyuser"}},
	}
	for _, tt := range tests {
		if got := AuthSuccessRateLimitKeys(tt.username, tt.bySuffix); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("AuthSuccessRateLimitKeys(%q, %v) = %q, want %q", tt.username, tt.bySuffix, got, tt.want)
		}
	}
}

// TestIsMasterUsernameLogin: only the configured master username as the suffix, with
// the master password, is a master login.
func TestIsMasterUsernameLogin(t *testing.T) {
	master, masterPassword := []byte("admin"), []byte("master-secret")
	tests := []struct {
		name, username, password string
		want                     bool
	}{
		{"master login", "user@example.com@admin", "master-secret", true},
		{"master login with detail", "user+tag@example.com@admin", "master-secret", true},
		{"account's own password in the master form", "user@example.com@admin", "own-password", false},
		{"master username in another case", "user@example.com@ADMIN", "master-secret", false},
		{"master password under another suffix", "user@example.com@TOKEN", "master-secret", false},
		{"master password, no suffix", "user@example.com", "master-secret", false},
		{"not an address", "admin", "master-secret", false},
	}
	for _, tt := range tests {
		if got := IsMasterUsernameLogin(tt.username, tt.password, master, masterPassword); got != tt.want {
			t.Errorf("%s: IsMasterUsernameLogin(%q, %q) = %v, want %v", tt.name, tt.username, tt.password, got, tt.want)
		}
	}
	if IsMasterUsernameLogin("user@example.com@admin", "", master, nil) {
		t.Error("a master login without a configured master password")
	}
	if IsMasterUsernameLogin("user@example.com@admin", "master-secret", nil, masterPassword) {
		t.Error("a master login without a configured master username")
	}
}

// TestAuthRateLimitKey_DistinctIdentitiesStayDistinct guards the property that makes
// the fallback safe: two different non-address identities must not collapse onto the
// same key, and must never collapse onto the empty key.
func TestAuthRateLimitKey_DistinctIdentitiesStayDistinct(t *testing.T) {
	a := AuthRateLimitKey("proxyuser")
	b := AuthRateLimitKey("otheruser")

	if a == b {
		t.Fatalf("distinct non-address identities collapsed onto one key: %q", a)
	}
	for _, k := range []string{a, b} {
		if k == "" {
			t.Fatal("non-address identity produced an empty key: every unparseable identity would share one rate-limit bucket")
		}
	}
}
