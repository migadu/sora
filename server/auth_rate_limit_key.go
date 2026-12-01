package server

import (
	"crypto/subtle"
	"strings"
)

// Tier 1 of the auth rate limiter is keyed on ip + "|" + key. A login is checked, and
// its failure recorded, under every key AuthRateLimitKeys returns for the name the
// client submitted. The keys live in disjoint namespaces:
//
//   - a parseable address: its base address, lower case, without +detail or suffix
//     ("user@example.com"). It never contains ':', which neither a dot-string local
//     part (atext, server/address.go) nor a domain name admits;
//   - a name that does not parse: unparseableKeyNamespace + the name, trimmed and
//     lower-cased ("name:proxyuser");
//   - the suffix of "user@domain@SUFFIX": suffixKeyNamespace + the suffix, lower-cased
//     ("sfx:admin").
//
// So no submitted name can produce another class's key: an unparseable name cannot
// land in a suffix bucket by spelling one ("sfx:admin" is keyed "name:sfx:admin"), and
// no address can either. Every key is derived from what the client submitted and
// nothing else. A key that also depended on the configuration, such as one bucket for
// the configured master username, made the grouping of failures differ between a
// suffix (or an unparseable name) that matched the configuration and one that did not,
// which confirmed a guessed master username to anyone who could count refusals.
const (
	unparseableKeyNamespace = "name:"
	suffixKeyNamespace      = "sfx:"
)

// AuthRateLimitKey canonicalises a client-supplied authentication identity into
// the key of the account it names (see the namespaces above).
//
// The SAME keys must be used at the CanAttemptAuth* check site and at every
// RecordAuthAttempt* site of a protocol. Checking under the raw client string
// while recording under the parsed address makes Tier 1 both bypassable (vary
// the case or append a different +detail on each attempt and no key ever
// repeats) and abusable (the resulting block lands on the victim's canonical
// address, locking a real user out).
//
// Identities that are not addresses — a master SASL username such as
// "proxyuser" — keep a stable key of their own rather than an empty one, which
// would merge every unparseable identity into a single shared bucket.
//
// A login with a suffix is counted under more than this key; see AuthRateLimitKeys.
func AuthRateLimitKey(username string) string {
	if addr, err := NewAddress(username); err == nil {
		return addr.BaseAddress()
	}
	return unparseableKeyNamespace + strings.ToLower(strings.TrimSpace(username))
}

// SuffixAuthRateLimitKey is the key of the suffix of "user@domain@SUFFIX": the master
// username, or a remote lookup token. Lower-cased, so varying the case of a suffix gives
// no fresh bucket.
func SuffixAuthRateLimitKey(suffix string) string {
	return suffixKeyNamespace + strings.ToLower(suffix)
}

// AuthRateLimitKeys returns the keys a login as username is checked against (refused
// if any of them is blocked) and its failure recorded under.
//
// A name without a suffix has one key, AuthRateLimitKey. "user@domain@SUFFIX" has two:
//
//   - the base address's, because the password may be the account's own (a suffix that
//     is not the master username is ignored by the backends and by a proxy without
//     remote lookup). Varying the suffix must not give guesses at one account's password
//     a fresh bucket;
//   - the suffix's, because the password may be the suffix's credential: the master
//     password, or what a remote lookup accepts under a token. Varying the account must
//     not give guesses at that credential a fresh bucket.
//
// Both keys depend only on the submitted name, never on the configuration, so whether
// the suffix is the master username does not change how failures are grouped.
// Failures under one token do not count against another token, the master username or
// a plain login of another account.
func AuthRateLimitKeys(username string) []string {
	if addr, err := NewAddress(username); err == nil {
		if addr.HasSuffix() {
			return []string{addr.BaseAddress(), SuffixAuthRateLimitKey(addr.Suffix())}
		}
		return []string{addr.BaseAddress()}
	}
	return []string{AuthRateLimitKey(username)}
}

// AuthSuccessRateLimitKeys returns the keys a SUCCESSFUL login as username clears.
// A success clears the base address's key. It clears the suffix's key only when the
// suffix's credential is what authenticated it (bySuffixCredential): a master login
// (IsMasterUsernameLogin), or a remote lookup that answered for the suffixed name and
// whose password hash the password matched. Any other success under a suffix is the
// account's own login, and clearing the suffix's key with it would let any account
// holder reset the count of failed guesses at that suffix's credential: the account's
// own password in the master username form (#949) would clear the guesses at the
// master password.
func AuthSuccessRateLimitKeys(username string, bySuffixCredential bool) []string {
	keys := AuthRateLimitKeys(username)
	if !bySuffixCredential {
		return keys[:1]
	}
	return keys
}

// IsMasterUsernameLogin reports whether username and password are a master login: the
// "user@domain@MASTERUSER" form with the configured master username as its suffix and
// the master password. Constant-time, like every comparison against a master
// credential.
func IsMasterUsernameLogin(username, password string, masterUsername, masterPassword []byte) bool {
	if len(masterUsername) == 0 || len(masterPassword) == 0 {
		return false
	}
	addr, err := NewAddress(username)
	if err != nil || !addr.HasSuffix() {
		return false
	}
	suffixMatches := subtle.ConstantTimeCompare([]byte(addr.Suffix()), masterUsername)
	passwordMatches := subtle.ConstantTimeCompare([]byte(password), masterPassword)
	return suffixMatches&passwordMatches == 1
}
