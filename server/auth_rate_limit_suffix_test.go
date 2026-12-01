package server

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// The scenarios below drive a real AuthRateLimiter the way the IMAP, POP3 and
// ManageSieve servers and proxies do: a login is checked, and its failure recorded,
// under every key of the submitted name, and a success clears the keys that name's
// credential proved. Only these three helpers know how the keys are derived.

var (
	suffixTestMaster         = []byte("admin")
	suffixTestMasterPassword = []byte("master-secret")
)

func suffixTestLimiter(maxAttempts int) *AuthRateLimiter {
	return NewAuthRateLimiter("test", "", "", AuthRateLimiterConfig{
		Enabled:                  true,
		MaxAttemptsPerIPUsername: maxAttempts,
		IPUsernameBlockDuration:  15 * time.Minute,
		IPUsernameWindowDuration: 10 * time.Minute,
		CleanupInterval:          time.Hour,
	})
}

func suffixTestConn(ip string) *testAuthConn {
	return &testAuthConn{localAddr: "192.0.2.1:143", remoteAddr: ip + ":40000"}
}

// loginBlocked reports whether a login as username from ip is refused before any
// credential is checked.
func loginBlocked(l *AuthRateLimiter, ip, username string) bool {
	return CanAttemptAuthKeys(context.Background(), l, suffixTestConn(ip), nil, AuthRateLimitKeys(username)) != nil
}

// loginFailed records a failed login as username from ip.
func loginFailed(l *AuthRateLimiter, ip, username string) {
	RecordAuthAttemptKeys(context.Background(), l, suffixTestConn(ip), nil, AuthRateLimitKeys(username), false)
}

// loginSucceeded records a successful login as username with password from ip.
// tokenVerified: a remote lookup answered for the suffixed name and the password
// matched the hash it returned, so the suffix (a token) was part of the credential.
func loginSucceeded(l *AuthRateLimiter, ip, username, password string, tokenVerified bool) {
	bySuffix := tokenVerified || IsMasterUsernameLogin(username, password, suffixTestMaster, suffixTestMasterPassword)
	RecordAuthAttemptKeys(context.Background(), l, suffixTestConn(ip), nil, AuthSuccessRateLimitKeys(username, bySuffix), true)
}

// TestSuffixKeys_MatchingSuffixIsThrottledLikeAnyOther: with a master username
// configured, whether a suffix equals it must not change how failed logins are
// grouped. When a matching suffix shared one bucket across targets and any other
// suffix got a bucket per target, a few failed logins naming different accounts under
// one guessed suffix were throttled only if the guess was the master username.
func TestSuffixKeys_MatchingSuffixIsThrottledLikeAnyOther(t *testing.T) {
	const ip = "203.0.113.20"
	blockedAfterSpray := func(suffix string) bool {
		l := suffixTestLimiter(3)
		defer l.Stop()
		for i := 0; i < 3; i++ {
			loginFailed(l, ip, fmt.Sprintf("target%d@example.com@%s", i, suffix))
		}
		return loginBlocked(l, ip, "target9@example.com@"+suffix)
	}
	matching, other := blockedAfterSpray(string(suffixTestMaster)), blockedAfterSpray("notadmin")
	if matching != other {
		t.Fatalf("after failures across different targets, the master username suffix is blocked=%v and another suffix blocked=%v: the throttling confirms the master username", matching, other)
	}
	if !matching {
		t.Fatal("failures across different targets under one suffix are not metered: varying the target gives every guess a fresh Tier 1 bucket")
	}
}

// TestSuffixKeys_OneAttemptCountsOnceForTheIP: a suffixed failure is counted under two
// keys but is one attempt, so the IP-wide count (Tier 2) and the progressive delay see
// it once.
func TestSuffixKeys_OneAttemptCountsOnceForTheIP(t *testing.T) {
	const ip = "203.0.113.21"
	l := NewAuthRateLimiter("test", "", "", AuthRateLimiterConfig{
		Enabled:                  true,
		MaxAttemptsPerIPUsername: 100,
		IPUsernameBlockDuration:  15 * time.Minute,
		IPUsernameWindowDuration: 10 * time.Minute,
		MaxAttemptsPerIP:         4,
		IPBlockDuration:          15 * time.Minute,
		IPWindowDuration:         10 * time.Minute,
		CleanupInterval:          time.Hour,
	})
	defer l.Stop()
	for i := 0; i < 3; i++ {
		loginFailed(l, ip, fmt.Sprintf("target%d@example.com@x", i))
	}
	if l.IsIPBlocked(&StringAddr{Addr: ip}) {
		t.Fatal("three suffixed failures blocked the IP at a threshold of four: each was counted once per key")
	}
	loginFailed(l, ip, "target3@example.com@x")
	if !l.IsIPBlocked(&StringAddr{Addr: ip}) {
		t.Fatal("four failures did not block the IP at a threshold of four")
	}
}

// TestSuffixKeys_UnparseableNameCannotReachASuffixBucket: a name that does not parse
// is keyed on itself. When that key could equal the master credential's bucket
// ("master:" + the configured master username), a failed login as "master:GUESS"
// joined the bucket of every suffixed login only when GUESS was the master username,
// and the next suffixed login was refused only then.
func TestSuffixKeys_UnparseableNameCannotReachASuffixBucket(t *testing.T) {
	const ip = "203.0.113.7"
	probe := func(guess string) bool {
		l := suffixTestLimiter(5)
		defer l.Stop()
		for i := 0; i < 4; i++ {
			loginFailed(l, ip, fmt.Sprintf("t%d@example.com@x", i))
		}
		loginFailed(l, ip, "master:"+guess)
		return loginBlocked(l, ip, "t9@example.com@y")
	}
	right, wrong := probe("ADMIN"), probe("not-it")
	if right != wrong {
		t.Fatalf("after a failed login as %q the next suffixed login is blocked=%v, after one as %q blocked=%v: the throttling confirms the master username",
			"master:ADMIN", right, "master:not-it", wrong)
	}
	if right {
		t.Fatal("failures under suffix \"x\" and a failure as an unparseable name blocked a login under another suffix for another account")
	}
}

// TestSuffixKeys_VaryingTheSuffixDoesNotEscapeTheTarget: guesses at one account's own
// password under a different suffix each time are still that account's failures.
func TestSuffixKeys_VaryingTheSuffixDoesNotEscapeTheTarget(t *testing.T) {
	const ip = "203.0.113.8"
	l := suffixTestLimiter(3)
	defer l.Stop()
	for _, suffix := range []string{"s1", "s2", "admin"} {
		loginFailed(l, ip, "user@example.com@"+suffix)
	}
	for _, name := range []string{"user@example.com", "User+tag@Example.com", "user@example.com@s4"} {
		if !loginBlocked(l, ip, name) {
			t.Errorf("after three failures for user@example.com under three suffixes, a login as %q is not blocked: varying the suffix gives every guess at the account's password a fresh bucket", name)
		}
	}
	if loginBlocked(l, ip, "other@example.com") {
		t.Error("failures for user@example.com blocked a plain login for another account")
	}
}

// TestSuffixKeys_TokenFailuresInterleavedWithSuccesses: the remote lookup's domain
// tokens (mailbox@domain@TOKEN). A domain administrator migrating mailboxes from one
// IP hits a few disabled ones (refused by the lookup, recorded as failures) between
// successful logins under the same token. Successes under the token reset its count,
// as they did when token logins were counted under the mailbox, so the token is not
// blocked.
func TestSuffixKeys_TokenFailuresInterleavedWithSuccesses(t *testing.T) {
	const ip = "203.0.113.9"
	l := suffixTestLimiter(3)
	defer l.Stop()
	for i := 0; i < 6; i++ {
		loginFailed(l, ip, fmt.Sprintf("disabled%d@customer.example@TOKEN1", i))
		loginSucceeded(l, ip, fmt.Sprintf("mailbox%d@customer.example@TOKEN1", i), "pw", true)
	}
	if loginBlocked(l, ip, "mailbox9@customer.example@TOKEN1") {
		t.Fatal("token logins with a success after every failure are blocked: successes under the token do not reset its count")
	}
}

// TestSuffixKeys_OneTokenDoesNotBlockAnother: tenants behind one NAT, each with its
// own token. One tenant's failures must not block another's token, or anyone's plain
// login.
func TestSuffixKeys_OneTokenDoesNotBlockAnother(t *testing.T) {
	const ip = "203.0.113.10"
	l := suffixTestLimiter(3)
	defer l.Stop()
	for i := 0; i < 3; i++ {
		loginFailed(l, ip, fmt.Sprintf("mailbox%d@customer.example@TOKEN1", i))
	}
	if !loginBlocked(l, ip, "mailbox9@customer.example@TOKEN1") {
		t.Fatal("three failures under one token across mailboxes are not metered: varying the mailbox gives every guess a fresh bucket")
	}
	for _, name := range []string{"user@other.example@TOKEN2", "user@other.example", "mailbox0@customer.example@TOKEN2"} {
		if loginBlocked(l, ip, name) {
			t.Errorf("failures under TOKEN1 block a login as %q", name)
		}
	}
}

// TestSuffixKeys_OnlyTheMasterPasswordClearsTheMasterSuffix: an account's own password
// in the master username form logs in (#949), but must not reset the count of
// failures under that suffix, which are guesses at the master password. A master
// login does reset it.
func TestSuffixKeys_OnlyTheMasterPasswordClearsTheMasterSuffix(t *testing.T) {
	const ip = "203.0.113.11"
	master := "user@example.com@" + string(suffixTestMaster)

	t.Run("own password", func(t *testing.T) {
		l := suffixTestLimiter(3)
		defer l.Stop()
		loginFailed(l, ip, "ghost0@example.com@admin")
		loginFailed(l, ip, "ghost1@example.com@admin")
		loginSucceeded(l, ip, master, "own-password", false)
		loginFailed(l, ip, "ghost2@example.com@admin")
		if !loginBlocked(l, ip, master) {
			t.Fatal("an account's own login in the master username form reset the count of failed guesses at the master password")
		}
	})

	t.Run("master password", func(t *testing.T) {
		l := suffixTestLimiter(3)
		defer l.Stop()
		loginFailed(l, ip, "ghost0@example.com@admin")
		loginFailed(l, ip, "ghost1@example.com@admin")
		loginSucceeded(l, ip, master, string(suffixTestMasterPassword), false)
		loginFailed(l, ip, "ghost2@example.com@admin")
		loginFailed(l, ip, "ghost3@example.com@admin")
		if loginBlocked(l, ip, master) {
			t.Fatal("a master login did not reset the count of failures under the master username")
		}
	})
}
