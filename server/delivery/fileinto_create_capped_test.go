package delivery

import (
	"fmt"
	"strings"
	"testing"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// A fileinto :create refused at the mailbox cap is counted under the delivery's
// protocol and logged in one line that names the target and the cap.
func TestNoteFileintoCreateCapped(t *testing.T) {
	counter := metrics.DeliveryMailboxCreateCapped.WithLabelValues("http_delivery")
	before := testutil.ToFloat64(counter)

	var lines []string
	refusal := fmt.Errorf("%w: account has 1000 of 1000 mailboxes", consts.ErrMailboxLimitReached)
	noteFileintoCreateCapped("http_delivery", "detail", refusal, func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	})

	if d := testutil.ToFloat64(counter) - before; d != 1 {
		t.Errorf("counter rose by %v, want 1", d)
	}
	if len(lines) != 1 {
		t.Fatalf("logged %d lines, want 1: %q", len(lines), lines)
	}
	if want := `Sieve fileinto :create "detail" not created, the account is at the mailbox cap; keeping in INBOX: `; !strings.HasPrefix(lines[0], want) {
		t.Errorf("logged %q, want it to start with %q", lines[0], want)
	}

	// Without a log function it still counts.
	noteFileintoCreateCapped("http_delivery", "detail", refusal, nil)
	if d := testutil.ToFloat64(counter) - before; d != 2 {
		t.Errorf("counter rose by %v after two refusals, want 2", d)
	}
}
