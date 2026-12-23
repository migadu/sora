package delivery

import (
	"context"
	"testing"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server/sieveengine"
)

// Most deliveries store one copy of the message as it arrived, whose size was checked before
// the script ran. They cost no further query: this database would panic on one.
func TestAdmitSieveCopiesWithoutQuery(t *testing.T) {
	enforced := &resilient.ResilientDatabase{}
	enforced.SetQuotaEnforcement(true)
	twoCopies := sieveengine.Result{Action: sieveengine.ActionFileInto, Mailboxes: []string{"A", "B"}}
	for name, tt := range map[string]struct {
		rdb    *resilient.ResilientDatabase
		size   int64
		result sieveengine.Result
	}{
		"kept":                      {enforced, 100, sieveengine.Result{Action: sieveengine.ActionKeep}},
		"filed into one mailbox":    {enforced, 100, sieveengine.Result{Action: sieveengine.ActionFileInto, Mailboxes: []string{"A"}}},
		"header made smaller":       {enforced, 50, twoCopies},
		"discarded":                 {enforced, 5000, sieveengine.Result{Action: sieveengine.ActionDiscard}},
		"redirected":                {enforced, 5000, sieveengine.Result{Action: sieveengine.ActionRedirect, RedirectTo: []string{"a@example.org"}}},
		"quotas not enforced":       {&resilient.ResilientDatabase{}, 5000, twoCopies},
		"node without its database": {nil, 5000, twoCopies},
	} {
		t.Run(name, func(t *testing.T) {
			admitted, err := AdmitSieveCopies(context.Background(), tt.rdb, config.SharedMailboxesConfig{}, 1, tt.size, 100, tt.result, false)
			if err != nil || admitted != 100 {
				t.Errorf("got %d, %v, want 100 admitted as before", admitted, err)
			}
		})
	}
}
