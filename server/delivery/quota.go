package delivery

import (
	"context"
	"errors"
	"strings"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server/sieveengine"
)

// copyBudget adds up, by mailbox owner, what the copies of one delivery take of the storage
// quota ([quota] enforce). One delivery can store several: a Sieve script files a message
// into every mailbox it names, and may add header fields to it.
//
// A nil budget counts nothing.
type copyBudget struct {
	rdb       *resilient.ResilientDatabase
	accountID int64           // the recipient
	size      int64           // of the message as it is stored
	taken     map[int64]int64 // by owner
	counted   map[int64]bool  // mailboxes that have their copy
}

func newCopyBudget(rdb *resilient.ResilientDatabase, accountID, size int64) *copyBudget {
	return &copyBudget{rdb: rdb, accountID: accountID, size: size, taken: map[int64]int64{}, counted: map[int64]bool{}}
}

// take counts a copy in mailbox, unless it has one already. It returns
// consts.ErrQuotaExceeded, and counts nothing, if the mailbox belongs to somebody else who
// has no room for it next to the copies counted before. The recipient's own copies are only
// counted: admit checks them all together.
func (b *copyBudget) take(ctx context.Context, mailbox *db.DBMailbox) error {
	if b == nil || b.counted[mailbox.ID] {
		return nil
	}
	if mailbox.AccountID != b.accountID {
		if err := b.rdb.CheckQuotaWithRetry(ctx, mailbox.AccountID, b.taken[mailbox.AccountID]+b.size); err != nil {
			return err
		}
	}
	b.counted[mailbox.ID] = true
	b.taken[mailbox.AccountID] += b.size
	return nil
}

// admit returns consts.ErrQuotaExceeded if the recipient has no room for all the copies
// counted in their own mailboxes. admitted is what they are known to have room for. It
// returns the new such amount.
func (b *copyBudget) admit(ctx context.Context, admitted int64) (int64, error) {
	own := b.taken[b.accountID]
	if own <= admitted {
		return admitted, nil
	}
	if err := b.rdb.CheckQuotaWithRetry(ctx, b.accountID, own); err != nil {
		return admitted, err
	}
	return own, nil
}

// AdmitSieveCopies returns consts.ErrQuotaExceeded if the recipient accountID has no room for
// all the copies that result stores of a message of size bytes, header edits included.
// Delivery calls it before the vacation reply goes out and before any copy is stored: the
// sender tries a refused message again.
//
// redirectFailed is that of sieveengine.Result.Destinations: a message that could not be
// redirected may be kept in INBOX. Delivery must know it by then, so it holds the redirects
// first, and hands them over first when nothing else is to be stored.
//
// admitted is what the recipient is known to have room for: the size the message arrived
// with, which is checked before the script runs. The amount returned replaces it, for
// ResolveSieveDestinations. A delivery that stores no more than that costs no query, nor does
// any when quotas are not enforced. No mailbox is created here.
func AdmitSieveCopies(ctx context.Context, rdb *resilient.ResilientDatabase, shared config.SharedMailboxesConfig, accountID, size, admitted int64, result sieveengine.Result, redirectFailed bool) (int64, error) {
	destinations := result.Destinations(redirectFailed)
	if !rdb.QuotaEnforced() || int64(len(destinations))*size <= admitted {
		return admitted, nil
	}
	ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	budget := newCopyBudget(rdb, accountID, size)
	toCreate := make(map[string]*db.DBMailbox)
	for _, dest := range destinations {
		if dest.Create && helpers.MailboxNameValid(dest.Mailbox) && !shared.InNamespace(dest.Mailbox) {
			_, err := FileintoTarget(ctx, rdb, shared, accountID, dest.Mailbox)
			if errors.Is(err, consts.ErrMailboxNotFound) {
				// fileinto :create will make it. Until then an ID no mailbox has stands for it.
				name := strings.ToLower(dest.Mailbox)
				if toCreate[name] == nil {
					toCreate[name] = &db.DBMailbox{ID: -1 - int64(len(toCreate)), AccountID: accountID}
				}
				if err := budget.take(ctx, toCreate[name]); err != nil {
					return admitted, err
				}
				continue
			}
			if err != nil {
				return admitted, err
			}
		}
		if _, err := resolveFileintoMailbox(ctx, rdb, shared, accountID, budget, dest.Mailbox, false, nil); err != nil {
			return admitted, err
		}
	}
	return budget.admit(ctx, admitted)
}
