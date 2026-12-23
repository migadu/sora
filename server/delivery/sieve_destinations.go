package delivery

import (
	"context"
	"errors"
	"fmt"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/pkg/metrics"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server/sieveengine"
)

// MaxMailboxesForFileintoCreate caps how many mailboxes an account may have for a
// Sieve fileinto :create at delivery to add one (parents included). Through the
// built-in default script any sender chooses the name (user+detail@domain is filed
// into "detail"), so without a cap every distinct detail would add a subscribed
// mailbox to the recipient's account. Past the cap the message is kept in INBOX, as
// for any target that cannot be used; a mailbox that already exists is still filed
// into. Interactive creates (IMAP CREATE, User API) are not capped.
const MaxMailboxesForFileintoCreate = 1000

// ResolvedSieveDestination binds a copy's flags to the physical mailbox resolved
// for this delivery. Storage uses Target directly, without looking its name up again.
type ResolvedSieveDestination struct {
	sieveengine.Destination
	Target *db.DBMailbox
}

// ResolveSieveDestinations runs after size checks and body staging. Complete all
// requested :create actions first, then group actual mailbox IDs (including ACL
// and missing-target fallbacks), retaining the last explicit action's flags.
//
// size is that of the message, header edits included. Every distinct mailbox takes that much
// of its owner's storage quota: consts.ErrQuotaExceeded, before anything is stored, means that
// the recipient has no room for all the copies in their mailboxes. admitted is the amount
// they are known to have room for (AdmitSieveCopies).
//
// protocol is the delivery's metrics label ("lmtp", "http_delivery").
func ResolveSieveDestinations(ctx context.Context, rdb *resilient.ResilientDatabase, shared config.SharedMailboxesConfig, accountID, size, admitted int64, result sieveengine.Result, redirectFailed bool, protocol string, log func(string, ...any)) ([]ResolvedSieveDestination, error) {
	ctx = context.WithValue(ctx, consts.UseMasterDBKey, true)
	// capped holds the :create targets refused at the mailbox cap, by the name the
	// copy is resolved under below. Their copy goes to INBOX; the refusal was logged
	// once already, and an outside sender sets how often that happens.
	capped := make(map[string]bool)
	for _, name := range result.CreateMailboxes {
		if normalized, err := helpers.MailboxNameToCreate(name); err == nil {
			name = normalized
		}
		_, err := resolveFileintoMailbox(ctx, rdb, shared, accountID, nil, name, true, log)
		if errors.Is(err, consts.ErrMailboxLimitReached) {
			noteFileintoCreateCapped(protocol, name, err, log)
			capped[name] = true
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	budget := newCopyBudget(rdb, accountID, size)
	targets := make(map[string]*db.DBMailbox)
	dests, err := result.DestinationsByKey(redirectFailed, func(name string, _ bool) (string, error) {
		target := targets[name]
		if target == nil {
			var err error
			if capped[name] {
				target, err = keepInInbox(ctx, rdb, accountID, budget)
			} else {
				target, err = resolveFileintoMailbox(ctx, rdb, shared, accountID, budget, name, false, log)
			}
			if err != nil {
				return "", err
			}
			targets[name] = target
		}
		return fmt.Sprintf("%d:%d", target.AccountID, target.ID), nil
	})
	if err != nil {
		return nil, err
	}
	if _, err := budget.admit(ctx, admitted); err != nil {
		return nil, err
	}
	resolved := make([]ResolvedSieveDestination, len(dests))
	for i, dest := range dests {
		resolved[i] = ResolvedSieveDestination{Destination: dest, Target: targets[dest.Mailbox]}
	}
	return resolved, nil
}

// noteFileintoCreateCapped counts and logs a fileinto :create of name refused at the
// account's mailbox cap (err is consts.ErrMailboxLimitReached). It is the one line
// such a delivery logs.
func noteFileintoCreateCapped(protocol, name string, err error, log func(string, ...any)) {
	metrics.DeliveryMailboxCreateCapped.WithLabelValues(protocol).Inc()
	if log != nil {
		log("Sieve fileinto :create %q not created, the account is at the mailbox cap; keeping in INBOX: %v", name, err)
	}
}

// resolveFileintoMailbox shares the existing target/create/ACL/fallback policy
// between both storage paths; owner resolution and staging remain in their saves.
// With create, a target refused at the account's mailbox cap is returned as
// consts.ErrMailboxLimitReached, neither logged nor resolved to INBOX: the caller
// counts and logs it (noteFileintoCreateCapped) and falls back itself.
//
// The copy is counted in budget. A shared mailbox whose owner has no room for it ([quota]
// enforce) is as unavailable as one without the insert right: the recipient must not lose
// mail over somebody else's quota.
func resolveFileintoMailbox(ctx context.Context, rdb *resilient.ResilientDatabase, shared config.SharedMailboxesConfig, accountID int64, budget *copyBudget, name string, create bool, log func(string, ...any)) (*db.DBMailbox, error) {
	mailbox, err := FileintoTarget(ctx, rdb, shared, accountID, name)
	if errors.Is(err, consts.ErrMailboxNotFound) && create && !shared.InNamespace(name) {
		mailbox, err = rdb.GetOrCreateMailboxByNameCappedWithRetry(ctx, accountID, name, MaxMailboxesForFileintoCreate)
		if errors.Is(err, consts.ErrMailboxLimitReached) {
			return nil, err
		}
		if errors.Is(err, consts.ErrMailboxInvalidName) {
			err = consts.ErrMailboxNotFound
		}
	}
	if err != nil && !errors.Is(err, consts.ErrMailboxNotFound) {
		return nil, err
	}
	reason := err
	if err == nil && mailbox.AccountID != accountID {
		allowed, permErr := rdb.CheckMailboxPermissionWithRetry(ctx, mailbox.ID, accountID, db.ACLRightInsert)
		if permErr != nil || !allowed {
			reason = permErr
			err = consts.ErrMailboxNotFound
		}
	}
	if err == nil {
		if quotaErr := budget.take(ctx, mailbox); errors.Is(quotaErr, consts.ErrQuotaExceeded) {
			reason = quotaErr
			err = consts.ErrMailboxNotFound
		} else if quotaErr != nil {
			return nil, quotaErr
		}
	}
	if errors.Is(err, consts.ErrMailboxNotFound) {
		if log != nil {
			log("Sieve fileinto %q is unavailable or has no insert right; keeping in INBOX (err=%v)", name, reason)
		}
		return keepInInbox(ctx, rdb, accountID, budget)
	}
	return mailbox, nil
}

// keepInInbox returns the recipient's INBOX, with the copy counted in budget.
func keepInInbox(ctx context.Context, rdb *resilient.ResilientDatabase, accountID int64, budget *copyBudget) (*db.DBMailbox, error) {
	inbox, err := rdb.GetMailboxByNameWithRetry(ctx, accountID, consts.MailboxInbox)
	if err != nil {
		return nil, err
	}
	return inbox, budget.take(ctx, inbox)
}
