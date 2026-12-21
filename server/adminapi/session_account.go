package adminapi

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/logger"
	"github.com/migadu/sora/pkg/resilient"
	"github.com/migadu/sora/server"
	"github.com/migadu/sora/server/proxy"
	"golang.org/x/net/idna"
)

// A backend tracks the database ID. A proxy tracks an ID derived from the
// address the lookup answered, which can be any credential of that account.
type sessionAccount struct {
	databaseID  int64
	addresses   []string // normalized request first, also its original spelling for IDNs
	credentials []string // the database account's addresses, when databaseID is set
}

// errAmbiguousAccount is an address that names two accounts: the database and the
// remote lookup, or two proxies' cached logins, put it in different ones. Ending the
// sessions of both would end another user's; ending one would leave the other's open.
var errAmbiguousAccount = errors.New("the address belongs to different accounts")

// sameAddress reports whether two addresses are one: equal once normalized
// (server.NewAddress), as DeriveAccountIDFromEmail keys them. Lower case, never case
// folding: "σ@example.org" and "ς@example.org" are two addresses with two IDs.
func sameAddress(a, b string) bool {
	return normalizedAddress(a) == normalizedAddress(b)
}

func normalizedAddress(address string) string {
	if parsed, err := server.NewAddress(address); err == nil {
		return parsed.FullAddress()
	}
	return strings.ToLower(strings.TrimSpace(address))
}

func newSessionAccount(address string) (sessionAccount, error) {
	parsed, err := server.NewAddress(address)
	if err != nil {
		return sessionAccount{}, err
	}
	a := sessionAccount{addresses: []string{parsed.FullAddress()}}
	if raw := strings.TrimSpace(address); strings.ToLower(raw) != parsed.FullAddress() {
		a.addresses = append(a.addresses, raw)
	}
	return a, nil
}

func (a sessionAccount) ids() []int64 {
	var ids []int64
	if a.databaseID != 0 {
		ids = append(ids, a.databaseID)
	}
	for _, address := range a.addresses {
		for _, spelling := range idSpellings(address) {
			id := proxy.DeriveAccountIDFromEmail(spelling)
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// idSpellings are the spellings of address a proxy may derive an account ID from:
// DeriveAccountIDFromEmail hashes the address the lookup answered as the lookup wrote
// it, only lower-cased, and a lookup may write an internationalized domain as its
// A-label ("xn--bcher-kva.example") or its U-label ("bücher.example"). The address
// itself comes first, then its normalized form, then that with the domain's U-label.
func idSpellings(address string) []string {
	spellings := []string{address}
	parsed, err := server.NewAddress(address)
	if err != nil || parsed.HasSuffix() {
		return spellings
	}
	spellings = append(spellings, parsed.FullAddress())
	if domain := parsed.Domain(); strings.Contains(domain, "xn--") {
		if unicode, err := idna.Lookup.ToUnicode(domain); err == nil && unicode != domain {
			spellings = append(spellings, parsed.LocalPart()+"@"+unicode)
		}
	}
	return spellings
}

func (a sessionAccount) matches(conn server.UserConnectionInfo) bool {
	return (a.databaseID != 0 && conn.AccountID == a.databaseID) ||
		slices.ContainsFunc(a.addresses, func(address string) bool { return sameAddress(address, conn.Username) })
}

// A remote-only alias can name a local credential. Follow the answer on a
// miss so listing and kicking include the backend ID and the other credentials.
// A credential the database already knows takes precedence.
func (a *sessionAccount) resolveDatabase(ctx context.Context, rdb *resilient.ResilientDatabase, answered string) error {
	if rdb == nil {
		return nil
	}
	address := a.addresses[0]
	id, credentials, err := rdb.GetAccountAddressesWithRetry(ctx, address)
	if errors.Is(err, consts.ErrUserNotFound) && answered != "" && !sameAddress(answered, address) {
		if parsed, parseErr := server.NewAddress(answered); parseErr == nil {
			id, credentials, err = rdb.GetAccountAddressesWithRetry(ctx, parsed.FullAddress())
		}
	}
	if errors.Is(err, consts.ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	a.databaseID = id
	a.credentials = credentials
	a.addresses = append(a.addresses, credentials...)
	return nil
}

// resolveSessionAccount is shared by the per-user listing and kick. The listing
// can use partial results on error, but a kick must resolve the account first.
func (s *Server) resolveSessionAccount(ctx context.Context, a *sessionAccount, trackers map[string]*server.ConnectionTracker) error {
	address := a.addresses[0]
	answered, lookupErr := s.lookupAccountAddress(ctx, address)
	if s.accountLookup != nil && answered == "" && lookupErr == nil {
		// A refusal or a miss now does not undo an earlier successful login.
		// Recover its mapping before KickUser invalidates the proxy caches.
		for _, tracker := range trackers {
			for _, cached := range tracker.CachedRemoteAddresses(address) {
				if answered != "" && !sameAddress(answered, cached) {
					return fmt.Errorf("%w: cached logins name %s and %s", errAmbiguousAccount, answered, cached)
				}
				answered = cached
			}
		}
	}
	if answered != "" {
		a.addresses = append(a.addresses, answered)
	}
	if err := a.resolveDatabase(ctx, s.rdb, answered); err != nil {
		return err
	}
	// The database found the address itself as a credential of an account the lookup
	// does not answer with: two owners. (Found through the answer, it is one owner.)
	if a.databaseID != 0 && answered != "" && !slices.ContainsFunc(a.credentials, func(c string) bool { return sameAddress(c, answered) }) {
		return fmt.Errorf("%w: the database has it as a credential of account %d, the remote lookup answers %s", errAmbiguousAccount, a.databaseID, answered)
	}
	if a.databaseID != 0 {
		if lookupErr != nil {
			logger.Warn("HTTP API: Remote lookup failed, using the database account", "name", s.name, "email", address, "error", lookupErr)
		}
		return nil
	}
	if lookupErr != nil {
		return lookupErr
	}
	if s.accountLookup != nil && answered == "" {
		// The submitted address itself may be the canonical address of a
		// tracked login, or of a cached one whose sessions have all ended (a
		// revoked account must still lose them). Otherwise the alias alone is no
		// evidence of its ID.
		for _, id := range a.ids() {
			for _, tracker := range trackers {
				if tracker.GetConnectionCount(id) > 0 || tracker.HasCachedLogins(id) {
					return nil
				}
			}
		}
		return errors.New("no account found for the submitted address")
	}
	return nil
}

// The lookup receives a route-only request with no password. A definite miss
// or refusal permits recovery from a previous login. An outage does not.
func (s *Server) lookupAccountAddress(ctx context.Context, address string) (string, error) {
	if s.accountLookup == nil {
		return "", nil
	}
	info, result, err := s.accountLookup.LookupUserRouteWithOptions(ctx, address, "", true)
	if err != nil {
		return "", fmt.Errorf("remote lookup: %w", err)
	}
	switch result {
	case proxy.AuthSuccess:
		if info == nil || strings.TrimSpace(info.ActualEmail) == "" {
			return "", errors.New("remote lookup: missing account address")
		}
		return info.ActualEmail, nil
	case proxy.AuthUserNotFound, proxy.AuthFailed:
		return "", nil
	default:
		return "", fmt.Errorf("remote lookup: no answer (%s)", result)
	}
}

// A database mutation concerns the account whose credentials it changes.
// Revocation must see the latest credentials and never wait on a remote lookup.
func (s *Server) trackedAccountIDs(ctx context.Context, address string) []int64 {
	if len(s.trackers()) == 0 {
		return nil
	}
	a, err := newSessionAccount(address)
	if err == nil {
		err = a.resolveDatabase(context.WithValue(ctx, consts.UseMasterDBKey, true), s.rdb, "")
	}
	if err != nil {
		logger.Warn("HTTP API: Cannot resolve account; its sessions and cached logins are left as they are",
			"name", s.name, "email", address, "error", err)
		return nil
	}
	return a.ids()
}
