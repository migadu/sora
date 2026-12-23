package tlsmanager

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/migadu/sora/logger"
	"golang.org/x/crypto/acme/autocert"
)

const (
	// defaultIssuanceWait bounds how long a handshake on a node that does not issue waits
	// for the leader's certificate to reach the shared cache before it gives up.
	defaultIssuanceWait = 5 * time.Second
	// defaultIssuancePoll is the interval between shared-cache reads during that wait.
	defaultIssuancePoll = 1 * time.Second
)

// errIssuanceDeferred is reported in place of a cache miss on a node that must not order
// certificates. autocert reads a cache miss as permission to start an ACME order, so a
// node whose order would be thrown away has to answer with anything but ErrCacheMiss.
var errIssuanceDeferred = errors.New("certificate issuance deferred to the cluster leader")

// issuanceGate is the last point in front of an ACME order at which issuance can still
// be declined: autocert reads the cache for a certificate it does not hold in memory,
// and orders one the moment that read reports the certificate absent.
type issuanceGate struct {
	underlying    autocert.Cache
	manager       *Manager
	publicationMu sync.Mutex
	publications  map[publicationExchange]publicationGeneration
}

func newIssuanceGate(cache autocert.Cache, m *Manager) *issuanceGate {
	return &issuanceGate{underlying: cache, manager: m}
}

func (g *issuanceGate) Get(ctx context.Context, name string) ([]byte, error) {
	data, err := g.underlying.Get(ctx, name)
	if !errors.Is(err, autocert.ErrCacheMiss) {
		return data, err
	}

	domain, isCertificate := certificateDomain(name)
	if !isCertificate {
		return nil, err
	}
	g.capturePublication(ctx, name)
	if refusal := g.manager.refuseKeyIssuance(ctx, domain, name); refusal != nil {
		return nil, refusal
	}

	logger.Info("TLS: Certificate not in cache - issuance allowed", "domain", domain)
	return nil, err
}

func (g *issuanceGate) Put(ctx context.Context, name string, data []byte) error {
	domain, isCertificate := certificateDomain(name)
	if isCertificate {
		ctx = g.publicationContext(ctx, name)
	}
	err := g.underlying.Put(ctx, name, data)
	// The order is finished either way - a failed Put does not mean it is still running -
	// so give back this variant's share of the cluster-wide claim regardless. ctx is the
	// context of the exchange that ordered the certificate, which names its orders.
	if isCertificate {
		g.manager.releaseKeyIssuance(domain, name, exchangeEnd(ctx))
	}
	return err
}

func (g *issuanceGate) Delete(ctx context.Context, name string) error {
	return g.underlying.Delete(ctx, name)
}

func (g *issuanceGate) unwrap() autocert.Cache {
	return g.underlying
}

// certificateDomain reports the domain whose certificate a cache entry holds. autocert
// keeps certificates under "<domain>" and "<domain>+rsa"; its other entries hold
// challenge material whose absence does not start an order.
func certificateDomain(name string) (string, bool) {
	switch {
	case name == "acme_account+key", name == "acme_account.key":
		return "", false
	// Both are suffixes: autocert builds them as httpTokenCacheKey = base(path)+"+http-01"
	// and certKey = domain+"+token" for the tls-alpn-01 challenge certificate.
	case strings.HasSuffix(name, "+http-01"), strings.HasSuffix(name, "+token"):
		return "", false
	}
	return strings.TrimSuffix(name, "+rsa"), true
}

func isCertificateCacheKey(name string) bool {
	_, ok := certificateDomain(strings.ToLower(strings.TrimSpace(name)))
	return ok
}

func isChallengeCacheKey(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.HasSuffix(name, "+http-01") || strings.HasSuffix(name, "+token")
}

// ChallengeCacheName returns the autocert cache name of the ACME challenge entry stored at
// s3Key with the contents data: "<token>+http-01" for the answer to an HTTP-01 challenge,
// "<domain>+token" for a TLS-ALPN-01 certificate. The key is a hash of that name, so the
// name is rebuilt from the contents and the hash proves it: ok is false for anything else.
func ChallengeCacheName(s3Key string, data []byte) (name string, ok bool) {
	// The answer to an HTTP-01 challenge is "<token>.<account key thumbprint>".
	if token, _, found := strings.Cut(string(data), "."); found {
		if name := token + "+http-01"; S3ObjectKey(name) == s3Key {
			return name, true
		}
	}
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", false
		}
		for _, domain := range cert.DNSNames {
			if name := domain + "+token"; S3ObjectKey(name) == s3Key {
				return name, true
			}
		}
		return "", false
	}
	return "", false
}

// mayIssue reports whether this node is allowed to order certificates at all.
func (m *Manager) mayIssue() bool {
	return m.clusterManager == nil || m.clusterManager.IsLeader()
}

// refuseIssuance reports why this node must not order a certificate for domain now, or
// nil if it may.
func (m *Manager) refuseIssuance(domain string) error {
	return m.refuseIssuanceWith(domain, "", time.Time{}, nil)
}

// refuseKeyIssuance is refuseIssuance for a cache miss on cacheKey, read under the
// context of the autocert exchange that will order it.
func (m *Manager) refuseKeyIssuance(ctx context.Context, domain, cacheKey string) error {
	return m.refuseIssuanceWith(domain, cacheKey, exchangeEnd(ctx), nil)
}

// refuseOrderIssuance is refuseIssuance for a newOrder sent under ctx, the context of
// its autocert exchange.
func (m *Manager) refuseOrderIssuance(ctx context.Context, domain string) (issuanceOrderRef, error) {
	var ref issuanceOrderRef
	err := m.refuseIssuanceWith(domain, "", exchangeEnd(ctx), &ref)
	return ref, err
}

func (m *Manager) refuseIssuanceWith(domain, cacheKey string, until time.Time, orderRef *issuanceOrderRef) error {
	if !m.mayIssue() {
		leader := m.clusterManager.GetLeaderID()
		// Debug because a waiting handshake arrives here on every poll; the wait itself
		// is reported once, at Info.
		logger.Debug("TLS: Not ordering certificate - this node is not the cluster leader", "domain", domain, "leader", leader)
		return fmt.Errorf("%w: %s (leader: %s, this node: %s)", errIssuanceDeferred, domain, leader, m.clusterManager.GetNodeID())
	}

	if limited, retryAfter := m.isRateLimited(domain); limited {
		logger.Warn("TLS: Not ordering certificate - domain is rate-limited", "domain", domain, "retry_after", retryAfter)
		return fmt.Errorf("%s is rate limited until %s", domain, retryAfter.Format(time.RFC3339))
	}

	// Last: leadership above says this node SHOULD issue, the fence says whether it MAY.
	// Under a partition the check above passes on both sides, because each side elected
	// its own leader; only one of them can hold the claim.
	return m.holdIssuanceWith(domain, cacheKey, until, orderRef)
}

// awaitIssuedCertificate waits, bounded, for a certificate ordered by the cluster leader
// to reach the shared cache. Nothing on this node will produce it, so the only options
// are the leader's certificate or a failed handshake.
func (m *Manager) awaitIssuedCertificate(hello *tls.ClientHelloInfo, get func(*tls.ClientHelloInfo) (*tls.Certificate, error), cause error) (*tls.Certificate, error) {
	if m.issuanceWait <= 0 || m.issuancePoll <= 0 {
		return nil, cause
	}

	parent := hello.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, m.issuanceWait)
	defer cancel()

	logger.Info("TLS: Waiting for the cluster leader to publish a certificate", "domain", hello.ServerName, "wait", m.issuanceWait)

	ticker := time.NewTicker(m.issuancePoll)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, cause
		case <-ticker.C:
			cert, err := get(hello)
			if err == nil {
				logger.Info("TLS: Serving certificate published by the cluster leader", "domain", hello.ServerName)
				return cert, nil
			}
			if !errors.Is(err, errIssuanceDeferred) {
				return nil, err
			}
			cause = err
		}
	}
}

// issuanceFence refuses ACME requests made by a node that must not issue. autocert
// reaches Let's Encrypt from paths that never read the certificate cache - its
// background renewal goroutine among them - and every one of them passes through here.
type issuanceFence struct {
	manager *Manager
	base    http.RoundTripper
}

func (f *issuanceFence) RoundTrip(req *http.Request) (*http.Response, error) {
	if !f.manager.mayIssue() {
		return nil, fmt.Errorf("%w: request to %s (leader: %s, this node: %s)", errIssuanceDeferred,
			req.URL.Host, f.manager.clusterManager.GetLeaderID(), f.manager.clusterManager.GetNodeID())
	}

	// Every order takes the issuance claim, whichever path started it. A first issuance
	// already holds it from the cache miss (the claim is re-entrant); a renewal reads a
	// certificate that is still in the cache and reaches no miss, so this is where it
	// takes the claim. It is given back when the certificate is stored, or counted
	// until the exchange that req's context belongs to ends.
	domains, err := orderedDomains(req)
	if err != nil {
		return nil, err
	}
	var claimed []issuanceOrderRef
	for _, domain := range domains {
		ref, refusal := f.manager.refuseOrderIssuance(req.Context(), domain)
		if refusal != nil {
			for _, d := range claimed {
				f.manager.dropFailedOrderRef(d)
			}
			return nil, refusal
		}
		claimed = append(claimed, ref)
	}
	if gate := findIssuanceGate(f.manager); gate != nil {
		for _, domain := range domains {
			gate.capturePublication(req.Context(), domain)
			gate.capturePublication(req.Context(), domain+"+rsa")
		}
	}
	resp, err := f.base.RoundTrip(req)
	if err != nil || (resp != nil && resp.StatusCode >= 400) {
		for _, d := range claimed {
			f.manager.dropFailedOrderRef(d)
		}
	}
	return resp, err
}

// orderedDomains returns the DNS identifiers that a newOrder request asks a certificate
// for, and nothing for any other ACME request. ACME requests are JWS objects in the
// flattened JSON serialization (RFC 8555 section 6.2); only a newOrder payload carries an
// "identifiers" array (section 7.4). The request body is restored for the transport.
func orderedDomains(req *http.Request) ([]string, error) {
	if req.Method != http.MethodPost || req.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("reading ACME request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))

	var jws struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(body, &jws) != nil || jws.Payload == "" {
		return nil, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, nil
	}
	var order struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if json.Unmarshal(payload, &order) != nil {
		return nil, nil
	}

	var domains []string
	for _, id := range order.Identifiers {
		if id.Type == "dns" {
			domains = append(domains, id.Value)
		}
	}
	return domains, nil
}

// The exchange's existing deadline identifies both admission and its final Put.
// Production autocert handshakes/renewals retain that deadline throughout. A
// recorded unknown generation stays unknown; Put must not refresh it after a delete.
type publicationExchange struct {
	name  string
	until time.Time
}

func (g *issuanceGate) capturePublication(ctx context.Context, name string) {
	until, ok := ctx.Deadline()
	if !ok {
		return
	}
	key := publicationExchange{name, until}
	g.publicationMu.Lock()
	if g.publications == nil {
		g.publications = make(map[publicationExchange]publicationGeneration)
	}
	now := time.Now()
	for key := range g.publications {
		if !now.Before(key.until) {
			delete(g.publications, key)
		}
	}
	_, present := g.publications[key]
	g.publicationMu.Unlock()
	if present {
		return
	}
	var generation publicationGeneration
	if fc := extractFallbackCache(g.underlying); fc != nil {
		generation, _ = fc.publicationSnapshot(ctx, name)
	} else {
		cache := g.underlying
		for {
			if p, ok := cache.(interface {
				getSnapshot(context.Context, string) ([]byte, publicationGeneration, error)
			}); ok {
				_, generation, _ = p.getSnapshot(ctx, name)
				break
			}
			if w, ok := cache.(cacheWrapper); ok {
				cache = w.unwrap()
			} else {
				break
			}
		}
	}
	g.publicationMu.Lock()
	if _, present := g.publications[key]; !present {
		g.publications[key] = generation
	}
	g.publicationMu.Unlock()
}
func (g *issuanceGate) publicationContext(ctx context.Context, name string) context.Context {
	until, ok := ctx.Deadline()
	if !ok {
		return ctx
	}
	key := publicationExchange{name, until}
	g.publicationMu.Lock()
	generation, present := g.publications[key]
	delete(g.publications, key)
	g.publicationMu.Unlock()
	if !present {
		generation = publicationGeneration{}
	}
	return generationContext(ctx, generation)
}
func findIssuanceGate(m *Manager) *issuanceGate {
	if m == nil || m.autocertMgr == nil {
		return nil
	}
	cache := m.autocertMgr.Cache
	for {
		if gate, ok := cache.(*issuanceGate); ok {
			return gate
		}
		if w, ok := cache.(cacheWrapper); ok {
			cache = w.unwrap()
		} else {
			return nil
		}
	}
}
