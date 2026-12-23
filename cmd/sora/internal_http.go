package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/netutil"
)

// The HTTP listeners beside the configured servers: the ACME HTTP-01 challenges on :80,
// which the whole internet reaches, and the metrics endpoint. Neither has a
// max_connections setting. Without a limit, whoever reaches one can open connections until
// the process has no file descriptors left for mail, and send up to net/http's default of
// 1 MiB of headers on each.
const (
	// maxChallengeConnections is far above what validations and the redirects of browsers
	// that try http:// first need.
	maxChallengeConnections = 1000
	maxMetricsConnections   = 100
	// maxInternalHeaderBytes leaves room for the cookies a browser sends along when the
	// host name also serves a web application.
	maxInternalHeaderBytes = 16 << 10
)

// newChallengeServer is the HTTP-01 challenge server. Connections past the limit wait for a
// free slot, so one that sends nothing must not hold a slot for long: the idle timeout is
// short, and a validation needs a connection for one request only.
func newChallengeServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:    addr,
		Handler: handler,
		// Internet-facing (HTTP-01) — bound slow clients (slowloris).
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    maxInternalHeaderBytes,
	}
}

func newMetricsServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:    addr,
		Handler: handler,
		// Bound slow clients (slowloris).
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second, // scrapers keep their connection between scrapes
		MaxHeaderBytes:    maxInternalHeaderBytes,
	}
}

// listenAndServeLimited is srv.ListenAndServe with at most maxConnections connections open
// at a time; the kernel queues further ones until one closes. It returns nil when srv was
// shut down, as the callers do once ctx is done.
func listenAndServeLimited(ctx context.Context, srv *http.Server, maxConnections int) error {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", srv.Addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	if err := srv.Serve(netutil.LimitListener(listener, maxConnections)); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
