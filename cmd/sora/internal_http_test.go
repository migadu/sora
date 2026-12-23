package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/config"
)

// request sends a GET with extra header bytes on conn and returns the status, or 0 when no
// answer came within wait.
func request(t *testing.T, conn net.Conn, path string, extra int, wait time.Duration) int {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(wait))
	defer conn.SetDeadline(time.Time{})
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: localhost\r\nX-Padding: %s\r\n\r\n", path, strings.Repeat("a", extra)); err != nil {
		return 0
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func dialEventually(t *testing.T, addr string) net.Conn {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			t.Cleanup(func() { conn.Close() })
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("no listener on %s: %v", addr, err)
		}
	}
}

// The metrics listener serves at most maxMetricsConnections connections at a time: the next
// one is answered only after another has closed. It took any number, so whoever reached the
// port could use up the process's file descriptors.
func TestMetricsListener_LimitsConnectionsAndHeaders(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	addr := freeLoopbackAddr(t)
	errChan := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		startDynamicMetricsServer(ctx, &serverDependencies{}, config.ServerConfig{Type: "metrics", Name: "metrics-limit", Addr: addr, Path: "/metrics"}, errChan)
	}()
	defer func() {
		cancel()
		<-done
		select {
		case err := <-errChan:
			t.Errorf("metrics server: %v", err)
		default:
		}
	}()

	conns := make([]net.Conn, maxMetricsConnections)
	for i := range conns {
		conns[i] = dialEventually(t, addr)
		// Answered, so accepted: the connection holds a slot.
		if status := request(t, conns[i], "/none", 0, 10*time.Second); status != http.StatusNotFound {
			t.Fatalf("connection %d: status %d, want 404", i, status)
		}
	}
	over := dialEventually(t, addr)
	if status := request(t, over, "/none", 0, 300*time.Millisecond); status != 0 {
		t.Fatalf("connection past the limit was answered with status %d", status)
	}

	conns[0].Close()
	_ = over.SetDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(over), nil)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("after another connection closed: %v, %v; want 404", resp, err)
	}

	if status := request(t, conns[1], "/none", 64<<10, 10*time.Second); status != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("64 KiB of headers: status %d, want 431", status)
	}
}

// The HTTP-01 server limits headers too, still answers a request with a browser's cookies,
// and stops when it is shut down. startServers binds it to :80, which a test cannot.
func TestChallengeServer_LimitsHeadersAndStops(t *testing.T) {
	srv := newChallengeServer(freeLoopbackAddr(t), http.NotFoundHandler())
	served := make(chan error, 1)
	go func() { served <- listenAndServeLimited(t.Context(), srv, 2) }()

	if status := request(t, dialEventually(t, srv.Addr), "/.well-known/acme-challenge/token", 8<<10, 10*time.Second); status != http.StatusNotFound {
		t.Errorf("8 KiB of headers: status %d, want the handler's 404", status)
	}
	if status := request(t, dialEventually(t, srv.Addr), "/", 64<<10, 10*time.Second); status != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("64 KiB of headers: status %d, want 431", status)
	}
	if srv.IdleTimeout == 0 || srv.IdleTimeout > 10*time.Second || srv.ReadHeaderTimeout == 0 {
		t.Errorf("idle timeout %v, header timeout %v: a silent connection holds a slot too long", srv.IdleTimeout, srv.ReadHeaderTimeout)
	}

	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Errorf("after Shutdown: %v, want nil", err)
	}
}

// A listener that cannot be bound is an error, which stops Sora as before.
func TestListenAndServeLimited_ReportsAnAddressInUse(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	if err := listenAndServeLimited(t.Context(), newMetricsServer(taken.Addr().String(), http.NotFoundHandler()), 1); err == nil {
		t.Fatal("no error for an address in use")
	}
}
