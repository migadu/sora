package db

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func tcpPair(t testing.TB) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func TestHasUnreadInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		server func(t *testing.T, server *net.TCPConn)
		want   bool
	}{
		{"open and quiet", func(*testing.T, *net.TCPConn) {}, false},
		{"message waiting", func(t *testing.T, s *net.TCPConn) {
			if _, err := s.Write([]byte("E")); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"closed", func(_ *testing.T, s *net.TCPConn) { s.Close() }, true},
		{"reset", func(_ *testing.T, s *net.TCPConn) { _ = s.SetLinger(0); s.Close() }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := tcpPair(t)
			tc.server(t, server)
			// What the server did reaches the client a moment later.
			deadline := time.Now().Add(5 * time.Second)
			got := hasUnreadInput(client)
			for got != tc.want && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
				got = hasUnreadInput(client)
			}
			if got != tc.want {
				t.Fatalf("hasUnreadInput = %v, want %v", got, tc.want)
			}
			if again := hasUnreadInput(tls.Client(client, &tls.Config{})); again != tc.want {
				t.Errorf("over TLS: hasUnreadInput = %v, want %v", again, tc.want)
			}
		})
	}
}

// The check takes nothing from the stream: pgx still reads the message.
func TestHasUnreadInputLeavesTheInput(t *testing.T) {
	client, server := tcpPair(t)
	if _, err := server.Write([]byte("FATAL")); err != nil {
		t.Fatal(err)
	}
	server.Close()
	for !hasUnreadInput(client) {
		time.Sleep(time.Millisecond)
	}
	if got, err := io.ReadAll(client); err != nil || string(got) != "FATAL" {
		t.Errorf("read %q, %v after the check, want %q", got, err, "FATAL")
	}
}

// pgx can leave a read running on an idle connection; the check must not wait for it.
func TestHasUnreadInputDuringARead(t *testing.T) {
	client, _ := tcpPair(t)
	go func() { _, _ = client.Read(make([]byte, 1)) }()
	time.Sleep(20 * time.Millisecond)
	done := make(chan bool, 1)
	go func() { done <- hasUnreadInput(client) }()
	select {
	case got := <-done:
		if got {
			t.Error("hasUnreadInput = true for an open, quiet connection")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hasUnreadInput waits for the read")
	}
}

func BenchmarkHasUnreadInput(b *testing.B) {
	client, _ := tcpPair(b)
	b.ReportAllocs()
	for b.Loop() {
		if hasUnreadInput(client) {
			b.Fatal("unread input on a quiet connection")
		}
	}
}
