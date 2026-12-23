package server

import (
	"net"
	"testing"
	"time"
)

type wrappedConn struct{ net.Conn }

func (c wrappedConn) Unwrap() net.Conn { return c.Conn }

func TestClientWaiting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	connect := func(t *testing.T) (client *net.TCPConn, conn net.Conn) {
		dialed, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dialed.Close(); accepted.Close() })
		return dialed.(*net.TCPConn), wrappedConn{accepted}
	}
	becomes := func(t *testing.T, conn net.Conn, want bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ClientWaiting(conn) != want; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("ClientWaiting = %v, want %v", !want, want)
			}
		}
	}

	t.Run("sent more", func(t *testing.T) {
		client, conn := connect(t)
		if !ClientWaiting(conn) {
			t.Fatal("ClientWaiting = false on an open, quiet connection")
		}
		if _, err := client.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		becomes(t, conn, false)
		b := make([]byte, 2)
		if n, err := conn.Read(b); n != 1 || err != nil {
			t.Fatalf("the data was not left in the socket: read %d, %v", n, err)
		}
		becomes(t, conn, true)
	})
	t.Run("closed its sending side", func(t *testing.T) {
		client, conn := connect(t)
		client.CloseWrite()
		becomes(t, conn, false)
	})
	t.Run("reset", func(t *testing.T) {
		client, conn := connect(t)
		client.SetLinger(0)
		client.Close()
		becomes(t, conn, false)
	})
	t.Run("a concurrent read does not block it", func(t *testing.T) {
		client, conn := connect(t)
		read := make(chan struct{})
		go func() { conn.Read(make([]byte, 1)); close(read) }()
		time.Sleep(20 * time.Millisecond)
		if !ClientWaiting(conn) {
			t.Error("ClientWaiting = false on an open, quiet connection being read")
		}
		client.Close()
		<-read
	})
	t.Run("not a socket", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		if ClientWaiting(a) || ClientWaiting(nil) {
			t.Error("ClientWaiting = true without a socket")
		}
	})
}
