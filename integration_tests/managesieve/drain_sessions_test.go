//go:build integration

package managesieve

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/integration_tests/common"
	"github.com/migadu/sora/server/managesieve"
)

// A backend in maintenance is called safe to stop when no client session is open and none
// can start. ManageSieve logins were neither counted nor refused, so a user could still
// log in to it, or be cut off while uploading a script. Now they are, with both login
// commands: NO (TRYLATER) while the node refuses, and no count for a refused login. A
// session logged in before carries on.
func TestManageSieve_MaintenanceDrainsAndRefusesLogins(t *testing.T) {
	common.SkipIfDatabaseUnavailable(t)

	server, account := common.SetupManageSieveServer(t)
	defer server.Close()
	s, ok := server.Server.(*managesieve.ManageSieveServer)
	if !ok {
		t.Fatalf("server is %T, want *managesieve.ManageSieveServer", server.Server)
	}
	expectOpen := func(want int64, when string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); s.DrainSessions() != want; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d drain sessions open, want %d", when, s.DrainSessions(), want)
			}
		}
	}

	type client struct {
		net.Conn
		r *bufio.Reader
	}
	// do sends cmd and returns the response line that ends its answer.
	do := func(c client, cmd string) string {
		t.Helper()
		if cmd != "" {
			if _, err := fmt.Fprintf(c, "%s\r\n", cmd); err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
		}
		for {
			line, err := c.r.ReadString('\n')
			if err != nil {
				t.Fatalf("%q: %v", cmd, err)
			}
			if word, _, _ := strings.Cut(strings.TrimSpace(line), " "); word == "OK" || word == "NO" || word == "BYE" {
				return line
			}
		}
	}
	connect := func() client {
		t.Helper()
		conn, err := net.DialTimeout("tcp", server.Address, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		c := client{conn, bufio.NewReader(conn)}
		do(c, "") // the greeting
		return c
	}
	logins := map[string]string{
		"AUTHENTICATE": fmt.Sprintf("AUTHENTICATE \"PLAIN\" %q", base64.StdEncoding.EncodeToString([]byte("\x00"+account.Email+"\x00"+account.Password))),
		"LOGIN":        fmt.Sprintf("LOGIN %q %q", account.Email, account.Password),
	}

	before := connect()
	expectOpen(0, "connected, not logged in")
	if resp := do(before, logins["AUTHENTICATE"]); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("login: %q", resp)
	}
	expectOpen(1, "logged in before maintenance")

	server.MaintenanceGate.SetRefusing(true)
	for name, login := range logins {
		refused := connect()
		if resp := do(refused, login); !strings.HasPrefix(resp, "NO (TRYLATER)") {
			t.Errorf("%s in maintenance = %q, want NO (TRYLATER)", name, resp)
		}
		if resp := do(refused, "LISTSCRIPTS"); !strings.HasPrefix(resp, "NO") {
			t.Errorf("LISTSCRIPTS after the refused %s = %q, want NO", name, resp)
		}
		refused.Close()
	}
	expectOpen(1, "after the refused logins")
	if resp := do(before, "LISTSCRIPTS"); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("the session logged in before maintenance: %q", resp)
	}

	server.MaintenanceGate.SetRefusing(false)
	after := connect()
	if resp := do(after, logins["LOGIN"]); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("login after maintenance: %q", resp)
	}
	expectOpen(2, "after accepting again")
	do(after, "LOGOUT")
	do(before, "LOGOUT")
	expectOpen(0, "after both logged out")
}
