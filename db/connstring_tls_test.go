package db_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/config"
	"github.com/migadu/sora/db"
	"github.com/migadu/sora/testutils"
)

// TestEndpointURLTLSModeVerifiesCertificate: tls = true verifies the server's certificate
// and host name unless tls_verify = false, and a tls_ca_file reaches the driver.
func TestEndpointURLTLSModeVerifiesCertificate(t *testing.T) {
	verify, encryptOnly := true, false
	for name, tc := range map[string]struct {
		endpoint           config.DatabaseEndpointConfig
		sslmode, sslrootca string
	}{
		"no tls":               {config.DatabaseEndpointConfig{}, "disable", ""},
		"no tls, tls_verify":   {config.DatabaseEndpointConfig{TLSVerify: &verify}, "disable", ""},
		"tls":                  {config.DatabaseEndpointConfig{TLSMode: true}, "verify-full", ""},
		"tls, tls_verify":      {config.DatabaseEndpointConfig{TLSMode: true, TLSVerify: &verify}, "verify-full", ""},
		"tls with a CA file":   {config.DatabaseEndpointConfig{TLSMode: true, TLSCAFile: "/etc/sora/db ca&.pem"}, "verify-full", "/etc/sora/db ca&.pem"},
		"tls, encryption only": {config.DatabaseEndpointConfig{TLSMode: true, TLSVerify: &encryptOnly}, "require", ""},
	} {
		t.Run(name, func(t *testing.T) {
			u, err := db.EndpointURL(&tc.endpoint, "db.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if got := u.Query().Get("sslmode"); got != tc.sslmode {
				t.Errorf("sslmode=%q, want %q", got, tc.sslmode)
			}
			if got := u.Query().Get("sslrootcert"); got != tc.sslrootca {
				t.Errorf("sslrootcert=%q, want %q", got, tc.sslrootca)
			}
		})
	}
}

// TestDatabaseTLSWithholdsPasswordFromUnverifiedServer: the password must not reach a
// server whose certificate does not pass, and must reach one whose certificate does.
func TestDatabaseTLSWithholdsPasswordFromUnverifiedServer(t *testing.T) {
	t.Setenv("PGSSLROOTCERT", "")
	encryptOnly := false
	forLoopback := certificateFor(t, net.ParseIP("127.0.0.1"))
	forOtherHost := certificateFor(t, net.ParseIP("192.0.2.1"))
	for name, tc := range map[string]struct {
		cert     tls.Certificate
		trusted  bool // tls_ca_file holds cert
		verify   *bool
		accepted bool
	}{
		"unknown CA":                     {cert: forLoopback},
		"known CA":                       {cert: forLoopback, trusted: true, accepted: true},
		"known CA, other host":           {cert: forOtherHost, trusted: true},
		"unknown CA, tls_verify = false": {cert: forOtherHost, verify: &encryptOnly, accepted: true},
	} {
		t.Run(name, func(t *testing.T) {
			fake := testutils.StartFakePostgresTLS(t, tc.cert)
			endpoint := &config.DatabaseEndpointConfig{
				Hosts: []string{fake.Addr}, User: "sora", Password: "secret", Name: "sora_mail_db",
				TLSMode: true, TLSVerify: tc.verify,
			}
			if tc.trusted {
				endpoint.TLSCAFile = filepath.Join(t.TempDir(), "ca.pem")
				block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tc.cert.Certificate[0]})
				if err := os.WriteFile(endpoint.TLSCAFile, block, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			database, err := db.NewDatabaseFromConfig(context.Background(), &config.DatabaseConfig{Write: endpoint}, false)
			if err == nil {
				database.Close()
				t.Fatal("the fake server refuses every login, NewDatabaseFromConfig must fail")
			}
			refusedByClient := strings.Contains(err.Error(), "tls_verify = false")
			if refusedByClient == tc.accepted {
				t.Fatalf("certificate accepted=%v, want %v; error: %v", !refusedByClient, tc.accepted, err)
			}
			if tc.accepted {
				if login := fake.NextLogin(t, err); login.Password != "secret" {
					t.Fatalf("server received password %q", login.Password)
				}
			}
		})
	}
}

func certificateFor(t *testing.T, ip net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "database"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{ip},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
