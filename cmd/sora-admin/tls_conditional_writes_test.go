package main

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/migadu/sora/tlsmanager"
)

// tls clean and tls delete on a bucket that keeps versions and answers 501 to conditional
// PUTs, as Backblaze B2 does. They fail by default, naming the setting, and work with
// conditional_writes = false.
func TestTLSCommandsOnStoreWithoutConditionalWrites(t *testing.T) {
	const name = "mail.example.com"
	key := tlsmanager.S3ObjectKey(name)
	path := "/certs/" + key
	off := false

	commands := []struct {
		name string
		data func(t *testing.T) []byte
		run  func(cfg AdminConfig, dir string) error
	}{
		{"clean", func(t *testing.T) []byte { return tlsCleanAutocertEntry(t, name, false, time.Now().Add(-time.Hour)) },
			func(cfg AdminConfig, dir string) error {
				return cleanTLSCertificates(context.Background(), cfg, dir, false, true)
			}},
		{"delete", func(t *testing.T) []byte { return validAutocertEntry(t, name) },
			func(cfg AdminConfig, dir string) error {
				return deleteTLSCertificate(context.Background(), cfg, dir, name, "", false)
			}},
	}
	for _, command := range commands {
		for _, setting := range []*bool{nil, &off} {
			label := command.name + map[bool]string{true: "/default", false: "/conditional_writes = false"}[setting == nil]
			t.Run(label, func(t *testing.T) {
				stub, endpoint := newVersionedTLSStubS3(t)
				stub.conditionalPutStatus = http.StatusNotImplemented
				data := command.data(t)
				stub.put("certs", key, data)
				cfg := tlsTestConfig(endpoint)
				cfg.TLS.LetsEncrypt.S3.ConditionalWrites = setting

				err := command.run(cfg, filepath.Join(t.TempDir(), "certs"))

				stub.mu.Lock()
				stored := stub.objects[path]
				kept := slices.ContainsFunc(stub.versions[path], func(v tlsStubVersion) bool { return string(v.data) == string(data) })
				stub.mu.Unlock()
				if setting == nil {
					if err == nil || !strings.Contains(err.Error(), "conditional_writes = false") {
						t.Errorf("err = %v, want it to name conditional_writes = false", err)
					}
					if string(stored) != string(data) {
						t.Error("the certificate changed without a conditional write")
					}
					return
				}
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				if left, absent, err := tlsmanager.DecodeCertificateObjectData(stored, nil); err != nil || !absent || len(left) != 0 {
					t.Errorf("entry: %d certificate bytes, absent = %v, err = %v, want an empty entry", len(left), absent, err)
				}
				// clean also removes the old version, which holds the private key.
				if command.name == "clean" && kept {
					t.Error("clean left the expired certificate's old version")
				}
			})
		}
	}
}
