package server

import (
	"go/parser"
	"go/token"
	"testing"
)

// Keep raw credential comparisons out of the authentication and accounting
// paths. They use the shared master credential check, which compares fixed-size
// digests. Checking the source avoids depending on timing measurements.
func TestMasterCredentialPathsUseSharedComparison(t *testing.T) {
	fset := token.NewFileSet()
	for _, path := range []string{
		"auth_rate_limit_key.go",
		"imap/login.go",
		"imap/sasl.go",
		"imapproxy/session.go",
		"managesieve/session.go",
		"managesieveproxy/session.go",
		"pop3/session.go",
		"pop3proxy/session.go",
		"proxy/route_cache.go",
	} {
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			if imp.Path.Value == `"crypto/subtle"` {
				t.Errorf("%s compares credentials directly; use the shared fixed-length comparison", fset.Position(imp.Pos()))
			}
		}
	}
}
