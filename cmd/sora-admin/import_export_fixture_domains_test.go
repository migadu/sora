package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/mail"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Check the source so fixtures in integration-tagged files are also covered.
func TestImportExportAccountFixturesUseReservedDomains(t *testing.T) {
	fset := token.NewFileSet()
	for _, pattern := range []string{"*importer*_test.go", "exporter*_test.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(node ast.Node) bool {
				lit, ok := node.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("%s: unquote fixture: %v", fset.Position(lit.Pos()), err)
				}
				address, err := mail.ParseAddress(value)
				if err != nil || address.Address != value {
					return true
				}
				domain := value[strings.LastIndexByte(value, '@')+1:]
				if !isReservedFixtureDomain(domain) {
					t.Errorf("%s: account fixture %q must use an RFC 2606 reserved domain", fset.Position(lit.Pos()), value)
				}
				return true
			})
		}
	}
}

func isReservedFixtureDomain(domain string) bool {
	domain = "." + strings.TrimSuffix(strings.ToLower(domain), ".")
	for _, suffix := range []string{".example.com", ".example.net", ".example.org", ".example", ".test", ".invalid", ".localhost"} {
		if strings.HasSuffix(domain, suffix) {
			return true
		}
	}
	return false
}
