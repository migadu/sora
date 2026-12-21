package sieveengine

import (
	"strings"
	"testing"
)

// A mailbox name is never empty, so a script with a literal fileinto "" has no
// mailbox to file into. A webmail bug stored fileinto :create ""; in a user's
// script; uploads accepted it, and delivery filed into a mailbox named "" that no
// client can open. ValidateScript is what ManageSieve PUTSCRIPT and CHECKSCRIPT, the
// User API, sora-admin and the importer check a script with, and it refuses the
// literal (go-sieve v1.5.6).
//
// A name that variables leave empty is known only when the script runs. That script
// is accepted, and delivery keeps the message in INBOX (delivery.FileintoTarget).
func TestValidateScriptRefusesLiteralEmptyFileinto(t *testing.T) {
	refused := []string{
		`require "fileinto"; fileinto "";`,
		`require ["fileinto", "mailbox"]; fileinto :create ""; redirect "other@example.org";`,
		`require ["fileinto", "copy"]; fileinto :copy "";`,
		`require ["fileinto", "imap4flags"]; fileinto :flags "\\Seen" "";`,
		`require "fileinto"; if false { fileinto ""; }`,
	}
	for _, script := range refused {
		err := ValidateScript(script, nil)
		if err == nil {
			t.Errorf("ValidateScript accepted %s", script)
			continue
		}
		if !strings.Contains(err.Error(), "mailbox name is empty") {
			t.Errorf("ValidateScript(%s): %v, want an error saying the mailbox name is empty", script, err)
		}
	}

	accepted := []string{
		`require "fileinto"; fileinto "INBOX";`,
		`require ["fileinto", "variables"]; set "box" ""; fileinto "${box}";`,
		`require ["fileinto", "mailbox", "subaddress", "envelope", "variables"]; if envelope :matches :detail "To" "*" { fileinto :create "${1}"; }`,
	}
	for _, script := range accepted {
		if err := ValidateScript(script, nil); err != nil {
			t.Errorf("ValidateScript(%s): %v", script, err)
		}
	}
}
