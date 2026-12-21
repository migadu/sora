package helpers

import "testing"

func TestMailboxNameRepaired(t *testing.T) {
	cases := []struct{ name, want string }{
		{"INBOX", "INBOX"},
		{"Lists/sora", "Lists/sora"},
		{"a.b/..c", "a.b/..c"},
		{"", "Recovered"},
		{"/", "Recovered/Recovered"},
		{"x/", "x/Recovered"},
		{"/lead", "Recovered/lead"},
		{"x//y", "x/Recovered/y"},
		{"x/./y", "x/Recovered/y"},
		{"x/..", "x/Recovered"},
		{"INBOX/Ms/ Parmis/Sina Pet Co//RM-Block Valve", "INBOX/Ms/ Parmis/Sina Pet Co/Recovered/RM-Block Valve"},
		{"a\tb", "a b"},
		{"a\r\nb/", "a  b/Recovered"},
	}
	for _, tc := range cases {
		got := MailboxNameRepaired(tc.name)
		if got != tc.want {
			t.Errorf("MailboxNameRepaired(%q) = %q, want %q", tc.name, got, tc.want)
		}
		if !MailboxNameValid(got) {
			t.Errorf("MailboxNameRepaired(%q) = %q, which is not a valid name", tc.name, got)
		}
		if MailboxNameValid(tc.name) && got != tc.name {
			t.Errorf("MailboxNameRepaired changed the valid name %q to %q", tc.name, got)
		}
	}
}
