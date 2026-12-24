package sieveengine

import (
	"context"
	"testing"
)

// A spam score is written with decimals, and i;ascii-numeric reads the digits a
// string starts with (RFC 4790 §9.1.1): 4.90 is 4. Before go-sieve v1.6.0 :value took
// such a string for positive infinity, so a user's rule for a score of at least 5
// matched every scored message, and with discard lost them all.
//
// A string that does not start with a digit is infinity by the RFC, a negative score
// too. docs/SIEVE.md tells users to rule it out, as the guarded script does.
func TestNumericValueReadsDecimalSpamScore(t *testing.T) {
	const (
		plain = `require ["relational", "comparator-i;ascii-numeric"];
if header :value "ge" :comparator "i;ascii-numeric" "X-Spam-Score" "5" { discard; }`
		guarded = `require ["relational", "comparator-i;ascii-numeric"];
if allof (
  not header :matches "X-Spam-Score" "-*",
  header :value "ge" :comparator "i;ascii-numeric" "X-Spam-Score" "5"
) { discard; }`
	)
	for _, tc := range []struct {
		score          string
		plain, guarded Action
	}{
		{"0.00", ActionKeep, ActionKeep},
		{"4.90", ActionKeep, ActionKeep},
		{"5.00", ActionDiscard, ActionDiscard},
		{"6.15", ActionDiscard, ActionDiscard},
		{"15.00", ActionDiscard, ActionDiscard},
		{"-1.20", ActionDiscard, ActionKeep},
	} {
		for _, run := range []struct {
			name, script string
			want         Action
		}{
			{"plain", plain, tc.plain},
			{"guarded", guarded, tc.guarded},
		} {
			t.Run(run.name+" "+tc.score, func(t *testing.T) {
				compiled, err := CompileScript(run.script, DefaultSieveExtensions)
				if err != nil {
					t.Fatal(err)
				}
				result, err := compiled.NewExecutor(1, nil, nil, 0, 0, 0).Evaluate(context.Background(), Context{
					EnvelopeFrom: "sender@example.com",
					EnvelopeTo:   "user@example.com",
					Header:       map[string][]string{"x-spam-score": {tc.score}},
					Message:      []byte("X-Spam-Score: " + tc.score + "\r\n\r\nbody\r\n"),
				})
				if err != nil {
					t.Fatal(err)
				}
				if result.Action != run.want {
					t.Errorf("X-Spam-Score: %s: action %v, want %v", tc.score, result.Action, run.want)
				}
			})
		}
	}
}
