//go:build integration

package lmtp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/stretchr/testify/require"
)

// deliverForStructure returns a function that delivers a message with the given subject and MIME
// fields and body, and returns the BODYSTRUCTURE stored for it.
func deliverForStructure(t *testing.T) func(t *testing.T, subject, mime string) imap.BodyStructure {
	b, account := common.SetupLMTPServer(t)
	t.Cleanup(b.Close)
	ctx := context.Background()
	accountID, err := b.ResilientDB.GetAccountIDByAddressWithRetry(ctx, account.Email)
	require.NoError(t, err)
	c, err := NewLMTPClient(b.Address)
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	require.NoError(t, c.SendCommand("LHLO test.example.com"))
	_, err = c.ReadMultilineResponse()
	require.NoError(t, err)

	return func(t *testing.T, subject, mime string) imap.BodyStructure {
		for _, command := range []struct{ line, prefix string }{
			{"MAIL FROM:<sender@example.com>", "250"},
			{"RCPT TO:<" + account.Email + ">", "250"},
			{"DATA", "354"},
		} {
			require.NoError(t, c.SendCommand(command.line))
			resp, err := c.ReadResponse()
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(resp, command.prefix), "%s: %s", command.line, resp)
		}
		require.NoError(t, c.SendCommand("From: sender@example.com\r\nTo: "+account.Email+"\r\nSubject: "+subject+"\r\n"+mime+"\r\n."))
		resp, err := c.ReadDataResponses(1)
		require.NoError(t, err)
		require.Len(t, resp, 1)
		require.True(t, strings.HasPrefix(resp[0], "250"), "%v", resp)

		var stored []byte
		require.NoError(t, b.ResilientDB.QueryRowWithRetry(ctx,
			"SELECT body_structure FROM messages WHERE account_id = $1 AND subject = $2 AND expunged_at IS NULL", accountID, subject).Scan(&stored))
		structure, err := helpers.DeserializeBodyStructureGob(stored)
		require.NoError(t, err)
		return *structure
	}
}

// A message of thousands of nested parts is delivered, and the BODYSTRUCTURE stored for it
// stops at a depth.
func TestLMTP_ThousandsOfNestedParts(t *testing.T) {
	deliver := deliverForStructure(t)
	for _, tc := range common.DeeplyNestedMIME() {
		t.Run(tc.Name, func(t *testing.T) {
			levels, innermost := 0, deliver(t, tc.Name, tc.MIME)
			for descend := true; descend; {
				switch bs := innermost.(type) {
				case *imap.BodyStructureMultiPart:
					innermost = bs.Children[0]
				case *imap.BodyStructureSinglePart:
					if descend = bs.MessageRFC822 != nil; descend {
						innermost = bs.MessageRFC822.BodyStructure
					}
				}
				if descend {
					levels++
				}
			}
			require.Equal(t, "application/octet-stream", innermost.MediaType())
			require.InDelta(t, helpers.MaxStructureDepth, levels, 1)
		})
	}
}

// So is a message with too many parts beside one another, with a BODYSTRUCTURE of the first.
func TestLMTP_TooManyParts(t *testing.T) {
	structure := deliverForStructure(t)(t, "too many parts", common.ManyPartsMIME(helpers.MaxMIMEParts+500))
	require.IsType(t, &imap.BodyStructureMultiPart{}, structure)
	require.Len(t, structure.(*imap.BodyStructureMultiPart).Children, helpers.MaxMIMEParts-1)
}
