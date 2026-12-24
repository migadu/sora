//go:build integration

package imap_test

import (
	"fmt"
	"testing"

	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapclient"
	"github.com/migadu/sora/helpers"
	"github.com/migadu/sora/integration_tests/common"
	"github.com/stretchr/testify/require"
)

func TestIMAP_AppendOverNestedMimeRemainsFetchable(t *testing.T) {
	b, account := common.SetupIMAPServer(t)
	defer b.Close()
	c, err := imapclient.DialInsecure(b.Address, nil)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.Login(account.Email, account.Password).Wait())
	_, err = c.Select("INBOX", nil).Wait()
	require.NoError(t, err)
	for _, attached := range []bool{false, true} {
		name := "plain"
		if attached {
			name = "hidden attachment"
		}
		t.Run(name, func(t *testing.T) {
			uid := appendRaw(t, c, "INBOX", "Subject: deep MIME\r\n"+common.NestedAttachmentMIME(256, attached), nil)
			messages, err := c.Fetch(imap.UIDSetNum(uid), &imap.FetchOptions{
				BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
			}).Collect()
			require.NoError(t, err, "the classification budget must not reject or break FETCH")
			require.Len(t, messages, 1)
			require.NotNil(t, messages[0].BodyStructure)
			flags := fetchFlags(t, c, uid)
			require.NotContains(t, flags, imap.Flag("$hasattachment"))
			require.NotContains(t, flags, imap.Flag("$hasnoattachment"))
		})
	}
}

// The BODYSTRUCTURE of thousands of nested parts stops at a depth, and the innermost part it
// lists can be fetched.
func TestIMAP_ThousandsOfNestedParts(t *testing.T) {
	b, account := common.SetupIMAPServer(t)
	defer b.Close()
	c, err := imapclient.DialInsecure(b.Address, nil)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.Login(account.Email, account.Password).Wait())
	_, err = c.Select("INBOX", nil).Wait()
	require.NoError(t, err)

	for _, tc := range common.DeeplyNestedMIME() {
		t.Run(tc.Name, func(t *testing.T) {
			uid := appendRaw(t, c, "INBOX", "Subject: thousands of parts\r\n"+tc.MIME, nil)
			messages, err := c.Fetch(imap.UIDSetNum(uid), &imap.FetchOptions{
				BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
			}).Collect()
			require.NoError(t, err)
			require.Len(t, messages, 1)

			var part []int
			innermost := messages[0].BodyStructure
			for descend := true; descend; {
				switch bs := innermost.(type) {
				case *imap.BodyStructureMultiPart:
					part, innermost = append(part, 1), bs.Children[0]
				case *imap.BodyStructureSinglePart:
					if len(part) == 0 {
						part = []int{1} // the body of a message that is not a multipart
					}
					if descend = bs.MessageRFC822 != nil; descend {
						part, innermost = append(part, 1), bs.MessageRFC822.BodyStructure
					}
				}
			}
			require.Len(t, part, helpers.MaxStructureDepth)
			require.Equal(t, "application/octet-stream", innermost.MediaType())

			listed := &imap.FetchItemBodySection{Part: part, Peek: true}
			deeper := &imap.FetchItemBodySection{Part: append(make([]int, 0, 2000), part...), Peek: true}
			for len(deeper.Part) < cap(deeper.Part) {
				deeper.Part = append(deeper.Part, 1)
			}
			messages, err = c.Fetch(imap.UIDSetNum(uid), &imap.FetchOptions{
				BodySection: []*imap.FetchItemBodySection{listed, deeper},
			}).Collect()
			require.NoError(t, err)
			require.Len(t, messages, 1)
			require.Len(t, messages[0].FindBodySection(listed), int(innermost.(*imap.BodyStructureSinglePart).Size))
			require.Empty(t, messages[0].FindBodySection(deeper))
		})
	}
}

// The BODYSTRUCTURE of a message with too many parts lists the first of them, each under the
// number FETCH finds it by. The message is whole.
func TestIMAP_TooManyParts(t *testing.T) {
	b, account := common.SetupIMAPServer(t)
	defer b.Close()
	c, err := imapclient.DialInsecure(b.Address, nil)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.Login(account.Email, account.Password).Wait())
	_, err = c.Select("INBOX", nil).Wait()
	require.NoError(t, err)

	const listed = helpers.MaxMIMEParts - 1 // the message itself counts
	raw := "Subject: too many parts\r\n" + common.ManyPartsMIME(listed+500)
	uid := appendRaw(t, c, "INBOX", raw, nil)
	last := &imap.FetchItemBodySection{Part: []int{listed}, Peek: true}
	whole := &imap.FetchItemBodySection{Peek: true}
	messages, err := c.Fetch(imap.UIDSetNum(uid), &imap.FetchOptions{
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection:   []*imap.FetchItemBodySection{last, whole},
	}).Collect()
	require.NoError(t, err)
	require.Len(t, messages, 1)
	require.IsType(t, &imap.BodyStructureMultiPart{}, messages[0].BodyStructure)
	children := messages[0].BodyStructure.(*imap.BodyStructureMultiPart).Children
	require.Len(t, children, listed)
	require.Equal(t, fmt.Sprintf("part %d", listed), string(messages[0].FindBodySection(last)))
	require.Len(t, messages[0].FindBodySection(last), int(children[listed-1].(*imap.BodyStructureSinglePart).Size))
	require.True(t, raw == string(messages[0].FindBodySection(whole)), "BODY[] is not the message as it was appended")

	flags := fetchFlags(t, c, uid)
	require.NotContains(t, flags, imap.Flag("$hasattachment"))
	require.NotContains(t, flags, imap.Flag("$hasnoattachment"), "the parts not looked at may be attachments")
}
