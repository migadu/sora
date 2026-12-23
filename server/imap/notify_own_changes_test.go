package imap

import (
	"slices"
	"testing"

	"github.com/migadu/sora/db"
)

func TestNotifyOwnRenamedNonOwnerSubscription(t *testing.T) {
	base := func() map[int64]notifySnapshotEntry {
		return testSnapshotKeys(map[int64]notifySnapshotEntry{
			1: {name: "Shared/Team/Old", subscribed: true},
			2: {name: "Shared/Team/Old/Kid", subscribed: true},
			3: {name: "Shared/Team/GhostSrc", subscribed: false},
		})
	}

	t.Run("non-owner rename drops unmoved subscription and adopts destination ghost subscription", func(t *testing.T) {
		watch := &notifyWatch{snapshot: base(), knownSubscriptions: map[string]bool{"shared/team/old": true, "shared/team/old/kid": true, "shared/team/ghostdst": true}}
		watch.ownRenamed([]db.MailboxNameMutation{
			{
				ID: 1, BeforeName: "Shared/Team/Old", BeforeKey: "shared/team/old",
				AfterName: "Shared/Team/New", AfterKey: "shared/team/new",
				SubscribedSet: true,
			},
			{
				ID: 2, BeforeName: "Shared/Team/Old/Kid", BeforeKey: "shared/team/old/kid",
				AfterName: "Shared/Team/New/Kid", AfterKey: "shared/team/new/kid",
				SubscribedSet: true,
			},
			{
				ID: 3, BeforeName: "Shared/Team/GhostSrc", BeforeKey: "shared/team/ghostsrc",
				AfterName: "Shared/Team/GhostDst", AfterKey: "shared/team/ghostdst",
				SubscribedSet: true,
			},
		})
		cur := testSnapshotKeys(map[int64]notifySnapshotEntry{
			1: {name: "Shared/Team/New", subscribed: false},
			2: {name: "Shared/Team/New/Kid", subscribed: false},
			3: {name: "Shared/Team/GhostDst", subscribed: true},
		})
		if got := treeEventStrings(diffNotifySnapshots(watch.snapshot, cur)); len(got) != 0 {
			t.Fatalf("diffNotifySnapshots after non-owner ownRenamed = %q, want none", got)
		}

		// A subsequent foreign SUBSCRIBE on Shared/Team/New is still reported.
		cur[1] = notifySnapshotEntry{name: "Shared/Team/New", key: "shared/team/new", subscribed: true}
		if got := treeEventStrings(diffNotifySnapshots(watch.snapshot, cur)); !slices.Equal(got, []string{"Shared/Team/New sub=true"}) {
			t.Fatalf("foreign SUBSCRIBE after non-owner rename = %q, want [Shared/Team/New sub=true]", got)
		}
	})
}
