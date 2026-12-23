package cluster

import (
	"bytes"
	"encoding/gob"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// encodedState is a push/pull payload with one subsystem's state of size bytes, as a peer
// without a limit of its own would send it.
func encodedState(t *testing.T, size int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(map[string]stateEntry{"test": {Kind: "test", Data: bytes.Repeat([]byte("A"), size)}}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMergeRemoteState_RefusesOversizedState(t *testing.T) {
	merged := 0
	m := &Manager{}
	m.RegisterStateProvider("test", "test", func() []byte { return nil }, func(data []byte) { merged = len(data) })

	m.mergeRemoteState(encodedState(t, maxStateBytes))
	if merged != 0 {
		t.Errorf("merged %d bytes of a state over the limit", merged)
	}
	const fits = maxStateBytes - 2*stateEntryOverhead
	m.mergeRemoteState(encodedState(t, fits))
	if merged != fits {
		t.Errorf("merged %d bytes of a state within the limit, want %d", merged, fits)
	}
}

// What a node sends must be something its peers accept. State that does not fit is left
// out, the largest first, and the rest is still exchanged.
func TestLocalState_LeavesOutWhatDoesNotFit(t *testing.T) {
	sizes := map[string]int{"small": 100, "medium": 6 << 20, "large": 9 << 20, "too-large": maxStateBytes}
	sender, merged := &Manager{}, map[int]bool{}
	for name, size := range sizes {
		sender.RegisterStateProvider("test", name, func() []byte { return make([]byte, size) }, nil)
	}
	state := sender.localState()
	if len(state) > maxStateBytes {
		t.Fatalf("state of %d bytes, over the limit of %d", len(state), maxStateBytes)
	}
	receiver := &Manager{}
	receiver.RegisterStateProvider("test", "receiver", func() []byte { return nil }, func(data []byte) { merged[len(data)] = true })
	receiver.mergeRemoteState(state)
	for name, want := range map[string]bool{"small": true, "medium": true, "large": true, "too-large": false} {
		if merged[sizes[name]] != want {
			t.Errorf("%s state exchanged: %v, want %v", name, !want, want)
		}
	}
}

// A node whose own state is over the limit still joins, and its peers' state still reaches
// it. memberlist refuses the whole exchange, member list included, when the state in it is
// too large, so such a node could not join at all.
func TestOversizedLocalStateDoesNotBlockJoining(t *testing.T) {
	addr := func() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(freeLoopbackPort(t, "127.0.0.1"))) }
	seedAddr := addr()
	seed := startMembershipTestNode(t, "state-limit-seed", seedAddr, nil)
	var seedGot, nodeGot atomic.Int64
	seed.RegisterStateProvider("test", "seed", func() []byte { return []byte("small") }, func(b []byte) { seedGot.Add(int64(len(b))) })

	node := startMembershipTestNode(t, "state-limit-node", addr(), nil)
	node.RegisterStateProvider("test", "node", func() []byte { return make([]byte, 21<<20) }, func(b []byte) { nodeGot.Add(int64(len(b))) })

	if _, err := node.memberlist.Join([]string{seedAddr}); err != nil {
		t.Errorf("Join with an oversized state: %v", err)
	}
	waitForMembers(t, seed, 2)
	for deadline := time.Now().Add(5 * time.Second); nodeGot.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the peer's state did not reach the node with the oversized one")
		}
	}
	if n := seedGot.Load(); n != 0 {
		t.Errorf("the peer merged %d bytes of an oversized state", n)
	}
}
