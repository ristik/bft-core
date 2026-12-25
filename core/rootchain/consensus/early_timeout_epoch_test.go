package consensus

import (
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// fullTimeouts counts the rounds from an epoch on that nobody could end before
// the pacemaker's timer. In virtual time the load of the host doesn't matter.
type fullTimeouts struct {
	mu    sync.Mutex
	epoch uint64
	wait  time.Duration
	last  time.Time
	voted map[uint64]bool
	full  []uint64
	early []uint64
}

func (f *fullTimeouts) observe(msg any) {
	epoch, round := uint64(0), uint64(0)
	timeout := false
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		epoch = m.Block.Epoch
	case *abdrc.VoteMsg:
		epoch = m.VoteInfo.Epoch
	case *abdrc.TimeoutMsg:
		epoch, round, timeout = m.Timeout.Epoch, m.Timeout.Round, true
	default:
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	defer func() { f.last = time.Now() }()
	if epoch >= f.epoch && timeout && !f.voted[round] {
		f.voted[round] = true
		if time.Since(f.last) > f.wait/2 {
			f.full = append(f.full, round)
		} else {
			f.early = append(f.early, round)
		}
	}
}

// One of four and one of seven roots stays off across two epoch changes that
// the others make in their running processes.
func TestEarlyTimeoutAcrossAnEpochSwitch(t *testing.T) {
	for _, n := range []int{4, 7} {
		full := map[bool]int{}
		for _, carried := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d roots, carried=%t", n, carried), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) { full[carried] = silentAcrossSwitch(t, n, carried) })
			})
		}
		t.Logf("%d roots: %d full timeouts without the carried knowledge, %d with it", n, full[false], full[true])
		require.Zero(t, full[true])
		require.Positive(t, full[false])
	}
}

func silentAcrossSwitch(t *testing.T, n int, carried bool) int {
	// Virtual time starts in 2000, before any valid seal.
	time.Sleep(time.Until(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)))
	c := newRulesClusterWith(t, q3format.Q3ConfigCheckpointConsent, nil, false, func(c *rulesCluster) {
		c.rootSeats, c.localTimeout = n, NewConsensusParams().LocalTimeout
	})
	if !carried {
		for _, r := range c.roots {
			r.cm.switchPublished = func() { r.cm.resetLeaderActivity() } // what every epoch started with before
		}
	}
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(time.Minute, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, time.Minute))
	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}

	gone := c.roots[n-1]
	id := gone.node.PeerConf.ID
	watch := &fullTimeouts{epoch: 3, wait: c.localTimeout, voted: map[uint64]bool{}}
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id || to == id {
			return true
		}
		watch.observe(msg)
		return false
	})
	gone.stop()
	gone.stop = nil
	c.roots = c.roots[:n-1]
	require.True(t, c.commits(2, uint64(4*n+40), 10*time.Minute))
	for epoch := uint64(3); epoch <= 4; epoch++ {
		c.certifyShard() // the next Prepare binds a block after the last frozen one
		require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
		c.all(time.Minute, "the living roots are in the next epoch", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == epoch })
		require.True(t, c.commits(epoch, uint64(4*n+40), 10*time.Minute))
		t.Logf("epoch %d starts in round %d", epoch, c.roots[0].cm.epochAnchor.Slot+1)
	}
	watch.mu.Lock()
	defer watch.mu.Unlock()
	t.Logf("full timeouts %v, early ones %v", watch.full, watch.early)
	require.NotEmpty(t, watch.voted)
	return len(watch.full)
}
