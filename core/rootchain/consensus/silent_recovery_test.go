package consensus

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestSilentRecoveryTiming(t *testing.T) {
	ctx := t.Context()
	pm, err := NewPacemaker(450*time.Millisecond, 10*time.Second, observability.Default(t))
	require.NoError(t, err)
	defer pm.Stop()
	pm.Reset(ctx, 5, nil, nil)
	q := NewDummyQuorum(11, 5)
	// A minority cannot cause a jump. Normal votes still reach quorum.
	high, err := newQuorumCertificate(t, NewDummyVoteInfo(5, []byte{0, 1, 2, 3}), nil)
	require.NoError(t, err)
	for i := range 5 {
		tc, err := pm.RegisterTimeoutVote(ctx, NewDummyTimeoutVote(high, 6, fmt.Sprintf("early%d", i)), q)
		require.NoError(t, err)
		require.Nil(t, tc)
	}
	require.NotEqual(t, uint32(pmsRoundTimeout), pm.status.Load())
	for i := range 11 {
		_, _, err := pm.RegisterVote(NewDummyVote(t, fmt.Sprintf("root%d", i), 6, []byte{2, 2, 2, 2}), q)
		require.NoError(t, err)
	}
	first := pm.RoundQC()
	require.NotNil(t, first)
	require.Len(t, first.Signatures, 11)
	// The collector includes a matching vote received after quorum but before
	// maturity, without mutating the snapshot already returned.
	qc, mature, err := pm.RegisterVote(NewDummyVote(t, "distant", 6, []byte{2, 2, 2, 2}), q)
	require.NoError(t, err)
	require.False(t, mature)
	require.Len(t, first.Signatures, 11)
	require.Contains(t, qc.Signatures, "distant")
	require.Contains(t, pm.RoundQC().Signatures, "distant")
}

// One root's normal votes never reach the collectors. Once its last ordinary
// turns age out, stop it. Restart a survivor after it stores its first
// recovery timeout, with the preceding collection TC already durable.
func TestSilentRecoveryRestart(t *testing.T) {
	t.Parallel()
	q4Slot(t)
	const timeout = 10 * time.Second
	c := newEqualLiveRate(t, timeout, 80*time.Millisecond, q3fixture.Options{}, nil, "H", "a", "b", "c")
	m := c.nodes[0].r.manager
	sel := m.leaderSelector.(*leader.EpochReputation)
	run := m.epochAnchor.Slot + 1
	for !sel.RecoveryRunStart(run) {
		run++
	}
	owner, err := sel.GetLeaderForRound(run)
	require.NoError(t, err)
	var dead string
	for _, name := range c.all() {
		if c.id(name) == owner {
			dead = name
		}
	}
	require.NotEmpty(t, dead)
	live := c.except(dead)
	target := c.id(live[0])
	var resumed atomic.Bool
	before, after := make(chan []byte, 1), make(chan []byte, 1)
	base := c.net.getFilter()
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if _, ok := msg.(*abdrc.VoteMsg); ok && from == owner {
			return true
		}
		if vote, ok := msg.(*abdrc.TimeoutMsg); ok && from == target && vote.GetRound() == run {
			if !resumed.Load() {
				select {
				case before <- vote.Signature:
				default:
				}
				return true
			}
			select {
			case after <- vote.Signature:
			default:
			}
		}
		return base(from, to, msg)
	})
	c.start(c.all()...)
	require.Eventually(t, func() bool { return c.committedRound(live[1]) >= run-80 }, 2*time.Minute, 10*time.Millisecond)
	c.stop(dead)
	var signed []byte
	select {
	case signed = <-before:
	case <-time.After(2 * time.Minute):
		t.Fatal("no timeout at the first recovery round")
	}
	c.stop(live[0])
	require.Equal(t, run, c.state(live[0]).Round)
	resumed.Store(true)
	c.restart(live[0])
	select {
	case replayed := <-after:
		require.Equal(t, signed, replayed)
	case <-time.After(timeout / 2):
		t.Fatal("restart waited for the ordinary timer")
	}
	require.Eventually(t, func() bool { return c.committedRound(live[1]) > run+leader.RecoveryRun }, timeout/2, 10*time.Millisecond, "the other three recovery slots also timed out early")
	c.stopAll()
}
