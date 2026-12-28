package consensus

import (
	"context"
	"crypto/sha256"
	"maps"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestPacemakerTimeoutBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		base := NewConsensusParams().LocalTimeout
		pm, err := NewPacemaker(450*time.Millisecond, base, observability.Default(t))
		require.NoError(t, err)
		defer pm.Stop()
		pm.Reset(ctx, 1, nil, nil)
		cm := &ConsensusManager{pacemaker: pm}
		old, err := newQuorumCertificate(t, NewDummyVoteInfo(1, []byte{1, 2, 3, 4}), nil)
		require.NoError(t, err)
		for _, ms := range []time.Duration{3000, 3000, 3000, 3000, 3000, 3000, 4500, 6750, 10000, 10000} {
			start := time.Now()
			require.Equal(t, ms*time.Millisecond/2, cm.witnessFetchBudget())
			require.Equal(t, ms*time.Millisecond, cm.RoundTimeout())
			require.Equal(t, pmsRoundMatured, <-pm.StatusEvents())
			require.Equal(t, pmsRoundTimeout, <-pm.StatusEvents())
			require.Equal(t, ms*time.Millisecond, time.Since(start))
			tc := NewDummyTc(pm.GetCurrentRound(), old)
			require.True(t, pm.AdvanceRoundTC(ctx, tc))
			require.False(t, pm.AdvanceRoundTC(ctx, tc))
			require.False(t, pm.AdvanceRoundQC(ctx, old))
		}
		// A QC that advances the round suffices even if it commits nothing.
		qc, err := newQuorumCertificate(t, NewDummyVoteInfo(pm.GetCurrentRound(), []byte{1, 2, 3, 4}), nil)
		require.NoError(t, err)
		qc.LedgerCommitInfo.RootChainRoundNumber = 0
		require.True(t, pm.AdvanceRoundQC(ctx, qc))
		for range 6 {
			require.Equal(t, base, pm.roundTimeout())
			require.True(t, pm.AdvanceRoundTC(ctx, NewDummyTc(pm.GetCurrentRound(), qc)))
		}
		require.Greater(t, pm.roundTimeout(), base)
		last := pm.LastRoundTC()
		pm.Reset(ctx, qc.GetRound(), last, nil)
		require.Equal(t, last.GetRound()+1, pm.GetCurrentRound())
		require.Equal(t, base, pm.roundTimeout())
	})
}

// A single missing leader cost four failed rounds, then a later burst of
// four and two separated by a QC. None of those waits should grow.
func TestPacemakerSingleRootOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm, err := NewPacemaker(450*time.Millisecond, NewConsensusParams().LocalTimeout, observability.Default(t))
		require.NoError(t, err)
		defer pm.Stop()
		pm.Reset(t.Context(), 1, nil, nil)
		for _, failures := range []int{4, 4, 2} {
			start := time.Now()
			for range failures {
				require.Equal(t, pmsRoundMatured, <-pm.StatusEvents())
				require.Equal(t, pmsRoundTimeout, <-pm.StatusEvents())
				require.True(t, pm.AdvanceRoundTC(t.Context(), NewDummyTc(pm.GetCurrentRound(), nil)))
			}
			require.Equal(t, time.Duration(failures)*3*time.Second, time.Since(start))
			qc, err := newQuorumCertificate(t, NewDummyVoteInfo(pm.GetCurrentRound(), []byte{1, 2, 3, 4}), nil)
			require.NoError(t, err)
			require.True(t, pm.AdvanceRoundQC(t.Context(), qc))
		}
	})
}

func TestSlowWitnessAfterTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cm, _, author, _ := witnessFixture(t)
		pm, err := NewPacemaker(450*time.Millisecond, 3*time.Second, observability.Default(t))
		require.NoError(t, err)
		defer pm.Stop()
		pm.Reset(t.Context(), 1, nil, nil)
		cm.pacemaker = pm
		data := []byte("slow witness")
		hash := sha256.Sum256(data)
		store := &heldWitnesses{m: map[[32]byte][]byte{}}
		block := blockWith(author, hash)
		cm.witnesses = func(ctx context.Context, _ [32]byte, _ []peer.ID, _ int) ([]byte, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(4 * time.Second):
				return data, nil
			}
		}
		require.ErrorIs(t, cm.fetchWitnesses(t.Context(), store, block), storage.ErrWitnessUnavailable)
		require.Empty(t, store.m)
		require.Equal(t, 5*time.Second, outsideRoundFetchBudget)
		require.NoError(t, cm.fetchWitnessesWithin(t.Context(), store, block, outsideRoundFetchBudget))
		clear(store.m)
		for range 8 {
			require.True(t, pm.AdvanceRoundTC(t.Context(), NewDummyTc(pm.GetCurrentRound(), nil)))
		}
		require.NoError(t, cm.fetchWitnesses(t.Context(), store, block))
		require.Equal(t, data, store.m[hash])
	})
}

// One fifth of wall time for the production round target, timeout and link delay.
// A fixed 600 ms clock times out before a 700 ms message arrives, forever.
func TestTimeoutBackoffSlowLinks(t *testing.T) {
	q4Slot(t)
	c := newEqualLiveRate(t, 600*time.Millisecond, 180*time.Millisecond, q3fixture.Options{}, nil, "a", "b", "c", "d")
	base := c.net.getFilter()
	delivery := &skewedNet{boxes: maps.Clone(c.net.boxes)}
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if base != nil && base(from, to, msg) {
			return true
		}
		time.AfterFunc(700*time.Millisecond, func() { _, _ = delivery.deliver(from, to, msg) })
		return true
	})
	m := c.mark()
	c.start(c.all()...)
	defer c.stopAll()
	require.Eventually(t, func() bool {
		for i := range c.nodes {
			if len(c.commitsSince(i, m)) < 2 {
				return false
			}
		}
		return true
	}, 70*time.Second, 100*time.Millisecond)
	c.requireChainsAgree(c.all()...)
}

func TestTimeoutBackoffMixedClocks(t *testing.T) {
	q4Slot(t)
	c := newEqualLiveRate(t, 600*time.Millisecond, 180*time.Millisecond, q3fixture.Options{}, nil, "a", "b", "c", "d")
	// With d stopped, the shorter and longer clocks must both participate.
	for name, d := range map[string]time.Duration{"a": 250 * time.Millisecond, "c": 2 * time.Second} {
		cm := c.nodes[c.idx(name)].r.manager
		cm.params.LocalTimeout = d
		cm.pacemaker.maxRoundLen = d
	}
	live := c.except("d")
	c.start(live...)
	defer c.stopAll()
	c.warm(12, live...)
	c.requireChainsAgree(live...)
}
