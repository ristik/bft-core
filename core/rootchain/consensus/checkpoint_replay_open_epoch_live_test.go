package consensus

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// The real worker and judge: the sources are away while the root jumps in epoch 2, follows over the switch into epoch 3 and jumps again. Its
// voting gate is closed all that time: it refuses to endorse the handoff, which the three incumbents complete without it, and signs nothing in
// epoch 3. Then the sources answer everything and the gate opens. An export carries fewer rounds than epoch 3's part of the range.
func TestReplayGapLiveAcrossEpochAndChunkBoundary(t *testing.T) {
	full := backfillChunk
	backfillChunk = 12
	t.Cleanup(func() { backfillChunk = full })
	v := startVotingFollower(t)
	c, fresh := v.rc.c, v.rc.fresh
	v.source.fail.Store(true)
	gap := v.jump(t)
	require.EqualValues(t, 2, gap.BelowEpoch)
	heldOnTheGap := func() bool {
		status := fresh.cm.CheckpointVoting()
		return !status.Voting && status.Missing == PrereqDuties && strings.Contains(status.Detail, "unexecuted blocks")
	}
	require.Eventually(t, heldOnTheGap, 10*time.Second, 20*time.Millisecond, "the gap holds the gate")
	// the silent root leads its share of the rounds, and each of its turns can cost the others two timeouts
	rounds := func(n int) time.Duration { return time.Duration(2*n) * c.roots[0].cm.params.LocalTimeout }
	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	c.certifyShard()
	c.gated = fresh
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(rounds(25), "every root installs epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	store := fresh.cm.blockStore()
	crossing, err := fresh.cm.suffixCrossings(suffixRange{fromEpoch: 2, from: 1, toEpoch: 3, to: 1})
	require.NoError(t, err)
	anchor := crossing[0].anchor
	require.Eventually(t, func() bool {
		e, r := fresh.cm.blockStore().CommittedPosition()
		return e == 3 && r > anchor+25
	}, rounds(25), 10*time.Millisecond, "the root commits live in epoch 3")
	require.Eventually(t, heldOnTheGap, 10*time.Second, 20*time.Millisecond, "the gap still holds the gate in epoch 3")
	second := v.jump(t)
	require.EqualValues(t, 3, second.RoundEpoch)
	store = fresh.cm.blockStore()
	t.Logf("gap %+v anchor %d", second, anchor)
	require.Greater(t, second.Round-anchor, backfillChunk, "the entered epoch must exceed one export")
	require.Zero(t, v.rc.log.votesIn(3)+v.rc.log.timeoutsIn(3), "nothing was signed in epoch 3 over the open gap")
	before := len(v.source.asks())
	v.source.fail.Store(false)
	ok := func() bool {
		for end := time.Now().Add(2*backfillRetryMax + 60*time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if v.atTheHead(t) && fresh.cm.CheckpointVoting().Voting {
				return true
			}
		}
		return false
	}()
	rec, err := store.SuffixReplay()
	require.NoError(t, err)
	asks := v.source.asks()
	st := fresh.cm.CheckpointStatus()
	require.True(t, ok, "chunk %d; record %+v; backfill %+v; attempt %q; %d requests, last %v; voting %+v", backfillChunk, rec, st.Backfill,
		st.BackfillAttempt, len(asks), asks[max(0, len(asks)-6):], fresh.cm.CheckpointVoting())
	chunks := map[suffixRange]struct{}{}
	for _, ask := range asks[before:] {
		if ask.fromEpoch == 3 && ask.toEpoch == 3 {
			require.LessOrEqual(t, ask.to-ask.from+1, backfillChunk)
			chunks[ask] = struct{}{}
		}
	}
	require.GreaterOrEqual(t, len(chunks), 2, "the entered epoch was replayed in multiple distinct chunks")
}
