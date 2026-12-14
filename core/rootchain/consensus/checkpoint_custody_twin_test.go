package consensus

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

// carriedState is a recovery state whose every certificate is a witness certificate of the epoch; slot names the one that carries this key's
// vote (the others carry another root's only).
func carriedState(id string, slot string, round uint64) *abdrc.StateMsg {
	qc := func(name string, r uint64) *drctypes.QuorumCert {
		signer := "another root"
		if name == slot {
			signer = id
		}
		return witnessQC(signer, 3, r, 1)
	}
	return &abdrc.StateMsg{
		CommittedHead: &abdrc.CommittedBlock{Block: &drctypes.BlockData{Epoch: 3, Round: round, Qc: qc("block", round-1)}, Qc: qc("head", round),
			CommitQc: qc("commit", round+1)},
		Pending: []*drctypes.BlockData{{Epoch: 3, Round: round + 1, Qc: qc("pending", round)}, {Epoch: 3, Round: round + 2, Qc: qc("pending", round+1)}},
	}
}

// cp-twin (12-14): every certificate of a verified recovery state is judged, wherever in the state it is. A jump installs them without
// processing them as live certificates; a copy of a custody home sees its original's votes of the passed-over rounds only there.
func TestCheckpointCustodyJudgesTheCertificatesOfARecoveryState(t *testing.T) {
	for _, slot := range []string{"block", "head", "commit", "pending"} {
		t.Run(slot, func(t *testing.T) {
			x, j, id := custodyWitnessFixture(t)
			x.noteOwnState(carriedState(id, "none", 320))
			require.NoError(t, j.Usable(), "certificates without this key's vote are no evidence")
			x.noteOwnState(carriedState(id, slot, 320))
			require.ErrorIs(t, j.Usable(), signerjournal.ErrFaulted, "this key's vote above the mark, never released here")
			h, err := j.Header()
			require.NoError(t, err)
			require.Contains(t, h.Fault, "was not released from this journal")
		})
	}
	t.Run("released", func(t *testing.T) {
		x, j, id := custodyWitnessFixture(t)
		released := witnessQC(id, 3, 320, 1).LedgerCommitInfo
		seal, err := released.SigBytes()
		require.NoError(t, err)
		require.NoError(t, errOf(j.RecordSignedDecision(signerjournal.DecisionVote, 3, 320, mustCbor(t, [][]byte{seal, nil}), []byte("message"))))
		x.noteOwnState(carriedState(id, "head", 320))
		require.NoError(t, j.Usable(), "the certificate of a vote this journal released")
		x.noteOwnState(carriedState(id, "block", 320))
		require.NoError(t, j.Usable(), "below the mark, no record: not judged")
	})
}

// cp-twin (12-14): a copy of a custody home, started after its original signed on, must fault before it signs, also when it catches up by a
// recovery jump. Here the follower is cut off while another holder of its key votes in its place (its votes take the place of a silenced
// incumbent's, so every certificate of those rounds carries them), and it is released only after the three incumbents committed further
// rounds alone: the other holder's votes are then only in the certificates of the rounds the jump passes over, which the follower receives,
// verified, only in its reconstruction of those rounds. Before the fix the jump judged none of them, the follower voted at the next proposal,
// and from then on it judged nothing at or below its new mark: it signed on beside the other holder.
func TestACustodyFollowerFaultsOnItsKeysVotesInTheRoundsAJumpPassesOver(t *testing.T) {
	v := startVotingFollower(t)
	rc := v.rc
	c, fresh, id := rc.c, rc.fresh, rc.id
	cfg, err := fresh.cm.trustBaseStore.SigningConfig(2)
	require.NoError(t, err)
	require.Equal(t, votesig.SchemeDomainBound, cfg.Scheme)
	require.Eventually(t, func() bool {
		m, err := rc.journal.Marks(2)
		return err == nil && m.Voted > rc.state.HighestVotedRound
	}, 30*time.Second, 20*time.Millisecond, "the follower votes")

	// the other holder of the key: it votes for what an incumbent votes for, signed with the key (a copy outside custody, which this test
	// still holds), in place of a second incumbent whose votes are dropped
	model, silent := c.roots[0].node.PeerConf.ID, c.roots[2].node.PeerConf.ID
	var forging atomic.Bool
	var forged atomic.Int64
	forge := func(vote *abdrc.VoteMsg) *abdrc.VoteMsg {
		f := *vote
		f.Author = id.String()
		if err := f.SignDomainBound(rc.old.node.Signer, cfg); err != nil {
			return nil
		}
		if vote.UTB != nil {
			if err := f.SignUTB(rc.old.node.Signer, vote.UTB.Unsigned, vote.Envelope); err != nil {
				return nil
			}
		}
		return &f
	}
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id {
			rc.log.note(msg)
		}
		if vote, ok := msg.(*abdrc.VoteMsg); ok && forging.Load() {
			switch from {
			case silent:
				return true
			case model:
				if to != id {
					if f := forge(vote); f != nil {
						forged.Add(1)
						go func() { _, _ = c.net.deliver(id, to, f) }()
					}
				}
			}
		}
		return rc.cut.Load() && to == id
	})

	reference := c.roots[0]
	rc.cut.Store(true)
	forging.Store(true)
	require.Eventually(t, func() bool { return forged.Load() >= 8 }, 60*time.Second, 20*time.Millisecond, "the other holder votes")
	forging.Store(false)
	twinEnd := reference.cm.blockStore().CommittedRound()
	// the chain moves on without either holder of the key, far enough that nothing the follower is handed live carries the other's votes
	require.Eventually(t, func() bool { return reference.cm.blockStore().CommittedRound() >= twinEnd+8 }, 60*time.Second, 20*time.Millisecond,
		"three incumbents commit past the other holder's rounds")
	time.Sleep(200 * time.Millisecond) // what the follower had queued before the cut is processed
	before, err := rc.journal.Marks(2)
	require.NoError(t, err)
	require.NoError(t, rc.journal.Usable(), "nothing the cut-off follower saw carried the other holder's votes")
	jumps := fresh.cm.CheckpointStatus().RecoveryJumps

	rc.cut.Store(false)
	require.Eventually(t, func() bool { return fresh.cm.CheckpointStatus().RecoveryJumps > jumps }, 60*time.Second, 20*time.Millisecond,
		"the released follower is handed a peer's head")
	require.Eventually(t, func() bool { return rc.journal.Usable() != nil }, 60*time.Second, 20*time.Millisecond,
		"the follower faults on the other holder's votes in the passed-over rounds")
	h, err := rc.journal.Header()
	require.NoError(t, err)
	require.Equal(t, signerjournal.StateFaulted, h.State)
	t.Logf("fault: %s", h.Fault)
	after, err := rc.journal.Marks(2)
	require.NoError(t, err)
	require.Equal(t, before.Voted, after.Voted, "the follower signed nothing after the jump")
	_, conflicts := rc.log.snapshot()
	require.Empty(t, conflicts, "no two statements of one slot were released under the identity")
}
