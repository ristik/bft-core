package consensus

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	evidencefixture "github.com/unicitynetwork/bft-core/internal/testutils/evidence"
)

func TestHandoffWithReceiverSideVoteConflictFixtures(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	f := evidencefixture.New(t)
	const epoch, round = 2, 12
	require.NoError(t, f.Store.ActivateSigning(epoch, f.Config))
	tb, err := f.Store.GetByEpoch(epoch)
	require.NoError(t, err)
	quorum := profile2QuorumInfo{tb}
	first := f.Vote(t, "1", epoch, round, false, 1)
	other := f.Vote(t, "1", epoch, round, false, 2)
	var honest []*abdrc.VoteMsg
	for _, author := range f.IDs[1:] {
		honest = append(honest, f.Vote(t, author, epoch, round, false, 1))
	}

	receiverChecksComplete := false
	// The evidence fixture uses its own genesis and omits the transport context.
	// Give its statements only to the register and evidence collector.
	c.beforeEndorse = func(plan abdrc.HandoffApprovalMsg) {
		c.all(30*time.Second, "each root commits Prepare", func(r *rulesRoot) bool {
			e, _, control := r.head()
			return e == 1 && control.Phase == "prepared" && control.Attempt == plan.Attempt
		})
		left, right := evidencefixture.NewJournal(t, 0), evidencefixture.NewJournal(t, 0)
		for _, receiver := range []struct {
			journal *rootevidence.Journal
			vote    *abdrc.VoteMsg
		}{{left, first}, {right, other}} {
			o, err := rootevidence.Observe(receiver.vote, f.Store)
			require.NoError(t, err)
			result, err := receiver.journal.Record(o)
			require.NoError(t, err)
			require.Equal(t, rootevidence.Stored, result)
			local, err := rootevidence.Collect(receiver.journal)
			require.NoError(t, err)
			require.Empty(t, local.Pairs())
		}
		collected, err := rootevidence.Collect(left, right)
		require.NoError(t, err)
		require.Zero(t, collected.Gaps)
		pairs := collected.Pairs()
		require.Len(t, pairs, 1)
		pair := pairs[0]
		wantSlot := rootevidence.Slot{Author: first.Author, Epoch: epoch, Round: round}
		require.Equal(t, wantSlot, rootevidence.Slot{Author: pair.Author, Epoch: pair.Epoch, Round: pair.Round})
		require.ElementsMatch(t, [][]byte{first.Signature, other.Signature}, [][]byte{pair.First.Signature, pair.Second.Signature})

		for _, v := range []struct {
			original, conflict *abdrc.VoteMsg
			honestNeeded       int
		}{{first, other, 2}, {other, first, 3}} {
			reg := NewVoteRegister()
			qc, err := reg.InsertVote(v.original, quorum)
			require.NoError(t, err)
			require.Nil(t, qc)
			qc, err = reg.InsertVote(v.conflict, quorum)
			require.ErrorContains(t, err, "equivocating vote")
			require.Nil(t, qc)
			for _, vote := range honest[:v.honestNeeded-1] {
				qc, err = reg.InsertVote(vote, quorum)
				require.NoError(t, err)
				require.Nil(t, qc, "the conflicting statement cannot supply quorum weight")
			}
			qc, err = reg.InsertVote(honest[v.honestNeeded-1], quorum)
			require.NoError(t, err)
			require.NotNil(t, qc)
			require.NoError(t, qc.VerifyWith(f.Store))
			require.Len(t, qc.Signatures, 3)
			require.Equal(t, first.VoteInfo, qc.VoteInfo)
			if v.honestNeeded == 3 {
				require.NotContains(t, qc.Signatures, other.Author)
			}
		}
		receiverChecksComplete = true
	}
	c.run()
	var plan abdrc.HandoffApprovalMsg
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg {
		receiverChecksComplete = false
		plan = c.plan(nil)
		return plan
	}))
	require.True(t, receiverChecksComplete, "the receiver checks completed before the successful handoff was endorsed")
	c.all(30*time.Second, "each root installs the successor", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, 30*time.Second))
	for _, r := range c.roots {
		entry, ok := r.rt.Activated(2)
		require.True(t, ok)
		verified, _, ok := entry.Handoff()
		require.True(t, ok)
		require.Equal(t, c.bodyID(plan), []byte(verified.Record.NextBodyID))
	}
	requireSuccessorEntries(t, c, true)
}
