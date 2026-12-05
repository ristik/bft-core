package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func copyProof(t *testing.T, p handoff.OldCommitProof) (out handoff.OldCommitProof) {
	t.Helper()
	raw, err := types.Cbor.Marshal(p)
	require.NoError(t, err)
	require.NoError(t, types.Cbor.Unmarshal(raw, &out))
	return out
}

// Out of an epoch that endorses final handoffs the Q3 installer takes the entry from the later certificate, and a proof of H alone, or an endorsement of
// another entry, is refused by the read-only check, so before an in-process switch stops anything.
func TestInstallVerifiedEpochOfTheFinalRuleNeedsBothProofs(t *testing.T) {
	w := newUTBWorldOf(t, q3fixture.Options{UTBFinal: true})
	r := w.replica(t)
	r.manager.utbStore = w.store(t)
	refused := func(name string, want error, change func(p *handoff.OldCommitProof)) {
		t.Helper()
		p := copyProof(t, w.f.Proof)
		change(&p)
		_, err := r.manager.checkVerifiedEpoch(w.entry, p, w.f.Snapshot, nil)
		require.ErrorIs(t, err, want, name)
		_, err = r.manager.InstallVerifiedEpoch(w.entry, p, w.f.Snapshot, nil)
		require.ErrorIs(t, err, want, name)
		_, err = r.trust.GetByEpoch(2)
		require.ErrorIs(t, err, tbstore.ErrNotFound, name)
		require.EqualValues(t, 1, r.manager.utbStore.Tip().Epoch, name)
	}
	refused("only the commit of the handoff", handoff.ErrNotEndorsed, func(p *handoff.OldCommitProof) { p.Endorsement = nil })
	refused("the endorsement in the commit certificate", votesig.ErrUTB, func(p *handoff.OldCommitProof) { p.CommitQC.UTB, p.Endorsement = p.Endorsement.UTB, nil })
	refused("a quorum under another entry", ErrUTBMismatch, func(p *handoff.OldCommitProof) {
		chain, err := w.history.UTBUnsigned()
		require.NoError(t, err)
		chain[1].EpochStart++
		p.Endorsement.UTB.Unsigned, err = chain[1].SigBytes()
		require.NoError(t, err)
		for _, n := range w.f.OldNodes {
			id := n.PeerConf.ID.String()
			if _, ok := p.Endorsement.UTB.Signatures[id]; ok {
				p.Endorsement.UTB.Signatures[id], err = n.Signer.SignBytes(p.Endorsement.UTB.Unsigned)
				require.NoError(t, err)
			}
		}
	})

	_, err := r.manager.InstallVerifiedEpoch(w.entry, w.f.Proof, w.f.Snapshot, nil)
	require.NoError(t, err)
	genesis, err := r.manager.utbStore.Entry(1)
	require.NoError(t, err)
	stored, err := r.manager.utbStore.Entry(2)
	require.NoError(t, err)
	require.NoError(t, stored.VerifySuccessor(genesis))
}

// The evidence a root assembles carries the retained certificate, and is the fixture's own proof byte for byte.
func TestQ3EvidenceCarriesTheEndorsementCertificate(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	link, _, _, err := q3ActivationEvidence(sourceOf(t, f), f.Claim.Epoch,
		func(_ handoffstate.OrderedHandoffRecord, commit *drctypes.QuorumCert) (*drctypes.QuorumCert, *drctypes.QuorumCert, error) {
			return commit, f.Proof.Endorsement, nil
		})
	require.NoError(t, err)
	require.Equal(t, f.ProofBytes, link.Proof)
}
