package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

// finalRig is utbRig in an epoch of the final-handoff endorsement rule: final says whether the justification of the voted block proves the handoff final.
type finalRig struct {
	*utbRig
	final bool
	asked []uint64
}

func newFinalRig(t *testing.T, scheme uint64) *finalRig {
	r := &finalRig{utbRig: newUTBRig(t, scheme)}
	r.cfg.UTBFinal = true
	return r
}

func (r *finalRig) open(withSource bool) (*SafetyModule, storage.BoltDB) {
	r.closeDB()
	db, err := storage.NewBoltStorage(r.path, storage.WithNoSync())
	require.NoError(r.t, err)
	r.db = &db
	r.t.Cleanup(r.closeDB)
	opts := []SafetyOption{WithDomainBoundSigning(fixedSigning{cfg: r.cfg}, func(uint64) (CommittedBlockInfo, error) { return r.executed, nil }), r.source(true)}
	if withSource {
		opts = append(opts, WithUTBFinal(func(b *drctypes.BlockData) ([]byte, error) {
			r.asked = append(r.asked, b.Round)
			if r.srcErr != nil || !r.final {
				return nil, r.srcErr
			}
			return r.entry, nil
		}))
	}
	m, err := NewSafetyModule(types.NetworkID(r.cfg.Network), "node1", r.signer, db, opts...)
	require.NoError(r.t, err)
	return m, db
}

// The vote that first commits the handoff carries no share of the entry; a vote whose justification proves it final does, also when it commits nothing.
func TestTheEntryIsSignedOnlyOnceTheHandoffIsFinal(t *testing.T) {
	for name, scheme := range map[string]uint64{"scheme 1": votesig.SchemeLegacy, "scheme 2": votesig.SchemeDomainBound} {
		t.Run(name, func(t *testing.T) {
			r := newFinalRig(t, scheme)
			m, _ := r.open(true)
			v, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.NoError(t, err)
			require.Equal(t, votesig.EnvelopeUTBFinal, v.Envelope)
			require.Nil(t, v.UTB, "the vote that commits the handoff")
			require.Zero(t, r.calls, "the source of the committing-vote rule is not consulted")

			r.final = true
			block, tc := r.nonCommittingBlock(8)
			v, err = m.MakeVote(block, hash32(1), nil, tc)
			require.NoError(t, err)
			require.Equal(t, votesig.EnvelopeUTBFinal, v.Envelope)
			require.Zero(t, v.LedgerCommitInfo.RootChainRoundNumber)
			require.NotNil(t, v.UTB, "a vote after a round gap")
			require.Equal(t, r.entry, []byte(v.UTB.Unsigned))
			ver, _ := r.signer.Verifier()
			require.NoError(t, ver.VerifyBytes(v.UTB.Signature, r.entry), "the raw signature a released verifier checks")
			require.Equal(t, []uint64{5, 8}, r.asked)
		})
	}
}

// The complete vote is on disk before it is returned, so a restart sends the same bytes, and the round has one decision about the entry.
func TestARestartRepeatsTheRecordedEndorsingVote(t *testing.T) {
	for name, scheme := range map[string]uint64{"scheme 1": votesig.SchemeLegacy, "scheme 2": votesig.SchemeDomainBound} {
		t.Run(name, func(t *testing.T) {
			r := newFinalRig(t, scheme)
			r.final = true
			m, db := r.open(true)
			v, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.NoError(t, err)
			require.NotNil(t, v.UTB)
			sent, err := types.Cbor.Marshal(v)
			require.NoError(t, err)
			_, recorded, err := db.SignedDecision(storage.DecisionVote, 1, 5)
			require.NoError(t, err)
			require.Equal(t, sent, recorded, "the recorded message is the one that is sent")

			m, _ = r.open(true)
			again, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.NoError(t, err)
			repeated, err := types.Cbor.Marshal(again)
			require.NoError(t, err)
			require.Equal(t, sent, repeated)

			r.final = false
			m, _ = r.open(true)
			_, err = m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.ErrorIs(t, err, storage.ErrDecisionConflict, "the same round without the endorsement is a second decision")
		})
	}
}

// Missing evidence means no vote, on the live path and where recovery asks whether it can vote.
func TestAFinalEpochVoteFailsClosedWithoutItsEvidence(t *testing.T) {
	r := newFinalRig(t, votesig.SchemeDomainBound)
	m, db := r.open(false)
	_, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
	require.ErrorIs(t, err, ErrNoUTBSource)
	require.ErrorIs(t, m.CommittingEntryReady(r.committingBlock(5)), ErrNoUTBSource)

	r.srcErr = storage.ErrAssignmentEvidence
	m, db = r.open(true)
	_, err = m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
	require.ErrorIs(t, err, ErrNotSafeToVote)
	require.ErrorIs(t, m.CommittingEntryReady(r.committingBlock(5)), storage.ErrAssignmentEvidence)
	d, err := db.Decision(storage.DecisionVote, 1, 5)
	require.NoError(t, err)
	require.Nil(t, d, "nothing is signed or recorded")

	r.srcErr = nil
	require.NoError(t, m.CommittingEntryReady(r.committingBlock(5)))
}
