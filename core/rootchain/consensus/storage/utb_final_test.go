package storage

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

// finalStore is a store whose block 3 froze the handoff; H can be ordered in any later round.
type finalStore struct {
	*BlockStore
	t              *testing.T
	body, frozen   []byte
	successorTR    []byte
	activationBase uint64
}

func newFinalStore(t *testing.T) *finalStore {
	const prepareRound = 2
	s := profileStore(t)
	installTestFrozenShard(t, s, bytes.Repeat([]byte{0x42}, 32))
	f := &finalStore{BlockStore: s, t: t, body: bytes.Repeat([]byte{1}, 32), frozen: bytes.Repeat([]byte{2}, 32),
		successorTR: testFrozenTR(t), activationBase: prepareRound + PrepareActivationFloorRounds}
	zero := make([]byte, 32)
	addProfileBlock(t, s, prepareRound, [][]byte{record("prepare", prepareRound, f.activationBase, zero, f.body, zero)})
	addProfileBlock(t, s, 3, [][]byte{record("freeze", 3, f.activationBase, f.frozen, f.body, zero)})
	return f
}

// qc is the certificate of a stored block by the commit rule: it commits the parent exactly when the rounds are consecutive.
func (f *finalStore) qc(round uint64) *rctypes.QuorumCert {
	f.t.Helper()
	b, err := f.Block(round)
	require.NoError(f.t, err)
	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: round, ParentRoundNumber: b.GetParentRound(), Epoch: 1, CurrentRootHash: b.RootHash},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1}}
	if b.GetParentRound()+1 == round && round > 2 {
		parent, err := f.Block(b.GetParentRound())
		require.NoError(f.t, err)
		qc.LedgerCommitInfo = &types.UnicitySeal{Version: 1, RootChainRoundNumber: parent.GetRound(), Epoch: 1, Hash: parent.RootHash}
	}
	return qc
}

func (f *finalStore) block(round, parent uint64, records ...[]byte) *rctypes.BlockData {
	return &rctypes.BlockData{Version: 3, Round: round, Epoch: 1, Payload: &rctypes.Payload{Version: 3, HandoffRecords: records}, Qc: f.qc(parent)}
}

func (f *finalStore) add(round, parent uint64, records ...[]byte) *rctypes.BlockData {
	f.t.Helper()
	b := f.block(round, parent, records...)
	_, err := f.Add(b, nil)
	require.NoError(f.t, err)
	return b
}

func (f *finalStore) commitRecord(round uint64) []byte {
	return record("commit", round, f.activationBase, f.frozen, f.body, f.successorTR)
}

func (f *finalStore) requireFinal(b *rctypes.BlockData, ordered uint64, msg string) {
	f.t.Helper()
	r, ok, err := f.FinalHandoff(b)
	require.NoError(f.t, err, msg)
	require.Equal(f.t, ordered != 0, ok, msg)
	require.Equal(f.t, ordered, r.OrderedRound, msg)
}

// The justification of a block proves the handoff final exactly when the block's own QC commits the block that carried the record, or a later one.
func TestFinalHandoffIsDecidedFromTheJustificationOfTheBlock(t *testing.T) {
	t.Run("consecutive rounds", func(t *testing.T) {
		f := newFinalStore(t)
		f.requireFinal(f.add(4, 3, f.commitRecord(4)), 0, "the block that carries the record")
		f.requireFinal(f.add(5, 4), 0, "the block whose certificate first commits the record")
		f.requireFinal(f.add(6, 5), 4, "the first block whose QC commits the record")
		f.requireFinal(f.add(7, 6), 4, "a later block of the suffix")
	})
	t.Run("a timeout after the commit", func(t *testing.T) {
		f := newFinalStore(t)
		f.add(4, 3, f.commitRecord(4))
		f.add(5, 4)
		f.requireFinal(f.add(6, 5), 4, "round 6 times out")
		late := f.add(7, 5)
		f.requireFinal(late, 4, "round 7 carries the same commit certificate: its vote commits nothing and endorses")
		require.Zero(t, f.qc(7).LedgerCommitInfo.RootChainRoundNumber)
	})
	t.Run("more than eight timeouts after the commit", func(t *testing.T) {
		f := newFinalStore(t)
		f.add(4, 3, f.commitRecord(4))
		f.add(5, 4)
		f.requireFinal(f.add(f.activationBase+1, 5), 4, "past the activation round of the record, the old epoch still endorses")
	})
	t.Run("the commit certificate is lost to the timeout certificate", func(t *testing.T) {
		f := newFinalStore(t)
		f.add(4, 3, f.commitRecord(4))
		f.add(5, 4) // certified, but the next round extends the certificate of round 4
		f.requireFinal(f.add(6, 4), 0, "its QC only certifies the record")
		f.requireFinal(f.add(7, 6), 0, "its QC follows a gap and commits nothing")
		f.requireFinal(f.add(8, 7), 4, "its QC commits round 6, which is of the record's suffix")
	})
	t.Run("an abandoned record gets no endorsement", func(t *testing.T) {
		f := newFinalStore(t)
		f.requireFinal(f.add(4, 3, f.commitRecord(4)), 0, "H in round 4, never certified")
		f.requireFinal(f.add(5, 3, f.commitRecord(5)), 0, "H again in round 5, on the frozen parent")
		f.requireFinal(f.add(6, 5), 0, "the certificate of round 5 commits nothing after the gap")
		f.requireFinal(f.add(7, 6), 5, "only the record of round 5 is ever endorsed")
	})
}

func TestFinalHandoffRefusesAJustificationThatDoesNotFitTheExecutedSuffix(t *testing.T) {
	f := newFinalStore(t)
	f.add(4, 3, f.commitRecord(4))
	f.add(5, 4)

	nonempty := f.block(6, 5, f.commitRecord(6))
	_, ok, err := f.FinalHandoff(nonempty)
	require.ErrorIs(t, err, ErrHandoffSuffix)
	require.False(t, ok)

	other := f.block(6, 5)
	other.Qc.LedgerCommitInfo.Hash = bytes.Repeat([]byte{9}, 32)
	_, _, err = f.FinalHandoff(other)
	require.ErrorIs(t, err, ErrHandoffSuffix, "a commit of another root")

	wrongParent := f.block(6, 5)
	wrongParent.Qc.VoteInfo.CurrentRootHash = bytes.Repeat([]byte{9}, 32)
	_, _, err = f.FinalHandoff(wrongParent)
	require.ErrorIs(t, err, ErrUTBBinding, "a QC of another parent")

	missing := f.block(6, 5)
	missing.Qc.VoteInfo.RoundNumber = 55
	_, ok, err = f.FinalHandoff(missing)
	require.Error(t, err, "an unknown parent is fetched, not guessed")
	require.False(t, ok)

	for name, change := range map[string]func(b *rctypes.BlockData){
		"a QC that commits nothing":        func(b *rctypes.BlockData) { b.Qc.LedgerCommitInfo = &types.UnicitySeal{Version: 1} },
		"a commit before the record":       func(b *rctypes.BlockData) { b.Qc.LedgerCommitInfo.RootChainRoundNumber = 3 },
		"a block of another epoch":         func(b *rctypes.BlockData) { b.Epoch = 2 },
		"a seal of another epoch":          func(b *rctypes.BlockData) { b.Qc.LedgerCommitInfo.Epoch = 2 },
		"the first block on an epoch root": func(b *rctypes.BlockData) { b.Qc, b.Anchor = nil, &rctypes.EpochAnchor{} },
	} {
		b := f.block(6, 5)
		change(b)
		_, ok, err := f.FinalHandoff(b)
		require.NoError(t, err, name)
		require.False(t, ok, name)
	}
}

// A certificate carries the endorsement exactly when a vote for its block does, whether or not the certificate itself commits.
func TestFinalBindingFollowsTheCertifiedBlock(t *testing.T) {
	f := newFinalStore(t)
	f.add(4, 3, f.commitRecord(4))
	f.add(5, 4)
	f.add(7, 5)
	entry := []byte("entry")
	var srcErr error
	b := NewUTBFinalBinding(f.Block, func(block *rctypes.BlockData) ([]byte, error) {
		if _, ok, err := f.FinalHandoff(block); err != nil || !ok {
			return nil, err
		}
		return entry, srcErr
	})
	endorsed := func(round uint64, unsigned []byte) *rctypes.QuorumCert {
		qc := f.qc(round)
		qc.UTB = &rctypes.UTBCertificate{Unsigned: unsigned}
		return qc
	}
	require.NoError(t, b(f.qc(4)))
	require.NoError(t, b(f.qc(5)), "the certificate that first commits the record carries no endorsement")
	require.ErrorIs(t, b(endorsed(5, entry)), ErrUTBBinding, "nor may it")
	require.NoError(t, b(endorsed(7, entry)), "a certificate after a gap commits nothing and carries the endorsement")
	require.ErrorIs(t, b(f.qc(7)), ErrUTBBinding, "and must")
	require.ErrorIs(t, b(endorsed(7, []byte("other"))), ErrUTBBinding)

	srcErr = errors.New("handoff body not available")
	require.ErrorIs(t, b(endorsed(7, entry)), ErrUTBBinding, "fails closed")
	unknown := f.qc(7)
	unknown.VoteInfo.RoundNumber = 70
	require.Error(t, b(unknown), "the certified block is recovered first")
	require.NotErrorIs(t, b(unknown), ErrUTBBinding)
}

// The certificate that carries the endorsement is durable, whole, before it is applied: a failure leaves it unapplied, and a crash right after the write
// finds it. The certificate that commits the handoff is not stored there, and of two endorsement certificates the first is kept.
func TestTheEndorsementCertificateIsDurableBeforeItIsApplied(t *testing.T) {
	f := newFinalStore(t)
	entry := []byte{1, 2, 3}
	f.SetUTBBinding(NewUTBFinalBinding(f.Block, func(b *rctypes.BlockData) ([]byte, error) {
		if _, ok, err := f.FinalHandoff(b); err != nil || !ok {
			return nil, err
		}
		return entry, nil
	}))
	fail := errors.New("disk full")
	var failing error = fail
	f.SetUTBRetention(func(qc *rctypes.QuorumCert) error {
		require.Less(t, f.GetHighQc().GetRound(), qc.GetRound(), "before the certificate is inserted")
		if failing != nil {
			return failing
		}
		return f.StoreHandoffEndorsement(qc)
	})
	endorsed := func(round uint64) *rctypes.QuorumCert {
		qc := f.qc(round)
		qc.Envelope = votesig.EnvelopeUTBFinal
		qc.UTB = &rctypes.UTBCertificate{Unsigned: entry, Signatures: map[string]hex.Bytes{"a": bytes.Repeat([]byte{byte(round)}, 65)}}
		return qc
	}
	f.add(4, 3, f.commitRecord(4))
	f.add(5, 4)
	_, err := f.ProcessQc(f.qc(5))
	require.NoError(t, err, "the commit of the handoff needs no endorsement")
	none, err := f.HandoffEndorsement(2)
	require.NoError(t, err)
	require.Nil(t, none)

	f.add(6, 5)
	first := endorsed(6)
	_, err = f.ProcessQc(first)
	require.ErrorIs(t, err, ErrUTBRetention)
	require.ErrorIs(t, err, fail)
	require.EqualValues(t, 5, f.GetHighQc().GetRound(), "the certificate is not applied")
	failing = nil
	_, err = f.ProcessQc(first)
	require.NoError(t, err)
	f.add(7, 6)
	bare, second := f.qc(7), endorsed(7)
	_, err = f.ProcessQc(second)
	require.NoError(t, err)

	got, err := f.HandoffEndorsement(2)
	require.NoError(t, err)
	want, err := types.Cbor.Marshal(second) // the store keeps what it is given last; which certificate is worth keeping is the manager's decision
	require.NoError(t, err)
	raw, err := types.Cbor.Marshal(got)
	require.NoError(t, err)
	require.Equal(t, want, raw)
	require.Error(t, f.StoreHandoffEndorsement(bare), "a certificate without the endorsement is not one")
}
