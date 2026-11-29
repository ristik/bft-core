package storage

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/vrrules"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestHandoffExpiryRoundBoundaries(t *testing.T) {
	const budget = vrrules.FreezeCommitExpiryRounds
	const prepared = uint64(math.MaxUint64 - PrepareActivationFloorRounds)
	zeros, body, frozen := make([]byte, 32), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	prepare := evmroot.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "prepare", OrderedRound: prepared, ActivationRound: math.MaxUint64,
		PredecessorBodyID: zeros, NextBodyID: body, FrozenID: zeros, SuccessorTRHash: zeros}
	control := &evmroot.ControlState{Network: 5, Epoch: 1, Phase: "prepared", OrderedRound: prepared,
		PredecessorBodyID: zeros, RecordBytes: prepare.Bytes(), FrozenParent: frozen, CommitDeadlineRounds: budget}
	for _, tc := range []struct {
		freeze uint64
		want   uint64
	}{
		{10, 35},
		{math.MaxUint64 - budget - 2, math.MaxUint64 - 1},
		{math.MaxUint64 - budget - 1, 0},
		{math.MaxUint64 - budget, 0},
		{math.MaxUint64 - budget + 1, 0},
	} {
		expiry, err := commitExpiryRound(tc.freeze, budget)
		require.Equal(t, tc.want, expiry)
		if tc.want == 0 {
			require.ErrorIs(t, err, ErrHandoffExpiryRound)
		} else {
			require.NoError(t, err)
		}
		if tc.freeze > prepared {
			freeze := prepare
			freeze.Kind, freeze.OrderedRound, freeze.FrozenID = "freeze", tc.freeze, frozen
			endorsed, err := applyHandoffRecord(control, freeze.Bytes(), 5, 1, tc.freeze, movingParentAuthority{parent: &frozen}, nil)
			if tc.want == 0 {
				require.ErrorIs(t, err, ErrHandoffExpiryRound)
				require.Nil(t, endorsed)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, endorsed.CommitExpiryRound)
			}
			require.Equal(t, "prepared", control.Phase)
		}
	}
}

func TestHandoffExpiryAuthorityAndVectors(t *testing.T) {
	f := newAuthorizedFixture(t)
	freeze := f.record("freeze", 3, 0)
	freeze.ActivationRound = 40
	const network, epoch, expiry = 5, 1, 28
	parent := &evmroot.ControlState{Network: network, Epoch: epoch, Phase: "endorsed", OrderedRound: 3,
		PredecessorBodyID: freeze.PredecessorBodyID, RecordBytes: freeze.Bytes(),
		FrozenParent: bytes.Repeat([]byte{5}, 32), PreviousDigest: bytes.Repeat([]byte{9}, 32),
		CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: expiry}
	auth := f.store.handoffAuth
	record, proof, err := HandoffExpiryAbort(parent, expiry)
	require.NoError(t, err)
	// The companion's version and exact Freeze record ID are covered by its canonical CBOR bytes.
	require.Equal(t, "83781c554e49434954595f48414e444f46465f4558504952595f41424f5254015820"+hex.EncodeToString(freeze.ID()), hex.EncodeToString(proof))
	parsed, err := decodeOrderedRecord(record)
	require.NoError(t, err)
	require.Equal(t, freeze.FrozenID, parsed.FrozenID)
	require.Equal(t, "abort", parsed.Kind)

	early := parsed
	early.OrderedRound--
	_, err = applyHandoffRecord(parent, early.Bytes(), network, epoch, early.OrderedRound, auth, proof)
	require.ErrorIs(t, err, ErrHandoffRecord, "expiry proof cannot replace early old-set signatures")
	early.FrozenID = make([]byte, 32)
	signatures := f.abortCompanion(t, early, "old-a", "old-b", "old-c")
	signed, err := applyHandoffRecord(parent, early.Bytes(), network, epoch, early.OrderedRound, auth, signatures)
	require.NoError(t, err)
	require.Equal(t, "signed_abort", HandoffTerminalOutcome(signed))
	require.EqualValues(t, 2, signed.ProtectedBlocks)
	_, err = applyHandoffRecord(parent, record, network, epoch, expiry, auth, signatures)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired, "the expiry carrier has one canonical authorization")
	wrong := parsed
	wrong.Attempt++
	_, err = applyHandoffRecord(parent, wrong.Bytes(), network, epoch, expiry, auth, proof)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired)
	other := *parent
	freeze.FrozenID = bytes.Repeat([]byte{0xb0}, 32)
	other.RecordBytes = freeze.Bytes()
	otherRecord, _, err := HandoffExpiryAbort(&other, expiry)
	require.NoError(t, err)
	_, err = applyHandoffRecord(&other, otherRecord, network, epoch, expiry, auth, proof)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired, "the correct Abort still requires its own Freeze ID")

	next, err := applyHandoffRecord(parent, record, network, epoch, expiry, auth, proof)
	require.NoError(t, err)
	require.NoError(t, validateControl(next))
	require.Equal(t, "expiry_abort", HandoffTerminalOutcome(next))
	require.EqualValues(t, 2, next.ProtectedBlocks)
	require.Equal(t, "84011818181c02", hex.EncodeToString(next.Bytes()[len(next.Bytes())-7:]),
		"the versioned control extension commits N=24, first expiry 28 and two protected blocks")
	raw, err := types.Cbor.Marshal(next)
	require.NoError(t, err)
	var restored evmroot.ControlState
	require.NoError(t, types.Cbor.Unmarshal(raw, &restored))
	require.Equal(t, next.Digest(), restored.Digest())
	restored.ProtectedBlocks--
	require.NotEqual(t, next.Digest(), restored.Digest())
	restored.ProtectedBlocks = 3
	require.ErrorIs(t, validateControl(&restored), ErrControlCheckpoint)
}

// A legacy endorsed attempt (no deadline selected at its Prepare) keeps the signed-Abort rule however late the Abort is ordered: the
// real verifier refuses the expiry companion in place of the old-set signatures, an ordinary extension and a late H stay valid, and a
// signed Abort opens no protected interval.
func TestLegacyEndorsedRefusesExpiryCompanion(t *testing.T) {
	f := newAuthorizedFixture(t)
	freeze := f.record("freeze", 3, 0)
	freeze.ActivationRound = 40
	const network, epoch = 5, 1
	parent := &evmroot.ControlState{Network: network, Epoch: epoch, Phase: "endorsed", OrderedRound: 3,
		PredecessorBodyID: freeze.PredecessorBodyID, RecordBytes: freeze.Bytes(),
		FrozenParent: bytes.Repeat([]byte{5}, 32), PreviousDigest: bytes.Repeat([]byte{9}, 32)}
	require.NoError(t, validateControl(parent))
	late := 3 + 10*vrrules.FreezeCommitExpiryRounds
	require.False(t, EndorsedHandoffExpired(parent, late))
	_, _, err := HandoffExpiryAbort(parent, late)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired)
	abort := freeze
	abort.Kind, abort.OrderedRound, abort.SuccessorTRHash = "abort", late, make([]byte, 32)
	proof, err := types.Cbor.Marshal([]any{"UNICITY_HANDOFF_EXPIRY_ABORT", uint64(1), freeze.ID()})
	require.NoError(t, err)
	_, err = applyHandoffRecord(parent, abort.Bytes(), network, epoch, late, f.store.handoffAuth, proof)
	require.ErrorIs(t, err, ErrHandoffRecord)
	require.NotErrorIs(t, err, ErrHandoffExpiryRequired)
	commit := freeze
	commit.Kind, commit.OrderedRound, commit.SuccessorTRHash = "commit", late, bytes.Repeat([]byte{4}, 32)
	commit.ActivationRound = late + 8 // A* = max(Freeze activation, H round + 8)
	committed, err := applyHandoffRecord(parent, commit.Bytes(), network, epoch, late, f.store.handoffAuth, nil)
	require.NoError(t, err, "a legacy H may be ordered past F+24")
	require.Equal(t, "commit", HandoffTerminalOutcome(committed))
	signed, err := applyHandoffRecord(parent, abort.Bytes(), network, epoch, late, f.store.handoffAuth, f.abortCompanion(t, abort, "old-a", "old-b", "old-c"))
	require.NoError(t, err)
	require.Equal(t, "signed_abort", HandoffTerminalOutcome(signed))
	require.Zero(t, signed.ProtectedBlocks)
	require.Zero(t, signed.CommitDeadlineRounds)
}

// Only a committed H yields the outgoing UTB endorsement (committedRecord is the one source of UTBSuccessor.Entry and of the handoff
// checkpoint): the expiry Abort and its protected ordinary children yield none, and the in-time H sibling of the same Freeze yields
// exactly its own record once.
func TestExpiryAbortYieldsNoSuccessorEntry(t *testing.T) {
	f := newAuthorizedFixture(t)
	freeze := f.record("freeze", 3, 0)
	freeze.ActivationRound = 40
	const network, epoch, expiry = 5, 1, 28
	parent := &evmroot.ControlState{Network: network, Epoch: epoch, Phase: "endorsed", OrderedRound: 3,
		PredecessorBodyID: freeze.PredecessorBodyID, RecordBytes: freeze.Bytes(),
		FrozenParent: bytes.Repeat([]byte{5}, 32), PreviousDigest: bytes.Repeat([]byte{9}, 32),
		CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: expiry}
	record, proof, err := HandoffExpiryAbort(parent, expiry)
	require.NoError(t, err)
	aborted, err := applyHandoffRecord(parent, record, network, epoch, expiry, f.store.handoffAuth, proof)
	require.NoError(t, err)
	for left := uint64(2); ; left-- {
		c := *aborted
		c.ProtectedBlocks = left
		_, ok := committedRecord(&ExecutedBlock{ShardState: ShardStates{Control: &c}})
		require.False(t, ok, "protected %d", left)
		if left == 0 {
			break
		}
	}
	h := freeze
	h.Kind, h.OrderedRound, h.SuccessorTRHash = "commit", expiry-1, bytes.Repeat([]byte{4}, 32)
	committed, err := applyHandoffRecord(parent, h.Bytes(), network, epoch, expiry-1, f.store.handoffAuth, nil)
	require.NoError(t, err)
	got, ok := committedRecord(&ExecutedBlock{ShardState: ShardStates{Control: committed}})
	require.True(t, ok)
	require.Equal(t, h.ID(), got.ID())
	require.EqualValues(t, expiry, committed.CommitExpiryRound, "the committed H keeps its deadline for checkpoint validation")
	require.NoError(t, validateControl(committed))
}
