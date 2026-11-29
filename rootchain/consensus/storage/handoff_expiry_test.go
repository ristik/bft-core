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
