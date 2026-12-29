package storage

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

// sameCommitteeEpoch closes the epoch at closing and executes the first block of the next one, which has the same committee. parameters
// tells whether a parameter result started it.
func (f qualityFixture) sameCommitteeEpoch(t *testing.T, closing *ExecutedBlock, parameters bool) (qualityFixture, *ExecutedBlock) {
	t.Helper()
	f.commit(t, closing)
	old, epoch := closing.ShardState.States[f.key], closing.BlockData.Epoch+1
	next, past := f, map[uint64]*types.PartitionDescriptionRecord{f.conf.Epoch: f.conf}
	conf := *f.conf
	conf.Epoch++
	next.conf = &conf
	before, was := f.orch.past, f.orch.parameters
	next.orch = mockOrchestration{
		shardConfigs: func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
			return map[types.PartitionShardID]*types.PartitionDescriptionRecord{f.key: &conf}, nil
		},
		identities: f.orch.identities,
		past: func(e uint64) (*types.PartitionDescriptionRecord, []assignment.Identity) {
			if c := past[e]; c != nil {
				return c, f.ids
			}
			if before != nil {
				return before(e)
			}
			return nil, nil
		},
		parameters: func(e uint64) bool { return e == conf.Epoch && parameters || e < conf.Epoch && was != nil && was(e) },
	}
	tr, err := candidateTechnicalRecord(old, &conf, crypto.SHA256, assignment.Candidate{Identities: f.ids, Parameters: parameters})
	require.NoError(t, err)
	hash, err := tr.Hash()
	require.NoError(t, err)

	slot := closing.GetRound() + 5
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: epoch - 1, Attempt: 1, OrderedRound: closing.GetRound(), ActivationRound: slot + 1, Kind: "commit",
		PredecessorBodyID: make([]byte, 32), FrozenID: make([]byte, 32), NextBodyID: bytes.Repeat([]byte{1}, 32), SuccessorTRHash: hash}
	anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{2}, 32), Epoch: epoch, Slot: slot, StateRoot: closing.RootHash}
	parent := *closing
	parent.BlockData = &rctypes.BlockData{Epoch: epoch, Round: slot, Anchor: anchor}
	control := *closing.ShardState.Control
	control.Phase, control.OrderedRound, control.RecordBytes = "committed", closing.GetRound(), record.Bytes()
	parent.ShardState.Control = &control
	installed, _, err := advanceShardConfigurationWith(old, &conf, crypto.SHA256, (*ShardInfo).resetTrustBase, f.ids)
	require.NoError(t, err)
	idle := *closing.ShardState.Control
	idle.Epoch, idle.Pos = epoch, rootrecords.NewState(epoch, slot+1).Bytes()
	state := ShardStates{Control: &idle, States: map[types.PartitionShardID]*ShardInfo{f.key: installed}, Changed: ShardSet{}}
	block := &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: epoch, Round: slot + 1, Timestamp: closing.BlockData.Timestamp + 5, Anchor: anchor,
		Author: f.leader(0), Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}
	configs, err := next.orch.ShardConfigs(slot + 1)
	require.NoError(t, err)
	step, err := startQuality(&parent, block, &state, configs, next.orch, true, false, next)
	require.NoError(t, err)
	state.Leader.Service = step.state.Encode()
	first := &ExecutedBlock{BlockData: block, HashAlgo: crypto.SHA256, ShardState: state}
	ut, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	first.RootHash = ut.RootHash()

	// The first block replays from the anchor, and a restarted root accepts its state. The other kind of epoch would be refused in both.
	require.NoError(t, replayQualityChild(&parent, first, next.orch, next))
	require.NoError(t, validateQualityState(state, block, configs, next.orch))
	other := next.orch
	other.parameters = func(e uint64) bool { return next.orch.parameters(e) != (e == conf.Epoch) }
	require.ErrorIs(t, replayQualityChild(&parent, first, other, next), ErrAssignmentHistory)
	if parameters {
		require.ErrorIs(t, validateQualityState(state, block, configs, other), quality.ErrMismatch)
	}
	return next, first
}

func (f qualityFixture) summary(t *testing.T, b *ExecutedBlock) quality.Summary {
	t.Helper()
	pair, err := executingQualityPair(b.ShardState.States[f.key])
	require.NoError(t, err)
	return pair.Current().Summary
}

// restarted is the block as a restarted root and a root that starts from its checkpoint read it.
func (f qualityFixture) restarted(t *testing.T, b *ExecutedBlock) *ExecutedBlock {
	t.Helper()
	raw, err := types.Cbor.Marshal(b)
	require.NoError(t, err)
	var stored ExecutedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &stored))
	require.NoError(t, initBlock(&stored, f.orch))
	return &stored
}

// A parameter result starts an epoch with the same committee. Its first summary is the closing one and the windows go on.
func TestWindowsContinue(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	dead := f.ids[2]
	f.dead = map[string]bool{dead.RootNodeID: true}
	closing := f.first(t)
	for closing.GetRound() < 30 {
		closing = f.turn(t, closing, dead.EVMNodeID)
	}
	last := f.summary(t, closing)
	require.NotZero(t, last.Samples)
	rootSlot, evmSlot := closing.ShardState.qualityLive.Slots()

	next, first := f.sameCommitteeEpoch(t, closing, true)
	carried := next.summary(t, first)
	want := last
	want.RootEpoch, want.ShardEpoch = 2, 2
	require.Equal(t, want, carried)
	old, si := closing.ShardState.States[f.key], first.ShardState.States[f.key]
	require.Equal(t, old.TR.Round+1, si.TR.Round)
	require.Zero(t, si.Stat.Blocks, "the counters begin anew")
	seat, err := si.evmOrder.AtRound(si.AssignmentStart, si.TR.Round)
	require.NoError(t, err)
	require.Equal(t, seat.NodeID, si.TR.Leader, "the first turn goes by the plain order")
	r, e := first.ShardState.qualityLive.Slots()
	require.Equal(t, rootSlot+1, r)
	require.Equal(t, evmSlot, e)

	// The epoch goes on from there, also on a restarted root.
	b, cold := first, next.restarted(t, first)
	for range 20 {
		b, cold = next.turn(t, b, dead.EVMNodeID), next.turn(t, cold, dead.EVMNodeID)
		require.Equal(t, b.RootHash, cold.RootHash)
		cold = next.restarted(t, b)
	}
	require.Greater(t, next.summary(t, b).Samples, last.Samples)

	// Any other result with the same committee still opens empty windows.
	other, first := f.sameCommitteeEpoch(t, closing, false)
	require.Zero(t, other.summary(t, first).Samples)
	require.Zero(t, other.summary(t, first).ObservationRound)
}

// Epochs much shorter than a window, one parameter result after the other, leave the same observations as one long epoch.
func TestRepeatedParameterEpochsKeepObservations(t *testing.T) {
	const perEpoch = 6 // of the 40 samples in a full window
	f := newQualityFixture(t, 5, "1")
	dead := f.ids[2]
	f.dead = map[string]bool{dead.RootNodeID: true}
	b := f.first(t)
	samples := uint16(0)
	for epoch := range 12 {
		if epoch > 0 {
			f, b = f.sameCommitteeEpoch(t, b, true)
			require.EqualValues(t, samples, f.summary(t, b).Samples, "epoch %d", epoch)
		}
		for range perEpoch {
			b = f.turn(t, b, dead.EVMNodeID)
		}
		now := f.summary(t, b).Samples
		require.GreaterOrEqual(t, now, samples)
		samples = now
	}
	require.EqualValues(t, 40, samples, "a full window")
}

// The member died before the parameter epoch. All that the election needs to call it silent is in the first summary of the epoch and stays there.
func TestRemovalDecidedAfterParameterEpoch(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	dead := f.ids[2]
	b := f.first(t)
	f.dead = map[string]bool{dead.RootNodeID: true}
	silent := func(s quality.Summary) bool { // as the registry classifies it: a full window without a vote, a root turn or a block
		row := s.Rows[2]
		return s.Samples == 40 && row.Inclusions == 0 && row.RootSuccesses == 0 && row.EVMSuccesses == 0 && row.EVMTurns >= 4
	}
	f.order = func(offset uint64) int { // the dead member collects nothing
		alive := make([]int, 0, 4)
		for i, m := range f.root.Members {
			if m.NodeID != dead.RootNodeID {
				alive = append(alive, i)
			}
		}
		return alive[offset%4]
	}
	for i := 0; !silent(f.summary(t, b)); i++ {
		require.Less(t, i, 200)
		b = f.turn(t, b, dead.EVMNodeID)
	}
	for range 3 {
		f, b = f.sameCommitteeEpoch(t, b, true)
		require.True(t, silent(f.summary(t, b)), "the first summary decides")
		b = f.turn(t, b, dead.EVMNodeID)
		require.True(t, silent(f.summary(t, b)), "so does the next one")
	}
	f, b = f.sameCommitteeEpoch(t, b, false)
	require.False(t, silent(f.summary(t, b)))
}
