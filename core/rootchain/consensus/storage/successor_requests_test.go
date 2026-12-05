package storage

import (
	"bytes"
	"crypto"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// fakeSuccessorRequests serves a fixed chain for the projected epoch, as the runtime's history would derive it.
type fakeSuccessorRequests struct {
	network uint64
	chain   *RequestChain
	err     error
	asked   []ProjectedEpoch
}

func (f *fakeSuccessorRequests) Network() uint64 { return f.network }
func (f *fakeSuccessorRequests) Version() uint64 { return fxVersion }
func (f *fakeSuccessorRequests) ProjectedRequestChain(types.PartitionID, types.ShardID, ProjectedEpoch) (*RequestChain, error) {
	return f.chain, f.err
}

// At H the final check resolves, for every shard, the view the requests of the successor's second round are judged under, from the chain
// through the projected epoch and the shard's actual parent: the first block of the epoch, executed (#1511 final review B2). A parent that is
// not the state the chain names for the shard is refused before any root votes, and so is a history of another network, a shard whose chain
// cannot be derived, and a root without a history. A shard that has no certificate has no parent to bind a view to; its chain is still derived.
func TestTheFinalCheckBindsTheSuccessorsRequestViewToTheActualParent(t *testing.T) {
	s := newScenario(t, []uint64{6, 1, 1, 1}, []uint64{1, 6, 1, 1}, nil)
	key := types.PartitionShardID{PartitionID: 1, ShardID: types.ShardID{}.Key()}
	chain, err := NewRequestChain(fxNetwork, s.anchor, s.succ)
	require.NoError(t, err)
	tip := ProjectedEpoch{epoch: 4, start: fxActivate, bodyID: [32]byte(fxBody1)}
	blocks := func(parent *ShardInfo) (*ExecutedBlock, *ExecutedBlock) {
		old := &ExecutedBlock{ShardState: ShardStates{States: map[types.PartitionShardID]*ShardInfo{key: s.parent}}}
		first := &ExecutedBlock{HashAlgo: crypto.SHA256, ShardState: ShardStates{States: map[types.PartitionShardID]*ShardInfo{key: parent}},
			BlockData: &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: 4, Round: fxActivate, Timestamp: fxTimestamp,
				Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}}
		return old, first
	}
	check := func(src SuccessorRequestHistory, parent *ShardInfo) error {
		old, first := blocks(parent)
		return checkSuccessorRequests(src, tip, old, first, crypto.SHA256)
	}
	history := &fakeSuccessorRequests{network: fxNetwork, chain: chain}
	require.NoError(t, check(history, s.installed(0)), "the installed successor is the state the chain names")

	other := s.installed(0)
	other.ShardConfHash = bytes.Repeat([]byte{0xEE}, 32)
	require.ErrorIs(t, check(history, other), quorumweight.ErrRequestContext, "a parent under another configuration")
	ahead := s.installed(0)
	ahead.TR.Epoch++
	require.ErrorIs(t, check(history, ahead), ErrAssignmentHistory, "a parent of a shard epoch the chain does not hold")

	require.ErrorIs(t, check(&fakeSuccessorRequests{network: fxNetwork + 1, chain: chain}, s.installed(0)), quorumweight.ErrRequestContext,
		"a history of another network")
	underived := errors.New("no chain")
	require.ErrorIs(t, check(&fakeSuccessorRequests{network: fxNetwork, err: underived}, s.installed(0)), underived)
	require.ErrorIs(t, check(nil, s.installed(0)), ErrAssignmentHistory, "a root without a history cannot judge H")

	uncertified := s.installed(0)
	uncertified.LastCR = nil
	require.NoError(t, check(history, uncertified), "no certified parent to bind a view to")
	require.ErrorIs(t, check(&fakeSuccessorRequests{network: fxNetwork, err: underived}, uncertified), underived, "its chain is derived all the same")

	old, first := blocks(s.installed(0))
	first.ShardState.States[types.PartitionShardID{PartitionID: 77, ShardID: types.ShardID{}.Key()}] = s.installed(0)
	require.NoError(t, checkSuccessorRequests(history, tip, old, first, crypto.SHA256), "a partition the handoff adds is installed with its own anchor")
}
