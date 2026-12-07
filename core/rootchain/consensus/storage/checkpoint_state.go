package storage

import (
	"bytes"
	"errors"
	"fmt"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrCheckpointState refuses a Prepare, Freeze or final handoff record H of a chain of the checkpoint profile whose state could not give the checkpoint
// descriptor of the successor entry (docs/design/utb-checkpoint-v2.md §2). It is checked before the point of no return: after H nothing can abort.
var ErrCheckpointState = errors.New("the handoff's state cannot give the checkpoint of the successor trust-base entry")

// checkpointRules is a V3 rule set that knows whether its chain's successor entries commit to the checkpoint descriptor (q3active.FreezeRules).
type checkpointRules interface{ Checkpoint() bool }

// checkpointProfile reports whether the committee's chain is of the amended revision 4 (q3format.ProtocolConfig.Checkpoint), by its pinned tuple.
func checkpointProfile(a handoffAuthority) bool {
	v3 := v3RulesOf(a)
	if v3 == nil || !v3.Derived() {
		return false
	}
	c, ok := v3.(checkpointRules)
	return ok && c.Checkpoint()
}

// CheckpointProfile reports whether this store's chain is of the checkpoint profile.
func (x *BlockStore) CheckpointProfile() bool { return checkpointProfile(x.handoffAuth) }

// checkPrepareCheckpoint is the state-field check of a Prepare or Freeze on a chain of the checkpoint profile: the designated EVM shard and its certified
// nonempty input record can be encoded in a descriptor. It needs neither the previous entry nor H's rounds.
func checkPrepareCheckpoint(states map[types.PartitionShardID]*ShardInfo, key types.PartitionShardID) error {
	si := states[key]
	if si == nil {
		return fmt.Errorf("%w: no state of the EVM shard %s", ErrCheckpointState, key)
	}
	if err := checkpoint.CheckShard(key.PartitionID, si.ShardID, si.ShardConfHash, si.IR); err != nil {
		return errors.Join(ErrCheckpointState, err)
	}
	return nil
}

// checkFreezeCheckpoint is the Freeze's check on a chain of the checkpoint profile: frozen, the shard the bound parent identifies, is the sole EVM shard of
// the configurations (frozenEVMShard, Prepare's selector, which refuses a second one), and its state fields can be encoded in a descriptor.
func checkFreezeCheckpoint(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, frozen types.PartitionShardID) error {
	sole, found, err := frozenEVMShard(state, configs)
	switch {
	case err != nil:
		return fmt.Errorf("%w: more than one EVM shard: %w", ErrCheckpointState, err)
	case !found || sole != frozen:
		return fmt.Errorf("%w: the frozen shard %s is not the sole EVM shard", ErrCheckpointState, frozen)
	}
	return checkPrepareCheckpoint(state.States, frozen)
}

// checkpointStateOf is the checkpoint state of an executed block that holds the committed handoff record: the record, the frozen parent and the root of
// the block, and the sole EVM shard of the configurations for H's round. The blocks of H's state-preserving suffix give the same state.
func checkpointStateOf(block *ExecutedBlock, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) (checkpoint.State, error) {
	record, ok := committedRecord(block)
	if !ok {
		return checkpoint.State{}, fmt.Errorf("%w: the block holds no committed handoff record", ErrCheckpointState)
	}
	leaves := make([]checkpoint.Leaf, 0, len(block.ShardState.States))
	for key, si := range block.ShardState.States {
		if si == nil {
			continue
		}
		leaf := checkpoint.Leaf{Partition: key.PartitionID, Shard: si.ShardID, ConfHash: si.ShardConfHash, IR: si.IR}
		if conf := configs[key]; conf != nil {
			leaf.Type = conf.PartitionTypeID
		}
		leaves = append(leaves, leaf)
	}
	state, err := checkpoint.Select(record, block.ShardState.Control.FrozenParent, block.RootHash, leaves)
	if err != nil {
		return checkpoint.State{}, errors.Join(ErrCheckpointState, err)
	}
	return state, nil
}

// HandoffState is the checkpoint state of the locally executed block of round with state root rootHash, which must hold the committed handoff record: H
// or a block of its suffix. The configurations are those for H's round, from this root's orchestration.
func (x *BlockStore) HandoffState(round uint64, rootHash []byte) (checkpoint.State, error) {
	block, err := x.tree().FindBlock(round)
	if err != nil {
		return checkpoint.State{}, err
	}
	if block == nil || !bytes.Equal(block.RootHash, rootHash) {
		return checkpoint.State{}, fmt.Errorf("%w: round %d is not the executed block of state %X", ErrCheckpointState, round, rootHash)
	}
	record, ok := committedRecord(block)
	if !ok {
		return checkpoint.State{}, fmt.Errorf("%w: round %d holds no committed handoff record", ErrCheckpointState, round)
	}
	configs, err := x.orchestration.ShardConfigs(record.OrderedRound)
	if err != nil {
		return checkpoint.State{}, err
	}
	return checkpointStateOf(block, configs)
}

// SnapshotCheckpointState is the checkpoint state of a verified handoff snapshot (the committed block of an activation package, which
// handoffdelivery.VerifySnapshot has checked against the verified commit's root): the installers' source of the H data. configs are the installing
// root's configurations for H's round.
func SnapshotCheckpointState(head *abdrc.CommittedBlock, record handoffstate.OrderedHandoffRecord, root []byte,
	configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) (checkpoint.State, error) {
	if head == nil || head.Control == nil {
		return checkpoint.State{}, fmt.Errorf("%w: no snapshot of the state at H", ErrCheckpointState)
	}
	leaves := make([]checkpoint.Leaf, 0, len(head.ShardInfo))
	for _, si := range head.ShardInfo {
		leaf := checkpoint.Leaf{Partition: si.Partition, Shard: si.Shard, ConfHash: si.ShardConfHash, IR: si.IR}
		if conf := configs[types.PartitionShardID{PartitionID: si.Partition, ShardID: si.Shard.Key()}]; conf != nil {
			leaf.Type = conf.PartitionTypeID
		}
		leaves = append(leaves, leaf)
	}
	state, err := checkpoint.Select(record, head.Control.FrozenParent, root, leaves)
	if err != nil {
		return checkpoint.State{}, errors.Join(ErrCheckpointState, err)
	}
	return state, nil
}
