package checkpoint

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrState: the executed state cannot give a descriptor. A Prepare, Freeze or H that would leave such a state is refused before it is ordered.
var ErrState = errors.New("utb checkpoint: the state names no checkpoint")

// ProfileOfConfig is the profile of a chain pinned to the tuple: Checkpoint for the amended revision 4, IntentSummary for every other tuple, whose
// successor entries carry the body's state summary as they always did. The tuple comes from the deployment's pin, never from an entry or a peer.
func ProfileOfConfig(c q3format.ProtocolConfig) Profile {
	if c.Checkpoint() {
		return Checkpoint
	}
	return IntentSummary
}

// State is what a descriptor reads from the executed state at the ordered handoff record H: the record, the Unicity tree root of that state, and the
// sole EVM shard's leaf (its configuration hash as the state stores it and its input record). The later blocks of the state-preserving suffix hold the same
// state, so a later seal gives the same State.
type State struct {
	Record       handoffstate.OrderedHandoffRecord
	FrozenParent []byte // the control state's frozen parent: the block N whose input record the shard's leaf must hold
	Root         []byte // the Unicity tree root of the state at H
	Partition    types.PartitionID
	Shard        types.ShardID
	ConfHash     []byte // the configuration hash stored in the shard's state at H
	IR           *types.InputRecord
}

// CheckShard is the check of the state fields alone, for Prepare and Freeze: the selected shard and its certified nonempty input record can be
// encoded in a descriptor. It needs neither the previous entry nor H's rounds.
func CheckShard(partition types.PartitionID, shard types.ShardID, confHash []byte, ir *types.InputRecord) error {
	if err := ir.IsValid(); err != nil {
		return fmt.Errorf("%w: %w: input record: %w", ErrState, ErrValue, err)
	}
	for _, f := range []struct {
		name string
		b    []byte
	}{{"shard configuration hash", confHash}, {"block hash", ir.BlockHash}, {"state root", ir.Hash}} {
		if len(f.b) != hashLen {
			return fmt.Errorf("%w: %w: %s is %d bytes", ErrState, ErrLength, f.name, len(f.b))
		}
	}
	d := Descriptor{Partition: uint64(partition), ShardID: shard.Bytes(), ShardRound: ir.RoundNumber, Timestamp: ir.Timestamp}
	if err := d.validateShard(); err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	return nil
}

// Check is the feasibility of the descriptor of this state with H's actual rounds, before any root votes for H: everything but the predecessor link,
// which is the finalized entry of the outgoing epoch and not part of the state.
func (s State) Check() error {
	if err := CheckShard(s.Partition, s.Shard, s.ConfHash, s.IR); err != nil {
		return err
	}
	if _, err := s.descriptor([hashLen]byte{1}); err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	return nil
}

// Descriptor is the descriptor of this state extending the entry with ID previous.
func (s State) Descriptor(previous [hashLen]byte) (Descriptor, error) {
	if previous == ([hashLen]byte{}) {
		return Descriptor{}, fmt.Errorf("%w: a genesis entry has no checkpoint: the previous entry id is zero", ErrValue)
	}
	return s.descriptor(previous)
}

func (s State) descriptor(previous [hashLen]byte) (Descriptor, error) {
	if s.IR == nil || len(s.FrozenParent) != hashLen || !bytes.Equal(s.IR.BlockHash, s.FrozenParent) {
		return Descriptor{}, fmt.Errorf("%w: the input record does not certify the frozen parent", ErrState)
	}
	return New(previous, s.Record, s.Root, s.Partition, s.Shard, s.ConfHash, s.IR)
}

// Successor is the one builder of the unsigned successor entry: the voter before it votes for H or a block of its suffix, the final endorsement, the check
// of a certificate, the later-seal path and the root and boundary installers all call it, so they derive the same bytes. facts are the successor's from
// the body and the record (utb.FromWeightSet, FromBodyV2 or FromProjection); prev is the finalized entry of the outgoing epoch.
//
// On a chain of the Checkpoint profile StateHash is the hash of the descriptor of state, which is required, and the entry's start is H's activation round;
// on any other chain state is ignored and the facts are built as they always were.
func Successor(profile Profile, prev *types.RootTrustBaseV2, facts utb.SuccessorFacts, state *State) (*types.RootTrustBaseV2, error) {
	if profile != Checkpoint {
		return utb.BuildUnsigned(prev, facts)
	}
	if prev == nil || state == nil {
		return nil, fmt.Errorf("%w: a checkpoint entry needs its predecessor and the state at H", ErrState)
	}
	r := state.Record
	switch {
	case r.Network != facts.Network || r.Epoch != prev.Epoch || facts.Epoch != r.Epoch+1:
		return nil, fmt.Errorf("%w: the record is of network %d epoch %d, the successor of network %d epoch %d after %d", ErrState, r.Network, r.Epoch,
			facts.Network, facts.Epoch, prev.Epoch)
	case facts.EpochStart != r.ActivationRound:
		return nil, fmt.Errorf("%w: the successor starts at %d, H activates at %d", ErrState, facts.EpochStart, r.ActivationRound)
	}
	id, err := prev.EntryID()
	if err != nil {
		return nil, err
	}
	d, err := state.Descriptor(id)
	if err != nil {
		return nil, err
	}
	hash, err := d.Hash()
	if err != nil {
		return nil, err
	}
	facts.StateHash = hash[:]
	return utb.BuildUnsigned(prev, facts)
}

// Leaf is one shard leaf of the state at H, with the partition type its configuration for H's round names.
type Leaf struct {
	Partition types.PartitionID
	Shard     types.ShardID
	Type      types.PartitionTypeID
	ConfHash  []byte
	IR        *types.InputRecord
}

// Select is the State of the leaves of the state at H: the sole shard of the EVM partition type, whose input record must certify the frozen parent. Both
// the executed state and a verified snapshot of it go through here, so they select alike.
func Select(record handoffstate.OrderedHandoffRecord, frozenParent, root []byte, leaves []Leaf) (State, error) {
	var evm *Leaf
	for i := range leaves {
		if leaves[i].Type != EVMPartitionType {
			continue
		}
		if evm != nil {
			return State{}, fmt.Errorf("%w: more than one EVM shard", ErrState)
		}
		evm = &leaves[i]
	}
	if evm == nil {
		return State{}, fmt.Errorf("%w: no EVM shard", ErrState)
	}
	if evm.IR == nil || len(frozenParent) != hashLen || !bytes.Equal(evm.IR.BlockHash, frozenParent) {
		return State{}, fmt.Errorf("%w: the EVM shard does not present the frozen parent", ErrState)
	}
	return State{Record: record, FrozenParent: bytes.Clone(frozenParent), Root: bytes.Clone(root), Partition: evm.Partition, Shard: evm.Shard,
		ConfHash: bytes.Clone(evm.ConfHash), IR: evm.IR}, nil
}
