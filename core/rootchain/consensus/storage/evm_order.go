package storage

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

// EVM assignments use stable staking identities. Aggregator shards retain their own selector.
func usesEVMOrder(conf *types.PartitionDescriptionRecord) bool {
	return conf != nil && conf.PartitionTypeID == epochtrust.EVMPartitionTypeID
}

func evmOrderIdentities(conf *types.PartitionDescriptionRecord, history any) ([]assignment.Identity, error) {
	if !usesEVMOrder(conf) || len(conf.Validators) == 1 {
		return nil, nil
	}
	if _, embedded := conf.PartitionParams[EVMStakingIDsParam]; embedded && !epochtrust.CouplingRequired(conf) {
		return IndependentEVMIdentities(conf)
	}
	source, ok := history.(identityHistory)
	if !ok {
		return nil, ErrAssignmentHistory
	}
	ids, _, err := source.AcknowledgedIdentities(conf.PartitionID, conf.ShardID, conf.Epoch)
	return ids, err
}

func newEVMOrder(conf *types.PartitionDescriptionRecord, ids []assignment.Identity) (*evmorder.Order, error) {
	var upper [24]byte
	if len(conf.Validators) == 1 && len(ids) == 0 {
		// With one seat there is exactly one possible ordering.
		if conf.Validators[0] == nil {
			return nil, ErrAssignmentHistory
		}
		return evmorder.Singleton(conf.Validators[0].NodeID)
	}
	if len(ids) != len(conf.Validators) {
		return nil, ErrAssignmentHistory
	}
	validators := make(map[string]*types.NodeInfo, len(conf.Validators))
	for _, v := range conf.Validators {
		if v == nil {
			return nil, ErrAssignmentHistory
		}
		validators[v.NodeID] = v
	}
	seats := make([]evmorder.Seat, len(ids))
	for i, id := range ids {
		v := validators[id.EVMNodeID]
		if len(id.StakingID) != 32 || !bytes.Equal(id.StakingID[:24], upper[:]) || v == nil || v.Stake != id.Weight || !bytes.Equal(v.SigKey, id.EVMKey) {
			return nil, ErrAssignmentHistory
		}
		seats[i] = evmorder.Seat{ID: binary.BigEndian.Uint64(id.StakingID[24:]), NodeID: id.EVMNodeID}
	}
	return evmorder.New(conf.PartitionID, conf.ShardID, conf.Epoch, seats)
}

// bindEVMOrder derives the immutable order from authenticated identity history.
// Restoration must already carry its committed start and selected leader.
func (si *ShardInfo) bindEVMOrder(conf *types.PartitionDescriptionRecord, ids []assignment.Identity, initial bool) error {
	if !usesEVMOrder(conf) {
		if si.AssignmentStart != 0 {
			return evmorder.ErrOrder
		}
		return nil
	}
	if initial {
		si.AssignmentStart = si.TR.Round
	} else if si.AssignmentStart == 0 {
		return evmorder.ErrOrder
	}
	order, err := newEVMOrder(conf, ids)
	if err != nil {
		return err
	}
	si.evmOrder = order
	leader, err := si.selectLeader(si.TR.Round)
	if err != nil {
		return err
	}
	if initial {
		si.TR.Leader = leader
	} else if si.Stat.Summary != nil {
		// Faulty members are passed over here. The quality state names them,
		// so its restore and replay compare the leader (checkEVMLeader).
		if !si.evmOrder.Has(si.TR.Leader) {
			return fmt.Errorf("%w: restored leader has no seat", evmorder.ErrOrder)
		}
	} else if si.TR.Leader != leader {
		return fmt.Errorf("%w: restored leader differs from assignment slot", evmorder.ErrOrder)
	}
	return nil
}

func (si *ShardInfo) restoreEVMOrder(conf *types.PartitionDescriptionRecord, history any) error {
	ids, err := evmOrderIdentities(conf, history)
	if err != nil {
		return err
	}
	return si.bindEVMOrder(conf, ids, false)
}

// The live executor and the service-window replay both pass through this check.
// A root-only recertification preserves the start even though the score resets.
func checkEVMOrderStep(prior, next *ShardInfo, conf *types.PartitionDescriptionRecord, history any) error {
	if !usesEVMOrder(conf) {
		if next.AssignmentStart != 0 {
			return evmorder.ErrOrder
		}
		return nil
	}
	want := uint64(1)
	if prior != nil {
		want = prior.AssignmentStart
		if prior.TR.Epoch != next.TR.Epoch {
			if prior.TR.Round == ^uint64(0) {
				return ErrShardRoundOverflow
			}
			want = prior.TR.Round + 1
		}
	}
	if want == 0 || next.AssignmentStart != want {
		return fmt.Errorf("%w: assignment start %d, want %d", evmorder.ErrOrder, next.AssignmentStart, want)
	}
	if next.evmOrder == nil {
		return next.restoreEVMOrder(conf, history)
	}
	if next.Stat.Summary != nil {
		return nil // the caller compares the leader with the quality state
	}
	leader, err := next.selectLeader(next.TR.Round)
	if err != nil {
		return err
	}
	if leader != next.TR.Leader {
		return evmorder.ErrOrder
	}
	return nil
}

// evmLeader is the leader of the authorized round: the seat of the fixed order,
// or the next one after it that the quality state doesn't pass over.
func (si *ShardInfo) evmLeader(state *quality.State) (leader, owner evmorder.Seat, err error) {
	if owner, err = si.evmOrder.AtRound(si.AssignmentStart, si.TR.Round); err != nil {
		return leader, owner, err
	}
	leader, err = si.evmOrder.AtRoundWithout(si.AssignmentStart, si.TR.Round, state.PassedOver)
	return leader, owner, err
}

func (si *ShardInfo) checkEVMLeader(state *quality.State) error {
	leader, _, err := si.evmLeader(state)
	if err != nil {
		return err
	}
	if leader.NodeID != si.TR.Leader {
		return fmt.Errorf("%w: leader %q, the order and the members passed over give %q", evmorder.ErrOrder, si.TR.Leader, leader.NodeID)
	}
	return nil
}

// authorizeEVMLeader decides who is passed over in the round just authorized
// and names its leader. The state must already contain the last result.
func (si *ShardInfo) authorizeEVMLeader(state *quality.State) error {
	owner, err := si.evmOrder.AtRound(si.AssignmentStart, si.TR.Round)
	if err != nil {
		return err
	}
	if err = state.PassOver(owner.ID); err != nil {
		return err
	}
	leader, _, err := si.evmLeader(state)
	si.TR.Leader = leader.NodeID
	return err
}
