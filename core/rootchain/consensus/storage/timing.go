package storage

import (
	"errors"
	"time"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The timing values of a running network can change (rootregistry.RootState.Timing). A block is judged by the record in the state of its parent,
// by the proposer, by every voter and on replay. So the block that orders the primary acknowledgement still applies the old record in all its
// checks, and its first child applies the new one, whether or not this root has seen the acknowledgement committed.

// timingRecord is the timing record in force in a control state, nil while the genesis values hold.
func timingRecord(control *handoffstate.ControlState) (*certification.Pace, error) {
	if control == nil || len(control.VR) == 0 {
		return nil, nil
	}
	s, err := rootregistry.DecodeRootState(control.VR)
	if err != nil {
		return nil, errors.Join(ErrVRMode, err)
	}
	return s.Timing, nil
}

// timingAt is what a new timing record is judged against in a block whose parent has the control state given.
func timingAt(orchestration Orchestration, control *handoffstate.ControlState) (rootregistry.Timing, error) {
	current, err := PaceAt(orchestration, control)
	if err != nil {
		return rootregistry.Timing{}, err
	}
	timing := rootregistry.Timing{Current: current, Preceding: current}
	if control == nil || len(control.VR) == 0 {
		return timing, nil
	}
	s, err := rootregistry.DecodeRootState(control.VR)
	if err != nil {
		return rootregistry.Timing{}, errors.Join(ErrVRMode, err)
	}
	if s.PrecedingTiming != nil {
		timing.Preceding = *s.PrecedingTiming
	}
	return timing, nil
}

// TimingAfter is the timing record that a child of the block of round is judged by. ok is false while the genesis values hold, and if the block is
// not here.
func (x *BlockStore) TimingAfter(round uint64) (pace certification.Pace, ok bool) {
	parent, err := x.Block(round)
	if err != nil {
		return pace, false
	}
	record, err := timingRecord(parent.ShardState.Control)
	if err != nil || record == nil {
		return pace, false
	}
	return *record, true
}

// T2 is the timeout of the shard in the block that the state was prepared for (as Reference is), and the length of the root rounds it is counted
// in. The length is zero while the genesis values hold. Every shard counts in the root rounds of the record, but only the EVM shard has its T2
// from there.
func (si *ShardInfo) T2() (timeout, rootRound time.Duration) {
	return t2Under(si.timing, si.evm, si.T2Timeout)
}

func t2Under(record *certification.Pace, evm bool, configured time.Duration) (timeout, rootRound time.Duration) {
	switch {
	case record == nil:
		return configured, 0
	case evm:
		return record.T2, record.RootRound
	}
	return configured, record.RootRound
}

func isEVM(conf *types.PartitionDescriptionRecord) bool {
	return conf.PartitionTypeID == EVMPartitionTypeID
}
