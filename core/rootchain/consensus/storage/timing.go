package storage

import (
	"errors"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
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
