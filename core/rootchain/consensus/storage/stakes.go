package storage

import (
	"errors"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-go-base/types"
)

// stakesAt are the stake values in force in a control state for the EVM configuration installed: the last ones acknowledged, otherwise those of
// the genesis. They are nil without a governed profile, where a result has no stake values.
func stakesAt(installed *types.PartitionDescriptionRecord, control *handoffstate.ControlState) (*assignment.StakeValues, error) {
	if profile, err := assignment.QualityProfile(installed); err != nil || profile == 0 {
		return nil, err
	}
	v, err := assignment.GenesisStakeValues(installed)
	if err != nil {
		return nil, err
	}
	if v.BondUnit == nil || control == nil || len(control.VR) == 0 {
		return &v, nil
	}
	s, err := rootregistry.DecodeRootState(control.VR)
	if err != nil {
		return nil, errors.Join(ErrVRMode, err)
	}
	if s.Stakes != nil {
		v.MinBond, v.VotingLimit = s.Stakes.MinBond, s.Stakes.VotingLimit
	}
	return &v, nil
}
