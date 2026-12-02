package vradmit

import (
	"errors"
	"fmt"

	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// StageSchedule records, at a Freeze, the entries its Accepted kind 9 changes append (verdicts index by index, the fold's): they enter
// Schedule when H commits. A list of another length is refused.
func StageSchedule(s rootregistry.RootState, rc []rootregistry.RegistryChange, verdicts []uint8) (rootregistry.RootState, error) {
	if len(verdicts) != len(rc) {
		return s, fmt.Errorf("%w: %d verdicts for %d changes", rootregistry.ErrRootState, len(verdicts), len(rc))
	}
	s.StagedSchedule = nil
	for i, c := range rc {
		if uint8(c.Kind) != rootregistry.KindScheduleActivation || verdicts[i] != rootregistry.VerdictAccepted {
			continue
		}
		sc, err := vrschema.DecodeSchedule(c.Payload)
		if err != nil {
			return s, errors.Join(rootregistry.ErrRootState, err)
		}
		s.StagedSchedule = append(s.StagedSchedule, epochrules.Activation{RuleID: sc.RuleID, ReleaseDigest: sc.ReleaseDigest, RootEpoch: sc.RootEpoch,
			NotBeforeUcTime: sc.NotBeforeUcTime, State: epochrules.ActActive, ChangeID: c.ID})
	}
	return s, nil
}
