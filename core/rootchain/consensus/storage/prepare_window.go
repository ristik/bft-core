package storage

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	// MaxPrepareFreezeRounds bounds both the revision 4 freeze window and its cooldown.
	MaxPrepareFreezeRounds = certification.MaxPrepareRounds
	// NominalRootRoundDurationParam is the network's root round length. A revision 4
	// configuration without it counts the Prepare window in rounds of one second.
	NominalRootRoundDurationParam = certification.RootRoundLengthParam
)

// PaceAt is the pace in force for a block whose parent has the control state given, nil on a chain without one and for the first block: the
// timing record of that state, or the values of the genesis shard configurations while it holds none. A handoff keeps the genesis values,
// because the configuration of a successor must have the same ConfigHash.
func PaceAt(orchestration Orchestration, control *handoffstate.ControlState) (certification.Pace, error) {
	record, err := timingRecord(control)
	if err != nil {
		return certification.Pace{}, err
	}
	if record != nil {
		return *record, nil
	}
	configs, err := orchestration.ShardConfigs(rctypes.GenesisRootRound + 1)
	if err != nil {
		return certification.Pace{}, fmt.Errorf("loading the genesis shard configurations: %w", err)
	}
	return networkPace(slices.Collect(maps.Values(configs)))
}

// networkPace is the pace of a network with these genesis shard configurations. A network has one root round length. Any shard may set it, and a
// shard without a value of its own follows it.
func networkPace(configs []*types.PartitionDescriptionRecord) (certification.Pace, error) {
	var network, evm certification.Pace
	for _, conf := range configs {
		if conf == nil {
			continue
		}
		pace, err := certification.PaceOf(conf)
		if err != nil {
			return certification.Pace{}, fmt.Errorf("shard %s_%s: %w", conf.PartitionID, conf.ShardID, err)
		}
		if conf.PartitionTypeID == EVMPartitionTypeID &&
			(pace.PrepareWindow > evm.PrepareWindow || pace.PrepareWindow == evm.PrepareWindow && pace.T2 > evm.T2) {
			evm = pace
		}
		if pace.RootRound == 0 {
			continue
		}
		if network.RootRound != 0 && pace.RootRound != network.RootRound {
			return certification.Pace{}, fmt.Errorf("%w: the genesis shard configurations set root round lengths %s and %s", ErrNetworkProfile, network.RootRound, pace.RootRound)
		}
		network = pace
	}
	evm.RootRound, evm.EarlyEnd = network.RootRound, network.EarlyEnd
	return evm, nil
}

// CheckGenesisShards refuses a genesis shard that starts after the first round after genesis on a network that sets its timing values: the roots
// take the values from the configurations of that round (PaceAt), so they would miss those of a later shard and never check it against them.
// Every genesis shard must fit the values, as a shard that is added later must.
func CheckGenesisShards(configs []*types.PartitionDescriptionRecord) error {
	pace, err := networkPace(configs)
	if err != nil || pace.RootRound == 0 {
		return err
	}
	for _, conf := range configs {
		if conf != nil && conf.EpochStart > rctypes.GenesisRootRound+1 {
			return fmt.Errorf("%w: genesis shard %s_%s starts in root round %d, the last possible one is %d", ErrNetworkProfile, conf.PartitionID, conf.ShardID,
				conf.EpochStart, rctypes.GenesisRootRound+1)
		}
		if conf == nil {
			continue
		}
		if err := (rootregistry.FoldInput{Timing: rootregistry.Timing{Current: pace, Preceding: pace}}).CheckShardTiming(conf); err != nil {
			return fmt.Errorf("%w: genesis shard %s_%s: %w", ErrNetworkProfile, conf.PartitionID, conf.ShardID, err)
		}
	}
	return nil
}

// PrepareFreezeWindow is the window in rounds of a Prepare that extends parent. Proposers and voters take the pace from the same parent, even
// across a skipped round or a shard switch.
func (s *BlockStore) PrepareFreezeWindow(parent *ExecutedBlock) (uint64, error) {
	return parent.prepareFreezeWindow(s.orchestration)
}

func (parent *ExecutedBlock) prepareFreezeWindow(orchestration Orchestration) (uint64, error) {
	configs, err := orchestration.ShardConfigs(parent.GetRound())
	if err != nil {
		return 0, fmt.Errorf("loading the Prepare parent's shard configurations: %w", err)
	}
	key, found, err := frozenEVMShard(parent.ShardState, configs)
	if err != nil {
		return 0, err
	}
	if !found || parent.ShardState.States[key] == nil {
		return 0, ErrPrepareNoEVMParent
	}
	conf := configs[key]
	hash, err := conf.Hash(parent.HashAlgo)
	if err != nil {
		return 0, fmt.Errorf("hashing the installed EVM configuration: %w", err)
	}
	if !bytes.Equal(hash, parent.ShardState.States[key].ShardConfHash) {
		return 0, ErrShardConfMismatch
	}
	pace, err := PaceAt(orchestration, parent.ShardState.Control)
	if err != nil {
		return 0, err
	}
	return PrepareFreezeRounds(pace)
}

// PrepareWindowSeconds is the certified time of the Prepare window, in whole seconds rounded up.
func PrepareWindowSeconds(pace certification.Pace) uint64 {
	seconds := uint64(pace.PrepareWindow / time.Second) // #nosec G115 -- never negative (certification.PaceOf)
	if pace.PrepareWindow%time.Second != 0 {
		seconds++
	}
	return seconds
}

// prepareMoment is what a Prepare in control is judged by in a block of round whose parent has parentTime. Without a live or lapsed Prepare
// there is no window, and the configuration is not read. A Prepare keeps the seconds it was ordered with, as it keeps its rounds.
func prepareMoment(orchestration Orchestration, control *handoffstate.ControlState, round, parentTime uint64) (backoff.Moment, error) {
	m := backoff.Moment{Round: round, ParentTime: parentTime}
	if control == nil || control.Phase != "prepared" {
		return m, nil
	}
	if len(control.VR) != 0 {
		s, err := rootregistry.DecodeRootState(control.VR)
		if err != nil {
			return m, errors.Join(ErrVRMode, err)
		}
		if m.WindowSeconds = s.PrepareSeconds; m.WindowSeconds != 0 {
			return m, nil
		}
	}
	// no timing record when the Prepare was ordered, so none since: a record is accepted only by the Freeze that ends the prepared phase
	pace, err := PaceAt(orchestration, control)
	if err != nil {
		return m, err
	}
	m.WindowSeconds = PrepareWindowSeconds(pace)
	return m, nil
}

// PrepareMoment is what a Prepare in control is judged by in a block of round whose parent has parentTime. Execution refuses a block whose
// window cannot be determined; here such a Prepare counts as live, so that this root neither certifies the EVM nor plans over it.
func (s *BlockStore) PrepareMoment(control *handoffstate.ControlState, round, parentTime uint64) backoff.Moment {
	undecided := backoff.Moment{Round: round, ParentTime: parentTime, WindowSeconds: backoff.Undecided}
	if control == nil || control.Phase != "prepared" {
		return undecided
	}
	m, err := prepareMoment(s.orchestration, control, round, parentTime)
	if err == nil {
		return m
	}
	if s.log != nil {
		s.log.Warn("handoff: the Prepare window cannot be determined", "round", round, "error", err)
	}
	return undecided
}

// ValidatePrepareFreezeCadence checks that a network with these genesis shard configurations has a usable revision 4 Prepare window.
func ValidatePrepareFreezeCadence(genesis ...*types.PartitionDescriptionRecord) error {
	return validPrepareWindow(networkPace(genesis))
}

// ValidateInstalledPrepareFreezeCadence checks the same on startup or state import, with the pace that execution uses.
func (s *BlockStore) ValidateInstalledPrepareFreezeCadence() error {
	return validPrepareWindow(PaceAt(s.orchestration, s.tree().Root().ShardState.Control))
}

func validPrepareWindow(pace certification.Pace, err error) error {
	if err == nil {
		_, err = PrepareFreezeRounds(pace)
	}
	if err != nil {
		return fmt.Errorf("network pace: %w", err)
	}
	return nil
}

// PrepareFreezeRounds is the revision 4 window in rounds: as many as fit into its time at the network's round length.
func PrepareFreezeRounds(pace certification.Pace) (uint64, error) {
	round := pace.RootRound
	if round == 0 {
		round = time.Second
	}
	return prepareFreezeRounds(pace.PrepareWindow, round)
}

func prepareFreezeRounds(window, round time.Duration) (uint64, error) {
	if round <= 0 {
		return 0, fmt.Errorf("%s must be positive", NominalRootRoundDurationParam)
	}
	rounds := uint64(window / round) // #nosec G115 -- neither is negative (certification.PaceOf)
	if window%round != 0 {
		rounds++
	}
	if rounds > MaxPrepareFreezeRounds {
		return 0, fmt.Errorf("Prepare freeze window exceeds %d rounds", MaxPrepareFreezeRounds)
	}
	return max(PrepareFreezeLapseRounds, rounds), nil
}
