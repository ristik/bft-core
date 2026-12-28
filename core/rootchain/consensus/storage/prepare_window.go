package storage

import (
	"bytes"
	"fmt"
	"math"
	"math/bits"
	"time"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	// MaxPrepareFreezeRounds bounds both the revision 4 freeze window and its cooldown.
	MaxPrepareFreezeRounds = 120
	// prepareWindowBlocks is the window in EVM blocks: its rounds and its certified seconds are both derived from it.
	prepareWindowBlocks = 3
	// NominalRootRoundDurationParam is the network's root round length. A revision 4
	// configuration without it counts the Prepare window in rounds of one second.
	NominalRootRoundDurationParam = certification.RootRoundLengthParam
)

// NetworkRootRoundLength is the root round length the genesis configuration sets for the network, zero if it sets none. Only the genesis
// configuration counts: a handoff changes neither the pace nor the meaning of T2.
func NetworkRootRoundLength(orchestration Orchestration) (time.Duration, error) {
	configs, err := orchestration.ShardConfigs(rctypes.GenesisRootRound + 1)
	if err != nil {
		return 0, fmt.Errorf("loading the genesis shard configurations: %w", err)
	}
	var network time.Duration
	for _, conf := range configs {
		length, err := certification.ConfiguredRootRoundLength(conf)
		if err != nil {
			return 0, fmt.Errorf("shard %s_%s: %w", conf.PartitionID, conf.ShardID, err)
		}
		if length == 0 {
			continue
		}
		if network != 0 && length != network {
			return 0, fmt.Errorf("%w: the genesis shard configurations set root round lengths %s and %s", ErrNetworkProfile, network, length)
		}
		network = length
	}
	return network, nil
}

// PrepareFreezeWindow uses the EVM configuration installed at the Prepare's parent.
// Proposers and voters read the same configuration, even across a skipped round or a shard switch.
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
	return ConfiguredPrepareFreezeWindow(conf)
}

// PrepareWindowSeconds is the certified time of the window of an installed EVM shard: three of its intervals, in whole seconds rounded up.
func PrepareWindowSeconds(conf *types.PartitionDescriptionRecord) (uint64, error) {
	interval, err := certification.ConfiguredBlockInterval(conf)
	if err != nil {
		return 0, err
	}
	if interval > math.MaxInt64/prepareWindowBlocks {
		return 0, fmt.Errorf("%s %s is too long for the Prepare window", certification.MinCertifiedBlockIntervalParam, interval)
	}
	return uint64((prepareWindowBlocks*interval + time.Second - 1) / time.Second), nil
}

// prepareWindowSeconds is the certified time of the window among the installed configurations. They cannot change while a Prepare is live,
// because only a handoff changes them.
func prepareWindowSeconds(configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) (uint64, error) {
	var longest uint64
	for _, conf := range configs {
		if conf == nil || conf.PartitionTypeID != EVMPartitionTypeID {
			continue
		}
		seconds, err := PrepareWindowSeconds(conf)
		if err != nil {
			return 0, err
		}
		longest = max(longest, seconds)
	}
	return longest, nil
}

// prepareMoment is what a Prepare in control is judged by in a block of round whose parent has parentTime. Without a live or lapsed Prepare
// there is no window, and the configuration is not read.
func prepareMoment(control *handoffstate.ControlState, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, round, parentTime uint64) (backoff.Moment, error) {
	m := backoff.Moment{Round: round, ParentTime: parentTime}
	if control == nil || control.Phase != "prepared" {
		return m, nil
	}
	var err error
	m.WindowSeconds, err = prepareWindowSeconds(configs)
	return m, err
}

// PrepareMoment is what a Prepare in control is judged by in a block of round whose parent has parentTime. Execution refuses a block whose
// window cannot be determined; here such a Prepare counts as live, so that this root neither certifies the EVM nor plans over it.
func (s *BlockStore) PrepareMoment(control *handoffstate.ControlState, round, parentTime uint64) backoff.Moment {
	undecided := backoff.Moment{Round: round, ParentTime: parentTime, WindowSeconds: backoff.Undecided}
	if control == nil || control.Phase != "prepared" {
		return undecided
	}
	configs, err := s.orchestration.ShardConfigs(round)
	if err == nil {
		var m backoff.Moment
		if m, err = prepareMoment(control, configs, round, parentTime); err == nil {
			return m
		}
	}
	if s.log != nil {
		s.log.Warn("handoff: the Prepare window cannot be determined", "round", round, "error", err)
	}
	return undecided
}

// ValidatePrepareFreezeCadence checks the EVM cadence when admitting configurations for revision 4.
func ValidatePrepareFreezeCadence(conf *types.PartitionDescriptionRecord) error {
	if conf == nil || conf.PartitionTypeID != EVMPartitionTypeID {
		return nil
	}
	if _, err := ConfiguredPrepareFreezeWindow(conf); err != nil {
		return fmt.Errorf("EVM shard %s_%s cadence: %w", conf.PartitionID, conf.ShardID, err)
	}
	return nil
}

// ValidateInstalledPrepareFreezeCadence checks the active EVM configuration on startup or state import.
func (s *BlockStore) ValidateInstalledPrepareFreezeCadence() error {
	root := s.tree().Root()
	round := root.GetRound()
	if isEpochAnchorRoot(root) {
		// The anchor is one slot before the successor's configurations take effect.
		round++
	}
	configs, err := s.orchestration.ShardConfigs(round)
	if err != nil {
		return fmt.Errorf("loading installed shard configurations for Prepare: %w", err)
	}
	for _, conf := range configs {
		if err := ValidatePrepareFreezeCadence(conf); err != nil {
			return err
		}
	}
	return nil
}

// ConfiguredPrepareFreezeWindow computes the revision 4 window from an EVM configuration.
func ConfiguredPrepareFreezeWindow(conf *types.PartitionDescriptionRecord) (uint64, error) {
	interval, err := certification.ConfiguredBlockInterval(conf)
	if err != nil {
		return 0, err
	}
	nominal, err := certification.ConfiguredRootRoundLength(conf)
	if err != nil {
		return 0, err
	}
	if nominal == 0 {
		nominal = time.Second
	}
	return prepareFreezeRounds(interval, nominal)
}

func prepareFreezeRounds(interval, nominal time.Duration) (uint64, error) {
	if nominal <= 0 {
		return 0, fmt.Errorf("%s must be positive", NominalRootRoundDurationParam)
	}
	// Multiply in 128 bits so valid duration inputs cannot overflow before rounding.
	hi, lo := bits.Mul64(prepareWindowBlocks, uint64(interval))
	denominator := uint64(nominal)
	if hi < denominator {
		rounds, remainder := bits.Div64(hi, lo, denominator)
		if rounds < MaxPrepareFreezeRounds || (rounds == MaxPrepareFreezeRounds && remainder == 0) {
			if remainder != 0 {
				rounds++
			}
			return max(PrepareFreezeLapseRounds, rounds), nil
		}
	}
	return 0, fmt.Errorf("Prepare freeze window exceeds %d rounds", MaxPrepareFreezeRounds)
}
