package storage

import (
	"bytes"
	"fmt"
	"math/bits"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	// MaxPrepareFreezeRounds bounds both the revision 4 freeze window and its cooldown.
	MaxPrepareFreezeRounds = 120
	// NominalRootRoundDurationParam optionally sets the nominal root-round duration
	// in the installed EVM shard configuration. The revision 4 default is one second.
	NominalRootRoundDurationParam = "nominal_root_round_duration"
)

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
	nominal := time.Second
	if value, ok := conf.PartitionParams[NominalRootRoundDurationParam]; ok {
		nominal, err = time.ParseDuration(value)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", NominalRootRoundDurationParam, err)
		}
	}
	return prepareFreezeRounds(interval, nominal)
}

func prepareFreezeRounds(interval, nominal time.Duration) (uint64, error) {
	if nominal <= 0 {
		return 0, fmt.Errorf("%s must be positive", NominalRootRoundDurationParam)
	}
	// Multiply in 128 bits so valid duration inputs cannot overflow before rounding.
	hi, lo := bits.Mul64(3, uint64(interval))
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
