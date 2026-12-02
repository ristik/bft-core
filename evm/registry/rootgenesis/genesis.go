package rootgenesis

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The genesis EVM PDR pins VR's address and code hash under these PartitionParams (design section 2.1; rootchain/vrstate reads them, and a
// test holds the two spellings equal: storage cannot import vrstate).
const (
	paramValidatorRegistry         = "validator_registry"
	paramValidatorRegistryCodeHash = "validator_registry_code_hash"
	paramGenesisFreezeCommitExpiry = "genesis_freeze_commit_expiry_release_digest"
)

// GenesisVR is the VR root state a genesis starts from (VT-14, ristik/bft-core#1158): when the coupled genesis EVM shard configuration
// pins the ValidatorRegistry, the encoded vradmit.GenesisRootState of the genesis epoch (1) with N = the genesis committee size; nil for a
// genesis that pins no VR (P85 and pre-VR chains), whose control state and digest are therefore unchanged. A VR pin on a configuration that
// is not the one coupled EVM shard, or on more than one, is refused: the mode is the generation's, never ambiguous.
func GenesisVR(orchestration storage.Orchestration) ([]byte, error) {
	confs, err := orchestration.ShardConfigs(rctypes.GenesisRootRound)
	if err != nil {
		return nil, fmt.Errorf("reading the genesis shard configurations: %w", err)
	}
	var pinned *types.PartitionDescriptionRecord
	for _, c := range confs {
		_, a := c.PartitionParams[paramValidatorRegistry]
		_, h := c.PartitionParams[paramValidatorRegistryCodeHash]
		_, expiry := c.PartitionParams[paramGenesisFreezeCommitExpiry]
		if !a && !h && !expiry {
			continue
		}
		if !a || !h || !epochtrust.CouplingRequired(c) || pinned != nil {
			return nil, fmt.Errorf("%w: the ValidatorRegistry must be pinned (address and code hash) by exactly one coupled EVM shard configuration", storage.ErrNetworkProfile)
		}
		pinned = c
	}
	if pinned == nil {
		return nil, nil
	}
	n := len(pinned.Validators)
	if n == 0 || n > backoff.MaxCommittee {
		return nil, fmt.Errorf("%w: a VR genesis committee of %d", storage.ErrNetworkProfile, n)
	}
	state := rootregistry.GenesisRootState(1, uint32(n))
	// The Freeze/Commit expiry opt-in (bft-core#1398) is a root-only genesis entry: change id 0, which VR does not hold and which is outside
	// its governance capacity, so it leads the schedule (rules.GenesisActivations is a leading run).
	if pin, ok := pinned.PartitionParams[paramGenesisFreezeCommitExpiry]; ok {
		raw, err := hex.DecodeString(strings.TrimPrefix(pin, "0x"))
		if err != nil || len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) {
			return nil, fmt.Errorf("%w: %s must be a nonzero 32-byte release digest", storage.ErrNetworkProfile, paramGenesisFreezeCommitExpiry)
		}
		state.Schedule = append(state.Schedule, rules.Activation{RuleID: vrschema.RuleID(vrrules.FreezeCommitExpiryRule), ReleaseDigest: vrword.Word(raw),
			RootEpoch: 1, State: rules.ActLatched}) // change ID zero is genesis, outside governance's 1-based change IDs
	}
	// The bridge-receipt rule (ristik/bft-core#1355) is latched at genesis: the root history starts with the same entry VR's activations[0]
	// holds (change id 1, so the first governance schedule gets id 2 on both sides).
	pins, err := bridgereceipts.FromParams(pinned.PartitionParams)
	if err != nil {
		return nil, errors.Join(storage.ErrNetworkProfile, err)
	}
	if pins != nil {
		if err := pins.CheckGenesis(types.GenesisTime); err != nil {
			return nil, errors.Join(storage.ErrNetworkProfile, err)
		}
		state.Schedule = append(state.Schedule, pins.Activation())
	}
	return state.Encode()
}

// GenesisBridgeReceipts is the bridge-receipt tuple the coupled genesis EVM shard configuration pins (ristik/bft-core#1355), nil when it pins
// none.
func GenesisBridgeReceipts(orchestration storage.Orchestration) (*bridgereceipts.Pins, error) {
	confs, err := orchestration.ShardConfigs(rctypes.GenesisRootRound)
	if err != nil {
		return nil, fmt.Errorf("reading the genesis shard configurations: %w", err)
	}
	var out *bridgereceipts.Pins
	for _, c := range confs {
		pins, err := bridgereceipts.FromParams(c.PartitionParams)
		if err != nil {
			return nil, errors.Join(storage.ErrNetworkProfile, err)
		}
		if pins == nil {
			continue
		}
		if out != nil || !epochtrust.CouplingRequired(c) {
			return nil, fmt.Errorf("%w: the bridge-receipt rule must be pinned by exactly one coupled EVM shard configuration", storage.ErrNetworkProfile)
		}
		out = pins
	}
	return out, nil
}
