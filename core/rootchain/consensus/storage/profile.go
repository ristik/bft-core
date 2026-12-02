package storage

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/rules"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	ProfileLegacy uint64 = rctypes.VersionLegacy
	// ProfileHandoff is the root handoff network profile with the shard-configuration transition rule of ristik/bft-core#640 (see rctypes.VersionHandoff:
	// the number 2 is the profile before that rule and is refused, never read as this one).
	ProfileHandoff uint64 = rctypes.VersionHandoff
)

var ErrNetworkProfile = errors.New("unsupported or mismatched root network profile")

// ErrProfilePinUnsupported is what a store wrapper answers when the store under it cannot record a network profile: the wrapper itself exposes
// the pin (so the pin is never silently skipped) but there is nothing to read or write. The handoff profile refuses such a store.
var ErrProfilePinUnsupported = errors.New("the store cannot record a network profile")
var ErrControlCheckpoint = errors.New("invalid authenticated control checkpoint")

func profileVersion(v []uint64) (uint64, error) {
	if len(v) > 1 {
		return 0, fmt.Errorf("%w: multiple profile versions", ErrNetworkProfile)
	}
	if len(v) == 0 || v[0] == 0 {
		return ProfileLegacy, nil
	}
	if v[0] != ProfileLegacy && v[0] != ProfileHandoff {
		return 0, fmt.Errorf("%w: version %d", ErrNetworkProfile, v[0])
	}
	return v[0], nil
}

func initialControl(network types.NetworkID) *handoffstate.ControlState {
	// the genesis epoch's ordinary rounds follow the genesis round and count progress from offset zero
	return &handoffstate.ControlState{Network: uint64(network), Epoch: 1, PredecessorBodyID: make([]byte, 32), Phase: "idle",
		Pos: rootrecords.NewState(1, rctypes.GenesisRootRound+1).Bytes()}
}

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
func GenesisVR(orchestration Orchestration) ([]byte, error) {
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
		if !a || !h || !evmassign.CouplingRequired(c) || pinned != nil {
			return nil, fmt.Errorf("%w: the ValidatorRegistry must be pinned (address and code hash) by exactly one coupled EVM shard configuration", ErrNetworkProfile)
		}
		pinned = c
	}
	if pinned == nil {
		return nil, nil
	}
	n := len(pinned.Validators)
	if n == 0 || n > vrschema.MaxCommittee {
		return nil, fmt.Errorf("%w: a VR genesis committee of %d", ErrNetworkProfile, n)
	}
	state := vradmit.GenesisRootState(1, uint32(n))
	// The Freeze/Commit expiry opt-in (bft-core#1398) is a root-only genesis entry: change id 0, which VR does not hold and which is outside
	// its governance capacity, so it leads the schedule (rules.GenesisActivations is a leading run).
	if pin, ok := pinned.PartitionParams[paramGenesisFreezeCommitExpiry]; ok {
		raw, err := hex.DecodeString(strings.TrimPrefix(pin, "0x"))
		if err != nil || len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) {
			return nil, fmt.Errorf("%w: %s must be a nonzero 32-byte release digest", ErrNetworkProfile, paramGenesisFreezeCommitExpiry)
		}
		state.Schedule = append(state.Schedule, rules.Activation{RuleID: vrschema.RuleID(vrrules.FreezeCommitExpiryRule), ReleaseDigest: vrschema.Word(raw),
			RootEpoch: 1, State: rules.ActLatched}) // change ID zero is genesis, outside governance's 1-based change IDs
	}
	// The bridge-receipt rule (ristik/bft-core#1355) is latched at genesis: the root history starts with the same entry VR's activations[0]
	// holds (change id 1, so the first governance schedule gets id 2 on both sides).
	pins, err := bridgereceipts.FromParams(pinned.PartitionParams)
	if err != nil {
		return nil, errors.Join(ErrNetworkProfile, err)
	}
	if pins != nil {
		if err := pins.CheckGenesis(types.GenesisTime); err != nil {
			return nil, errors.Join(ErrNetworkProfile, err)
		}
		state.Schedule = append(state.Schedule, pins.Activation())
	}
	return state.Encode()
}

// GenesisBridgeReceipts is the bridge-receipt tuple the coupled genesis EVM shard configuration pins (ristik/bft-core#1355), nil when it pins
// none.
func GenesisBridgeReceipts(orchestration Orchestration) (*bridgereceipts.Pins, error) {
	confs, err := orchestration.ShardConfigs(rctypes.GenesisRootRound)
	if err != nil {
		return nil, fmt.Errorf("reading the genesis shard configurations: %w", err)
	}
	var out *bridgereceipts.Pins
	for _, c := range confs {
		pins, err := bridgereceipts.FromParams(c.PartitionParams)
		if err != nil {
			return nil, errors.Join(ErrNetworkProfile, err)
		}
		if pins == nil {
			continue
		}
		if out != nil || !evmassign.CouplingRequired(c) {
			return nil, fmt.Errorf("%w: the bridge-receipt rule must be pinned by exactly one coupled EVM shard configuration", ErrNetworkProfile)
		}
		out = pins
	}
	return out, nil
}

func checkProfile(v uint64, state ShardStates) error {
	if (v == ProfileHandoff) != (state.Control != nil) {
		return ErrNetworkProfile
	}
	if state.Control != nil && state.Control.Network == 0 {
		return ErrNetworkProfile
	}
	if state.Control != nil {
		if err := validateControl(state.Control); err != nil {
			return err
		}
	}
	return nil
}

func validateControl(c *handoffstate.ControlState) error {
	if c == nil || c.Network == 0 || c.Epoch == 0 || len(c.PredecessorBodyID) != 32 {
		return ErrControlCheckpoint
	}
	if err := validateHandoffDeadline(c); err != nil {
		return err
	}
	if len(c.PrimaryResult) != 0 && c.Phase != "endorsed" && c.Phase != "frozen" {
		return ErrControlCheckpoint // only an endorsed Freeze records its primary result
	}
	if len(c.CandidateDigest) != 0 && (len(c.CandidateDigest) != 32 || c.Phase != "endorsed") {
		return ErrControlCheckpoint // only an endorsed assignment-bearing Freeze records its candidate digest (#1381)
	}
	if c.Phase == "idle" {
		if c.Attempt != 0 || c.OrderedRound != 0 || len(c.RecordBytes) != 0 || len(c.PreviousDigest) != 0 || len(c.FrozenParent) != 0 {
			return ErrControlCheckpoint
		}
		return nil
	}
	if len(c.PreviousDigest) != 32 {
		return ErrControlCheckpoint
	}
	if c.Phase == "aborted" && len(c.RecordBytes) == 0 {
		// a RejectResult aborts the root's attempt with no ordered record (contracts#73): no record to check, and no frozen parent
		if len(c.FrozenParent) != 0 {
			return ErrControlCheckpoint
		}
		return nil
	}
	r, err := decodeOrderedRecord(c.RecordBytes)
	if err != nil || r.Network != c.Network || r.Epoch != c.Epoch || r.Attempt != c.Attempt || r.OrderedRound != c.OrderedRound || !bytes.Equal(r.PredecessorBodyID, c.PredecessorBodyID) {
		return ErrControlCheckpoint
	}
	switch c.Phase {
	case "prepared":
		if r.Kind != "prepare" || len(c.FrozenParent) != 32 {
			return ErrControlCheckpoint
		}
	case "frozen", "endorsed":
		if r.Kind != "freeze" || len(c.FrozenParent) != 32 || (len(c.PrimaryResult) != 0 && (len(c.PrimaryResult) != 32 || len(c.VR) != 0)) {
			return ErrControlCheckpoint
		}
	case "committed":
		if r.Kind != "commit" || !r.Valid() || len(c.FrozenParent) != 32 {
			return ErrControlCheckpoint
		}
	case "aborted":
		if r.Kind != "abort" || (len(c.FrozenParent) != 0 && len(c.FrozenParent) != 32) {
			return ErrControlCheckpoint
		}
	default:
		return ErrControlCheckpoint
	}
	return nil
}

func checkStoredRoot(block *ExecutedBlock, profile uint64) error {
	if block == nil || block.BlockData == nil || (profile == ProfileHandoff && block.BlockData.GetVersion() != rctypes.VersionHandoff) || (profile == ProfileLegacy && block.BlockData.GetVersion() != rctypes.VersionLegacy) {
		return ErrNetworkProfile
	}
	if err := checkProfile(profile, block.ShardState); err != nil {
		return err
	}
	if profile == ProfileHandoff && block.BlockData.Epoch != block.ShardState.Control.Epoch &&
		!(isEpochAnchorRoot(block) && block.BlockData.Epoch == block.ShardState.Control.Epoch+1 &&
			bytes.Equal(block.BlockData.Anchor.StateRoot, block.RootHash)) {
		return ErrNetworkProfile
	}
	if profile != ProfileHandoff {
		return nil
	}
	for _, shard := range block.ShardState.States {
		feeHash, err := shard.feeHash(crypto.SHA256)
		if err != nil || !bytes.Equal(feeHash, shard.TR.FeeHash) {
			return ErrNetworkProfile
		}
		statHash, err := shard.statHash(crypto.SHA256)
		if err != nil || !bytes.Equal(statHash, shard.TR.StatHash) {
			return ErrNetworkProfile
		}
	}
	ut, _, err := block.ShardState.UnicityTree(crypto.SHA256)
	if err != nil || !bytes.Equal(ut.RootHash(), block.RootHash) {
		return ErrNetworkProfile
	}
	if block.CommitQc != nil && block.CommitQc.LedgerCommitInfo != nil && !bytes.Equal(block.RootHash, block.CommitQc.LedgerCommitInfo.Hash) {
		return ErrNetworkProfile
	}
	return nil
}

func checkStoredSuffix(parent, child *ExecutedBlock) error {
	if isEpochAnchorRoot(parent) {
		return nil
	}
	control := parent.ShardState.Control
	if control == nil || control.Phase != "committed" {
		return nil
	}
	if err := sameLeaderState(parent.ShardState.Leader, child.ShardState.Leader); err != nil {
		return err
	}
	if child.BlockData.Payload == nil || !child.BlockData.Payload.IsEmpty() || len(child.ShardState.Changed) != 0 || child.ShardState.Control == nil || !bytes.Equal(child.ShardState.Control.Bytes(), control.Bytes()) || !bytes.Equal(child.RootHash, parent.RootHash) || len(child.ShardState.States) != len(parent.ShardState.States) {
		return ErrHandoffSuffix
	}
	for key, previous := range parent.ShardState.States {
		current := child.ShardState.States[key]
		if current == nil {
			return ErrHandoffSuffix
		}
		before, err := previous.MarshalCBOR()
		if err != nil {
			return err
		}
		after, err := current.MarshalCBOR()
		if err != nil || !bytes.Equal(before, after) {
			return ErrHandoffSuffix
		}
	}
	return nil
}

// profilePin is the durable pin of the network profile a store runs under.
type profilePin interface {
	NetworkProfile() (profile uint64, found bool, err error)
	SetNetworkProfile(profile uint64) error
}

// pinProfile makes the profile a property of the store, checked before anything else is read from it: a store that recorded another
// profile, and a store that holds blocks but never recorded one (written by a root of the execution rule before the pin, which this binary
// does not run), are refused - whatever their state looks like (the legacy profile has no earlier rule to tell apart and adopts the pin). An empty store records the profile. A store that cannot pin is refused under the handoff profile (fail closed; the legacy profile has nothing earlier to tell apart).
func pinProfile(db PersistentStore, profile uint64) error {
	pin, ok := db.(profilePin)
	if !ok {
		if profile == ProfileHandoff {
			// fail closed: a wrapper that hides the pin (the frontier proxy of a default-startup root did) must not turn the pin into nothing
			return fmt.Errorf("%w: the store cannot record a network profile", ErrNetworkProfile)
		}
		return nil
	}
	stored, found, err := pin.NetworkProfile()
	if errors.Is(err, ErrProfilePinUnsupported) {
		if profile == ProfileHandoff {
			return fmt.Errorf("%w: %w", ErrNetworkProfile, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the network profile of the store: %w", err)
	}
	switch {
	case found && stored != profile:
		return fmt.Errorf("%w: the store runs profile %d, this root was started with profile %d", ErrNetworkProfile, stored, profile)
	case found:
		return nil
	}
	blocks, err := db.LoadBlocks()
	if err != nil {
		return fmt.Errorf("root DB read error: %w", err)
	}
	if len(blocks) != 0 && profile == ProfileHandoff {
		return fmt.Errorf("%w: the store holds blocks but no network profile pin: it was written under another execution rule", ErrNetworkProfile)
	}
	return pin.SetNetworkProfile(profile)
}
