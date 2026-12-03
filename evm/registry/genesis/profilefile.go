package registrygenesis

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/ethereum/go-ethereum/common"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
)

// ReadB1ProfileFile reads a B1 profile in either JSON form: b1state.Profile's own (hashes as arrays of numbers), or the file
// `ubft engine-api b1-profile` writes (0x-prefixed hex hashes and addresses, the recorded election measurement and caps beside the fields).
func ReadB1ProfileFile(path string) (b1state.Profile, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return b1state.Profile{}, err
	}
	var p b1state.Profile
	if json.Unmarshal(b, &p) == nil {
		return p, nil
	}
	var f struct {
		Network             uint16          `json:"network"`
		RootGenesisID       common.Hash     `json:"rootGenesisId"`
		ExecutionChainID    uint64          `json:"executionChainId"`
		ExecutionRevision   uint64          `json:"executionRevision"`
		RuntimeHash         common.Hash     `json:"runtimeHash"`
		CompilerHash        common.Hash     `json:"compilerHash"`
		MaxEpochsPerUpdate  uint64          `json:"maxEpochsPerUpdate"`
		DeltaEV             uint64          `json:"deltaEv"`
		DeltaHold           uint64          `json:"deltaHold"`
		SystemGas           uint64          `json:"systemGas"`
		ForcedGas           uint64          `json:"forcedGas"`
		MaxGas              uint64          `json:"maxGas"`
		OrdinaryCapacity    uint64          `json:"ordinaryCapacity"`
		RestGas             uint64          `json:"restGas"`
		CompanionBytes      uint64          `json:"companionBytes"`
		OtherCompanionBytes uint64          `json:"otherCompanionBytes"`
		GenesisUCTime       uint64          `json:"genesisUcTime"`
		RecordsCustody      common.Address  `json:"recordsCustody"`
		HRecords            uint32          `json:"hRecords"`
		HookRecordGas       uint64          `json:"hookRecordGas"`
		ElectionContract    common.Address  `json:"electionContract"`
		ElectGas            uint64          `json:"electGas"`
		ElectMeasurement    json.RawMessage `json:"electMeasurement"`
		ElectCaps           json.RawMessage `json:"electCaps"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return b1state.Profile{}, fmt.Errorf("the profile %s is in neither JSON form: %w", path, err)
	}
	return b1state.Profile{Network: f.Network, RootGenesisID: f.RootGenesisID, ExecutionChainID: f.ExecutionChainID, ExecutionRevision: f.ExecutionRevision,
		RuntimeHash: f.RuntimeHash, CompilerHash: f.CompilerHash, MaxEpochsPerUpdate: f.MaxEpochsPerUpdate, DeltaEV: f.DeltaEV, DeltaHold: f.DeltaHold,
		SystemGas: f.SystemGas, ForcedGas: f.ForcedGas, MaxGas: f.MaxGas, OrdinaryCapacity: f.OrdinaryCapacity, RestGas: f.RestGas,
		CompanionBytes: f.CompanionBytes, OtherCompanionBytes: f.OtherCompanionBytes, GenesisUCTime: f.GenesisUCTime,
		RecordsCustody: f.RecordsCustody, HRecords: f.HRecords, HookRecordGas: f.HookRecordGas,
		ElectionContract: f.ElectionContract, ElectGas: f.ElectGas}, nil
}
