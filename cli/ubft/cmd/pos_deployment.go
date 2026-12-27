package cmd

// The relayer reads the pinned custody deployment from its manifest.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
)

// posRetirementStateFileName is the root's Retirement request state (under the node home).
const posRetirementStateFileName = "pos-retirements.json"

// ErrPosDeployment is returned for a deployment file that cannot pin a custody deployment, or one used where it must not be.
var ErrPosDeployment = errors.New("invalid P85 custody deployment")

type posDeploymentFile struct {
	NetworkWord string `json:"networkWord"` // 32 bytes, 0x-hex: custody.network as the manifest exports it, not re-hashed
	ChainID     string `json:"chainId"`     // unsigned decimal or 0x-hex, at most 256 bits
	Custody     string `json:"custody"`     // 20 bytes, 0x-hex
	// The pinned deployed contracts the Retirement and RejectResult storage proofs are judged against.
	CustodyCode  string `json:"custodyCodeHash"`  // 32 bytes: keccak256 of the deployed custody code
	Registry     string `json:"registry"`         // 20 bytes: the SealRegistry custody names as its roots
	RegistryCode string `json:"registryCodeHash"` // 32 bytes: keccak256 of the deployed registry code
	// Optional pair: the deployed Election module. CONSENSUS-CRITICAL: every root of the chain must pin the same pair (and run an
	// execution client for --pos-evm-rpc), because it decides whether a primary candidate's Freeze must carry the EVM proof; roots that
	// differ judge the same block differently.
	// With it the root judges a primary candidate's EVM proof (Freeze companion v4);
	// without it a primary candidate is admitted as before. Both or neither.
	Election     string `json:"election,omitempty"`         // 20 bytes
	ElectionCode string `json:"electionCodeHash,omitempty"` // 32 bytes: keccak256 of the deployed election code
	// Optional pair: the funded RewardPool (T8). NOT consensus-critical (it is ordinary EVM work and no root judges it), so a root ignores it; the
	// relayer's reward commands and the genesis checks use it. Both or neither.
	RewardPool     string `json:"rewardPool,omitempty"`         // 20 bytes
	RewardPoolCode string `json:"rewardPoolCodeHash,omitempty"` // 32 bytes: keccak256 of the deployed reward pool code
}

func decodeFixedHex(name, s string, n int) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(raw) != n {
		return nil, fmt.Errorf("%w: %s must be %d bytes of hex", ErrPosDeployment, name, n)
	}
	allZero := true
	for _, b := range raw {
		allZero = allZero && b == 0
	}
	if allZero {
		return nil, fmt.Errorf("%w: %s is zero", ErrPosDeployment, name)
	}
	return raw, nil
}

// loadPosDeployment reads and validates the deployment file for the root network the trust base names.
func loadPosDeployment(path string, rootNetwork uint64) (storage.PosDeployment, evmstate.Pins, error) {
	var out storage.PosDeployment
	var pins evmstate.Pins
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, pins, errors.Join(ErrPosDeployment, err)
	}
	var f posDeploymentFile
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return out, pins, errors.Join(ErrPosDeployment, err)
	}
	word, err := decodeFixedHex("networkWord", f.NetworkWord, 32)
	if err != nil {
		return out, pins, err
	}
	custody, err := decodeFixedHex("custody", f.Custody, 20)
	if err != nil {
		return out, pins, err
	}
	chain, ok := new(big.Int).SetString(f.ChainID, 0)
	if !ok || chain.Sign() <= 0 || chain.BitLen() > 256 {
		return out, pins, fmt.Errorf("%w: chainId must be a positive integer below 2^256", ErrPosDeployment)
	}
	custodyCode, err := decodeFixedHex("custodyCodeHash", f.CustodyCode, 32)
	if err != nil {
		return out, pins, err
	}
	registry, err := decodeFixedHex("registry", f.Registry, 20)
	if err != nil {
		return out, pins, err
	}
	registryCode, err := decodeFixedHex("registryCodeHash", f.RegistryCode, 32)
	if err != nil {
		return out, pins, err
	}
	if (f.Election == "") != (f.ElectionCode == "") {
		return out, pins, fmt.Errorf("%w: election and electionCodeHash are pinned together", ErrPosDeployment)
	}
	if (f.RewardPool == "") != (f.RewardPoolCode == "") {
		return out, pins, fmt.Errorf("%w: rewardPool and rewardPoolCodeHash are pinned together", ErrPosDeployment)
	}
	if f.RewardPool != "" {
		if _, err := decodeFixedHex("rewardPool", f.RewardPool, 20); err != nil {
			return out, pins, err
		}
		if _, err := decodeFixedHex("rewardPoolCodeHash", f.RewardPoolCode, 32); err != nil {
			return out, pins, err
		}
	}
	if f.Election != "" {
		election, err := decodeFixedHex("election", f.Election, 20)
		if err != nil {
			return out, pins, err
		}
		electionCode, err := decodeFixedHex("electionCodeHash", f.ElectionCode, 32)
		if err != nil {
			return out, pins, err
		}
		copy(out.Election[:], election)
		copy(pins.Election[:], election)
		copy(pins.ElectionCode[:], electionCode)
	}
	out.RootNetwork = rootNetwork
	copy(out.NetworkWord[:], word)
	copy(out.Custody[:], custody)
	chain.FillBytes(out.ChainID[:])
	pins.Custody, pins.NetworkWord = out.Custody, out.NetworkWord
	copy(pins.CustodyCode[:], custodyCode)
	copy(pins.Registry[:], registry)
	copy(pins.RegistryCode[:], registryCode)
	return out, pins, nil
}

// loadRewardPool reads the reward pool the deployment file pins, for the relayer's reward commands. A file that pins none is refused: the pool is
// optional for a root, never for a command that sends to it.
func loadRewardPool(path string) ([20]byte, error) {
	var pool [20]byte
	if _, _, err := loadPosDeployment(path, 0); err != nil {
		return pool, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return pool, errors.Join(ErrPosDeployment, err)
	}
	var f posDeploymentFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return pool, errors.Join(ErrPosDeployment, err)
	}
	if f.RewardPool == "" {
		return pool, fmt.Errorf("%w: the deployment file pins no rewardPool", ErrPosDeployment)
	}
	addr, err := decodeFixedHex("rewardPool", f.RewardPool, 20)
	if err != nil {
		return pool, err
	}
	copy(pool[:], addr)
	return pool, nil
}
