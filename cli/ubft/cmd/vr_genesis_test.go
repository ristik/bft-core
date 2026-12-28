package cmd

import (
	"crypto"
	"encoding/json"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

// testdata/vr-genesis is a development generation produced by deploy/testnet/vr_genesis.py on the dev server (4 validators): the
// contracts input and deployment, its finalized EVM genesis, the full EVM shard configuration, the trust base, the profile, the roots'
// genesis identities, the ureth flags, the fresh measurement and the roots' VR deployment `verify` wrote.
func vrTestdata(t *testing.T, name string) string {
	return filepath.Join("testdata", "vr-genesis", name)
}

func vrFixtureInput(t *testing.T) vrVerifyInput {
	var v vrVerifyInput
	var err error
	require.NoError(t, vrStrictJSON(vrTestdata(t, "input.json"), &v.input))
	require.NoError(t, vrStrictJSON(vrTestdata(t, "deployment.json"), &v.deployment))
	v.genesis, err = os.ReadFile(vrTestdata(t, "genesis.json"))
	require.NoError(t, err)
	v.full, err = readShardConf(vrTestdata(t, "full-shard-conf.json"))
	require.NoError(t, err)
	v.tb, err = readTrustBase(vrTestdata(t, "trust-base.json"))
	require.NoError(t, err)
	v.profile, v.profileFile, err = readB1ProfileFile(vrTestdata(t, "b1-profile.json"))
	require.NoError(t, err)
	v.identities, _, err = readIdentities(vrTestdata(t, "genesis-identities.json"))
	require.NoError(t, err)
	v.fresh, err = readVRHookMeasurement(vrTestdata(t, "vr-hook-measurement.json"))
	require.NoError(t, err)
	flags, err := os.ReadFile(vrTestdata(t, "ureth-flags.txt"))
	require.NoError(t, err)
	v.urethFlags, v.feeCollector = strings.TrimSpace(string(flags)), "0x00000000000000000000000000000000000000fe"
	return v
}

func TestVRGenesisRefusesQualityContractsWithoutGovernedInput(t *testing.T) {
	v := vrFixtureInput(t)
	v.deployment.QualityProfile = 1
	_, err := vrVerify(v)
	require.ErrorIs(t, err, ErrVRGenesis)
	require.ErrorContains(t, err, "--governed-genesis --quality-profile 1")

	// Omitting the report's profile cannot downgrade the installed gate.
	v.deployment.QualityProfile = 0
	v.deployment.QualityFacet0 = "0xff0000000000000000000000000000000000000b"
	_, err = vrVerify(v)
	require.ErrorContains(t, err, "require governed genesis")
}

func TestTheVRGenerationIsConsistent(t *testing.T) {
	dep, err := vrVerify(vrFixtureInput(t))
	require.NoError(t, err)
	var want vrRootDeployment
	require.NoError(t, vrStrictJSON(vrTestdata(t, "vr-deployment.json"), &want))
	require.Equal(t, want, dep)
	// the pins this generation carries (VT-14 report)
	require.Equal(t, "0x3abfd37f4f7c1f3e7af8b0a449a4c0b509ec49a1bfdfb7e669855f9c557c7b39", dep.RegistryCodeHash)
	v := vrFixtureInput(t)
	require.EqualValues(t, 32, v.profile.HRecords)
	require.EqualValues(t, 2_743_866, v.profile.HookRecordGas)
	require.EqualValues(t, 9_976_859, v.profile.ElectGas)
	env, err := v.profile.HookEnvelopeGas()
	require.NoError(t, err)
	require.EqualValues(t, 97_930_571, env)
}

// Outside the tests that switch them on, the legacy builds are not reviewed: verifying the committed legacy generation is refused.
func TestANewGenerationCannotSelectALegacyVRBuild(t *testing.T) {
	v := vrFixtureInput(t) // read while the legacy builds are on: with them off, even its B1 profile's measurement is refused
	defer b1state.AcceptLegacyVRBuildsForTests(false)()
	_, err := vrVerify(v)
	require.ErrorIs(t, err, ErrVRGenesis)
	require.ErrorContains(t, err, "not a reviewed build")
	_, err = readVRHookMeasurement(vrTestdata(t, "vr-hook-measurement.json"))
	require.ErrorContains(t, err, "not a reviewed build", "nor is its measurement read")
}

func TestVRGenesisRejectsStorageWithoutCode(t *testing.T) {
	v := vrFixtureInput(t)
	account := "0x1000000000000000000000000000000000000001"
	editGenesis(t, &v, func(g map[string]any) {
		g["alloc"].(map[string]any)[account] = map[string]any{
			"balance": "0x0",
			"storage": map[string]string{"0x01": "0x02"},
		}
	})
	_, err := vrVerify(v)
	require.ErrorIs(t, err, ErrVRGenesis)
	require.ErrorContains(t, err, "account "+account+" allocates storage without code")
}

// The plan is a pure function of the trust base, the shard configuration, the bindings, the profile and the governance and fee choices:
// re-planning the fixture reproduces its contracts input and the roots' identities exactly.
func TestTheVRPlanIsReproducible(t *testing.T) {
	v := vrFixtureInput(t)
	var bindings []epochtrust.Binding
	for _, i := range v.identities {
		bindings = append(bindings, epochtrust.Binding{RootNodeID: i.RootNodeID, EVMNodeID: i.EVMNodeID})
	}
	word, err := vrHex("network", v.input.Network, 32)
	require.NoError(t, err)
	signers := append([]string(nil), v.input.GovernorSigners...)
	signers[0], signers[4] = signers[4], signers[0] // any order: the plan orders the set
	in, ids, err := vrPlan(vrPlanInput{tb: v.tb, conf: v.full, bindings: bindings, profile: v.profile, network: [32]byte(word), governorSigners: signers,
		limits: v.input.Limits, fees: v.input.Fees})
	require.NoError(t, err)
	require.Equal(t, v.input, in)
	require.Equal(t, v.identities, ids)
	for i, id := range ids {
		n, err := possign.CustodyID(id.StakingID)
		require.NoError(t, err)
		require.EqualValues(t, i+1, n, "StakingID is the VR id as a 32-byte big-endian word")
	}

	_, _, err = vrPlan(vrPlanInput{tb: v.tb, conf: v.full, bindings: bindings, profile: v.profile, network: [32]byte(word), governorSigners: signers[:4],
		limits: v.input.Limits, fees: v.input.Fees})
	require.ErrorIs(t, err, ErrVRGenesis, "a 3-of-5 multisig needs five signers")
	p := v.profile
	p.ElectionContract = [20]byte{1}
	_, _, err = vrPlan(vrPlanInput{tb: v.tb, conf: v.full, bindings: bindings, profile: p, network: [32]byte(word), governorSigners: signers,
		limits: v.input.Limits, fees: v.input.Fees})
	require.ErrorIs(t, err, ErrVRGenesis, "the hooks must both be on VR")
	unpinned := *v.full
	unpinned.PartitionParams = map[string]string{"chain_id": "3"}
	_, _, err = vrPlan(vrPlanInput{tb: v.tb, conf: &unpinned, bindings: bindings, profile: v.profile, network: [32]byte(word), governorSigners: signers,
		limits: v.input.Limits, fees: v.input.Fees})
	require.ErrorIs(t, err, ErrVRGenesis, "the shard configuration must pin VR")
}

// The roots' VR deployment binds to the genesis EVM PDR they run with, and the roots start in VR mode from the same configuration.
func TestTheRootsVRDeploymentIsTheGenesisPDRs(t *testing.T) {
	v := vrFixtureInput(t)
	confs := []*types.PartitionDescriptionRecord{v.full}
	dep, pins, err := loadVRRootDeployment(vrTestdata(t, "vr-deployment.json"), 3, confs)
	require.NoError(t, err)
	require.Equal(t, vrschema.ValidatorRegistry, dep.Registry)
	require.Equal(t, vrword.U64(3), dep.ChainID)
	require.Equal(t, vrschema.SealRegistry, pins.SealRegistry)
	_, _, err = loadVRRootDeployment(vrTestdata(t, "vr-deployment.json"), 4, confs)
	require.ErrorIs(t, err, ErrVRGenesis, "another root network")
	other := *v.full
	other.PartitionParams = map[string]string{}
	for k, val := range v.full.PartitionParams {
		other.PartitionParams[k] = val
	}
	other.PartitionParams["validator_registry_code_hash"] = "0x" + strings.Repeat("33", 32)
	_, _, err = loadVRRootDeployment(vrTestdata(t, "vr-deployment.json"), 3, []*types.PartitionDescriptionRecord{&other})
	require.ErrorIs(t, err, ErrVRGenesis, "a deployment the genesis PDR does not pin")
}

func TestVRRootDeploymentRequiresReviewedProfile(t *testing.T) {
	defer b1state.AcceptLegacyVRBuildsForTests(false)()
	conf, err := readShardConf(vrTestdata(t, "full-shard-conf.json"))
	require.NoError(t, err)
	var deployment vrRootDeployment
	require.NoError(t, vrStrictJSON(vrTestdata(t, "vr-deployment.json"), &deployment))

	for _, tc := range []struct {
		name     string
		hash     [32]byte
		cadence  uint64
		standing bool
		wantErr  string
	}{
		{"unknown core", [32]byte{1}, 1200, true, "not a reviewed build"},
		{"legacy core", b1state.VRBuildPoALegacy.RegistryCodeHash, 0, false, "not a reviewed build"},
		{"PoA", b1state.VRBuildPoA.RegistryCodeHash, 0, false, ""},
		{"PoS", b1state.VRBuildPos16.RegistryCodeHash, 1200, false, ""},
		{"standing PoS", b1state.VRBuildPos16Standing.RegistryCodeHash, 1200, true, ""},
		{"PoA with PoS cadence", b1state.VRBuildPoA.RegistryCodeHash, 1200, false, "profile"},
		{"PoS without cadence", b1state.VRBuildPos16.RegistryCodeHash, 0, false, "profile"},
		{"plain with standing", b1state.VRBuildPos16.RegistryCodeHash, 1200, true, "profile"},
		{"standing as plain", b1state.VRBuildPos16Standing.RegistryCodeHash, 1200, false, "profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Both inputs agree even in the refusal cases.
			d := deployment
			d.RegistryCodeHash = lowerHex(tc.hash[:])
			d.GenesisCadenceSeconds, d.StandingConsent = tc.cadence, tc.standing
			conf.PartitionParams["validator_registry_code_hash"] = d.RegistryCodeHash
			path := filepath.Join(t.TempDir(), "vr-deployment.json")
			raw, err := json.Marshal(d)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, raw, 0600))
			dep, pins, err := loadVRRootDeployment(path, d.RootNetwork, []*types.PartitionDescriptionRecord{conf})
			if tc.wantErr != "" {
				require.ErrorIs(t, err, ErrVRGenesis)
				require.ErrorContains(t, err, tc.wantErr)
				require.Zero(t, dep)
				require.Zero(t, pins)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.hash, pins.RegistryCode)
			require.Equal(t, tc.hash, dep.RegistryCode)
		})
	}
}

func TestTheComposerInertScanSkipsPushData(t *testing.T) {
	require.True(t, inertCode([]byte{0x60, 0x55, 0x60, 0xf4}))
	for _, op := range []byte{0xf0, 0xf1, 0xf2, 0xf4, 0xf5, 0xff, 0x55} {
		require.False(t, inertCode([]byte{0x60, 0x01, op}), "%x", op)
	}
	raw, err := os.ReadFile(vrTestdata(t, "deployment.json"))
	require.NoError(t, err)
	require.True(t, json.Valid(raw))
}

// A VR profile file records its measurement, and its two prices must be exactly the ones the measurement pins.
func TestAVRProfileFileHoldsItsPricesToItsMeasurement(t *testing.T) {
	raw, err := os.ReadFile(vrTestdata(t, "b1-profile.json"))
	require.NoError(t, err)
	for name, edit := range map[string]func(map[string]any){
		"typed record gas":     func(m map[string]any) { m["hookRecordGas"] = 3_000_000 },
		"typed elect gas":      func(m map[string]any) { m["electGas"] = 9_976_805 },
		"a P85 measurement":    func(m map[string]any) { m["hookCaps"] = map[string]any{"vMax": 16, "lMax": 1, "nMax": 6} },
		"election elsewhere":   func(m map[string]any) { m["electionContract"] = "0x00000000000000000000000000000000000000ee" },
		"a lower H, same rate": func(m map[string]any) { m["hRecords"] = 16 },
	} {
		var m map[string]any
		require.NoError(t, json.Unmarshal(raw, &m))
		edit(m)
		b, err := json.Marshal(m)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "p.json")
		require.NoError(t, os.WriteFile(path, b, 0o600))
		_, _, err = readB1ProfileFile(path)
		require.ErrorIs(t, err, ErrB1Profile, name)
	}
}

// ---- refusal: every artifact against every other (the reviewers' mutations, astra and sol VT-14) ------------------------------------------

// editGenesis rewrites the fixture's finalized genesis through a generic JSON edit.
func editGenesis(t *testing.T, v *vrVerifyInput, edit func(g map[string]any)) {
	var g map[string]any
	require.NoError(t, json.Unmarshal(v.genesis, &g))
	edit(g)
	raw, err := json.Marshal(g)
	require.NoError(t, err)
	v.genesis = raw
}

func allocOf(g map[string]any, a common.Address) map[string]any {
	for k, acct := range g["alloc"].(map[string]any) {
		if strings.EqualFold(k, a.Hex()) || strings.EqualFold(k, strings.TrimPrefix(a.Hex(), "0x")) {
			return acct.(map[string]any)
		}
	}
	panic("no account " + a.Hex())
}

func slotKey(g map[string]any, a common.Address, slot vrword.Word) string {
	st, _ := allocOf(g, a)["storage"].(map[string]any)
	for k := range st {
		if w, ok := bigWord(k); ok && w == slot {
			return k
		}
	}
	return lowerHex(slot[:])
}

// setSlot sets one allocated storage word (value as 0x hex; "0x00" clears it).
func setSlot(t *testing.T, v *vrVerifyInput, a common.Address, slot vrword.Word, value string) {
	editGenesis(t, v, func(g map[string]any) {
		acct := allocOf(g, a)
		st, _ := acct["storage"].(map[string]any)
		if st == nil {
			st = map[string]any{}
			acct["storage"] = st
		}
		st[slotKey(g, a, slot)] = value
	})
}

// bumpSlot changes the lowest byte of an allocated word by one (a one-byte mutation).
func bumpSlot(t *testing.T, v *vrVerifyInput, a common.Address, slot vrword.Word, delta int) {
	editGenesis(t, v, func(g map[string]any) {
		st := allocOf(g, a)["storage"].(map[string]any)
		k := slotKey(g, a, slot)
		w, ok := bigWord(st[k].(string))
		require.True(t, ok)
		w[31] = byte(int(w[31]) + delta)
		st[k] = lowerHex(w[:])
	})
}

func setCode(t *testing.T, v *vrVerifyInput, a common.Address, code string) {
	editGenesis(t, v, func(g map[string]any) { allocOf(g, a)["code"] = code })
}

func replaceFlag(line, prefix, with string) string {
	f := strings.Fields(line)
	for i := range f {
		if strings.HasPrefix(f[i], prefix) {
			f[i] = with
		}
	}
	return strings.Join(f, " ")
}

func flipHex(s string) string { // the last hex digit, changed
	last := s[len(s)-1]
	if last == '0' {
		return s[:len(s)-1] + "1"
	}
	return s[:len(s)-1] + "0"
}

func TestTheVRGenerationRefusesAnyMismatch(t *testing.T) {
	vr, poa, composer, governor, seal := vrGenesisAddress(3), vrGenesisAddress(7), vrGenesisAddress(8), vrGenesisAddress(9), common.Address(vrschema.SealRegistry)
	V := vrschema.VRSlot
	stop := "0x00"
	for name, edit := range map[string]func(*vrVerifyInput){
		// astra, VT-14 review (review_vt14_test.go)
		"astra empty actual committee":     func(v *vrVerifyInput) { setSlot(t, v, vr, V(42), "0x00"); setSlot(t, v, vr, V(26), "0x00") },
		"astra zero actual identity count": func(v *vrVerifyInput) { setSlot(t, v, vr, V(vrschema.SlotCounters), "0x01") },
		"astra zero actual hook limits":    func(v *vrVerifyInput) { setSlot(t, v, vr, V(vrschema.SlotHookLimits), "0x00") },
		"astra zero actual fees": func(v *vrVerifyInput) {
			setSlot(t, v, vr, V(vrschema.SlotFeesPrevious), "0x00")
			setSlot(t, v, vr, V(vrschema.SlotFeesCurrent), "0x00")
		},
		"astra empty governor signers": func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { allocOf(g, governor)["storage"] = map[string]any{} })
		},
		"astra records facet STOP, report matching": func(v *vrVerifyInput) {
			setCode(t, v, vrGenesisAddress(6), stop)
			v.deployment.RecordsFacetCodeHash = ethcrypto.Keccak256Hash([]byte{0}).Hex()
		},
		"astra composer STOP, report matching": func(v *vrVerifyInput) {
			setCode(t, v, composer, stop)
			v.deployment.ComposerCodeHash = ethcrypto.Keccak256Hash([]byte{0}).Hex()
		},
		"astra SealRegistry STOP": func(v *vrVerifyInput) { setCode(t, v, seal, stop) },
		"astra zero seal_registry_genesis": func(v *vrVerifyInput) {
			v.full.PartitionParams["seal_registry_genesis"] = "0x" + strings.Repeat("00", 32)
		},
		"astra space-separated fee floor": func(v *vrVerifyInput) { v.urethFlags += " --unicity.base-fee-floor 2000000" },
		"astra zero ureth genesis commitment": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--unicity.genesis-commitment=", "--unicity.genesis-commitment=0x"+strings.Repeat("00", 32))
		},
		// sol, VT-14 review (/tmp/sol-vt14-mutations): one byte each
		"sol PDR seal_registry_genesis": func(v *vrVerifyInput) {
			v.full.PartitionParams["seal_registry_genesis"] = flipHex(v.full.PartitionParams["seal_registry_genesis"])
		},
		"sol actual committee digest":    func(v *vrVerifyInput) { bumpSlot(t, v, vr, V(26), 1) },
		"sol actual committee length":    func(v *vrVerifyInput) { bumpSlot(t, v, vr, V(42), 1) },
		"sol actual fees previous floor": func(v *vrVerifyInput) { bumpSlot(t, v, vr, V(vrschema.SlotFeesPrevious), 1) },
		"sol actual fees current floor":  func(v *vrVerifyInput) { bumpSlot(t, v, vr, V(vrschema.SlotFeesCurrent), 1) },
		"sol actual maxBatch": func(v *vrVerifyInput) {
			setSlot(t, v, vr, V(vrschema.SlotHookLimits), lowerHex(func() []byte { w := packed([3]uint64{0, 4, 16}, [3]uint64{4, 4, 1}, [3]uint64{8, 4, 4}); return w[:] }()))
		},
		"sol actual governor signer": func(v *vrVerifyInput) { bumpSlot(t, v, governor, vrword.U64(2), 1) },
		"sol genesis chain id": func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { g["config"].(map[string]any)["chainId"] = 4 })
		},
		"sol genesis gas limit": func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { g["gasLimit"] = flipHex(g["gasLimit"].(string)) })
		},
		"sol input governor signer": func(v *vrVerifyInput) { v.input.GovernorSigners[2] = flipHex(v.input.GovernorSigners[2]) },
		"sol input owner":           func(v *vrVerifyInput) { v.input.Identities[0].Owner = flipHex(v.input.Identities[0].Owner) },
		"sol ureth genesis commitment": func(v *vrVerifyInput) {
			for _, f := range strings.Fields(v.urethFlags) {
				if c, ok := strings.CutPrefix(f, "--unicity.genesis-commitment="); ok {
					v.urethFlags = replaceFlag(v.urethFlags, "--unicity.genesis-commitment=", "--unicity.genesis-commitment="+flipHex(c))
				}
			}
		},
		"sol ureth split fee floor": func(v *vrVerifyInput) { v.urethFlags += " --unicity.base-fee-floor 7" },
		// further: code, storage, report and runtime-input mismatches
		"VR code": func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { allocOf(g, vr)["code"] = allocOf(g, vr)["code"].(string) + "00" })
		},
		"governor STOP": func(v *vrVerifyInput) {
			setCode(t, v, governor, stop)
			v.deployment.GovernorCodeHash = ethcrypto.Keccak256Hash([]byte{0}).Hex()
		},
		"missing facet": func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { delete(g["alloc"].(map[string]any), vrGenesisAddress(5).Hex()) })
		},
		"composer storage": func(v *vrVerifyInput) { setSlot(t, v, composer, vrword.U64(1), "0x01") },
		"an extra VR slot": func(v *vrVerifyInput) { setSlot(t, v, vr, V(27), "0x01") },
		"PoA member state": func(v *vrVerifyInput) { setSlot(t, v, poa, vrschema.MapSlot(vrword.U64(1), vrword.Word{}), "0x05") },
		"a VR balance": func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { allocOf(g, vr)["balance"] = "0x1" })
		},
		"report module":           func(v *vrVerifyInput) { v.deployment.Module = "0xff0000000000000000000000000000000000000a" },
		"report committee digest": func(v *vrVerifyInput) { v.deployment.CommitteeDigest = "0x" + strings.Repeat("22", 32) },
		"PDR code pin": func(v *vrVerifyInput) {
			v.full.PartitionParams["validator_registry_code_hash"] = "0x" + strings.Repeat("11", 32)
		},
		"PDR unpinned":    func(v *vrVerifyInput) { delete(v.full.PartitionParams, "validator_registry") },
		"plan max gas":    func(v *vrVerifyInput) { v.input.MaxGas++ },
		"plan limits":     func(v *vrVerifyInput) { v.input.Limits.NMin = 3 },
		"plan root epoch": func(v *vrVerifyInput) { v.input.KnownRootEpoch = 2 },
		"identity payee":  func(v *vrVerifyInput) { v.identities[1].OperatorPayee = common.HexToAddress("0x01").Bytes() },
		"identity order":  func(v *vrVerifyInput) { v.identities[0], v.identities[1] = v.identities[1], v.identities[0] },
		"ureth lacks a hook": func(v *vrVerifyInput) {
			v.urethFlags = strings.ReplaceAll(v.urethFlags, "--unicity.elect-gas=9976859", "")
		},
		"ureth hook value": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--unicity.elect-gas=", "--unicity.elect-gas=9976860")
		},
		"ureth repeated flag":     func(v *vrVerifyInput) { v.urethFlags += " --unicity.elect-gas=9976859" },
		"ureth denominator split": func(v *vrVerifyInput) { v.urethFlags += " --unicity.base-fee-change-denominator 9" },
		"ureth elasticity":        func(v *vrVerifyInput) { v.urethFlags += " --unicity.elasticity=3" },
		"no ureth flags":          func(v *vrVerifyInput) { v.urethFlags = "" },
		"ureth block size missing": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--unicity.max-block-bytes=", "")
		},
		"ureth transaction size missing": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--txpool.max-tx-input-bytes=", "")
		},
		"ureth transaction size of an older generation": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--txpool.max-tx-input-bytes=", "--txpool.max-tx-input-bytes=4194304")
		},
		"builder gas limit missing": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--builder.gaslimit=", "")
		},
		"builder gas limit wrong": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--builder.gaslimit=", "--builder.gaslimit=30000000")
		},
		"builder gas limit repeated": func(v *vrVerifyInput) {
			v.urethFlags += " --builder.gaslimit=" + strconv.FormatUint(v.profile.MaxGas, 10)
		},
		"persistence threshold text": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--engine.persistence-threshold=", "--engine.persistence-threshold=sixty-four")
		},
		"persistence threshold wrong": func(v *vrVerifyInput) {
			v.urethFlags = replaceFlag(v.urethFlags, "--engine.persistence-threshold=", "--engine.persistence-threshold=0")
		},
		"no fee collector": func(v *vrVerifyInput) { v.feeCollector = "" },
		"fee collector":    func(v *vrVerifyInput) { v.feeCollector = "0x00000000000000000000000000000000000000fd" },
		"fresh needs more": func(v *vrVerifyInput) { v.fresh.Records += 6 },
		"fresh other code": func(v *vrVerifyInput) { v.fresh.RegistryCodeHash = [32]byte{1} },
		"duplicate slot spelling": func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) {
				st := allocOf(g, vr)["storage"].(map[string]any)
				k := slotKey(g, vr, V(5))
				st[strings.ToUpper(strings.TrimPrefix(k, "0x"))] = "0x00"
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := vrFixtureInput(t)
			_, err := vrVerify(v)
			require.NoError(t, err, "the unmodified control passes")
			v = vrFixtureInput(t)
			edit(&v)
			_, err = vrVerify(v)
			require.ErrorIs(t, err, ErrVRGenesis)
			t.Log(err)
		})
	}
}

func TestTheVRVectorAcceptsTheBuilderGasLimitInEitherSpelling(t *testing.T) {
	for _, separator := range []string{"=", " "} {
		v := vrFixtureInput(t)
		v.urethFlags = replaceFlag(v.urethFlags, "--builder.gaslimit=", "--builder.gaslimit"+separator+strconv.FormatUint(v.profile.MaxGas, 10))
		_, err := vrVerify(v)
		require.NoError(t, err)
	}
}

func TestTheVRVectorAcceptsAnOptionalPersistenceThreshold(t *testing.T) {
	for _, flag := range []string{"", "--engine.persistence-threshold=64", "--engine.persistence-threshold 64"} {
		v := vrFixtureInput(t)
		v.urethFlags = replaceFlag(v.urethFlags, "--engine.persistence-threshold=", flag)
		_, err := vrVerify(v)
		require.NoError(t, err, flag)
	}
}

// --partial checks the files without the runtime inputs and certifies nothing.
func TestAPartialVRCheckCertifiesNothing(t *testing.T) {
	v := vrFixtureInput(t)
	v.urethFlags, v.feeCollector, v.partial = "", "", true
	dep, err := vrVerify(v)
	require.ErrorIs(t, err, ErrVRGenesisPartial, "files that agree still exit as PARTIAL, never as success")
	require.Equal(t, vrRootDeployment{}, dep, "no root deployment from a partial check")
	v = vrFixtureInput(t)
	v.partial = true
	_, err = vrVerify(v)
	require.ErrorIs(t, err, ErrVRGenesis, "a partial check refuses runtime inputs it would ignore")
	require.NotErrorIs(t, err, ErrVRGenesisPartial)
	v = vrFixtureInput(t)
	v.urethFlags, v.feeCollector, v.partial = "", "", true
	setSlot(t, &v, vrGenesisAddress(3), vrschema.VRSlot(26), "0x00")
	_, err = vrVerify(v)
	require.ErrorIs(t, err, ErrVRGenesis, "the files are still checked")
}

func TestUrethArgumentsParseBothFormsAndRefuseRepeats(t *testing.T) {
	a, err := parseUrethArgs("--unicity.base-fee-floor 7 --unicity.max-gas=5 --unicity.no-proof-source --txpool.max-tx-gas 9")
	require.NoError(t, err)
	require.Equal(t, urethArgs{"--unicity.base-fee-floor": "7", "--unicity.max-gas": "5", "--unicity.no-proof-source": "", "--txpool.max-tx-gas": "9"}, a)
	for _, bad := range []string{"--unicity.no-proof-source 2000000", "--unicity.no-proof-source=true", "-vvv", "--datadir /x", "--unicity.max-gas"} {
		_, err = parseUrethArgs(bad)
		require.ErrorIs(t, err, ErrVRGenesis, bad)
	}
	_, err = parseUrethArgs("--unicity.max-gas=5 --unicity.max-gas 5")
	require.ErrorIs(t, err, ErrVRGenesis)
	_, err = parseUrethArgs("--unicity.max-gas=5 stray")
	require.ErrorIs(t, err, ErrVRGenesis)
}

// ---- dev funding: the premine of a development generation (testdata/vr-genesis-dev: vr_genesis.py --dev-fund) ----------------------------

const vrDevGeneration = "gen-devfund"

func vrDevFixtureInput(t *testing.T) vrVerifyInput {
	t.Helper()
	dir := func(n string) string { return filepath.Join("testdata", "vr-genesis-dev", n) }
	var v vrVerifyInput
	var err error
	require.NoError(t, vrStrictJSON(dir("input.json"), &v.input))
	require.NoError(t, vrStrictJSON(dir("deployment.json"), &v.deployment))
	v.genesis, err = os.ReadFile(dir("genesis.json"))
	require.NoError(t, err)
	v.full, err = readShardConf(dir("full-shard-conf.json"))
	require.NoError(t, err)
	v.tb, err = readTrustBase(dir("trust-base.json"))
	require.NoError(t, err)
	v.profile, v.profileFile, err = readB1ProfileFile(dir("b1-profile.json"))
	require.NoError(t, err)
	v.identities, _, err = readIdentities(dir("genesis-identities.json"))
	require.NoError(t, err)
	v.fresh, err = readVRHookMeasurement(dir("vr-hook-measurement-fresh.json"))
	require.NoError(t, err)
	flags, err := os.ReadFile(dir("ureth-flags.txt"))
	require.NoError(t, err)
	v.urethFlags, v.feeCollector = strings.TrimSpace(string(flags)), "0x00000000000000000000000000000000000000fe"
	var funded map[string]string
	require.NoError(t, vrStrictJSON(dir("dev-funded-accounts.json"), &funded))
	v.funded = map[common.Address]vrword.Word{}
	for k, b := range funded {
		w, ok := bigWord(b)
		require.True(t, ok)
		v.funded[common.HexToAddress(k)] = w
	}
	v.devGeneration = vrDevGeneration
	return v
}

// deleteAlloc removes an account from the fixture's genesis.
func deleteAlloc(t *testing.T, v *vrVerifyInput, a common.Address) {
	editGenesis(t, v, func(g map[string]any) {
		alloc := g["alloc"].(map[string]any)
		for k := range alloc {
			if strings.EqualFold(k, a.Hex()) || strings.EqualFold("0x"+strings.TrimPrefix(k, "0x"), a.Hex()) {
				delete(alloc, k)
			}
		}
	})
}

func TestADevGenerationsPremineIsExpectedNeverAHole(t *testing.T) {
	_, err := vrVerify(vrDevFixtureInput(t))
	require.NoError(t, err, "the dev generation with its premine verifies")
	owner := common.HexToAddress(vrDevFixtureInput(t).input.Identities[0].Owner)
	signer := common.HexToAddress(vrDevFixtureInput(t).input.GovernorSigners[0])
	for name, c := range map[string]struct {
		edit func(*vrVerifyInput)
		msg  string
	}{
		"no dev generation":             {func(v *vrVerifyInput) { v.devGeneration = "" }, "funded accounts are a development generation's premine only"},
		"another dev generation's name": {func(v *vrVerifyInput) { v.devGeneration = "gen-other" }, "is not the network word of development generation"},
		// the owner and the signer are removed from the premine list AND from the alloc: only the funding rule can refuse them
		"an owner not funded": {func(v *vrVerifyInput) { delete(v.funded, owner); deleteAlloc(t, v, owner) }, "dev funding does not fund " + owner.Hex()},
		"a signer not funded": {func(v *vrVerifyInput) { delete(v.funded, signer); deleteAlloc(t, v, signer) }, "dev funding does not fund " + signer.Hex()},
		"a listed premine not allocated": {func(v *vrVerifyInput) {
			v.funded[common.HexToAddress("0x000000000000000000000000000000000000beef")] = vrword.U64(1)
		}, "is not allocated"},
		"a premine balance changed": {func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { allocOf(g, owner)["balance"] = "0x1" })
		}, "which the plan does not"},
		"an unlisted premine": {func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) {
				g["alloc"].(map[string]any)["0x000000000000000000000000000000000000cafe"] = map[string]any{"balance": "0x3635c9adc5dea00000"}
			})
		}, "which the plan does not"},
		"a premine with code": {func(v *vrVerifyInput) {
			editGenesis(t, v, func(g map[string]any) { allocOf(g, owner)["code"] = "0x00" })
		}, "which the plan does not"},
		"a dev generation without its premine list": {func(v *vrVerifyInput) {
			v.funded = nil
			for a := range vrDevFixtureInput(t).funded {
				deleteAlloc(t, v, a)
			}
		}, "and none is listed"},
	} {
		t.Run(name, func(t *testing.T) {
			v := vrDevFixtureInput(t)
			c.edit(&v)
			_, err := vrVerify(v)
			require.ErrorIs(t, err, ErrVRGenesis)
			require.ErrorContains(t, err, c.msg)
		})
	}
	// a non-dev generation takes no funding at all: the account is allocated, so only the dev rule can refuse it
	beef := common.HexToAddress("0x000000000000000000000000000000000000beef")
	v := vrFixtureInput(t)
	v.funded = map[common.Address]vrword.Word{beef: vrword.U64(123)}
	editGenesis(t, &v, func(g map[string]any) { g["alloc"].(map[string]any)[beef.Hex()] = map[string]any{"balance": "0x7b"} })
	_, err = vrVerify(v)
	require.ErrorContains(t, err, "funded accounts are a development generation's premine only")
	v.devGeneration = "gen-dev1"
	_, err = vrVerify(v)
	require.ErrorContains(t, err, "is not the network word of development generation", "a testnet network word is not a dev generation's")
}

// The offline fixture lacks a governed profile and cannot produce a root deployment.
func TestTheVerifyCommandRejectsUngovernedGenesis(t *testing.T) {
	dir := func(n string) string { return filepath.Join("testdata", "vr-genesis-dev", n) }
	flags, err := os.ReadFile(dir("ureth-flags.txt"))
	require.NoError(t, err)
	run := func(extra ...string) (string, error) {
		out := filepath.Join(t.TempDir(), "vr-deployment.json")
		cmd := newVRGenesisVerifyCmd()
		cmd.SetOut(new(strings.Builder))
		cmd.SetArgs(append([]string{"--input", dir("input.json"), "--deployment", dir("deployment.json"), "--genesis", dir("genesis.json"),
			"--shard-conf", dir("full-shard-conf.json"), "--trust-base", dir("trust-base.json"), "--b1-profile", dir("b1-profile.json"),
			"--genesis-identities", dir("genesis-identities.json"), "--vr-hook-measurement", dir("vr-hook-measurement-fresh.json"),
			"--ureth-flags", strings.TrimSpace(string(flags)), "--fee-collector", "0x00000000000000000000000000000000000000fe",
			"--funded-accounts", dir("dev-funded-accounts.json"), "--out-root-deployment", out}, extra...))
		return out, cmd.Execute()
	}
	out, err := run("--dev-generation", vrDevGeneration)
	require.ErrorIs(t, err, ErrVRGenesis)
	require.ErrorContains(t, err, "requires governed genesis")
	require.NoFileExists(t, out)
}

func TestGovernedGenesisVotingCeiling(t *testing.T) {
	v := vrFixtureInput(t)
	v.input.QualityProfile = 2
	for _, pool := range []uint32{7, 8} {
		v.input.Limits.VMax = pool
		_, err := vrVerify(v)
		require.ErrorIs(t, err, ErrVRGenesis)
		require.ErrorContains(t, err, "vMax above 8")
	}
	v.input.Limits.VMax = 9
	require.NoError(t, v.input.Limits.checkVotingCeiling(2))
}

func TestGovernedGenesisPlanRetainsFullPrincipalAndCappedVotes(t *testing.T) {
	t.Run("legacy", func(t *testing.T) { checkGovernedGenesisPlan(t, 100, []uint64{2, 2, 2, 1, 1}) })
	t.Run("fine", func(t *testing.T) { checkGovernedGenesisPlan(t, 10, []uint64{20, 20, 20, 10, 10}) })
	t.Run("a lower limit", func(t *testing.T) { checkGovernedGenesisPlan(t, 10, []uint64{16, 16, 16, 10, 10}, 160) })
}

func checkGovernedGenesisPlan(t *testing.T, voteUCT int64, votes []uint64, limitUCT ...int64) {
	t.Helper()
	v := vrFixtureInput(t)
	nodes, _ := testutils.CreateTestNodes(t, 5)
	shards, _ := testutils.CreateTestNodes(t, 5)
	slices.SortFunc(nodes, func(a, b *testutils.TestNode) int {
		return strings.Compare(a.PeerConf.ID.String(), b.PeerConf.ID.String())
	})
	units := []string{"20000", "20000", "20000", "1", "1"}
	minimum := new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
	unit := new(big.Int).Mul(big.NewInt(voteUCT), big.NewInt(1e18))
	var principalText []string
	for _, text := range units {
		u, _ := new(big.Int).SetString(text, 10)
		principalText = append(principalText, u.Mul(u, minimum).String())
	}
	var bindings []epochtrust.Binding
	var rootInfo, shardInfo []*types.NodeInfo
	for i, n := range nodes {
		r, e := n.NodeInfo(t), shards[i].NodeInfo(t)
		r.Stake, e.Stake = votes[i], votes[i]
		rootInfo = append(rootInfo, r)
		shardInfo = append(shardInfo, e)
		bindings = append(bindings, epochtrust.Binding{RootNodeID: r.NodeID, EVMNodeID: e.NodeID})
	}
	v.full.Validators = shardInfo
	v.full.PartitionParams[qualityProfileParam] = "1"
	v.full.T2Timeout = 18 * time.Second
	maps.Copy(v.full.PartitionParams, completeTiming)
	v.full.PartitionParams[assignment.QualityGenesisBondUnitParam] = unit.String()
	limit := assignment.QualityMaxVotingStake()
	if len(limitUCT) != 0 {
		limit = new(big.Int).Mul(big.NewInt(limitUCT[0]), big.NewInt(1e18))
		v.full.PartitionParams[assignment.QualityGenesisMinBondParam] = minimum.String()
		v.full.PartitionParams[assignment.QualityGenesisVotingLimitParam] = limit.String()
	}
	tb, err := quorumweight.NewTrustBase(v.full.NetworkID, rootInfo, types.WithEpochStart(1))
	require.NoError(t, err)
	for _, n := range nodes {
		require.NoError(t, tb.Sign(n.PeerConf.ID.String(), n.Signer))
	}
	rootID, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	word, err := vrHex("network", v.input.Network, 32)
	require.NoError(t, err)
	pos := &vrInputPos{BondUnit: unit.String(), Treasury: v.input.Fees.FeeCollector, RootNetwork: uint64(tb.NetworkID), RootGenesis: lowerHex(rootID), AssignmentID: "0x" + strings.Repeat("11", 32), RewardFunding: "0", RewardRate: "0", CadenceRounds: 600, CadenceSeconds: 1200}
	plan := vrPlanInput{tb: tb, conf: v.full, bindings: bindings, profile: v.profile, network: [32]byte(word), governorSigners: v.input.GovernorSigners, limits: vrInputLimits{NMin: 4, NTarget: 5, NMax: 5}, fees: v.input.Fees, pos: pos, principals: principalText, authorQualityPin: true}
	_, _, err = vrPlan(plan)
	require.ErrorIs(t, err, ErrVRGenesis)
	require.ErrorContains(t, err, "vMax above 8, got 8")

	// Five members can start with a larger candidate pool.
	v.full.PartitionParams["validator_registry_code_hash"] = lowerHex(b1state.VRBuildPos16.RegistryCodeHash[:])
	plan.limits.NMax = 6
	input, ids, err := vrPlan(plan)
	require.NoError(t, err)
	require.EqualValues(t, 1, input.QualityProfile)
	require.Equal(t, &vrTiming{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}, input.Timing)
	require.Equal(t, minimum.String(), input.Pos.MinBond)
	require.Equal(t, limit.String(), input.Pos.MaxVotingStake)
	require.Equal(t, "1000000000000000000", input.Pos.MinTopUp)
	require.EqualValues(t, 600, input.Pos.EmergencyRounds)
	require.EqualValues(t, 1200, input.Pos.EmergencySeconds)
	bonds, derivedVotes, err := vrGenesisBonds(input)
	require.NoError(t, err)
	require.Equal(t, votes, derivedVotes)
	for i, bond := range bonds {
		require.Equal(t, principalText[i], bond.String())
	}
	for i, id := range ids {
		require.Equal(t, votes[i], id.Weight)
		require.Equal(t, principalText[i], input.Identities[i].Principal)
	}
	pin := v.full.PartitionParams[assignment.QualityGenesisPrincipalsParam]
	require.NotEmpty(t, pin)
	for i := range ids {
		ids[i].Principal = nil
	}
	require.NoError(t, checkGenesisIdentities(ids, tb, v.full))
	plan.authorQualityPin = false
	plan.pos.BondUnit = new(big.Int).Mul(big.NewInt(20), big.NewInt(1e18)).String() // one vote behind the minimum, ten at the limit
	v.full.PartitionParams[assignment.QualityGenesisBondUnitParam] = plan.pos.BondUnit
	_, _, err = vrPlan(plan)
	if len(limitUCT) == 0 {
		require.ErrorContains(t, err, "do not fit a bond unit")
	} else {
		require.ErrorContains(t, err, "genesis minimum bond and voting limit")
	}
	plan.pos.BondUnit = unit.String()
	v.full.PartitionParams[assignment.QualityGenesisBondUnitParam] = plan.pos.BondUnit
	plan.pos.MinBond, plan.pos.MinTopUp = "1", "1" // rederive both from the profile
	again, _, err := vrPlan(plan)
	require.NoError(t, err)
	require.Equal(t, input, again)
	plan.pos.EmergencyRounds, plan.pos.EmergencySeconds = 601, 1200
	_, _, err = vrPlan(plan)
	require.ErrorContains(t, err, "clock pairs must agree")
	plan.pos.EmergencyRounds, plan.pos.EmergencySeconds = 600, 1200
	plan.principals = slices.Clone(principalText)
	plan.principals[0] = new(big.Int).Add(bonds[0], big.NewInt(1)).String() // same raw units and votes, a different principal pin
	_, _, err = vrPlan(plan)
	require.Error(t, err)
	require.Equal(t, pin, v.full.PartitionParams[assignment.QualityGenesisPrincipalsParam])
}
