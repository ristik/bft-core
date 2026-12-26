package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"github.com/unicitynetwork/bft-core/evm/registry/genesis"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/registry/artifact"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/internal/testutils/b1fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
)

func TestOfflineExportBindsFreshAllocationAndRefusesOverwrite(t *testing.T) {
	f := b1fixture.New(t)
	dir := t.TempDir()
	write := func(name string, v any) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, raw, 0600))
		return path
	}
	oldArgs, oldFlags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = oldArgs, oldFlags })
	out := filepath.Join(dir, "export")
	os.Args = []string{"b1genesis", "--profile", write("profile.json", f.Pair.Profile), "--root-genesis", write("root.json", f.Chain.TrustBase), "--shard-conf", write("shard.json", certifiedchain.Config(5)), "--out", out}
	flag.CommandLine = flag.NewFlagSet("b1genesis", flag.ContinueOnError)
	require.NoError(t, run())
	raw, err := os.ReadFile(filepath.Join(out, "genesis.json"))
	require.NoError(t, err)
	require.JSONEq(t, string(f.Genesis.GenesisJSON()), string(raw))
	raw, err = os.ReadFile(filepath.Join(out, "manifest.json"))
	require.NoError(t, err)
	var manifest struct {
		ContractsSource      string            `json:"contractsSource"`
		CodeHash             [32]byte          `json:"codeHash"`
		Active               bool              `json:"active"`
		StorageWords         map[string]string `json:"storageWords"`
		ExecutionGenesisHash string            `json:"executionGenesisHash"`
	}
	require.NoError(t, json.Unmarshal(raw, &manifest))
	require.False(t, manifest.Active)
	require.Equal(t, b1registry.Source, manifest.ContractsSource)
	require.Equal(t, f.Pair.Profile.RuntimeHash, manifest.CodeHash)
	require.Equal(t, f.Genesis.EVMGenesisHash().Hex(), manifest.ExecutionGenesisHash)
	require.Len(t, manifest.StorageWords, len(f.Genesis.B1Words()))
	for key, value := range f.Genesis.B1Words() {
		require.Equal(t, value.Hex(), manifest.StorageWords[key.Hex()])
	}
	flag.CommandLine = flag.NewFlagSet("b1genesis", flag.ContinueOnError)
	require.ErrorIs(t, run(), os.ErrExist)

	t.Run("governed runtime", func(t *testing.T) {
		p := f.Pair.Profile
		p.RuntimeHash = common.HexToHash(b1registry.QualityCodeHashHex)
		p.RestGas = b1registry.MinRestGasFor(p.RuntimeHash, p.MaxEpochsPerUpdate)
		p.RecordsCustody = common.HexToAddress("0xff00000000000000000000000000000000000003")
		p.ElectionContract = p.RecordsCustody
		p.HRecords, p.HookRecordGas = 16, b1state.GovernedRecordGas
		p.ElectGas, p.SystemGas = b1state.GovernedElectGas, b1state.GovernedSystemGas
		p.MaxGas = p.OrdinaryCapacity + p.SystemGas
		target := filepath.Join(dir, "governed")
		os.Args = []string{"b1genesis", "--profile", write("quality.json", p), "--root-genesis", filepath.Join(dir, "root.json"), "--shard-conf", filepath.Join(dir, "shard.json"), "--out", target}
		flag.CommandLine = flag.NewFlagSet("b1genesis", flag.ContinueOnError)
		require.NoError(t, run())
		raw, err := os.ReadFile(filepath.Join(target, "manifest.json"))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &manifest))
		require.Equal(t, b1registry.QualitySource, manifest.ContractsSource)
		require.Equal(t, p.RuntimeHash, manifest.CodeHash)
	})
}

// mutateRegistry edits the registry account of a genesis JSON: each case changes exactly one thing.
func mutateRegistry(t *testing.T, genesis []byte, edit func(code *string, storage map[string]string, acct map[string]any)) []byte {
	t.Helper()
	var spec map[string]any
	require.NoError(t, json.Unmarshal(genesis, &spec))
	alloc := spec["alloc"].(map[string]any)
	for k, v := range alloc {
		if strings.EqualFold(strings.TrimPrefix(k, "0x"), "ff00000000000000000000000000000000000002") {
			acct := v.(map[string]any)
			code := acct["code"].(string)
			raw := acct["storage"].(map[string]any)
			storage := map[string]string{}
			for sk, sv := range raw {
				storage[sk] = sv.(string)
			}
			edit(&code, storage, acct)
			acct["code"] = code
			out := map[string]any{}
			for sk, sv := range storage {
				out[sk] = sv
			}
			acct["storage"] = out
			alloc[k] = acct
		}
	}
	out, err := json.Marshal(spec)
	require.NoError(t, err)
	return out
}

// The deployed registry account is compared with an independent regeneration, code and storage: the unchanged genesis passes, and each single
// change to the deployed account (a code byte, a word, an extra word, a missing word, a nonce, an absent account) is refused by its own sentinel.
func TestVerifyComparesTheDeployedRegistryAccountWithTheRegeneration(t *testing.T) {
	f := b1fixture.New(t)
	genesis := f.Genesis.GenesisJSON()
	words, err := verifyDeployed(f.Genesis, f.Pair.Profile.RuntimeHash, genesis)
	require.NoError(t, err)
	require.Positive(t, words)

	flipLast := func(s string) string {
		b := []byte(s)
		if b[len(b)-1] == '0' {
			b[len(b)-1] = '1'
		} else {
			b[len(b)-1] = '0'
		}
		return string(b)
	}
	cases := []struct {
		name string
		edit func(code *string, storage map[string]string, acct map[string]any)
		want error
	}{
		{"a code byte", func(code *string, _ map[string]string, _ map[string]any) { *code = flipLast(*code) }, ErrDeployedCode},
		{"truncated code", func(code *string, _ map[string]string, _ map[string]any) { *code = (*code)[:len(*code)-2] }, ErrDeployedCode},
		{"a storage word's value", func(_ *string, s map[string]string, _ map[string]any) {
			for k, v := range s {
				if v != "0x0000000000000000000000000000000000000000000000000000000000000000" {
					s[k] = flipLast(v)
					return
				}
			}
		}, ErrDeployedStorage},
		{"an extra storage word", func(_ *string, s map[string]string, _ map[string]any) {
			s["0x"+strings.Repeat("ab", 32)] = "0x" + strings.Repeat("00", 31) + "07"
		}, ErrDeployedStorage},
		{"a missing storage word", func(_ *string, s map[string]string, _ map[string]any) {
			for k, v := range s {
				if v != "0x0000000000000000000000000000000000000000000000000000000000000000" {
					delete(s, k)
					return
				}
			}
		}, ErrDeployedStorage},
		{"a nonce on the account", func(_ *string, _ map[string]string, a map[string]any) { a["nonce"] = "0x1" }, ErrDeployedAccount},
		{"a balance on the account", func(_ *string, _ map[string]string, a map[string]any) { a["balance"] = "0x5" }, ErrDeployedAccount},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := verifyDeployed(f.Genesis, f.Pair.Profile.RuntimeHash, mutateRegistry(t, genesis, c.edit))
			require.ErrorIs(t, err, c.want)
		})
	}
	// two keys that resolve to the registry address, the second tampered: refused every time (the result must not depend on map order)
	t.Run("the registry address allocated under two keys", func(t *testing.T) {
		var spec map[string]any
		require.NoError(t, json.Unmarshal(genesis, &spec))
		alloc := spec["alloc"].(map[string]any)
		for k, v := range alloc {
			if strings.EqualFold(strings.TrimPrefix(k, "0x"), "ff00000000000000000000000000000000000002") {
				tampered := map[string]any{}
				for ak, av := range v.(map[string]any) {
					tampered[ak] = av
				}
				tampered["code"] = "0x00"
				alloc["0x"+strings.ToUpper(strings.TrimPrefix(k, "0x"))] = tampered
				break
			}
		}
		raw, err := json.Marshal(spec)
		require.NoError(t, err)
		for i := 0; i < 200; i++ {
			_, err = verifyDeployed(f.Genesis, f.Pair.Profile.RuntimeHash, raw)
			require.ErrorIs(t, err, ErrDeployedAliased)
		}
	})
	t.Run("the registry account absent", func(t *testing.T) {
		var spec map[string]any
		require.NoError(t, json.Unmarshal(genesis, &spec))
		spec["alloc"] = map[string]any{}
		raw, err := json.Marshal(spec)
		require.NoError(t, err)
		_, err = verifyDeployed(f.Genesis, f.Pair.Profile.RuntimeHash, raw)
		require.ErrorIs(t, err, ErrDeployedAbsent)
	})
	t.Run("not a genesis", func(t *testing.T) {
		_, err := verifyDeployed(f.Genesis, f.Pair.Profile.RuntimeHash, []byte("not json"))
		require.ErrorIs(t, err, ErrDeployedGenesis)
	})
	t.Run("a profile that commits to another runtime", func(t *testing.T) {
		other := f.Pair.Profile.RuntimeHash
		other[0] ^= 1
		_, err := verifyDeployed(f.Genesis, other, genesis)
		require.ErrorIs(t, err, ErrRegeneratedCode)
		require.ErrorIs(t, err, b1registry.ErrArtifact)
	})
}

// --verify through the command: the deployed genesis the lane's clients run is checked against the inputs the chain was made from.
func TestVerifyFlagThroughTheCommand(t *testing.T) {
	f := b1fixture.New(t)
	dir := t.TempDir()
	write := func(name string, v any) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, raw, 0600))
		return path
	}
	full, err := f.Genesis.FullConfig()
	require.NoError(t, err)
	profile, root, shard := write("profile.json", f.Pair.Profile), write("root.json", f.Chain.TrustBase), write("shard.json", full)
	good := filepath.Join(dir, "genesis.json")
	require.NoError(t, os.WriteFile(good, f.Genesis.GenesisJSON(), 0600))
	bad := filepath.Join(dir, "bad-genesis.json")
	require.NoError(t, os.WriteFile(bad, mutateRegistry(t, f.Genesis.GenesisJSON(), func(code *string, _ map[string]string, _ map[string]any) { *code = (*code)[:len(*code)-2] + "ff" }), 0600))
	oldArgs, oldFlags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = oldArgs, oldFlags })
	invoke := func(args ...string) error {
		os.Args = append([]string{"b1genesis"}, args...)
		flag.CommandLine = flag.NewFlagSet("b1genesis", flag.ContinueOnError)
		return run()
	}
	require.NoError(t, invoke("--profile", profile, "--root-genesis", root, "--shard-conf", shard, "--verify", good))
	require.ErrorIs(t, invoke("--profile", profile, "--root-genesis", root, "--shard-conf", shard, "--verify", bad), ErrDeployedCode)
	// the supplied full configuration's genesis commitment must be the regenerated one (it hashes the record, which includes the B1 profile hash, not the genesis bytes)
	wrong := *full
	wrong.PartitionParams = map[string]string{}
	for k, v := range full.PartitionParams {
		wrong.PartitionParams[k] = v
	}
	wrong.PartitionParams[registrygenesis.GenesisParam] = strings.Repeat("ab", 32)
	require.ErrorIs(t, invoke("--profile", profile, "--root-genesis", root, "--shard-conf", write("wrong-commitment.json", wrong), "--verify", good), ErrCommitment)
	require.Error(t, invoke("--profile", profile, "--root-genesis", root, "--shard-conf", shard), "neither --out nor --verify")
	require.Error(t, invoke("--profile", profile, "--root-genesis", root, "--shard-conf", shard, "--verify", good, "--out", filepath.Join(dir, "x")), "both")
}

// The profile file `ubft engine-api b1-profile` writes (0x-hex hashes) is read as the same profile as the array form of b1state.Profile.
func TestReadProfileAcceptsTheUbftHexFile(t *testing.T) {
	f := b1fixture.New(t)
	dir := t.TempDir()
	arrays, err := json.Marshal(f.Pair.Profile)
	require.NoError(t, err)
	p := f.Pair.Profile
	hexFile, err := json.Marshal(map[string]any{
		"network": p.Network, "rootGenesisId": "0x" + hex.EncodeToString(p.RootGenesisID[:]), "executionChainId": p.ExecutionChainID, "executionRevision": p.ExecutionRevision,
		"runtimeHash": "0x" + hex.EncodeToString(p.RuntimeHash[:]), "compilerHash": "0x" + hex.EncodeToString(p.CompilerHash[:]),
		"maxEpochsPerUpdate": p.MaxEpochsPerUpdate, "deltaEv": p.DeltaEV, "deltaHold": p.DeltaHold, "systemGas": p.SystemGas, "forcedGas": p.ForcedGas, "maxGas": p.MaxGas,
		"ordinaryCapacity": p.OrdinaryCapacity, "restGas": p.RestGas, "companionBytes": p.CompanionBytes,
		"otherCompanionBytes": p.OtherCompanionBytes, "genesisUcTime": p.GenesisUCTime,
	})
	require.NoError(t, err)
	for name, raw := range map[string][]byte{"arrays": arrays, "hex": hexFile} {
		path := filepath.Join(dir, name+".json")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		var got b1state.Profile
		require.NoError(t, readProfile(path, &got), name)
		hashWant, err := p.Hash()
		require.NoError(t, err)
		hashGot, err := got.Hash()
		require.NoError(t, err)
		require.Equal(t, hashWant, hashGot, name)
	}
}

// The file the real writer produces (the golden is cmd's TestB1ProfileFileMatchesTheGenesisToolsGolden), hooks included: every field reaches the profile.
func TestReadProfileReadsTheWritersFileWithHooks(t *testing.T) {
	var p b1state.Profile
	require.NoError(t, readProfile(filepath.Join("testdata", "ubft-b1-profile-hooks.json"), &p))
	require.Equal(t, uint16(3), p.Network)
	require.Equal(t, byte(0x29), p.RootGenesisID[0])
	require.Equal(t, byte(0x01), p.RootGenesisID[31])
	require.Equal(t, byte(0x02), p.RuntimeHash[31])
	require.Equal(t, byte(0x03), p.CompilerHash[31])
	require.Equal(t, uint64(1700000000), p.GenesisUCTime)
	require.Equal(t, uint64(5), p.ForcedGas)
	require.True(t, p.HookEnabled())
	require.True(t, p.ElectionEnabled())
	require.Equal(t, [3]byte{0x0c, 0x05, 0x71}, [3]byte(p.RecordsCustody[17:]))
	require.Equal(t, [3]byte{0x0e, 0x1e, 0xc7}, [3]byte(p.ElectionContract[17:]))
	require.Equal(t, uint32(8), p.HRecords)
	require.Equal(t, uint64(120000), p.HookRecordGas)
	require.Equal(t, uint64(4200000), p.ElectGas)
}
