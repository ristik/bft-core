package cmd

import (
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// testdata/vr-genesis-pos is a PoS generation's contracts genesis (script/vr-pos-genesis.sh: plan input, deployment report, alloc) as the dev
// server produced it, with limits 4,4,5, a cadence of 400 rounds and 300 seconds.
func posElectionFixture(t *testing.T) (vrGenesisInput, vrDeploymentFile, map[common.Address]vrAllocAccount) {
	t.Helper()
	read := func(name string, v any) {
		raw, err := os.ReadFile(filepath.Join("testdata", "vr-genesis-pos", name))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, v))
	}
	var in vrGenesisInput
	var d vrDeploymentFile
	var raw map[string]vrAllocAccount
	read("input.json", &in)
	read("deployment.json", &d)
	read("alloc.json", &raw)
	alloc := map[common.Address]vrAllocAccount{}
	for k, v := range raw {
		alloc[common.HexToAddress(k)] = v
	}
	return in, d, alloc
}

// posCustodyRuntimes reads a committed custody and writer runtime pair (testdata/vr-genesis-pos16/README.md).
func posCustodyRuntimes(t *testing.T, name string) (custody, writer string) {
	t.Helper()
	file, err := os.Open(filepath.Join("testdata", "vr-genesis-pos16", name))
	require.NoError(t, err)
	defer file.Close()
	gz, err := gzip.NewReader(file)
	require.NoError(t, err)
	defer gz.Close()
	var code struct{ Custody, Writer string }
	require.NoError(t, json.NewDecoder(gz).Decode(&code))
	return code.Custody, code.Writer
}

var posCustodyRuntimeFiles = []struct {
	file  string
	build b1state.VRBuild
}{
	{"custody-runtimes-governed.json.gz", b1state.VRBuildPos16},
	{"custody-runtimes.json.gz", b1state.VRBuildPos16Legacy},
}

func TestPosCustodyImplementationMismatchIsRefused(t *testing.T) {
	custody := common.HexToAddress("0xc399A50Da6437b10e26AEf8DB67EB7f79f8f1D93")
	impl := vrPosCustodyWriterAddress
	for _, f := range posCustodyRuntimeFiles {
		t.Run(f.build.Name, func(t *testing.T) {
			custodyCode, writerCode := posCustodyRuntimes(t, f.file)
			pair, ok := vrPosCustodyBuild(f.build.RegistryCodeHash)
			require.True(t, ok)
			require.Equal(t, pair.runtime, ethcrypto.Keccak256Hash(common.FromHex(custodyCode)), "the committed custody runtime is the pinned one")
			require.Equal(t, pair.writer, ethcrypto.Keccak256Hash(common.FromHex(writerCode)), "the committed writer runtime is the pinned one")
			core := f.build.RegistryCodeHash
			d := vrDeploymentFile{Custody: custody.Hex(), GenesisImpl: impl.Hex(), GenesisImplCodeHash: pair.writer.Hex()}
			alloc := map[common.Address]vrAllocAccount{custody: {Code: custodyCode}, impl: {Code: writerCode}}
			require.NoError(t, vrCheckPosCustodyImplementation(core, d, alloc))

			// Hashing this unrelated code produces a digest which occurs in the authentic custody runtime.
			substitute := []byte("unicity.p85.exposure")
			hash := ethcrypto.Keccak256Hash(substitute)
			require.Contains(t, custodyCode, hex.EncodeToString(hash[:]))
			addressWord := vrword.AddrWord(impl)
			require.Contains(t, custodyCode, hex.EncodeToString(addressWord[:]))
			alloc[impl] = vrAllocAccount{Code: "0x" + hex.EncodeToString(substitute)}
			require.ErrorContains(t, vrCheckPosCustodyImplementation(core, d, alloc), "allocated PoS custody implementation does not match")
			d.GenesisImplCodeHash = hash.Hex()
			require.ErrorContains(t, vrCheckPosCustodyImplementation(core, d, alloc), "do not match the reviewed pair")

			// The factory address is another immutable. Even the genuine writer code at that address is refused.
			factory := common.HexToAddress("0x1e2F6dD5321bf5657C723f7b8BdF944B3D63f693")
			factoryWord := vrword.AddrWord(factory)
			require.Contains(t, custodyCode, hex.EncodeToString(factoryWord[:]))
			alloc[factory] = vrAllocAccount{Code: writerCode}
			d.GenesisImpl, d.GenesisImplCodeHash = factory.Hex(), pair.writer.Hex()
			require.ErrorContains(t, vrCheckPosCustodyImplementation(core, d, alloc), "do not match the reviewed pair")
		})
	}
}

// One build is one set: a VR core takes its own build's custody pair, never the other build's, and a core outside the reviewed PoS
// builds has none.
func TestPosCustodyIsTheVRBuildsOwn(t *testing.T) {
	custody := common.HexToAddress("0xc399A50Da6437b10e26AEf8DB67EB7f79f8f1D93")
	impl := vrPosCustodyWriterAddress
	current, legacy := posCustodyRuntimeFiles[0], posCustodyRuntimeFiles[1]
	cc, cw := posCustodyRuntimes(t, current.file)
	lc, lw := posCustodyRuntimes(t, legacy.file)
	set := func(custodyCode, writerCode string) (vrDeploymentFile, map[common.Address]vrAllocAccount) {
		h := ethcrypto.Keccak256Hash(common.FromHex(writerCode))
		return vrDeploymentFile{Custody: custody.Hex(), GenesisImpl: impl.Hex(), GenesisImplCodeHash: h.Hex()},
			map[common.Address]vrAllocAccount{custody: {Code: custodyCode}, impl: {Code: writerCode}}
	}
	for _, c := range []struct {
		name                string
		core                [32]byte
		custodyCode, writer string
		want                string
	}{
		{"current core, current pair", current.build.RegistryCodeHash, cc, cw, ""},
		{"legacy core, legacy pair", legacy.build.RegistryCodeHash, lc, lw, ""},
		{"current core, legacy pair", current.build.RegistryCodeHash, lc, lw, "custody runtime is not the reviewed build"},
		{"legacy core, current pair", legacy.build.RegistryCodeHash, cc, cw, "custody runtime is not the reviewed build"},
		{"current core, legacy writer", current.build.RegistryCodeHash, cc, lw, "do not match the reviewed pair"},
		{"legacy core, current writer", legacy.build.RegistryCodeHash, lc, cw, "do not match the reviewed pair"},
		{"PoA core", b1state.VRBuildPoA.RegistryCodeHash, cc, cw, "not a reviewed PoS build"},
		{"unknown core", [32]byte{1}, cc, cw, "not a reviewed PoS build"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, alloc := set(c.custodyCode, c.writer)
			err := vrCheckPosCustodyImplementation(c.core, d, alloc)
			if c.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, c.want)
		})
	}
}

func TestPosElectionInitializationIsBoundToThePlan(t *testing.T) {
	in, d, alloc := posElectionFixture(t)
	network, err := vrHex("network", in.Network, 32)
	require.NoError(t, err)
	election := common.HexToAddress(d.Election)
	require.NoError(t, vrCheckPosElection(in, d, network, alloc), "the generated alloc passes")

	mutate := func(f func(a vrAllocAccount) vrAllocAccount) map[common.Address]vrAllocAccount {
		out := map[common.Address]vrAllocAccount{}
		for k, v := range alloc {
			out[k] = v
		}
		out[election] = f(alloc[election])
		return out
	}
	setSlot := func(a vrAllocAccount, slot vrword.Word, v vrword.Word) vrAllocAccount {
		st := map[string]string{}
		for k, x := range a.Storage {
			st[k] = x
		}
		for k := range st {
			if strings.EqualFold(strings.TrimPrefix(k, "0x"), lowerHex(slot[:])[2:]) {
				delete(st, k)
			}
		}
		st[lowerHex(slot[:])] = lowerHex(v[:])
		a.Storage = st
		return a
	}
	cases := map[string]map[common.Address]vrAllocAccount{
		"no election storage at all (code kept)": mutate(func(a vrAllocAccount) vrAllocAccount { a.Storage = nil; return a }),
		"not initialized": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrword.U64(vrElectionInitializedSlot), vrword.U64(0))
		}),
		"another network word": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrword.U64(vrElectionNetworkSlot), vrword.U64(9))
		}),
		"another cadence": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrword.U64(vrElectionCadenceSlot), vrword.U64(1))
		}),
		"another registry": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrword.U64(vrElectionRegistrySlot), vrword.U64(1))
		}),
		"a staged binding dropped": mutate(func(a vrAllocAccount) vrAllocAccount {
			base := vrschema.MapSlot(vrword.U64(1), vrschema.MapSlot(vrword.U64(2), vrword.U64(vrElectionStagedSlot)))
			return setSlot(a, vrschema.SlotAdd(base, 7), vrword.Word{})
		}),
		"the index entries removed (length kept)": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrschema.Keccak(wb(vrword.U64(vrElectionIndexLenSlot))), vrword.Word{})
		}),
		"a staged root key's bytes removed (hash kept)": mutate(func(a vrAllocAccount) vrAllocAccount {
			base := vrschema.MapSlot(vrword.U64(1), vrschema.MapSlot(vrword.U64(1), vrword.U64(vrElectionStagedSlot)))
			return setSlot(a, vrschema.Keccak(wb(vrschema.SlotAdd(base, 1))), vrword.Word{})
		}),
		"the reverse index position removed": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrschema.MapSlot(vrword.U64(3), vrword.U64(vrElectionPositionSlot)), vrword.Word{})
		}),
		"the eligibility reader link removed": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrword.U64(vrElectionReaderSlot), vrword.Word{})
		}),
		"an extra slot":         mutate(func(a vrAllocAccount) vrAllocAccount { return setSlot(a, vrword.U64(0x1234), vrword.U64(1)) }),
		"another policy source": mutate(func(a vrAllocAccount) vrAllocAccount { return setSlot(a, vrword.U64(7), vrword.U64(7)) }),
		"another maxBatch": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrword.U64(vrElectionMaxBatchSlot), vrword.U64(1))
		}),
		"no manifest hash": mutate(func(a vrAllocAccount) vrAllocAccount { return setSlot(a, vrword.U64(1), vrword.Word{}) }),
		"the live index emptied": mutate(func(a vrAllocAccount) vrAllocAccount {
			return setSlot(a, vrword.U64(vrElectionIndexLenSlot), vrword.U64(0))
		}),
	}
	for name, a := range cases {
		require.ErrorIs(t, vrCheckPosElection(in, d, network, a), ErrVRGenesis, name)
	}
}

// custody's genesis storage is the plan's, slot for slot: the mutations a partial check would miss are refused.
func TestPosCustodyStorageIsBoundToThePlan(t *testing.T) {
	in, d, alloc := posElectionFixture(t)
	network, err := vrHex("network", in.Network, 32)
	require.NoError(t, err)
	custody := common.HexToAddress(d.Custody)
	require.NoError(t, vrCheckPosCustody(in, d, network, alloc), "the generated alloc passes")

	mutate := func(slot vrword.Word, v vrword.Word) map[common.Address]vrAllocAccount {
		out := map[common.Address]vrAllocAccount{}
		for k, x := range alloc {
			out[k] = x
		}
		a := alloc[custody]
		st := map[string]string{}
		for k, x := range a.Storage {
			if !strings.EqualFold(strings.TrimPrefix(k, "0x"), lowerHex(slot[:])[2:]) {
				st[k] = x
			}
		}
		st[lowerHex(slot[:])] = lowerHex(v[:])
		a.Storage = st
		out[custody] = a
		return out
	}
	one := vrword.U64(1)
	eid := vrschema.PoaExposureDigest(vrword.Word(network), vrword.U64(in.ChainID), vrschema.ValidatorRegistry, vrword.Word(mustHex32(t, in.Pos.AssignmentID)), 2)
	cursor := vrschema.LiabilityNS
	for name, a := range map[string]map[common.Address]vrAllocAccount{
		"initialized cleared (genesisStarted kept)": mutate(vrword.U64(1), packed([3]uint64{0, 1, 1})),
		"a member digest":          mutate(vrschema.MapSlot(eid, vrword.U64(40)), one),
		"a lot's remaining amount": mutate(vrschema.SlotAdd(vrschema.MapSlot(vrword.U64(3), vrword.U64(27)), 1), one),
		"the record cursor":        mutate(cursor, one),
		"an extra slot":            mutate(vrword.U64(0x4321), one),
		"a position's owner":       mutate(vrschema.MapSlot(vrword.U64(1), vrword.U64(22)), one),
		"the exposure digest":      mutate(vrschema.SlotAdd(vrschema.MapSlot(vrword.Word(mustHex32(t, in.Pos.AssignmentID)), vrword.U64(32)), 5), one),
		"no manifest hash":         mutate(vrword.U64(3), vrword.Word{}),
	} {
		require.ErrorIs(t, vrCheckPosCustody(in, d, network, a), ErrVRGenesis, name)
	}
}

func TestPosCustodyTimeFloorFollowsTheReportProfile(t *testing.T) {
	in, d, alloc := posElectionFixture(t)
	network, err := vrHex("network", in.Network, 32)
	require.NoError(t, err)
	custody := common.HexToAddress(d.Custody)
	require.NoError(t, vrCheckPosCustody(in, d, network, alloc))
	in.Pos.ReportProfile = "production"
	require.ErrorIs(t, vrCheckPosCustody(in, d, network, alloc), ErrVRGenesis)

	a := alloc[custody]
	storage, err := storageOf(a)
	require.NoError(t, err)
	for i := range in.Identities {
		lot := vrschema.MapSlot(vrword.U64(uint64(i+1)), vrword.U64(27))
		slot := vrschema.SlotAdd(lot, 2)
		storage[slot] = setPacked(storage[slot], 15, 8, 1_296_000)
	}
	a.Storage = make(map[string]string, len(storage))
	for slot, word := range storage {
		a.Storage[lowerHex(slot[:])] = lowerHex(word[:])
	}
	alloc[custody] = a
	require.NoError(t, vrCheckPosCustody(in, d, network, alloc))
	in.Pos.ReportProfile = "testnet"
	require.ErrorIs(t, vrCheckPosCustody(in, d, network, alloc), ErrVRGenesis)
	in.Pos.ReportProfile = "mainnet"
	require.ErrorContains(t, vrCheckPosCustody(in, d, network, alloc), "unknown PoS retirement report profile")
}

func TestPosEvidenceReportWindowFollowsTheReportProfile(t *testing.T) {
	slot := vrword.U64(7)
	word := vrword.U64(1_252_800)
	evidence := vrAllocAccount{Storage: map[string]string{lowerHex(slot[:]): lowerHex(word[:])}}
	require.NoError(t, vrCheckPosReportWindow(vrInputPos{ReportProfile: "production"}, evidence))
	require.ErrorIs(t, vrCheckPosReportWindow(vrInputPos{ReportProfile: "testnet"}, evidence), ErrVRGenesis)
}

func mustHex32(t *testing.T, s string) [32]byte {
	b, err := vrHex("word", s, 32)
	require.NoError(t, err)
	return [32]byte(b)
}

// a genesis bond that does not fit a custody lot is an error, never a panic of the verifier
func TestPosCustodyOversizedBondIsRefused(t *testing.T) {
	in, d, alloc := posElectionFixture(t)
	network, err := vrHex("network", in.Network, 32)
	require.NoError(t, err)
	in.Identities = append([]vrInputIdentity(nil), in.Identities...)
	in.Identities[0].RawWeight = ^uint64(0)
	in.Pos.BondUnit = "340282366920938463463374607431768211455" // 2^128-1: the product overflows the 16-byte lot field
	require.NotPanics(t, func() {
		err = vrCheckPosCustody(in, d, network, alloc)
	})
	require.ErrorIs(t, err, ErrVRGenesis)
	require.ErrorContains(t, err, "uint128")
}

func TestVRGenesisPolicyDigestBindsPrivateChain(t *testing.T) {
	policy := common.HexToAddress("0x328e42012fbbf7c4f50fa303fbf802a90ff8db71")
	for chain, expected := range map[uint64]string{
		3:         "0x2d4c6060fdb1dbf50c4e4770850b4287b56555f0a27ed6cca7297293f3b312a5",
		479096353: "0xb0348b8a977c0d0cf98c3d6604920f40f868e484007a69388f2283e5895e6679",
	} {
		in := vrGenesisInput{ChainID: chain, Pos: &vrInputPos{RewardRate: "1000000000000000000"}}
		digest, err := genesisPolicyDigest(in, policy)
		require.NoError(t, err)
		require.Equal(t, common.HexToHash(expected), common.Hash(digest))
	}
}
