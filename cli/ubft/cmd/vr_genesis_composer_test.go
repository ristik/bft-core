package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// TestTheReviewedComposerIsTheContractsFixture derives the PoA build's composer engine from the contracts' VR hook fixture: the keccak-256 of
// the code of its composer account at 0xff..08 (the fixture's own codeHash is not trusted). XREPO_CONTRACTS names a unicity-pos-contracts
// checkout (the xrepo workflow passes the pinned one); without it the test is skipped. The fixture's SHA-256 is the one
// TestTheReviewedVRBuildsAreTheContractsFixtures takes the PoA build from.
func TestTheReviewedComposerIsTheContractsFixture(t *testing.T) {
	dir := os.Getenv("XREPO_CONTRACTS")
	if dir == "" {
		t.Skip("XREPO_CONTRACTS is not set: no unicity-pos-contracts checkout to derive the composer from")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "test/vr/fixtures/vr-hook.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, "4f652a0a1d9e7ed6c5dfe14687a132f335815d54c348b6286d7137de2891d4da", hex.EncodeToString(sum[:]), "vr-hook.json is not the reviewed fixture")
	var fixture struct {
		Accounts map[string]struct {
			Address string `json:"address"`
			Code    string `json:"code"`
		} `json:"accounts"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	vr, composer := fixture.Accounts["vr"], fixture.Accounts["composer"]
	require.Equal(t, b1state.VRBuildPoA.RegistryCodeHash, [32]byte(ethcrypto.Keccak256(common.FromHex(vr.Code))), "the fixture's VR core is the poa build")
	require.Equal(t, vrGenesisAddress(8), common.HexToAddress(composer.Address))
	code := common.FromHex(composer.Code)
	require.True(t, inertCode(code), "the composer engine is inert")
	require.Equal(t, vrReviewedComposerCodeHashes[b1state.VRBuildPoA.Name], "0x"+hex.EncodeToString(ethcrypto.Keccak256(code)), "the composer is the poa build's")
}

// One build is one set: a PoA genesis takes the composer of the build its VR core is, never the other PoA build's, and a core outside the
// reviewed PoA builds has none.
func TestTheComposerIsTheVRBuildsOwn(t *testing.T) {
	stop := []byte{0x00}
	hash := func(s string) [32]byte { return [32]byte(common.FromHex(s)) }
	current, legacy := vrReviewedComposerCodeHashes[b1state.VRBuildPoA.Name], vrReviewedComposerCodeHashes[b1state.VRBuildPoALegacy.Name]
	require.NotEqual(t, current, legacy)
	for _, c := range []struct {
		name     string
		core     [32]byte
		composer string
		want     string
	}{
		{"poa core, poa composer", b1state.VRBuildPoA.RegistryCodeHash, current, ""},
		{"legacy core, legacy composer", b1state.VRBuildPoALegacy.RegistryCodeHash, legacy, ""},
		{"poa core, legacy composer", b1state.VRBuildPoA.RegistryCodeHash, legacy, "not the poa build's reviewed"},
		{"legacy core, poa composer", b1state.VRBuildPoALegacy.RegistryCodeHash, current, "not the poa-legacy build's reviewed"},
		{"PoS core", b1state.VRBuildPos16.RegistryCodeHash, current, "not a reviewed PoA build"},
		{"unknown core", [32]byte{1}, current, "not a reviewed PoA build"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := vrCheckComposer(c.core, hash(c.composer), stop)
			if c.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, c.want)
		})
	}
	// the hash alone is not enough: the engine must also be inert
	require.ErrorContains(t, vrCheckComposer(b1state.VRBuildPoA.RegistryCodeHash, hash(current), []byte{0x55}), "not the poa build's reviewed")
}

// A #120 build's genesis claims each identity's node IDs (roles 3 and 4) with or without standing consent; a legacy build's claims the keys
// only. Two identities naming one node are refused.
func TestTheNodeIDClaimsFollowTheVRBuild(t *testing.T) {
	in := vrGenesisInput{Identities: []vrInputIdentity{
		{RootNodeID: "root-1", EVMNodeID: "evm-1"},
		{RootNodeID: "root-2", EVMNodeID: "evm-2"},
	}}
	slot := func(node string) vrword.Word {
		return vrschema.MapSlot(vrword.Keccak([]byte(node)), vrschema.VRSlot(39))
	}
	for _, core := range [][32]byte{b1state.VRBuildPoA.RegistryCodeHash, b1state.VRBuildPos16.RegistryCodeHash, b1state.VRBuildPos16Standing.RegistryCodeHash} {
		state := vrStorage{}
		require.NoError(t, vrGenesisNodeClaims(core, in, state))
		require.Len(t, state, 4)
		require.Equal(t, vrword.U64(1<<8|3), state[slot("root-1")])
		require.Equal(t, vrword.U64(1<<8|4), state[slot("evm-1")])
		require.Equal(t, vrword.U64(2<<8|3), state[slot("root-2")])
		require.Equal(t, vrword.U64(2<<8|4), state[slot("evm-2")])
	}
	for _, core := range [][32]byte{b1state.VRBuildPoALegacy.RegistryCodeHash, b1state.VRBuildPos16Legacy.RegistryCodeHash, {1}} {
		state := vrStorage{}
		require.NoError(t, vrGenesisNodeClaims(core, in, state))
		require.Empty(t, state)
	}
	dup := vrGenesisInput{Identities: []vrInputIdentity{{RootNodeID: "n", EVMNodeID: "e-1"}, {RootNodeID: "n", EVMNodeID: "e-2"}}}
	require.ErrorContains(t, vrGenesisNodeClaims(b1state.VRBuildPoA.RegistryCodeHash, dup, vrStorage{}), "another permanent claim")
	// one identity naming one node in both roles holds two claims of one word: refused like the constructor's _own
	same := vrGenesisInput{Identities: []vrInputIdentity{{RootNodeID: "n", EVMNodeID: "n"}}}
	require.ErrorContains(t, vrGenesisNodeClaims(b1state.VRBuildPoA.RegistryCodeHash, same, vrStorage{}), "another permanent claim")
}
