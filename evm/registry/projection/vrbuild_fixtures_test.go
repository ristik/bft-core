package b1state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

// The contracts' VR hook fixtures the current builds are taken from (unicity-pos-contracts test/vr/fixtures at the commit xrepo/fixtures.json
// pins: unicity-pos-contracts main 40897069d, the #126 merge: test-only over e0a918fa5 (the #124 merge), so the runtimes are #123's 40e84b1's). ureth pins the same SHA-256 (tests/vr_hook.rs FIXTURE_SHA256_*).
var vrBuildFixtures = []struct {
	file   string
	sha256 string
	build  *VRBuild
}{
	{"vr-hook.json", "ae6f112ac3fc606ca507e3c809963c64a29b1503dee92586f9de9b1193266e89", &VRBuildPoA},
	{"vr-hook-pos.json", "8beb80039302eab8d8f31a7110542d91273f1a8a889d18d16be4fd27e9fd942d", &VRBuildPos16},
	{"vr-hook-pos-standing.json", "24f209ff71282152c6bc2851abd8e80a7c2e997504ea25c62e30e7404e14f109", &VRBuildPos16Standing},
}

// TestTheReviewedVRBuildsAreTheContractsFixtures derives each current build from the runtime code in the contracts' fixtures: the keccak-256
// of the code of the accounts vr, governanceFacet, repairFacet and recordsFacet, at their genesis addresses 0xff..03 to 0xff..06 (the
// fixture's own codeHash fields are not trusted). XREPO_CONTRACTS names a unicity-pos-contracts checkout (the xrepo workflow passes the
// pinned one); without it the test is skipped.
func TestTheReviewedVRBuildsAreTheContractsFixtures(t *testing.T) {
	dir := os.Getenv("XREPO_CONTRACTS")
	if dir == "" {
		t.Skip("XREPO_CONTRACTS is not set: no unicity-pos-contracts checkout to derive the builds from")
	}
	for _, f := range vrBuildFixtures {
		raw, err := os.ReadFile(filepath.Join(dir, "test/vr/fixtures", f.file))
		require.NoError(t, err)
		sum := sha256.Sum256(raw)
		require.Equal(t, f.sha256, hex.EncodeToString(sum[:]), "%s is not the reviewed fixture", f.file)
		var fixture struct {
			Accounts map[string]struct {
				Address string `json:"address"`
				Code    string `json:"code"`
			} `json:"accounts"`
		}
		require.NoError(t, json.Unmarshal(raw, &fixture))
		for _, role := range []struct {
			name string
			low  byte
			want [32]byte
		}{
			{"vr", 3, f.build.RegistryCodeHash}, {"governanceFacet", 4, f.build.GovernanceFacet},
			{"repairFacet", 5, f.build.RepairFacet}, {"recordsFacet", 6, f.build.RecordsFacet},
		} {
			a, ok := fixture.Accounts[role.name]
			require.True(t, ok, "%s has no %s", f.file, role.name)
			want := common.Address{0xff}
			want[19] = role.low
			require.Equal(t, want, common.HexToAddress(a.Address), "%s %s address", f.file, role.name)
			code := common.FromHex(a.Code)
			require.NotEmpty(t, code)
			require.Equal(t, role.want, [32]byte(crypto.Keccak256(code)), "%s %s runtime is not the %s build's", f.file, role.name, f.build.Name)
		}
		// the standing facet at 0xff..0a: the standing build's own, and no other fixture has one
		a, has := fixture.Accounts["standingFacet"]
		require.Equal(t, f.build.StandingFacet != [32]byte{}, has, "%s: a standingFacet account only in the standing build's fixture", f.file)
		if has {
			require.Equal(t, common.Address{0xff, 19: 0x0a}, common.HexToAddress(a.Address))
			require.Equal(t, f.build.StandingFacet, [32]byte(crypto.Keccak256(common.FromHex(a.Code))), "%s standingFacet runtime", f.file)
		}
	}
}
