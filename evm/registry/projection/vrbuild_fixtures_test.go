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
// pins; the same bytes as at #120's merge cc8766734 and at main 98bd8b8). ureth pins the same SHA-256 (tests/vr_hook.rs FIXTURE_SHA256_*).
var vrBuildFixtures = []struct {
	file   string
	sha256 string
	build  *VRBuild
}{
	{"vr-hook.json", "5232b1f0b6847cc4a1f111edb3cf418e6fd33744ea51311bbf6b13316fc79942", &VRBuildPoA},
	{"vr-hook-pos.json", "e481d0ec4a30b39243fcff90db41a350fa47d78da99645ee57d170482507e7b4", &VRBuildPos16},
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
	}
}
