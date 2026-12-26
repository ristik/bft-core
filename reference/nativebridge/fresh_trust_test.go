package nb2ref

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/reference/internal/corpus"
)

// TestFreshHistoryTrustBases: the signed trust-base history behind the registries of the bridge files, one release bundle by tip. A
// wallet verifies certificates against this and not against the registry's words.
func TestFreshHistoryTrustBases(t *testing.T) {
	type bundle struct {
		Tip    uint64 `json:"tip"`
		Bundle string `json:"bundle"`
	}
	out := struct {
		Format  string   `json:"format"`
		Notes   []string `json:"notes"`
		Genesis string   `json:"genesis"`
		Bundles []bundle `json:"bundles"`
	}{Format: "nb2-fresh-history/trust-bases-v1", Notes: []string{
		"Hex has no 0x prefix. A bundle is the canonical release bundle (tag 39015) of the entries up to its tip, each signed by the committee before it.",
		"The entries are those behind the registries of lineage.json, recovery.json and wallet.json, for the native and the ERC20 context.",
	}}
	native, erc20 := newFreshFixture(t, "trust", false), newFreshFixture(t, "trust", true)
	out.Genesis = hex.EncodeToString(native.w.Cfg.RootGenesis[:])
	for tip := uint64(1); tip <= freshTips; tip++ {
		b, err := TrustBundle(native.w.Entries[:tip]...)
		require.NoError(t, err)
		_, err = LoadTrustInput(b, native.w.Cfg.RootGenesis)
		require.NoError(t, err)
		other, err := TrustBundle(erc20.w.Entries[:tip]...)
		require.NoError(t, err)
		require.Equal(t, b, other)
		out.Bundles = append(out.Bundles, bundle{tip, hex.EncodeToString(b)})
	}
	data, err := json.MarshalIndent(out, "", " ")
	require.NoError(t, err)
	corpus.Compare(t, freshDir, map[string][]byte{"trust-bases.json": append(data, '\n')}, *freshUpdate)
}
