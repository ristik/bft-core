package trust

import (
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestNodeIDsAreCanonicalPeerIDs(t *testing.T) {
	const id, other = "16Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLgv", "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ"
	p, err := peer.Decode(id)
	require.NoError(t, err)
	root := func(id string) []RootMember { return []RootMember{{NodeID: other}, {NodeID: id}} }
	evm := func(v *types.NodeInfo) *types.PartitionDescriptionRecord {
		return &types.PartitionDescriptionRecord{Validators: []*types.NodeInfo{{NodeID: other}, v}}
	}
	require.NoError(t, CheckNodeIDs(root(id), evm(&types.NodeInfo{NodeID: id})))
	require.NoError(t, CheckNodeIDs(root(id), nil))
	require.ErrorIs(t, CheckNodeIDs(root(id), evm(nil)), ErrNodeID)
	for name, bad := range map[string]string{"empty": "", "no peer ID": "n1", "base58 CID": "z" + peer.ID(peer.ToCid(p).Bytes()).String(),
		"base32 CID": peer.ToCid(p).String(), "space": id + " ", "too long": peer.ID("\x00\x40" + strings.Repeat("k", 64)).String()} {
		require.ErrorIs(t, CheckNodeIDs(root(bad), nil), ErrNodeID, name)
		require.ErrorIs(t, CheckNodeIDs(nil, evm(&types.NodeInfo{NodeID: bad})), ErrNodeID, name)
	}
}
