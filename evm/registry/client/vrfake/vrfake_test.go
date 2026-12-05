package vrfake

import (
	"testing"

	ethcommon "github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
)

// canonical peer IDs of compressed secp256k1 keys
const (
	nodeA = "16Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLgv"
	nodeB = "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ"
	nodeC = "16Uiu2HAmEkEEXAbhdmDpNxDcuJGgGsvD67igxrxYsQbJFFN8KaKi"
	nodeD = "16Uiu2HAkuu73o5uUd4euEixc7rfcx7ZvRwxcEGyF47xNKpAdwjJv"
)

func key(t *testing.T) []byte {
	k, err := ethcrypto.GenerateKey()
	require.NoError(t, err)
	return ethcrypto.CompressPubkey(&k.PublicKey)
}

func member(t *testing.T, root, evm string) vrclient.Registration {
	return vrclient.Registration{RootNodeID: root, RootKey: key(t), EvmNodeID: evm, EvmKey: key(t), Payee: ethcommon.HexToAddress("0x01")}
}

// VR's genesis refuses a committee in which two members, or the two roles of one member, name the same node (BadGenesis(9)). The simulator
// refuses it before it changes anything; AddMemberUnchecked builds one on purpose.
func TestGenesisRefusesASharedNodeID(t *testing.T) {
	owner := ethcommon.HexToAddress("0xaa")
	for name, second := range map[string]vrclient.Registration{
		"another member's root node as root":   member(t, nodeA, nodeC),
		"another member's root node as EVM":    member(t, nodeC, nodeA),
		"another member's EVM node as root":    member(t, nodeB, nodeC),
		"another member's EVM node as EVM":     member(t, nodeC, nodeB),
		"one node in both roles of one member": member(t, nodeC, nodeC),
	} {
		c := New()
		first := c.AddMember(owner, member(t, nodeA, nodeB))
		owners := len(c.NodeOwner)
		require.Panics(t, func() { c.AddMember(owner, second) }, name)
		require.Len(t, c.Identities, 1, name)
		require.Equal(t, []uint64{first}, c.Committee, name)
		require.Len(t, c.NodeOwner, owners, name)

		id := c.AddMemberUnchecked(owner, second)
		require.Equal(t, first+1, id, name)
		require.Len(t, c.Committee, 2, name)
	}
	c := New()
	c.AddMember(owner, member(t, nodeA, nodeB))
	require.NotPanics(t, func() { c.AddMember(owner, member(t, nodeC, nodeD)) })
}

// The simulator refuses a registration with the code of the first shape check it fails, in VR's order (VRShared._shape), whatever else is
// wrong with it.
func TestShapeRefusalCodesFollowVROrder(t *testing.T) {
	malformed := func() []byte { k := make([]byte, 33); k[0] = 4; return k }
	valid := func(edit func(*vrclient.Registration)) vrclient.Registration {
		r := member(t, nodeA, nodeB)
		edit(&r)
		return r
	}
	same := malformed()
	shared := key(t)
	for name, tc := range map[string]struct {
		r    vrclient.Registration
		code uint8
	}{
		"valid":                               {valid(func(*vrclient.Registration) {}), 0},
		"an empty node id and malformed keys": {valid(func(r *vrclient.Registration) { r.RootNodeID, r.RootKey = "", same }), 1},
		"two identical malformed keys":        {valid(func(r *vrclient.Registration) { r.RootKey, r.EvmKey = same, same }), 2},
		"distinct malformed keys and zero payee": {valid(func(r *vrclient.Registration) {
			r.RootKey, r.EvmKey, r.Payee = malformed(), malformed()[:32], ethcommon.Address{}
		}), 2},
		"a malformed key and a non-peer node id":    {valid(func(r *vrclient.Registration) { r.EvmKey, r.RootNodeID = same, "node-1" }), 2},
		"equal keys and zero payee":                 {valid(func(r *vrclient.Registration) { r.RootKey, r.EvmKey, r.Payee = shared, shared, ethcommon.Address{} }), 3},
		"equal keys and a non-peer node id":         {valid(func(r *vrclient.Registration) { r.RootKey, r.EvmKey, r.EvmNodeID = shared, shared, "node-2" }), 3},
		"zero payee and a non-peer node id":         {valid(func(r *vrclient.Registration) { r.Payee, r.RootNodeID = ethcommon.Address{}, "node-1" }), 4},
		"a non-peer root node id":                   {valid(func(r *vrclient.Registration) { r.RootNodeID = "node-1" }), 1},
		"an EVM node id with one character changed": {valid(func(r *vrclient.Registration) { r.EvmNodeID = nodeB[:3] + "X" + nodeB[4:] }), 1},
	} {
		require.Equal(t, tc.code, shape(tc.r), name)
	}
}
