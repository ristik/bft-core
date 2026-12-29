package cmd

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func TestVRGenesisFixedBondUnit(t *testing.T) {
	in := vrGenesisInput{
		QualityProfile: 1,
		Pos: &vrInputPos{
			BondUnit:       "100000000000000000000",
			MinBond:        "100000000000000000000",
			MaxVotingStake: "200000000000000000000",
			RewardRate:     "0",
		},
	}
	ids := make([]assignment.Identity, 4)
	for range ids {
		in.Identities = append(in.Identities, vrInputIdentity{Principal: in.Pos.BondUnit, RawWeight: 1})
	}
	d := vrDeploymentFile{QualityProfile: 1, Policy: "0x01"}
	policy := common.HexToAddress(d.Policy)
	digest, err := genesisPolicyDigest(in, policy)
	require.NoError(t, err)
	snapshot := vrschema.MapSlot(vrword.U64(1), vrword.U64(0))
	terms := packed([3]uint64{0, 8, 3600}, [3]uint64{8, 16, vrMinTopUp})
	alloc := map[common.Address]vrAllocAccount{policy: {Storage: map[string]string{
		common.Hash(vrschema.SlotAdd(snapshot, 2)).Hex(): common.Hash(terms).Hex(),
		common.Hash(vrschema.SlotAdd(snapshot, 4)).Hex(): common.Hash(digest).Hex(),
	}}}
	want := vrStorage{}
	require.NoError(t, vrQualityState(in, d, ids, want, alloc))
	base := vrschema.Keccak([]byte("unicity.vr.quality.storage.v1"))
	slot := vrschema.SlotAdd(base, 55)
	// 100 UCT in base units, followed by five zero bytes.
	unit := vrword.Word(common.HexToHash("0x56bc75e2d631000000000000000"))
	got := vrStorage{}
	for key, value := range want {
		got[key] = value
	}
	got[slot] = unit
	require.Empty(t, diffStorage("registry", want, got))
	delete(got, slot)
	require.Len(t, diffStorage("registry", want, got), 1)
	got[slot] = vrword.Word(common.HexToHash("0xad78ebc5ac62000000000000000"))
	require.Len(t, diffStorage("registry", want, got), 1)

	in.Pos = nil
	poa := vrStorage{}
	require.NoError(t, vrQualityState(in, d, ids, poa, alloc))
	require.NotContains(t, poa, slot)
}
