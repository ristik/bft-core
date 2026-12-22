package assignment

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

func TestNativeRangeReference(t *testing.T) {
	type seat struct{ Identity, Principal, Weight, Binding uint64 }
	var vectors struct {
		Model string
		Cases []struct {
			Name                   string
			Old, New               []seat
			Minimum, Maximum       uint8
			Native, Work, Accepted bool
			Reasons                []uint8
		}
	}
	raw, err := os.ReadFile("../../continuity/testdata/native-range.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.Equal(t, "13b5515f42a7b07d7dd70fcfb891049a311b02b2", vectors.Model)
	require.Len(t, vectors.Cases, 11)
	roster := func(in []seat) []QualitySeat {
		out := make([]QualitySeat, len(in))
		for i, s := range in {
			out[i] = QualitySeat{Id: s.Identity, Generation: 1, Weight: s.Weight, RawWeight: s.Weight,
				RootNodeWord: vrword.U64(s.Identity), RootKeyHash: vrword.U64(s.Identity),
				EvmNodeWord: vrword.U64(s.Identity), EvmKeyHash: vrword.U64(s.Binding), Principal: new(big.Int).SetUint64(s.Principal)}
		}
		return out
	}
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			r := QualityResult{Authority: uint8(continuity.ServicePoS), Mode: uint8(continuity.Routine),
				Policy:  QualityPolicy{MinSeats: c.Minimum, MaxSeats: c.Maximum},
				Primary: roster(c.New), Recovery: roster(c.Old), Departures: c.Reasons,
				BaseChanges: vrword.Keccak(vrword.Encode(domain("unicity.vr.changes.v1"), vrword.U64(0)))}
			if c.Native {
				r.Authority = uint8(continuity.Native)
			}
			if c.Work {
				r.BaseChanges = vrword.Keccak(vrword.Encode(domain("unicity.vr.changes.v1"), vrword.U64(1), vrword.U64(1), vrword.U64(4), vrword.U64(1)))
			}
			err := r.checkLimits(qualityMembers(r.Recovery), qualityMembers(r.Primary))
			require.Equal(t, c.Accepted, err == nil, "%v", err)
		})
	}
}
