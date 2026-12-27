package certification

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
)

func qualityResponse(t *testing.T) *CertificationResponse {
	t.Helper()
	base := v3Base(t)
	base.UC.UnicitySeal = &types.UnicitySeal{Version: 1, Epoch: 7, RootChainRoundNumber: 20}
	summary := quality.Summary{Profile: quality.TestProfile, RootEpoch: 7, ShardEpoch: 8, Rows: make([]quality.Row, 4)}
	for i := range summary.Rows {
		summary.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
	}
	previous := quality.Record{Summary: summary}
	current := previous
	current.Counters[0] = 1
	pair, err := quality.EncodePair(previous, current)
	require.NoError(t, err)
	base.QualityPair = pair
	stat := sha256.Sum256(pair[2:])
	tr := base.Technical
	tr.StatHash, tr.FeeHash = stat[:], make([]byte, 32)
	require.NoError(t, base.SetTechnicalRecord(tr))
	return base
}

func TestResponseV4CarriesExactPairAndRejection(t *testing.T) {
	base := qualityResponse(t)
	base.PartitionView = []byte{1, 2, 3}
	legacy, err := types.Cbor.Marshal(base)
	require.NoError(t, err)
	v4 := NewCertificationResponseV4(base, nil)
	raw, err := types.Cbor.Marshal(v4)
	require.NoError(t, err)
	require.Equal(t, byte(0x85), raw[0])
	require.Equal(t, byte(4), raw[1])
	var back CertificationResponseV4
	require.NoError(t, types.Cbor.Unmarshal(raw, &back))
	require.Equal(t, base.QualityPair, back.Legacy().QualityPair)
	require.Equal(t, base.PartitionView, back.Legacy().PartitionView)
	require.Equal(t, base.Status, back.Legacy().Status)
	require.False(t, back.Legacy().IsAccepted())
	again, err := types.Cbor.Marshal(back.Legacy())
	require.NoError(t, err)
	require.Equal(t, legacy, again)
	back.Legacy().QualityPair[0] ^= 1
	require.Equal(t, base.QualityPair, back.QualityPair)
	require.Equal(t, 1311575, MaxCertificationResponseV4Frame)
	var v3 CertificationResponseV3
	require.Error(t, types.Cbor.Unmarshal(raw, &v3))
}

func TestResponseV4RefusesDeficientAndSubstitutedPairs(t *testing.T) {
	base := qualityResponse(t)
	pair, err := quality.DecodePair(base.QualityPair)
	require.NoError(t, err)
	swapped, err := quality.EncodePair(pair.Current(), pair.Previous())
	require.NoError(t, err)
	altered := bytes.Clone(base.QualityPair)
	altered[len(altered)-1] = 1
	for name, raw := range map[string][]byte{"missing": nil, "empty": {}, "swapped": swapped, "altered": altered, "oversize": make([]byte, quality.MaxPairBytes+1)} {
		t.Run(name, func(t *testing.T) {
			v4 := NewCertificationResponseV4(base, nil)
			v4.QualityPair = raw
			require.ErrorIs(t, v4.IsValid(), ErrResponseV4)
			type wire CertificationResponseV4
			bad, err := types.Cbor.Marshal(wire(*v4))
			require.NoError(t, err)
			var decoded CertificationResponseV4
			require.Error(t, types.Cbor.Unmarshal(bad, &decoded))
		})
	}
	good, err := types.Cbor.Marshal(NewCertificationResponseV4(base, nil))
	require.NoError(t, err)
	var out CertificationResponseV4
	require.Error(t, types.Cbor.Unmarshal(append(good, 0), &out))
	require.Error(t, types.Cbor.Unmarshal(append([]byte{0x98, 5}, good[1:]...), &out))
	v3, err := types.Cbor.Marshal(NewCertificationResponseV3(base, nil))
	require.NoError(t, err)
	require.Error(t, types.Cbor.Unmarshal(v3, &out))
}
