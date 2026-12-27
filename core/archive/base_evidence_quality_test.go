package archive

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
)

func TestBaseEvidencePreservesBothOptionalQualityPreimages(t *testing.T) {
	s := quality.Summary{Profile: quality.TestProfile, RootEpoch: 1, Rows: make([]quality.Row, 4)}
	for i := range s.Rows {
		s.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
	}
	before, after := quality.Record{Summary: s}, quality.Record{Summary: s}
	after.Counters[0] = 1
	original, err := quality.EncodePair(before, before)
	require.NoError(t, err)
	result, err := quality.EncodePair(before, after)
	require.NoError(t, err)
	record := &Record{Header: []byte{1}, CanonicalRootInput: []byte{2}, OriginalUC: []byte{3}, OriginalTR: []byte{4}, Extensions: map[string][]byte{OriginalQualityPairKey: original, ResultingQualityPairKey: result}}
	e := BaseEvidenceOf(record)
	raw, err := e.Encode()
	require.NoError(t, err)
	got, err := DecodeBaseEvidence(raw)
	require.NoError(t, err)
	require.Equal(t, e, got)
	require.Equal(t, original, got.OriginalQualityPair)
	require.Equal(t, result, got.ResultingQualityPair)
	got.ResultingQualityPair = make([]byte, quality.MaxPairBytes+1)
	_, err = got.Encode()
	require.Error(t, err)
}
