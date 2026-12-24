package certification

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestStatisticalRecordLengthLimit(t *testing.T) {
	record := StatisticalRecord{Blocks: math.MaxUint64, BlockFees: math.MaxUint64, BlockSize: math.MaxUint64, StateSize: math.MaxUint64,
		MaxFee: math.MaxUint64, MaxBlockSize: math.MaxUint64, MaxStateSize: math.MaxUint64, Summary: make([]byte, quality.MaxSummaryBytes)}
	raw, err := types.Cbor.Marshal(record)
	require.NoError(t, err)
	require.Len(t, raw, quality.MaxRecordBytes)
	var decoded StatisticalRecord
	require.NoError(t, types.Cbor.Unmarshal(raw, &decoded))
	require.Equal(t, record, decoded)

	record.Summary = append(record.Summary, 0)
	raw, err = types.Cbor.Marshal(record)
	require.NoError(t, err)
	require.ErrorContains(t, types.Cbor.Unmarshal(raw, &decoded), "exceeds maximum length")
}
