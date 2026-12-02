package vrschema_test

import (
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"testing"
)

func TestRootRejectProjectionMatchesSchema(t *testing.T) {
	id := [32]byte{0xc1}
	s := rootrecords.NewState(1, 1)
	_, records, err := s.RejectOutput(id, recordcodec.RejExpired, 0, 0b11, 50, 1_000)
	require.NoError(t, err)
	pair, err := vrschema.ProjectRejectResult(records[0].Data)
	require.NoError(t, err)
	require.Len(t, pair, len(records))
	for i, record := range records {
		require.Equal(t, record.Data, pair[i][1])
	}

	_, records, err = s.RejectOutputMissed(id, recordcodec.RejExpired, 0, 0b01111, 4_200, 0b10000, 50, 1_000)
	require.NoError(t, err)
	three, err := vrschema.ProjectRejectResultMissed(records[0].Data, recordcodec.PoPMissed{Deadline: 4_200, MissedBitmap: 0b10000})
	require.NoError(t, err)
	require.Len(t, three, len(records))
	for i, record := range records {
		require.Equal(t, record.Data, three[i][1])
	}
}
