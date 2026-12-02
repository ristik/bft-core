package evmstate_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
)

func TestContractPublicationProofsEstablishWhenAResultIsDue(t *testing.T) {
	const reservedAt = 100_000
	for _, scenario := range []string{"reservedLost", "lost"} {
		r := evmstatetest.LoadRejectable(t, "testdata/publication.json", scenario, reservedAt)
		require.True(t, storage.RejectDue(r.Facts), scenario)
		require.EqualValues(t, 1, r.ElectionAttempt)
	}
	for _, scenario := range []string{"reserved", "published"} {
		for _, age := range []uint64{0, storage.ResultReservationLifetimeProgress - 1, storage.ResultReservationLifetimeProgress} {
			r := evmstatetest.LoadRejectable(t, "testdata/publication.json", scenario, reservedAt+age)
			require.Equal(t, age == storage.ResultReservationLifetimeProgress, storage.RejectDue(r.Facts), scenario)
			otherResult := [32]byte{0xab}
			_, err := (evmstate.Authority{Pins: r.Pins}).VerifyReject(r.Witness, r.StateRoot, otherResult)
			require.Error(t, err)
		}
	}
}
