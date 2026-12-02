package vrschedule

import (
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func TestPendingSchedulesOfAnOutput(t *testing.T) {
	require.Nil(t, PendingSchedules(nil))
	p, err := rootregistry.EncodeChange(rootregistry.KindScheduleActivation, vrschema.RuleID("r"), vrword.Word{1}, uint64(9), uint64(100), "l")
	require.NoError(t, err)
	out := &vrhandoff.Output{Changes: []rootregistry.RegistryChange{
		{ID: 1, Kind: uint64(rootregistry.KindCommitteeLimits)}, {ID: 2, Kind: uint64(rootregistry.KindScheduleActivation), Payload: p}}}
	got := PendingSchedules(out)
	require.Len(t, got, 1)
	require.Equal(t, vrschema.RuleID("r"), got[0].RuleID)
	require.EqualValues(t, 9, got[0].RootEpoch)
	require.EqualValues(t, 2, got[0].ChangeID)
}
