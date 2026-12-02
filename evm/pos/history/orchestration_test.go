package poshistory

import (
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	"github.com/unicitynetwork/bft-core/internal/testutils/assignmenthistory"
	"github.com/unicitynetwork/bft-go-base/types"
	"testing"
)

// Custody keys the genesis assignment and a recovery by their assignment hash and a primary election result by PrimaryAssignmentID(result); the
// closure of an epoch names custody's key (P85 run 27). Read from a real Orchestration store through the same installs the lifecycle tests use.
func TestCustodyAssignmentIDOfARealStoreFollowsTheCommittedCandidateKind(t *testing.T) {
	h := assignmenthistory.New(t)
	o := h.Open(t)
	require.NoError(t, o.AddShardConfig(h.Genesis))
	require.NoError(t, o.SetGenesisIdentities(h.Genesis.PartitionID, h.Genesis.ShardID, h.Identities))

	hashOf := func(epoch uint64) [32]byte {
		_, hash, err := o.AcknowledgedIdentities(8, types.ShardID{}, epoch)
		require.NoError(t, err)
		return hash
	}
	custodyOf := func(epoch uint64) [32]byte {
		id, err := (OrchestrationHistory{Orchestration: o}).CustodyAssignmentID(8, types.ShardID{}, epoch)
		require.NoError(t, err)
		return id
	}
	require.Equal(t, hashOf(0), custodyOf(0), "the genesis assignment is keyed by its hash")

	j := h.Install(t, o, h.Genesis, assignment.KindPrimary, 1, 7)
	ctx, err := storage.LifecycleFor(o, 8, types.ShardID{}, 0, h.Genesis)
	require.NoError(t, err)
	require.NotNil(t, ctx.Head.Candidate.Authorization, "the primary candidate carries its election authorization")
	result := ctx.Head.Candidate.ResultID()
	require.Equal(t, possign.PrimaryAssignmentID(result), custodyOf(1), "a primary is keyed by the id the contracts derive from its result")
	require.NotEqual(t, hashOf(1), custodyOf(1), "and that is not its assignment hash")

	h.Install(t, o, j, assignment.KindRecovery, 2, 9)
	require.Equal(t, hashOf(2), custodyOf(2), "a recovery re-installs K under its assignment hash")
	_, err = (OrchestrationHistory{Orchestration: o}).CustodyAssignmentID(8, types.ShardID{}, 9)
	require.Error(t, err, "an epoch the store does not know has no assignment")
	require.NoError(t, o.Close())
}
