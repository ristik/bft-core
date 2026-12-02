package storage

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/internal/testutils/assignmenthistory"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The recovery allowance is read from committed history, never from a flag: it survives a restart, a new attempt and an abort (which
// leave no committed step), and an uncommitted retry consumes nothing.
func TestRecoveryAllowanceIsDerivedFromCommittedHistoryAndSurvivesRestart(t *testing.T) {
	h := assignmenthistory.New(t)
	o := h.Open(t)
	require.NoError(t, o.AddShardConfig(h.Genesis))
	require.NoError(t, o.SetGenesisIdentities(h.Genesis.PartitionID, h.Genesis.ShardID, h.Identities))

	ctx, err := LifecycleFor(o, 8, types.ShardID{}, 0, h.Genesis)
	require.NoError(t, err)
	require.Zero(t, ctx.Pending)
	require.Zero(t, ctx.CommittedRecoveries, "nothing committed: an uncommitted retry or an abort has consumed nothing")
	require.Nil(t, ctx.Head)
	require.Equal(t, h.Identities, ctx.Incumbent, "the incumbent is the genesis baseline until a handoff is acknowledged")

	j := h.Install(t, o, h.Genesis, assignment.KindPrimary, 1, 7)
	ctx, err = LifecycleFor(o, 8, types.ShardID{}, 0, h.Genesis)
	require.NoError(t, err)
	require.Equal(t, [2]int{1, 0}, [2]int{ctx.Pending, ctx.CommittedRecoveries})
	require.NotNil(t, ctx.Head)
	require.EqualValues(t, assignment.KindPrimary, ctx.Head.Candidate.Kind)

	k := h.Install(t, o, j, assignment.KindRecovery, 2, 9)
	_ = k
	check := func(t *testing.T, o *partitions.Orchestration) {
		ctx, err := LifecycleFor(o, 8, types.ShardID{}, 0, h.Genesis)
		require.NoError(t, err)
		require.Equal(t, [2]int{2, 1}, [2]int{ctx.Pending, ctx.CommittedRecoveries}, "J then K: span two, one committed recovery")
		require.EqualValues(t, assignment.KindRecovery, ctx.Head.Candidate.Kind)
		// a further candidate of either kind is refused for the spent allowance, before any other rule
		for _, kind := range []uint64{assignment.KindPrimary, assignment.KindRecovery} {
			err := assignment.VerifyLifecycle(assignment.Candidate{Kind: kind, Authorization: &assignment.Authorization{}}, ctx)
			require.ErrorIs(t, err, assignment.ErrRecoveryUsed, "kind %d", kind)
		}
	}
	check(t, o)
	require.NoError(t, o.Close())
	reopened := h.Open(t)
	t.Cleanup(func() { _ = reopened.Close() })
	check(t, reopened)

	t.Run("acknowledgement closes the session: a later chain starts from the acknowledged committee", func(t *testing.T) {
		ctx, err := LifecycleFor(reopened, 8, types.ShardID{}, 2, h.Genesis)
		require.NoError(t, err)
		require.Zero(t, ctx.Pending)
		require.Zero(t, ctx.CommittedRecoveries)
	})
}

func TestContinuityPolicyIsReadFromTheCommittedConfiguration(t *testing.T) {
	conf := func(params map[string]string) *types.PartitionDescriptionRecord {
		return &types.PartitionDescriptionRecord{PartitionParams: params}
	}
	p, err := ContinuityPolicy(conf(nil))
	require.NoError(t, err)
	require.Equal(t, DevPolicy, p, "absent parameters take the DEV-DEFAULT policy")
	p, err = ContinuityPolicy(conf(map[string]string{ParamContinuityMaxM: "2", ParamContinuityMaxDist: "3/8"}))
	require.NoError(t, err)
	require.Equal(t, continuity.Policy{MaxM: 2, MaxDistNum: 3, MaxDistDen: 8}, p)
	for name, params := range map[string]map[string]string{
		"M not a number":           {ParamContinuityMaxM: "x"},
		"distance without a slash": {ParamContinuityMaxDist: "1"},
		"zero denominator":         {ParamContinuityMaxDist: "1/0"},
		"distance not numeric":     {ParamContinuityMaxDist: "a/b"},
	} {
		_, err := ContinuityPolicy(conf(params))
		require.ErrorIs(t, err, ErrLifecycle, name)
	}
	_, err = ContinuityPolicy(nil)
	require.ErrorIs(t, err, ErrLifecycle)
}

func TestAMissingIncumbentBaselineIsAnInvalidConfiguration(t *testing.T) {
	h := assignmenthistory.New(t)
	o := h.Open(t)
	t.Cleanup(func() { _ = o.Close() })
	require.NoError(t, o.AddShardConfig(h.Genesis))
	_, err := LifecycleFor(o, 8, types.ShardID{}, 0, h.Genesis)
	require.ErrorIs(t, err, ErrLifecycle, "no baseline is not a no-recovery operating mode")
	require.ErrorIs(t, err, partitions.ErrNoBaseline)
	// recording a different baseline for the same shard is a conflict, the same one is idempotent
	require.NoError(t, o.SetGenesisIdentities(8, types.ShardID{}, h.Identities))
	require.NoError(t, o.SetGenesisIdentities(8, types.ShardID{}, h.Identities))
	other := identityfix.Identities([]trust.RootMember{{NodeID: "r-z", Key: bytes.Repeat([]byte{9}, 33), Weight: 1}}, h.Genesis, []trust.Binding{{RootNodeID: "r-z", EVMNodeID: "ev-a"}})
	require.ErrorIs(t, o.SetGenesisIdentities(8, types.ShardID{}, other), partitions.ErrDerivedConflict)
}
