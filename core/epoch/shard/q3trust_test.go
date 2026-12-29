package q3shard

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3process"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestQ3TrustStoreServesAV3EpochOnlyOnceTheJournalCompletedItAndFollowsTheHistory(t *testing.T) {
	ctx := context.Background()
	f := q3fixture.New(t, q3fixture.Options{})
	p := q3process.New(t, f)
	rt := p.Start()
	base, err := shardnode.NewHistoricalTrustBaseStore(ctx, memorydb.New(), f.Old, [32]byte{1}, true)
	require.NoError(t, err)
	s := NewQ3TrustStore(t.Context(), base, rt)

	epoch := f.Claim.Epoch
	tb, err := s.GetByEpoch(ctx, 1)
	require.NoError(t, err, "the pinned genesis epoch")
	require.EqualValues(t, 1, tb.Epoch)
	mode, err := weightvalidation.ModeFor(s, 1)
	require.NoError(t, err)
	require.Equal(t, weightvalidation.ModeUnit, mode)
	_, err = weightvalidation.ModeFor(s, epoch)
	require.ErrorIs(t, err, q3format.ErrUnknownEpoch)
	_, err = s.GetByEpoch(ctx, epoch)
	require.ErrorIs(t, err, q3format.ErrUnknownEpoch, "an epoch the verified history does not hold is refused")
	require.False(t, s.IsV2Epoch(epoch))
	current, ok := s.CurrentRootEpoch()
	require.True(t, ok)
	require.EqualValues(t, 1, current)

	require.NoError(t, rt.Recover(ctx))
	require.NoError(t, rt.Activate(ctx, p.Bundle()))

	got, err := s.GetByEpoch(ctx, epoch)
	require.NoError(t, err)
	var total uint64
	for _, n := range got.RootNodes {
		total += n.Stake
	}
	require.EqualValues(t, 9, total, "the verified history's exact weights")
	require.EqualValues(t, 7, got.QuorumThreshold)
	mode, err = weightvalidation.ModeFor(s, epoch)
	require.NoError(t, err)
	require.Equal(t, weightvalidation.ModeWeighted, mode)
	require.True(t, s.IsV2Epoch(epoch), "a V3 epoch keeps the proof-aware admission gate closed like a V2 one")
	id, err := s.BodyID(epoch)
	require.NoError(t, err)
	require.Equal(t, f.Claim.BodyID, id)

	// the current root epoch moves only when the follower says everything the activation needs is installed, one epoch at a time
	current, _ = s.CurrentRootEpoch()
	require.EqualValues(t, 1, current, "installed by the journal, not yet by the shard")
	require.ErrorIs(t, s.ActivateQ3(epoch+1), ErrQ3Epoch, "skipping an epoch")
	require.NoError(t, s.ActivateQ3(epoch))
	current, _ = s.CurrentRootEpoch()
	require.Equal(t, epoch, current)
	require.NoError(t, s.ActivateQ3(epoch), "idempotent")
	require.ErrorIs(t, s.ActivateQ3(epoch+1), ErrQ3Epoch, "an epoch the history does not activate")

	require.True(t, s.Guarded().BoundTo(rt))
}

// While an installation is still running (the root step, before the journal's completion marker), the install can verify the epoch it
// replaces from the history, though the node does not yet serve the new epoch to anything else.
func TestTheInstallVerifiesFromTheHistoryBeforeTheJournalAdmitsTheEpoch(t *testing.T) {
	ctx := context.Background()
	f := q3fixture.New(t, q3fixture.Options{})
	p := q3process.New(t, f)
	rt := p.Start()
	base, err := shardnode.NewHistoricalTrustBaseStore(ctx, memorydb.New(), f.Old, [32]byte{1}, true)
	require.NoError(t, err)
	s := NewQ3TrustStore(t.Context(), base, rt)
	epoch := f.Claim.Epoch

	var during, served error
	p.Root.OnInstall = func(e q3format.Entry) {
		_, during = s.Verified().GetByEpoch(ctx, e.Epoch())
		_, served = s.GetByEpoch(ctx, e.Epoch())
		mode, err := weightvalidation.ModeFor(s.Verified(), e.Epoch())
		require.NoError(t, err)
		require.Equal(t, weightvalidation.ModeWeighted, mode)
		_, err = weightvalidation.ModeFor(s, e.Epoch())
		require.ErrorIs(t, err, q3active.ErrNotActive)
	}
	require.NoError(t, rt.Recover(ctx))
	require.NoError(t, rt.Activate(ctx, p.Bundle()))
	require.NoError(t, during, "the install reads the verified history")
	require.ErrorIs(t, served, q3active.ErrNotActive, "but the node does not serve an epoch the journal has not completed")
	got, err := s.GetByEpoch(ctx, epoch)
	require.NoError(t, err, "served once complete")
	require.EqualValues(t, epoch, got.Epoch)

	genesis, err := s.Verified().GetByEpoch(ctx, 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, genesis.Epoch)
	_, err = s.Verified().GetByEpoch(ctx, epoch+1)
	require.ErrorIs(t, err, q3format.ErrUnknownEpoch, "an epoch the history does not hold")
}

func TestGovernedGenesisTrustStorePreservesWeightedRecordMode(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Governed: true, Assignment: true, Weights: []uint64{20, 20, 20, 20}})
	rt, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: f.Old, Protocol: f.Protocol()})
	require.NoError(t, err)
	base, err := shardnode.NewHistoricalTrustBaseStore(t.Context(), memorydb.New(), f.Old, [32]byte{1}, true)
	require.NoError(t, err)
	s := NewQ3TrustStore(t.Context(), base, rt)
	validators := slices.Clone(f.ShardConf.Validators)
	slices.SortFunc(validators, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	require.Error(t, weightvalidation.EVMSet(validators, weightvalidation.ModeUnit))
	for _, lookup := range []shardnode.TrustBaseStore{s, s.Verified()} {
		mode, err := weightvalidation.ModeFor(lookup, 1)
		require.NoError(t, err)
		require.Equal(t, weightvalidation.ModeWeighted, mode)
		require.NoError(t, weightvalidation.EVMSet(validators, mode))
		_, err = weightvalidation.ModeFor(lookup, 2)
		require.ErrorIs(t, err, q3format.ErrUnknownEpoch)
	}
}
