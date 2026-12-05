package q3format_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestHistoryVerifiesEachDetachedQuorumForTheSameCommittedHandoff(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Weights: []uint64{1, 1, 1, 1}})
	legacy := f.NewHistory(t)
	genesis, err := legacy.WithQuorumReadiness(func(_ q3format.BodyV3, _ q3format.ReceiptContext, preimage []byte) (q3format.ReadinessRoster, error) {
		require.Empty(t, preimage)
		return q3format.ReadinessRoster{RootOnly: true}, nil
	})
	require.NoError(t, err)

	first := f.Link
	first.Receipts = first.Receipts[:3]
	_, err = legacy.WithV3(first)
	require.ErrorIs(t, err, q3format.ErrReceiptMissing)
	active, err := genesis.WithV3(first)
	require.NoError(t, err)

	second := f.Link
	second.Receipts = second.Receipts[1:]
	ref := q3format.Envelope{Links: []q3format.Link{second}}
	retained, err := active.VerifyEnvelope(ref)
	require.NoError(t, err, "a different verified subset names the same activation")
	require.Equal(t, active.Tip().Claim(), retained.Tip().Claim())
	live, err := genesis.VerifyEnvelope(ref)
	require.NoError(t, err)

	oldFull, err := legacy.WithV3(f.Link)
	require.NoError(t, err)
	oldEntries, err := oldFull.UTBUnsigned()
	require.NoError(t, err)
	want, err := types.Cbor.Marshal(oldEntries)
	require.NoError(t, err)
	for _, h := range []*q3format.History{active, live, retained} {
		entries, err := h.UTBUnsigned()
		require.NoError(t, err)
		got, err := types.Cbor.Marshal(entries)
		require.NoError(t, err)
		require.Equal(t, want, got, "receipt subsets leave the unsigned UTB bytes unchanged")
	}

	ref.Links[0].Receipts = second.Receipts[:2]
	_, err = active.VerifyEnvelope(ref)
	require.ErrorIs(t, err, q3format.ErrConflict)
	require.ErrorIs(t, err, q3format.ErrReadinessQuorum)
	ref.Links[0].Receipts = slices.Clone(f.Link.Receipts)
	ref.Links[0].Receipts[3].Signature = f.Link.Receipts[2].Signature
	_, err = active.VerifyEnvelope(ref)
	require.ErrorIs(t, err, q3format.ErrReceiptSignature)
}

func TestQuorumHistoryNeedsTheAuthenticatedCoupledProjection(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	shard := q3format.ReadinessShard{
		ID:     types.PartitionShardID{PartitionID: f.Successor.PartitionID, ShardID: f.Successor.ShardID.Key()},
		Policy: quorumweight.PolicyEVMWeighted,
	}
	for _, identity := range f.Identities {
		for _, v := range f.Successor.Validators {
			if v.NodeID == identity.EVMNodeID {
				shard.Bindings = append(shard.Bindings, q3format.ReadinessBinding{RootID: identity.RootNodeID, Validator: v})
			}
		}
	}
	require.Len(t, shard.Bindings, 4)
	genesis, err := f.NewHistory(t).WithQuorumReadiness(func(_ q3format.BodyV3, _ q3format.ReceiptContext, preimage []byte) (q3format.ReadinessRoster, error) {
		require.Equal(t, f.Link.Preimage, preimage)
		return q3format.ReadinessRoster{Shards: []q3format.ReadinessShard{shard}}, nil
	})
	require.NoError(t, err)
	l := f.Link
	l.Receipts = l.Receipts[:3]
	_, err = genesis.WithV3(l)
	require.NoError(t, err)
	l.Preimage = nil
	_, err = genesis.WithV3(l)
	require.ErrorIs(t, err, q3format.ErrBinding)
}
