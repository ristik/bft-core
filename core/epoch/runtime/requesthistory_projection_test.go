package q3active_test

import (
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	projectedUpdated  types.PartitionID = 9
	projectedReplaced types.PartitionID = 11
)

// projectedRegistry is a registry handoff's changes: a new T2 timeout of partition 9 and new validators (a key replacement) of partition 11.
func projectedRegistry(t *testing.T) func(extra []*types.PartitionDescriptionRecord) []rootregistry.RegistryChange {
	return func(extra []*types.PartitionDescriptionRecord) []rootregistry.RegistryChange {
		byPartition := map[types.PartitionID]*types.PartitionDescriptionRecord{}
		for _, c := range extra {
			byPartition[c.PartitionID] = c
		}
		cbor := func(v any) []byte {
			b, err := types.Cbor.Marshal(v)
			require.NoError(t, err)
			return b
		}
		cur := byPartition[projectedUpdated]
		succ, err := epochtrust.NewSuccessor(cur, cur.Validators)
		require.NoError(t, err)
		succ.T2Timeout = 9 * time.Second
		h, err := epochtrust.PDRHash(cur)
		require.NoError(t, err)
		update, err := rootregistry.EncodeChange(rootregistry.KindUpdatePartition, uint64(projectedUpdated), cur.ShardID.Bytes(), h, cbor(succ))
		require.NoError(t, err)

		old := byPartition[projectedReplaced]
		_, next := testutils.CreateTestNodes(t, 1)
		repl, err := epochtrust.NewSuccessor(old, next)
		require.NoError(t, err)
		oh, err := epochtrust.PDRHash(old)
		require.NoError(t, err)
		replace, err := rootregistry.EncodeChange(rootregistry.KindReplaceAggregator, uint64(projectedReplaced), old.ShardID.Bytes(), oh, cbor(repl), []byte{0x80})
		require.NoError(t, err)
		return []rootregistry.RegistryChange{{ID: 6, Kind: uint64(rootregistry.KindUpdatePartition), Payload: update},
			{ID: 7, Kind: uint64(rootregistry.KindReplaceAggregator), Payload: replace}}
	}
}

// The request chain the final check at H derives through a projected successor (storage.ProjectedEpoch, built from H's committed bytes and
// state alone) is, for every shard, the one the history derives once the successor is verified and installed (#1511 final review B2): the
// coupled activation of the designated shard and the continuations of the others, a registry handoff's key replacement and update, a
// root-only continuation of a shard whose assignment is already weighted, and of the other continuing shards. An H executed again after its
// epoch is verified is judged under the verified chain; another epoch than the verified one, or an assignment whose candidate is missing, is
// refused.
func TestTheProjectedSuccessorIsTheEpochTheHistoryDerives(t *testing.T) {
	registry := q3fixture.New(t, q3fixture.Options{Assignment: true, Registry: projectedRegistry(t),
		ExtraShards: []q3fixture.ExtraShard{{Partition: projectedUpdated, Validators: 1, TypeID: 9}, {Partition: projectedReplaced, Validators: 1, TypeID: 11}}})
	coupled := q3fixture.New(t, q3fixture.Options{Assignment: true})
	continued := q3fixture.New(t, q3fixture.Options{After: coupled})
	for name, chain := range map[string][]*q3fixture.Fixture{
		"a registry key replacement, then a root-only continuation": {registry, q3fixture.New(t, q3fixture.Options{After: registry})},
		"a coupled activation, then two root-only continuations":    {coupled, continued, q3fixture.New(t, q3fixture.Options{After: continued})},
	} {
		t.Run(name, func(t *testing.T) {
			first := chain[0]
			p := newProcess(t, first)
			rt := p.start()
			require.NoError(t, rt.Recover(ctx))
			confs := map[types.PartitionID]*types.PartitionDescriptionRecord{}
			for _, c := range append([]*types.PartitionDescriptionRecord{first.ShardConf}, first.ExtraConfs...) {
				confs[c.PartitionID] = c
			}
			anchor := func(partition types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
				if c := confs[partition]; c != nil {
					return c, nil
				}
				return anchorOf(first.ShardConf)(partition, s)
			}
			retained := retainedCandidates{}
			for _, f := range chain {
				id := f.Body.Identity()
				retained[string(id[:])] = f.Candidate
			}
			hist, err := rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: retained, HashAlg: crypto.SHA256, Network: q3fixture.Network, Version: 1,
				Anchor: anchor})
			require.NoError(t, err)
			partitions := []types.PartitionID{q3fixture.PartitionID, q3fixture.PartitionID + 1, q3fixture.PartitionID + 2, q3fixture.PartitionID + 3}
			for p := range confs {
				if p != q3fixture.PartitionID {
					partitions = append(partitions, p)
				}
			}
			for i, f := range chain {
				e, err := f.History.ForEpoch(f.Body.Epoch)
				require.NoError(t, err)
				v, _, ok := e.Handoff()
				require.True(t, ok)
				tip, err := storage.ProjectEpoch(f.Body, v.Record, v.Root, v.ControlDigest, f.Candidate)
				require.NoError(t, err)
				require.Equal(t, e.RootOnly(), tip.RootOnly(), "epoch %d: root-only as the history judges it", e.Epoch())
				projected := map[types.PartitionID]*storage.RequestChain{}
				for _, partition := range partitions {
					c, err := hist.ProjectedRequestChain(partition, types.ShardID{}, tip)
					require.NoError(t, err, "epoch %d, partition %d", e.Epoch(), partition)
					projected[partition] = c
				}
				if i > 0 {
					_, err := storage.ProjectEpoch(f.Body, v.Record, v.Root, v.ControlDigest, nil)
					require.Equal(t, e.RootOnly(), err == nil, "a candidate is needed only for an assignment")
				} else {
					_, err := storage.ProjectEpoch(f.Body, v.Record, v.Root, v.ControlDigest, nil)
					require.ErrorIs(t, err, storage.ErrAssignmentEvidence, "an assignment needs its candidate")
				}

				if i == 0 {
					require.NoError(t, rt.Activate(ctx, p.bundle()))
				} else {
					l, c := evidenceOf(f)
					b, err := rt.BundleFor(l, f.Snapshot, c)
					require.NoError(t, err)
					require.NoError(t, rt.Activate(ctx, b))
				}
				for _, partition := range partitions {
					verified, err := hist.Chain(partition, types.ShardID{})
					require.NoError(t, err, "epoch %d, partition %d", e.Epoch(), partition)
					require.Equal(t, verified, projected[partition].Activations(), "epoch %d, partition %d", e.Epoch(), partition)
				}
				again, err := hist.ProjectedRequestChain(q3fixture.PartitionID, types.ShardID{}, tip)
				require.NoError(t, err, "epoch %d is verified: its H executed again (a catch-up) is judged under the verified chain", e.Epoch())
				verified, err := hist.Chain(q3fixture.PartitionID, types.ShardID{})
				require.NoError(t, err)
				require.Equal(t, verified, again.Activations())
				other := q3fixture.New(t, q3fixture.Options{Assignment: true})
				o, err := other.History.ForEpoch(other.Body.Epoch)
				require.NoError(t, err)
				ov, _, _ := o.Handoff()
				forged, err := storage.ProjectEpoch(other.Body, ov.Record, ov.Root, ov.ControlDigest, other.Candidate)
				require.NoError(t, err)
				_, err = hist.ProjectedRequestChain(q3fixture.PartitionID, types.ShardID{}, forged)
				require.ErrorIs(t, err, q3active.ErrRequestHistory, "a projection that is not the verified epoch %d, nor the next one", forged.Epoch())
			}
			if first == registry {
				for _, partition := range []types.PartitionID{projectedUpdated, projectedReplaced} {
					c, err := hist.Chain(partition, types.ShardID{})
					require.NoError(t, err)
					require.NotEqual(t, c[0].PDRHash(), c[1].PDRHash(), "partition %d: the registry handoff's own activation, not a continuation", partition)
				}
			}
		})
	}
}

// An H executed again while the history already holds a later epoch that this root cannot derive yet (its assignment's candidate is not
// retained here) is judged under the chain through H's own epoch: the later epoch is not derived for it (#1511 final review round 2).
func TestAnEarlierHExecutedAgainNeedsNoLaterEpoch(t *testing.T) {
	coupled := q3fixture.New(t, q3fixture.Options{Assignment: true})
	later := q3fixture.New(t, q3fixture.Options{After: coupled, Assignment: true})
	p := newProcess(t, coupled)
	rt := p.start()
	require.NoError(t, rt.Recover(ctx))
	require.NoError(t, rt.Activate(ctx, p.bundle()))
	id := coupled.Body.Identity()
	config := q3active.RequestHistoryConfig{Candidates: retainedCandidates{string(id[:]): coupled.Candidate}, HashAlg: crypto.SHA256,
		Network: q3fixture.Network, Version: 1, Anchor: anchorOf(coupled.ShardConf)}
	before, err := rt.RequestHistory(config)
	require.NoError(t, err)
	want, err := before.Chain(q3fixture.PartitionID, types.ShardID{})
	require.NoError(t, err, "the chain while epoch 2 is the newest")
	require.Len(t, want, 2, "the anchor and epoch 2")
	l, _ := evidenceOf(later)
	b, err := rt.BundleFor(l, later.Snapshot, nil)
	require.NoError(t, err)
	require.NoError(t, rt.Activate(ctx, b))
	hist, err := rt.RequestHistory(config)
	require.NoError(t, err)
	_, err = hist.Chain(q3fixture.PartitionID, types.ShardID{})
	require.ErrorIs(t, err, q3active.ErrRequestHistory, "the control: epoch 3 is not derivable on this root")

	e, err := coupled.History.ForEpoch(coupled.Body.Epoch)
	require.NoError(t, err)
	v, _, ok := e.Handoff()
	require.True(t, ok)
	tip, err := storage.ProjectEpoch(coupled.Body, v.Record, v.Root, v.ControlDigest, coupled.Candidate)
	require.NoError(t, err)
	again, err := hist.ProjectedRequestChain(q3fixture.PartitionID, types.ShardID{}, tip)
	require.NoError(t, err, "H of epoch 2 executed again")
	require.Equal(t, want, again.Activations(), "the chain through epoch 2")

	lt, err := later.History.ForEpoch(later.Body.Epoch)
	require.NoError(t, err)
	lv, _, _ := lt.Handoff()
	tip3, err := storage.ProjectEpoch(later.Body, lv.Record, lv.Root, lv.ControlDigest, later.Candidate)
	require.NoError(t, err)
	_, err = hist.ProjectedRequestChain(q3fixture.PartitionID, types.ShardID{}, tip3)
	require.ErrorIs(t, err, q3active.ErrRequestHistory, "H of epoch 3 needs epoch 3's candidate on this root")
}
