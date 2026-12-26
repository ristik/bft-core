package archivewiring

import (
	"context"
	"errors"
	"net"
	"testing"

	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/configured"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestForwardPageRefusesBadMiddleRecord(t *testing.T) {
	p := newPlanFixture(t, 12)
	p.serve(t, 1, 1)
	p.serve(t, 3, 12)
	q, bad := p.f.record(t, 1)
	var result types.UnicityCertificate
	require.NoError(t, types.Cbor.Unmarshal(bad.ResultingUC, &result))
	result.InputRecord.Hash[0] ^= 1
	var err error
	bad.ResultingUC, err = types.Cbor.Marshal(&result)
	require.NoError(t, err)
	require.NoError(t, p.replica.Put(q, bad))
	c := &CatchUp{Source: p.source}
	c.TryForwardPage(t.Context(), p.genesis, p.hash(12), 3, far())
	require.Nil(t, c.plan)
	_, err = p.local.Get(q)
	require.ErrorIs(t, err, archive.ErrUnavailable)
	// A refused early page falls back to the ordinary walk. It cannot reach
	// the anchor either, and none of the blocks are admitted.
	n := newReturningNode(t, p, map[string]*archive.Store{replicaA: p.replica, replicaB: p.second})
	tip := p.f.entries[11]
	err = n.recovery.AcquireForCertificate(t.Context(), tip.ResultingUC, tip.ResultingTR)
	require.ErrorIs(t, err, configuredadmission.ErrRecoveryUnavailable)
	require.Equal(t, p.genesis, n.exec.finalized)
	image, err := n.store.LoadJournal(t.Context(), p.f.context, n.limits)
	require.NoError(t, err)
	require.Empty(t, image.Candidates)
}

func TestForwardPageRestartsFromDurableAnchor(t *testing.T) {
	f := newReplayFixture(t)
	dir := t.TempDir()
	n := f.start(t, dir, nil, 1)
	require.NoError(t, n.follower().RepairBootstrap(t.Context(), n.journal, replayLimits))
	tip := f.src.entries[replayEnd-1]
	err := n.recovery.AcquireForCertificate(t.Context(), tip.ResultingUC, tip.ResultingTR)
	require.ErrorIs(t, err, configuredadmission.ErrRecoveryUnavailable)
	require.EqualValues(t, 2, n.exec.finalized.Number)
	q, _ := f.src.record(t, replayEnd-1)
	_, err = n.local.Get(q)
	require.ErrorIs(t, err, archive.ErrUnavailable, "first page must precede the full walk")
	n.stop(t)
	n = f.start(t, dir, n.exec.restoreExecutorFixture, 1)
	defer n.stop(t)
	require.NoError(t, n.recovery.AcquireForCertificate(t.Context(), tip.ResultingUC, tip.ResultingTR))
	head, err := n.recovery.Recover(t.Context(), tip.ResultingUC)
	require.NoError(t, err)
	require.Equal(t, tip.Candidate.Hash, []byte(head.Hash))
	require.Equal(t, head, n.exec.finalized)
}

func TestForwardPageRequiresTheRequestedTip(t *testing.T) {
	const gap = 10
	p := newPlanFixture(t, gap)
	p.serve(t, 1, gap)
	// A second independently certified chain uses a different authorization
	// after block 1. Its locator can lead to a short page, never to the tip.
	other := newWiringFixtureOpts(t, wiringOpts{chain: p.f.chain, blocks: 3, limits: p.f.limits, timeouts: true})
	alt, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	for _, entry := range other.entries {
		q, rec := FromJournalMust(t, other, entry)
		require.NoError(t, alt.Put(q, rec))
	}
	servers := make(map[peer.ID]*Server)
	p.source.Replicas = []peer.ID{"alternate", "target"}
	for i, store := range []*archive.Store{alt, p.replica} {
		servers[p.source.Replicas[i]], err = NewServer(store, p.f.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, p.source.Replicas, DefaultLimits())
		require.NoError(t, err)
	}
	p.source.Host = &sourceHost{route: func(ctx context.Context, id peer.ID, _ int64) (libnetwork.Stream, error, bool) {
		client, remote := net.Pipe()
		go func() { defer remote.Close(); _ = servers[id].Serve(ctx, remote) }()
		return &pipeStream{c: client}, nil, true
	}}
	n := newReturningNode(t, p, map[string]*archive.Store{replicaA: alt, replicaB: alt})
	tip := p.f.entries[gap-1]
	err = n.recovery.AcquireForCertificate(t.Context(), tip.ResultingUC, tip.ResultingTR)
	require.ErrorIs(t, err, configuredadmission.ErrRecoveryUnavailable)
	anchor := n.exec.finalized
	require.EqualValues(t, 3, anchor.Number)
	require.NotEqual(t, p.ref(3).Hash, anchor.Hash)
	_, err = p.source.FetchSuffix(t.Context(), anchor, tip.Candidate.Hash)
	require.ErrorIs(t, err, shardnode.ErrCertifiedChainForksAnchor)
	n.recovery.FetchArchive = func(ctx context.Context, after shardnode.BlockRef, target []byte) ([]shardnode.JournalFetchEntry, error) {
		entries, err := p.source.FetchSuffix(ctx, after, target)
		if errors.Is(err, ErrArchiveRecoveryInvalid) {
			return nil, errors.Join(configuredadmission.ErrRecoveryInvalid, err)
		}
		return entries, err
	}
	err = n.recovery.AcquireForCertificate(t.Context(), tip.ResultingUC, tip.ResultingTR)
	require.ErrorIs(t, err, shardnode.ErrCertifiedChainForksAnchor)
	require.Equal(t, anchor, n.exec.finalized)
}
