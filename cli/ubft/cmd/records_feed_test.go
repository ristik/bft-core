package cmd

import (
	"context"
	"testing"

	"github.com/libp2p/go-libp2p/core/network"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/feed"
	"github.com/unicitynetwork/bft-core/evm/registry/pairedadmission"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

type noHost struct{}

func (noHost) CreateStream(context.Context, libp2ppeer.ID, string) (network.Stream, error) {
	return nil, context.Canceled
}

func TestThePairIsGivenAnAuthenticatedRecordsRouteThroughEveryRootItKnows(t *testing.T) {
	cfg := &b1paired.Config{}
	require.NoError(t, attachRecordsFeed(cfg, noHost{}, []libp2ppeer.AddrInfo{{ID: "root-a"}, {ID: "root-b"}}, newRootFreeRole(false, nil), nil, nil, nil))
	require.NotNil(t, cfg.Records)
	// no root reachable: unavailable, never an empty feed
	_, err := cfg.Records.Cursor(context.Background(), observation.RootOriginV2{RootRound: 3})
	require.Error(t, err)
}

type dialRecorder struct{ dialled []libp2ppeer.ID }

func (d *dialRecorder) CreateStream(_ context.Context, to libp2ppeer.ID, _ string) (network.Stream, error) {
	d.dialled = append(d.dialled, to)
	return nil, context.Canceled
}

// A root-free follower that is not active asks the mirrors for root records and never a root; once active it asks its roots first.
func TestARootFreeFollowerAsksMirrorsNotRootsForRecords(t *testing.T) {
	cfg := &b1paired.Config{}
	host := &dialRecorder{}
	roots := []libp2ppeer.AddrInfo{{ID: "root-a"}, {ID: "root-b"}}
	role := newRootFreeRole(true, nil)
	role.setMirrors(func() []libp2ppeer.ID { return []libp2ppeer.ID{"mirror-1", "mirror-2"} })
	member := false
	role.setRole(func() bool { return member })
	require.NoError(t, attachRecordsFeed(cfg, host, roots, role, nil, nil, nil))
	_, err := cfg.Records.Cursor(context.Background(), observation.RootOriginV2{RootRound: 3, UnicityTreeRoot: make([]byte, 32)})
	require.Error(t, err)
	require.Equal(t, []libp2ppeer.ID{"mirror-1", "mirror-2"}, host.dialled, "a non-active follower dials no root")

	member, host.dialled = true, nil
	_, _ = cfg.Records.Cursor(context.Background(), observation.RootOriginV2{RootRound: 3, UnicityTreeRoot: make([]byte, 32)})
	require.Equal(t, []libp2ppeer.ID{"root-a", "root-b", "mirror-1", "mirror-2"}, host.dialled, "active: roots first, mirrors as backup")
}

// The production construction restores the retained record log from the store (recordsfeed's restart test exercises the same
// NewSource+SetCutStore path with real records): a retained log that does not verify refuses the attach, an empty store attaches, and a
// store that cannot be opened is an error, not a silent volatile fallback.
func TestTheRecordsFeedRefusesAnUnverifiableOrUnopenableStore(t *testing.T) {
	require.NoError(t, attachRecordsFeed(&b1paired.Config{}, noHost{}, nil, newRootFreeRole(false, nil), recordsfeed.KVCutStore{DB: memorydb.New()}, nil, nil))

	tampered := recordsfeed.KVCutStore{DB: memorydb.New()}
	require.NoError(t, tampered.AppendRecords([]rootrecords.Record{{Index: 0, Kind: rootrecords.KindClosure}}))
	require.Error(t, attachRecordsFeed(&b1paired.Config{}, noHost{}, nil, newRootFreeRole(false, nil), tampered, nil, nil))

	_, err := openRecordCuts(t.TempDir() + "/missing-dir/journal.db")
	require.Error(t, err)
}

type identifiedDialer struct {
	dialRecorder
	self libp2ppeer.ID
}

func (d *identifiedDialer) ID() libp2ppeer.ID { return d.self }

func TestRecordsFeedSpreadsFirstRequestsByIdentity(t *testing.T) {
	roots := []libp2ppeer.AddrInfo{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}}
	first := map[libp2ppeer.ID]bool{}
	for _, id := range []libp2ppeer.ID{"shard-a", "shard-b", "shard-c", "shard-d"} {
		d := &identifiedDialer{self: id}
		cfg := &b1paired.Config{}
		require.NoError(t, attachRecordsFeed(cfg, d, roots, newRootFreeRole(false, nil), nil, nil, nil))
		_, err := cfg.Records.Cursor(t.Context(), observation.RootOriginV2{RootRound: 3, UnicityTreeRoot: make([]byte, 32)})
		require.Error(t, err)
		require.ElementsMatch(t, []libp2ppeer.ID{"a", "b", "c", "d"}, d.dialled)
		first[d.dialled[0]] = true
	}
	require.Greater(t, len(first), 1)
}

func TestPairedRootUsesGenesisBeforeTheFirstActivation(t *testing.T) {
	self, root := randPeer(t), randPeer(t)
	h := &shardQualityHistory{
		runtime:    &q3active.Runtime{},
		genesisIDs: []assignment.Identity{{EVMNodeID: self.String(), RootNodeID: root.String()}},
	}
	require.Zero(t, h.runtime.ActiveEpoch())
	require.Equal(t, root, h.pairedRoot(self)())
	require.Empty(t, h.pairedRoot(randPeer(t))())
}

func TestPairedRootIsOnlyAPreference(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	candidate, err := assignment.DecodeCommittedCandidate(f.Candidate)
	require.NoError(t, err)
	member := candidate.Identities[0]
	self, err := libp2ppeer.Decode(member.EVMNodeID)
	require.NoError(t, err)
	paired, err := libp2ppeer.Decode(member.RootNodeID)
	require.NoError(t, err)
	other := randPeer(t)
	genesis := []assignment.Identity{{EVMNodeID: randPeer(t).String(), RootNodeID: other.String()}}
	require.Empty(t, pairedRootFor(self, genesis, nil))
	require.Equal(t, paired, pairedRootFor(self, genesis, f.Candidate))
	// Model the next verified assignment's changed binding at the routing boundary.
	candidate.Identities[0].RootNodeID = other.String()
	next, err := candidate.Encode()
	require.NoError(t, err)
	require.Equal(t, other, pairedRootFor(self, genesis, next))
	require.Empty(t, pairedRootFor(self, genesis, []byte("unavailable")))
	host := &dialRecorder{}
	cfg := &b1paired.Config{}
	active := true
	role := newRootFreeRole(true, nil)
	role.setRole(func() bool { return active })
	role.setMirrors(func() []libp2ppeer.ID { return []libp2ppeer.ID{"mirror"} })
	require.NoError(t, attachRecordsFeed(cfg, host, []libp2ppeer.AddrInfo{{ID: other}, {ID: paired}}, role, nil, nil, nil))
	current := f.Candidate
	cfg.Records.(*recordsfeed.Source).PreferRoot(func() libp2ppeer.ID { return pairedRootFor(self, genesis, current) })
	_, err = cfg.Records.Cursor(t.Context(), observation.RootOriginV2{RootRound: 3, UnicityTreeRoot: make([]byte, 32)})
	require.Error(t, err)
	require.Equal(t, []libp2ppeer.ID{paired, other, "mirror"}, host.dialled)
	active, host.dialled = false, nil
	_, err = cfg.Records.Cursor(t.Context(), observation.RootOriginV2{RootRound: 3, UnicityTreeRoot: make([]byte, 32)})
	require.Error(t, err)
	require.Equal(t, []libp2ppeer.ID{"mirror"}, host.dialled)
}
