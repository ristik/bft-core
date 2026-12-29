package cmd

import (
	"bytes"
	"context"
	"crypto"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func progressFixturePoint(height, epoch, ir, next uint64, id string) progressPoint {
	return progressPoint{
		block: signedUCBlock{Hash: common.BigToHash(new(big.Int).SetUint64(height)), Parent: common.BigToHash(new(big.Int).SetUint64(height - 1)), Number: hexutil.Uint64(height)},
		epoch: epoch, sealed: 100 + height, input: types.InputRecord{RoundNumber: ir, Epoch: epoch, Hash: []byte{0, 0, 0, 0}},
		next: certification.TechnicalRecord{Round: next, Epoch: epoch, Leader: id}, config: [32]byte{1},
	}
}

func TestValidatorProgressCountsCertifiedRepeatsAndTheirScheduledLeaders(t *testing.T) {
	a := progressFixturePoint(4, 2, 20, 23, "d")
	b := progressFixturePoint(5, 2, 23, 24, "a")
	c := progressFixturePoint(6, 2, 24, 25, "b")
	calls := map[uint64]int{}
	s := executionProgress{cache: map[uint64]progressPoint{}, remaining: 5, configs: map[[32]byte][]string{{1}: {"a", "b", "c", "d"}},
		read: func(_ context.Context, n uint64) (progressPoint, error) {
			calls[n]++
			return b, nil
		}}
	ctx := t.Context()
	var count progressCount
	require.NoError(t, s.countSpan(ctx, &count, a, c))
	require.Equal(t, progressCount{Rounds: 4, Lost: 2, ByLeader: map[string]uint64{"b": 1, "c": 1}}, count)
	_, err := s.point(ctx, 5)
	require.NoError(t, err)
	require.Equal(t, 1, calls[5], "one verified witness is reused across overlapping queries")
	delete(s.configs, a.config)
	count = progressCount{}
	require.NoError(t, s.countSpan(ctx, &count, a, c))
	require.Equal(t, progressCount{Rounds: 4, Lost: 2, Unassigned: 2}, count)
	c.epoch++
	require.ErrorIs(t, s.countSpan(ctx, &progressCount{}, a, c), errProgressWitness)
}

func TestValidatorProgressExcludesTheHandoffRecertification(t *testing.T) {
	points := map[uint64]progressPoint{
		8: progressFixturePoint(8, 1, 70, 71, "a"), 9: progressFixturePoint(9, 2, 70, 75, "d"),
		10: progressFixturePoint(10, 2, 75, 76, "a"), 11: progressFixturePoint(11, 2, 76, 80, "a"),
		12: progressFixturePoint(12, 2, 80, 81, "b"), 13: progressFixturePoint(13, 3, 80, 81, "b"),
	}
	s := executionProgress{left: 8, remaining: 20, cache: map[uint64]progressPoint{}, read: func(_ context.Context, n uint64) (progressPoint, error) {
		p, ok := points[n]
		if !ok {
			return p, fmt.Errorf("unexpected point %d", n)
		}
		return p, nil
	}}
	e := progressEpoch{Epoch: 2}
	require.NoError(t, s.measureEpoch(t.Context(), &e, points[13]))
	require.Equal(t, &progressCount{Rounds: 5, Lost: 3, Unassigned: 3}, e.EVM)
	require.EqualValues(t, 9, e.EVMFirstHeight)
	require.EqualValues(t, 11, e.EVMLastHeight)
}

func TestValidatorProgressClassifiesRootHandoffsAndRecovery(t *testing.T) {
	e := progressEpoch{Epoch: 2, Start: 100}
	require.Equal(t, "bootstrap", e.rootClass(nil, nil, 119, 4))
	require.Equal(t, "ordinary", e.rootClass(nil, nil, 120, 4))
	require.Equal(t, "recovery", e.rootClass(nil, nil, 372, 4))
	prev := &storage.CutEntry{Key: storage.CutKey{Round: 371}, Cut: storage.DurableCut{Control: &handoffstate.ControlState{Phase: "endorsed"}}}
	child := &storage.CutEntry{Key: storage.CutKey{Round: 374}, Cut: storage.DurableCut{Control: &handoffstate.ControlState{Phase: "committed"},
		Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{ParentRoundNumber: 371}}}}
	known, err := e.countRootEdge(t.Context(), prev, child, nil, 4)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, &progressCount{Rounds: 3, Lost: 2, Unassigned: 2}, e.RootHandoff)
	require.Nil(t, e.Root)
}

// The window of a Prepare ends as the chain ends it: its rounds have passed, and so has its certified time at the parent block.
func TestValidatorProgressEndsThePrepareWindowInCertifiedTime(t *testing.T) {
	const p, start = uint64(130), uint64(1_000) // the round of the Prepare and its time; round 372 is the first recovery round
	control := func(recorded uint64) *handoffstate.ControlState {
		s := rootregistry.GenesisRootState(1, 4)
		s.PrepareUCTime = recorded
		raw, err := s.Encode()
		require.NoError(t, err)
		return &handoffstate.ControlState{Phase: "prepared", OrderedRound: p, VR: raw}
	}
	cut := func(round, parent, blockTime uint64, c *handoffstate.ControlState) *storage.CutEntry {
		return &storage.CutEntry{Key: storage.CutKey{Round: round}, Cut: storage.DurableCut{Control: c,
			Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: round, ParentRoundNumber: parent, Timestamp: blockTime}}}}
	}
	window := uint64(24)
	e := progressEpoch{Epoch: 1, Start: 100, prepareSeconds: &window}
	live := control(start)
	for _, tc := range []struct {
		name              string
		round, parentTime uint64
		want              string
	}{
		{"the rounds are not over", p + 24, start + 1_000, "handoff"},
		{"the rounds are over, the time is not", p + 25, start + 23, "handoff"},
		{"last round of the window at 500 ms a round", p + 48, start + 23, "handoff"},
		{"first round after it", p + 49, start + 24, "ordinary"},
		{"before the next attempt opens", p + 96, start + 47, "ordinary"},
	} {
		parent := cut(tc.round-1, tc.round-2, tc.parentTime, live)
		// the time of the block itself has no say
		require.Equal(t, tc.want, e.rootClass(cut(tc.round, tc.round-1, start+500, live), parent, tc.round, 4), tc.name)
	}
	require.Equal(t, "ordinary", e.rootClass(cut(p+97, p+96, start+48, control(0)), cut(p+96, p+95, start+48, live), p+97, 4), "the next attempt has opened")
	require.Equal(t, "handoff", e.rootClass(cut(p, p-1, start, live), nil, p, 4), "the block of the Prepare")

	// skipped rounds are judged by the same parent
	known, err := e.countRootEdge(t.Context(), cut(p+48, p+47, start+23, live), cut(p+52, p+48, start+26, live), nil, 4)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, &progressCount{Rounds: 4, Lost: 3, Unassigned: 3}, e.RootHandoff)

	first := cut(p+49, p+48, start+25, live)
	// without the configuration or the parent, only what the rounds decide is known
	parent := cut(p+48, p+47, start+24, live)
	require.Equal(t, "unknown", e.rootClass(first, nil, p+49, 4))
	e.prepareSeconds = nil
	require.Equal(t, "unknown", e.rootClass(first, parent, p+49, 4))
	require.Equal(t, "handoff", e.rootClass(first, parent, p+24, 4))
	require.Equal(t, "ordinary", e.rootClass(cut(p+49, p+48, 0, control(0)), parent, p+49, 4), "a chain that records no time counts rounds")
	known, err = e.countRootEdge(t.Context(), parent, first, nil, 4)
	require.NoError(t, err)
	require.False(t, known, "the coverage is incomplete")

	// with a timing record, the window in the state of the Prepare counts, with or without a configuration
	s := rootregistry.GenesisRootState(1, 4)
	s.PrepareUCTime, s.PrepareSeconds = start, 40
	raw, err := s.Encode()
	require.NoError(t, err)
	recorded := &handoffstate.ControlState{Phase: "prepared", OrderedRound: p, VR: raw}
	for _, configured := range []*uint64{nil, &window} {
		e.prepareSeconds = configured
		require.Equal(t, "handoff", e.rootClass(cut(p+60, p+59, 0, recorded), cut(p+59, p+58, start+39, recorded), p+60, 4))
		require.Equal(t, "ordinary", e.rootClass(cut(p+60, p+59, 0, recorded), cut(p+59, p+58, start+40, recorded), p+60, 4))
	}
}

func TestValidatorProgressOutputPreservesUnknownAndIncludesCaveat(t *testing.T) {
	r := validatorProgressReport{Caveat: progressCaveat, Epochs: []progressEpoch{{Epoch: 2, EVM: &progressCount{Rounds: 8, Lost: 1,
		ByLeader: map[string]uint64{"leader": 1}}, EVMSourceLimited: true, RootBootstrap: &progressCount{Rounds: 3},
		RootRecovery: &progressCount{Rounds: 4}, RootHandoff: &progressCount{Rounds: 5}}}}
	for _, format := range []string{"text", "json", "prometheus"} {
		var out bytes.Buffer
		require.NoError(t, r.write(&out, format))
		require.Contains(t, out.String(), progressCaveat)
		require.Contains(t, out.String(), progressSources)
		require.ErrorIs(t, r.write(progressClosedWriter{}, format), io.ErrClosedPipe)
		switch format {
		case "text":
			require.Contains(t, out.String(), "unknown")
			for _, ratio := range []string{"1/8", "0/3", "0/4", "0/5"} {
				require.Contains(t, out.String(), ratio+" (partial)")
			}
		case "json":
			require.Contains(t, out.String(), `"ordinaryRoot": null`)
		case "prometheus":
			require.Contains(t, out.String(), `unicity_validator_progress_source_limited{epoch="2",kind="root_ordinary"} 1`)
			require.Contains(t, out.String(), `unicity_validator_progress_scheduled_leader_lost_rounds{epoch="2",kind="evm",leader="leader"} 1`)
		}
	}
	require.EqualValues(t, 15, *progressAge(time.Unix(25, 0), 10))
	require.Nil(t, progressAge(time.Unix(25, 0), 0))
}

func TestValidatorProgressOpensRootSnapshotsReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	_, err := storage.OpenBoltStorageReadOnly(path)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoFileExists(t, path)
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	snapshot, err := storage.OpenBoltStorageReadOnly(path)
	require.NoError(t, err)
	cuts, err := snapshot.CutPage(nil, 1)
	require.NoError(t, err)
	require.Empty(t, cuts)
	require.NoError(t, snapshot.Close())
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestValidatorProgressReadsRootCutAfterTimeout(t *testing.T) {
	const network, epoch = 5, 2
	control := &handoffstate.ControlState{Network: network, Epoch: epoch, Phase: "idle", PredecessorBodyID: make([]byte, 32)}
	tree, _, err := (storage.ShardStates{Control: control}).UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	root := tree.RootHash()
	cfg := votesig.Config{Scheme: votesig.SchemeDomainBound, Network: network, Genesis: [32]byte{1}}
	qcFor := func(round, parent uint64, stateRoot []byte, seal *types.UnicitySeal) *rctypes.QuorumCert {
		t.Helper()
		info := &rctypes.RoundInfo{Version: 1, Epoch: epoch, RoundNumber: round, ParentRoundNumber: parent,
			Timestamp: round, CurrentRootHash: stateRoot}
		hash, err := cfg.VoteInfoHash(votesig.VoteInfo{Epoch: epoch, Round: round, Parent: parent, Timestamp: round, Exec: [32]byte(stateRoot)})
		require.NoError(t, err)
		seal.PreviousHash = hash[:]
		_, _, commits, err := rctypes.DomainBoundStatement(cfg, info, seal, false)
		require.NoError(t, err)
		require.Equal(t, round == 13, commits)
		return &rctypes.QuorumCert{Scheme: cfg.Scheme, VoteInfo: info, LedgerCommitInfo: seal}
	}
	// Round 11 timed out. The round-12 QC votes on a child of round 10 and
	// carries no commit. The round-13 QC is the one that commits round 12.
	cut := storage.CutEntry{Key: storage.CutKey{Network: network, Epoch: epoch, Round: 12, TreeRoot: [32]byte(root)},
		Cut: storage.DurableCut{Control: control, Path: path,
			Qc: qcFor(12, 10, root, &types.UnicitySeal{Version: 1}),
			CommitQc: qcFor(13, 12, bytes.Repeat([]byte{2}, 32), &types.UnicitySeal{Version: 1, NetworkID: network,
				Epoch: epoch, RootChainRoundNumber: 12, Timestamp: 12, Hash: root})}}
	trust := &types.RootTrustBaseV2{NetworkID: network, Epoch: epoch, EpochStart: 10}
	for _, layout := range []string{"legacy", "interned"} {
		t.Run(layout, func(t *testing.T) {
			snapshot := filepath.Join(t.TempDir(), "root.db")
			var db storage.BoltDB
			var err error
			if layout == "interned" {
				db, err = storage.OpenRootBoltStorageWithDurability(snapshot, storage.RootDurability{})
			} else {
				db, err = storage.NewBoltStorage(snapshot)
			}
			require.NoError(t, err)
			writeErr := db.PutCut(cut)
			require.NoError(t, db.Close())
			require.NoError(t, writeErr)
			report := validatorProgressReport{Epochs: []progressEpoch{{Epoch: epoch, Start: trust.EpochStart}}}
			require.NoError(t, report.readRoot(t.Context(), snapshot, []*types.RootTrustBaseV2{trust}, 8, nil))
		})
	}
	cut.Cut.CommitQc.LedgerCommitInfo.NetworkID = 0
	require.Error(t, verifyProgressCut(cut, trust), "the seal committing the cut must name its network")
}

type progressClosedWriter struct{}

func (progressClosedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestValidatorProgressSealUsesTheWholeRootEpochWindow(t *testing.T) {
	e := &types.RootTrustBaseV2{NetworkID: 5, Epoch: 2, EpochStart: 10}
	next := &types.RootTrustBaseV2{NetworkID: 5, Epoch: 3, EpochStart: 20}
	seal := &types.UnicitySeal{NetworkID: 5, Epoch: 2, RootChainRoundNumber: 9}
	require.False(t, progressSealInEpoch(seal, e, next))
	seal.RootChainRoundNumber = 10
	require.True(t, progressSealInEpoch(seal, e, next))
	seal.RootChainRoundNumber = 19
	require.True(t, progressSealInEpoch(seal, e, next))
	seal.RootChainRoundNumber = 20
	require.False(t, progressSealInEpoch(seal, e, next))
	require.True(t, progressSealInEpoch(seal, e, nil))
}

func TestValidatorProgressRootReadsHonorCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	block := &storage.ExecutedBlock{BlockData: &rctypes.BlockData{Round: 10}, CommitQc: &rctypes.QuorumCert{}}
	require.NoError(t, db.WriteBlock(block, true))
	require.NoError(t, db.WriteBlock(&storage.ExecutedBlock{BlockData: &rctypes.BlockData{Round: 11}}, false))
	root, err := db.ReadCommittedRoot(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 10, root.GetRound())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = storage.OpenBoltStorageReadOnlyContext(ctx, path)
	require.ErrorIs(t, err, context.Canceled)
	_, err = db.ReadCommittedRoot(ctx)
	require.ErrorIs(t, err, context.Canceled)
	_, err = db.CutPageContext(ctx, nil, 1)
	require.ErrorIs(t, err, context.Canceled)
	e := progressEpoch{}
	child := &storage.CutEntry{Key: storage.CutKey{Round: 1 << 20}, Cut: storage.DurableCut{
		Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{}}}}
	_, err = e.countRootEdge(ctx, nil, child, nil, 4)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, e.Root)
}

func TestValidatorProgressVerifiesHistoryBeforeFollowingTheCursor(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	h, err := f.NewHistory(t).WithV3(f.Link)
	require.NoError(t, err)
	es, err := h.UTBUnsigned()
	require.NoError(t, err)
	genesis, next := es[0], es[1]
	for _, n := range f.OldNodes {
		require.NoError(t, next.Sign(n.PeerConf.ID.String(), n.Signer))
	}
	pin, err := genesis.EntryID()
	require.NoError(t, err)
	tip, err := next.EntryID()
	require.NoError(t, err)
	page := func(e *types.RootTrustBaseV2, end uint64, id [32]byte, cursor *uint64) []byte {
		t.Helper()
		raw, err := e.MarshalCBOR()
		require.NoError(t, err)
		p := types.TrustBaseResponse{Version: types.TrustBaseResponseVersion, Network: e.NetworkID, Status: types.TrustBaseStatusOK,
			FromEpoch: e.Epoch, EffectiveEnd: end, EndEntryID: id[:], NextEpoch: cursor}
		p.Entries = append(p.Entries, raw)
		out, err := p.Encode()
		require.NoError(t, err)
		return out
	}
	second, third := uint64(2), uint64(3)
	first := page(genesis, 2, tip, &second)
	last := page(next, 2, tip, nil)
	changed := page(next, 3, [32]byte{3}, &third)
	weak := *next
	weak.Signatures = maps.Clone(next.Signatures)
	for _, n := range f.OldNodes[:2] {
		delete(weak.Signatures, n.PeerConf.ID.String())
	}
	unauthenticated := page(&weak, 2, tip, nil)
	for _, tc := range []struct {
		name       string
		pin        [32]byte
		budget     int
		secondPage []byte
		requests   int
		wantErr    string
	}{
		{"two verified pages", pin, len(first) + len(last), last, 2, ""},
		{"wrong genesis stops before next page", [32]byte{}, len(first) + len(last), last, 1, "not the pinned identity"},
		{"cumulative bytes", pin, len(first) + len(last) - 1, last, 2, "byte budget"},
		{"repeated cursor", pin, len(first) * 2, first, 2, "did not advance"},
		{"changed snapshot", pin, len(first) + len(changed), changed, 2, "snapshot changed"},
		{"successor quorum is verified", pin, len(first) + len(unauthenticated), unauthenticated, 2, "verify trust history epoch 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := make(chan string, 3)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r.URL.RawQuery
				if r.URL.Query().Get("from") == "1" {
					_, _ = w.Write(first)
				} else {
					_, _ = w.Write(tc.secondPage)
				}
			}))
			defer srv.Close()
			got, err := readProgressTrustHistory(t.Context(), srv.URL, tc.pin, tc.budget)
			if tc.wantErr == "" {
				require.NoError(t, err)
				require.Len(t, got, 2)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, got)
			}
			require.Len(t, requests, tc.requests)
			<-requests
			if tc.requests == 2 {
				require.Contains(t, <-requests, fmt.Sprintf("snapshotEnd=2&snapshotEntryId=0x%x", tip))
			}
		})
	}
}
