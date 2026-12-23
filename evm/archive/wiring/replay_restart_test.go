package archivewiring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/configured"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	replayBlocks = 12
	replayEnd    = 6 // the last block of the first committee
)

// replayLimits hold less than the chain, so the replay finishes only while archived blocks leave the journal.
var replayLimits = configuredprogress.JournalLimits{Candidates: 8, Observations: 24, Bytes: 16 << 20}

// replayFixture is a governed chain over one committee change, served by three archive replicas.
type replayFixture struct {
	src      *wiringFixture
	host     *sourceHost
	replicas []peer.ID
}

func newReplayFixture(t *testing.T) *replayFixture {
	t.Helper()
	src := newWiringFixtureOpts(t, wiringOpts{blocks: replayBlocks, limits: configuredprogress.JournalLimits{Candidates: 64, Observations: 128, Bytes: 32 << 20},
		quality: newFollowQuality(t), epochs: func(h int) uint64 {
			if h > replayEnd {
				return 2
			}
			return 1
		}})
	sort.Slice(src.entries, func(i, j int) bool { return src.entries[i].Candidate.Number < src.entries[j].Candidate.Number })
	remote, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	for i := range src.entries {
		q, r := src.record(t, i)
		require.NoError(t, remote.Put(q, r))
	}
	server, err := NewServer(remote, src.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{"replica"}, DefaultLimits())
	require.NoError(t, err)
	host := &sourceHost{route: func(ctx context.Context, _ peer.ID, _ int64) (libnetwork.Stream, error, bool) {
		client, other := net.Pipe()
		go func() { defer other.Close(); _ = server.Serve(ctx, other) }()
		return &pipeStream{c: client}, nil, true
	}}
	return &replayFixture{src: src, host: host, replicas: []peer.ID{"first", "second", "third"}}
}

// replayNode is one process of the joining node: its journal, local archive and the workers over them. The execution client is separate and
// survives a restart of the node.
type replayNode struct {
	f         *replayFixture
	dir       string
	c         configuredprogress.Context
	epoch     *fixtureEpoch
	journal   *configuredprogress.Store
	local     *archive.Store
	exec      replayClient
	recovery  *configuredadmission.ExecutionRecovery
	worker    *FrontierWorker
	publisher *Publisher
	// publishLate lets the archive walk store a block before the publisher does.
	publishLate bool
	// observe, when set, runs at every authentication: between the individual writes of the node.
	observe func()
}

type observedTrust struct {
	rootinputTrust
	n *replayNode
}

type rootinputTrust interface {
	GetByEpoch(context.Context, uint64) (*types.RootTrustBaseV1, error)
}

func (o *observedTrust) GetByEpoch(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
	if o.n.observe != nil {
		o.n.observe()
	}
	return o.rootinputTrust.GetByEpoch(ctx, epoch)
}

func (f *replayFixture) genesis() shardnode.BlockRef {
	return shardnode.BlockRef{Hash: f.src.context.Origin.BlockHash().Bytes(), StateRoot: f.src.context.Origin.StateRoot().Bytes()}
}

// replayClient keeps running while the node restarts, so it can be one block ahead of the journal. Like a real client it takes any known block
// that extends the finalized one, where the simpler fixture asks for the exact head.
type replayClient struct{ *governedReplayFixture }

func (e replayClient) known(hash shardnode.Hash) (shardnode.BlockRef, bool) {
	b, ok := e.blocks[string(hash)]
	at := b
	for ok && at.Number > e.finalized.Number {
		at, ok = e.blocks[string(e.parents[string(at.Hash)])]
	}
	return b, ok && sameBlockRef(at, e.finalized)
}

func (e replayClient) VerifyFetched(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error, error) {
	if parent, ok := e.known(p.Parent.Hash); ok {
		e.head = parent
	}
	return e.governedReplayFixture.VerifyFetched(ctx, b, p)
}

func (e replayClient) RecoveryForkchoice(ctx context.Context, hash, finalized shardnode.Hash) (shardnode.Status, error) {
	if _, ok := e.known(hash); !ok {
		return shardnode.StatusSyncing, nil
	}
	return e.governedReplayFixture.RecoveryForkchoice(ctx, hash, finalized)
}

func (e replayClient) Commit(ctx context.Context, hash shardnode.Hash) (shardnode.Status, error) {
	b, ok := e.known(hash)
	if !ok {
		return shardnode.StatusSyncing, nil
	}
	e.head = b
	return e.governedReplayFixture.Commit(ctx, hash)
}

// start opens the node's files. A nil executor is a new, empty execution client.
func (f *replayFixture) start(t *testing.T, dir string, exec *restoreExecutorFixture, installed uint64) *replayNode {
	t.Helper()
	ctx := t.Context()
	n := &replayNode{f: f, dir: dir, c: f.src.context, epoch: &fixtureEpoch{}}
	n.epoch.epoch.Store(installed)
	trust := &observedTrust{f.src.context.Observation.TrustBases, n}
	n.c.Observation.EpochAuthority, n.c.Record.EpochAuthority = n.epoch, n.epoch
	n.c.Observation.TrustBases, n.c.Record.TrustBases = trust, trust
	var err error
	n.journal, err = configuredprogress.OpenConfiguredV2(filepath.Join(dir, "journal.db"), configuredprogress.Settings{Retain: 16})
	require.NoError(t, err)
	_, _, err = n.journal.Initialize(ctx, n.c)
	require.NoError(t, err)
	require.NoError(t, n.journal.EnableJournal(ctx, n.c, replayLimits))
	n.local, err = archive.Open(filepath.Join(dir, "archive"))
	require.NoError(t, err)
	var names []string
	for _, id := range f.replicas {
		names = append(names, id.String())
	}
	require.NoError(t, n.journal.EnableFrontier(ctx, n.c, replayLimits, frontier.Policy{Context: f.src.subject, Eligible: names, PolicyDigest: testPolicyDigest,
		Binding:      CertifiedBinding{Context: n.c, Subject: f.src.subject},
		Availability: ReplicaAvailability{Context: ctx, Host: f.host, Replicas: f.replicas, Limits: DefaultLimits()}}))
	if exec == nil {
		exec = newRestoreExecutorFixture(f.genesis())
	}
	n.exec = replayClient{&governedReplayFixture{exec, n.c}}
	n.worker = &FrontierWorker{Journal: n.journal, Context: n.c, Limits: replayLimits, Archive: n.local, Subject: f.src.subject, Replicas: f.replicas,
		PolicyDigest: testPolicyDigest, Host: f.host, TransportLimits: DefaultLimits(), Finalized: n.exec.Finalized}
	n.publisher = &Publisher{Journal: n.journal, Context: n.c, JournalLimits: replayLimits, Archive: n.local, Subject: f.src.subject}
	source := &RecoverySource{Context: n.c, Subject: f.src.subject, Local: n.local, Host: f.host, Replicas: f.replicas, Limits: DefaultLimits(), MaxBlocks: 4}
	n.recovery = &configuredadmission.ExecutionRecovery{Store: n.journal, Context: n.c, JournalLimits: replayLimits, Executor: n.exec, Gate: shardnode.NewFinalityGate(), Genesis: f.genesis(),
		Limits: configuredadmission.RecoveryLimits{Blocks: 4, Bytes: 4 << 20, Deadline: 20 * time.Second}, FetchArchive: source.FetchSuffix, ArchiveCatchUp: &CatchUp{Source: source, Frontier: n.worker}}
	return n
}

func (n *replayNode) stop(t *testing.T) { require.NoError(t, n.journal.Close()) }

func (n *replayNode) follower() *HeadFollower {
	return &HeadFollower{Binding: CertifiedBinding{Context: n.c, Subject: n.f.src.subject}, Host: n.f.host, Limits: DefaultLimits(), Sources: func() []peer.ID { return n.f.replicas }}
}

// run is the node's ordinary operation until it has the newest block and every block has left the journal for the archive: the follower offers
// the newest certificate again and again, and the publisher and the frontier worker make their passes.
func (n *replayNode) run(t *testing.T) error {
	t.Helper()
	ctx := t.Context()
	n.epoch.epoch.Store(2)
	tip := n.f.src.entries[replayBlocks-1]
	var last error
	for range 40 {
		last = nil
		note := func(what string, err error) {
			if err != nil {
				last = errors.Join(last, fmt.Errorf("%s: %w", what, err))
			}
		}
		if !n.publishLate {
			note("publisher", n.publisher.pass(ctx))
		}
		err := n.admit(ctx, tip.ResultingUC, tip.ResultingTR)
		note("admission", err)
		if err == nil {
			_, err = n.recovery.Recover(ctx, tip.ResultingUC)
			note("recovery", err)
		}
		if n.publishLate {
			note("publisher", n.publisher.pass(ctx))
		}
		n.worker.adoptAt = nil // the retry delay between two adoption probes is not under test
		note("frontier", n.worker.Pass(ctx))
		if n.exec.finalized.Number == replayBlocks && n.anchor(t) == replayBlocks {
			return nil
		}
	}
	return fmt.Errorf("stopped at height %d with the archive frontier at %d: %w", n.exec.finalized.Number, n.anchor(t), last)
}

func (n *replayNode) admit(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	o, err := rootinput.AuthenticateObservationV2(ctx, n.c.Observation, uc, tr)
	if err != nil {
		return err
	}
	prepared, _, err := n.journal.PrepareObservation(ctx, n.c, o)
	if errors.Is(err, configuredprogress.ErrUnavailable) || errors.Is(err, configuredprogress.ErrConflict) {
		if err = n.recovery.AcquireForCertificate(ctx, uc, tr); err != nil {
			return err
		}
		prepared, _, err = n.journal.PrepareObservation(ctx, n.c, o)
	}
	if err != nil {
		return err
	}
	_, _, err = n.journal.CommitObservation(prepared)
	return err
}

func (n *replayNode) anchor(t *testing.T) uint64 {
	t.Helper()
	image, err := n.journal.LoadJournal(t.Context(), n.c, replayLimits)
	require.NoError(t, err)
	if image.Frontier == nil || image.Frontier.Anchor == nil {
		return 0
	}
	return image.Frontier.Anchor.Height
}

// saveHandoff is what a start does with a committee change it has saved before the blocks up to it (repairUndischargedHandoffTerminals): nothing
// once the archive frontier covers it; otherwise it adds the certificate, restoring the block first if the journal lacks it.
func (n *replayNode) saveHandoff(t *testing.T, retain func(archive.Request, *archive.Record)) {
	t.Helper()
	ctx := t.Context()
	require.NoError(t, n.follower().RepairBootstrap(ctx, n.journal, replayLimits))
	end := n.f.src.entries[replayEnd-1]
	discharge, err := n.journal.LoadTerminalDischarge(ctx, n.c, replayLimits)
	require.NoError(t, err)
	if discharge.Covers(end.ResultingUC) || n.journal.BackfillJournalObservation(ctx, n.c, replayLimits, end.ResultingUC, end.ResultingTR) == nil {
		return
	}
	q, rec := n.f.src.record(t, replayEnd-1)
	retain(q, rec)
	require.NoError(t, n.journal.BackfillJournalObservation(ctx, n.c, replayLimits, end.ResultingUC, end.ResultingTR))
}

// retainedWithoutScores is the last block of the committee as builds before the late-follower fix saved it: the certificates of the archived
// record, without the score pairs stored next to them.
func (n *replayNode) retainedWithoutScores(t *testing.T) func(archive.Request, *archive.Record) {
	return func(q archive.Request, rec *archive.Record) {
		bare := *rec
		bare.Extensions = maps.Clone(rec.Extensions)
		delete(bare.Extensions, archive.OriginalQualityPairKey)
		delete(bare.Extensions, archive.ResultingQualityPairKey)
		require.NoError(t, RetainTerminalCandidate(t.Context(), n.journal, n.c, replayLimits, q, &bare, n.f.src.entries[replayEnd-1].ResultingUC))
	}
}

// retainedFromAnotherSource is the last block of the committee from a source that archived it with a later certificate of the same result: the
// root repeats a certificate after a timeout, and a validator keeps the first one it saw.
func (n *replayNode) retainedFromAnotherSource(t *testing.T) func(archive.Request, *archive.Record) {
	return func(q archive.Request, rec *archive.Record) {
		end := n.f.src.entries[replayEnd-1]
		tr := *end.ResultingTR
		uc, repeat := signWiringTR(t, n.f.src.chain, n.f.src.signers[1], end.ResultingUC.InputRecord, &tr, end.ResultingUC.GetRootRoundNumber()+1, 1)
		other := *rec
		var err error
		other.ResultingUC, err = types.Cbor.Marshal(uc)
		require.NoError(t, err)
		other.ResultingTR, err = types.Cbor.Marshal(repeat)
		require.NoError(t, err)
		require.NoError(t, RetainTerminalCandidate(t.Context(), n.journal, n.c, replayLimits, q, &other, end.ResultingUC))
	}
}

// diskState is what a killed node leaves: its files, and the execution client that keeps running.
type diskState struct {
	dir       string
	exec      *restoreExecutorFixture
	installed uint64
	height    uint64
}

func goroutine() string {
	buf := make([]byte, 64)
	return string(bytes.Fields(buf[:runtime.Stack(buf, false)])[1])
}

// recordStates copies the node's files whenever it authenticates a certificate and they have changed since the last copy. That happens between
// most writes; two writes without a certificate check between them give one copy, with both.
func (n *replayNode) recordStates(t *testing.T) func() []diskState {
	t.Helper()
	var states []diskState
	seen := map[[32]byte]bool{}
	// Only the goroutine that writes takes copies: a background check could see a half-written file.
	writer := goroutine()
	take := func() {
		if goroutine() != writer {
			return
		}
		h := sha256.New()
		var files []string
		require.NoError(t, filepath.WalkDir(n.dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			files = append(files, path)
			if filepath.Base(path) == "journal.db" {
				raw, err := os.ReadFile(path)
				h.Write(raw)
				return err
			}
			h.Write([]byte(path)) // archive files are immutable
			return nil
		}))
		id := [32]byte(h.Sum(nil))
		if seen[id] {
			return
		}
		seen[id] = true
		dir := t.TempDir()
		for _, path := range files {
			rel, err := filepath.Rel(n.dir, path)
			require.NoError(t, err)
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, rel), raw, 0o600))
		}
		exec := *n.exec.restoreExecutorFixture
		exec.blocks, exec.parents = maps.Clone(exec.blocks), maps.Clone(exec.parents)
		states = append(states, diskState{dir: dir, exec: &exec, installed: n.epoch.epoch.Load(), height: exec.finalized.Number})
	}
	n.observe = take
	return func() []diskState { take(); n.observe = nil; return states }
}

// A joining node is started again from every copy recordStates took of its replay, below, at and above the committee change. It has to reach the newest block and archive everything by itself each time.
func TestReplayContinuesAfterARestart(t *testing.T) {
	t.Parallel()
	f := newReplayFixture(t)
	same := func(n *replayNode) func(archive.Request, *archive.Record) {
		return func(q archive.Request, rec *archive.Record) {
			require.NoError(t, RetainTerminalCandidate(t.Context(), n.journal, n.c, replayLimits, q, rec, n.f.src.entries[replayEnd-1].ResultingUC))
		}
	}
	noScores := func(n *replayNode) func(archive.Request, *archive.Record) { return n.retainedWithoutScores(t) }
	otherSource := func(n *replayNode) func(archive.Request, *archive.Record) { return n.retainedFromAnotherSource(t) }
	for _, tc := range []struct {
		name        string
		retain      func(*replayNode) func(archive.Request, *archive.Record) // nil: no saved committee change
		publishLate bool
	}{
		{name: "empty joiner"},
		{name: "saved committee change", retain: same},
		{name: "saved by an older build, walk first", retain: noScores, publishLate: true},
		{name: "saved by an older build, publisher first", retain: noScores},
		{name: "saved from another source, walk first", retain: otherSource, publishLate: true},
		{name: "saved from another source, publisher first", retain: otherSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prepare := func(n *replayNode) {
				n.publishLate = tc.publishLate
				if tc.retain == nil {
					require.NoError(t, n.follower().RepairBootstrap(t.Context(), n.journal, replayLimits))
				} else {
					n.epoch.epoch.Store(2)
					n.saveHandoff(t, tc.retain(n))
				}
			}
			n := f.start(t, t.TempDir(), nil, 1)
			states := n.recordStates(t)
			prepare(n)
			err := n.run(t)
			cuts := states()
			n.stop(t)
			require.NoError(t, err, "without a restart")
			reached := map[uint64]int{}
			for i, s := range cuts {
				reached[s.height]++
				again := f.start(t, s.dir, s.exec, s.installed)
				prepare(again) // a start repeats the repair of a saved committee change
				err := again.run(t)
				again.stop(t)
				if err != nil {
					t.Errorf("restart %d of %d, at height %d: %v", i+1, len(cuts), s.height, err)
				}
			}
			t.Logf("%d restarts, by height %v", len(cuts), reached)
		})
	}
}

// The local archive holds another record of a block than the journal gives. Another certified record of the same result is no error: the journal's
// own copy is stored next to it, and with two replicas serving the other one the frontier passes. Anything else stops the block with a message
// that says what to do, and nothing is stored or covered.
func TestJournalCopyAcceptsOnlyAnotherCertifiedRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tc := range map[string]struct {
		change  func(*testing.T, *adoptionHarness, *archive.Record)
		covered uint64
	}{
		"another certificate": {covered: adoptionBlocks},
		"changed companion": {covered: adoptionDiverged - 1, change: func(_ *testing.T, _ *adoptionHarness, r *archive.Record) {
			r.Companion[len(r.Companion)/2] ^= 1
		}},
		"forged certificate": {covered: adoptionDiverged - 1, change: func(_ *testing.T, _ *adoptionHarness, r *archive.Record) {
			r.ResultingUC[len(r.ResultingUC)-3] ^= 1
		}},
		"certificate of another block": {covered: adoptionDiverged - 1, change: func(t *testing.T, h *adoptionHarness, r *archive.Record) {
			_, other := h.replicas[0].record(t, h.replicas[0].indexOf(t, adoptionDiverged+1))
			r.ResultingUC, r.ResultingTR = other.ResultingUC, other.ResultingTR
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newAdoptionHarness(t)
			stored := clone(h.recA)
			if tc.change != nil {
				tc.change(t, h, stored)
			}
			forget(t, h.local, h.qBlock)
			require.NoError(t, h.local.Put(h.qBlock, stored))
			publisher := &Publisher{Journal: h.senderJrnl.store, Context: h.senderJrnl.context, JournalLimits: h.senderJrnl.limits, Archive: h.local, Subject: h.senderJrnl.subject}
			var published, covered error
			for range 6 {
				published = publisher.pass(ctx)
				covered = h.worker().Pass(ctx)
			}
			if tc.change == nil {
				require.NoError(t, published)
				require.NoError(t, covered)
			} else {
				for _, err := range []error{published, covered} {
					require.ErrorIs(t, err, ErrBinding)
					require.ErrorContains(t, err, "block 2")
					require.ErrorContains(t, err, "shard-node restore")
				}
				_, err := h.local.GetExact(h.qBlock, h.digestB)
				require.ErrorIs(t, err, archive.ErrUnavailable)
				require.Nil(t, h.senderEntry(t).Archive)
			}
			require.LessOrEqual(t, h.anchorHeight(t), tc.covered)
			if tc.change == nil {
				require.EqualValues(t, tc.covered, h.anchorHeight(t))
			}
		})
	}
}

// An archive walk meets a block of which the local archive already holds another record. A certified record of the same result is enough for the
// walk: it is kept and nothing is added, however often the block is walked. Any other record stops the walk, and nothing is stored either.
func TestTheWalkAddsNoSecondRecordOfABlock(t *testing.T) {
	t.Parallel()
	const block, top = 3, 6
	for name, damaged := range map[string]bool{"another certificate": false, "changed companion": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPlanFixture(t, top)
			p.serve(t, 1, top)
			q, served := p.f.record(t, block-1)
			held := clone(served)
			if damaged {
				held.Companion[len(held.Companion)/2] ^= 1
			} else {
				result := p.f.entries[block-1].ResultingUC
				uc, tr := signWiring(t, p.f.chain, result.InputRecord, result.InputRecord.RoundNumber+1, result.GetRootRoundNumber()+1)
				var err error
				held.ResultingUC, err = types.Cbor.Marshal(uc)
				require.NoError(t, err)
				held.ResultingTR, err = types.Cbor.Marshal(tr)
				require.NoError(t, err)
			}
			require.NoError(t, p.local.Put(q, held))
			// The walk reads a run of records from the replica, past the block held here.
			for range 3 {
				plan, err := NewArchivePlan(p.genesis, p.hash(top))
				require.NoError(t, err)
				err = p.source.Extend(t.Context(), plan, far())
				require.Equal(t, !damaged, plan.Joined())
				if damaged {
					require.ErrorIs(t, err, ErrArchiveRecoveryUnavailable)
					require.ErrorContains(t, err, fmt.Sprintf("%x", q.BlockHash))
					require.ErrorContains(t, err, "shard-node restore")
				} else {
					require.NoError(t, err)
				}
			}
			_, err := p.local.GetExact(q, mustDigest(t, q, served))
			require.ErrorIs(t, err, archive.ErrUnavailable, "no second record")
			_, err = p.local.GetExact(q, mustDigest(t, q, held))
			require.NoError(t, err, "the first one is untouched")
		})
	}
}

// A source adds score data that is not what the certificate commits to. Its record is not stored, and the next source is asked.
func TestARecordWithWrongScoreDataIsNotStored(t *testing.T) {
	t.Parallel()
	f := newReplayFixture(t)
	q, good := f.src.record(t, replayEnd-1)
	_, other := f.src.record(t, replayEnd-2)
	serve := func(rec *archive.Record) *Server {
		store, err := archive.Open(t.TempDir())
		require.NoError(t, err)
		require.NoError(t, store.Put(q, rec))
		server, err := NewServer(store, f.src.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{"replica"}, DefaultLimits())
		require.NoError(t, err)
		return server
	}
	for _, key := range []string{archive.OriginalQualityPairKey, archive.ResultingQualityPairKey} {
		bad := clone(good)
		bad.Extensions[key] = other.Extensions[key]
		servers := map[peer.ID]*Server{"first": serve(bad), "second": serve(good)}
		host := &sourceHost{route: func(ctx context.Context, id peer.ID, _ int64) (libnetwork.Stream, error, bool) {
			client, end := net.Pipe()
			go func() { defer end.Close(); _ = servers[id].Serve(ctx, end) }()
			return &pipeStream{c: client}, nil, true
		}}
		source := &RecoverySource{Context: f.src.context, Subject: f.src.subject, Host: host, Replicas: []peer.ID{"first", "second"}, Limits: DefaultLimits()}
		_, rec, _, err := source.fetchVerifiedRecord(t.Context(), q)
		require.NoError(t, err)
		require.Equal(t, good.Extensions, rec.Extensions)
		chain, err := source.fetchVerifiedChain(t.Context(), q, [32]byte{}, 4)
		require.NoError(t, err)
		require.Equal(t, good.Extensions, chain[0].rec.Extensions)
		source.Replicas = source.Replicas[:1]
		_, _, _, err = source.fetchVerifiedRecord(t.Context(), q)
		require.ErrorContains(t, err, key)
	}
}

// The last block before a committee change has one certificate from inside the epoch and one the old committee gave at the round of the change.
// Only a record with the first is ordinary history. The journal's record is the one offered to the replicas, so that one decides, whichever
// record the local archive holds first.
func TestTheServingRuleJudgesTheRecordThatIsSent(t *testing.T) {
	t.Parallel()
	d := newDivergenceFixture(t, 3, 2)
	inside, outside := d.replicas[0], d.sender
	q, recInside := inside.record(t, inside.indexOf(t, 2))
	_, recOutside := outside.record(t, outside.indexOf(t, 2))
	change := outside.entries[outside.indexOf(t, 2)].ResultingUC.GetRootRoundNumber()
	require.Less(t, inside.entries[inside.indexOf(t, 2)].ResultingUC.GetRootRoundNumber(), change)
	for name, tc := range map[string]struct {
		journal     *wiringFixture
		first, own  *archive.Record
		wantOffered bool
	}{
		"journal inside, archive outside": {journal: inside, first: recOutside, own: recInside, wantOffered: true},
		"journal outside, archive inside": {journal: outside, first: recInside, own: recOutside},
	} {
		t.Run(name, func(t *testing.T) {
			local, err := archive.Open(t.TempDir())
			require.NoError(t, err)
			require.NoError(t, local.Put(q, tc.first))
			replica, err := archive.Open(t.TempDir())
			require.NoError(t, err)
			server, err := NewServer(replica, tc.journal.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{"replica"}, DefaultLimits())
			require.NoError(t, err)
			host := &sourceHost{route: func(ctx context.Context, _ peer.ID, _ int64) (libnetwork.Stream, error, bool) {
				client, end := net.Pipe()
				go func() { defer end.Close(); _ = server.Serve(ctx, end) }()
				return &pipeStream{c: client}, nil, true
			}}
			rule := &BaseServing{Journal: tc.journal.store, Context: tc.journal.context, Ended: func(uint64) bool { return true }, Ordinary: func(_, round uint64) error {
				if round >= change {
					return errors.New("outside the epoch")
				}
				return nil
			}}
			rule.base.Store(&configuredprogress.RestoreAnchor{Hash: q.BlockHash})
			p := &Publisher{Journal: tc.journal.store, Context: tc.journal.context, JournalLimits: tc.journal.limits, Archive: local, Subject: tc.journal.subject,
				Host: host, Replicas: []peer.ID{"first"}, Limits: DefaultLimits(), ack: make(map[[32]byte]ackSet), replicaCursor: make([]int, 1), replicaProgress: make([]ReplicaProgress, 1),
				Serves: func(q archive.Request, rec *archive.Record) bool { return rule.Serves(t.Context(), q, rec) }}
			require.NoError(t, p.pass(t.Context()))
			require.NoError(t, p.replicaPass(t.Context(), 0))
			_, err = replica.GetExact(q, mustDigest(t, q, tc.own))
			if tc.wantOffered {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, archive.ErrUnavailable)
			}
			_, err = replica.GetExact(q, mustDigest(t, q, tc.first))
			require.ErrorIs(t, err, archive.ErrUnavailable, "the other record is never offered")
			require.Equal(t, tc.wantOffered, p.acknowledgedHeights(tc.journal)[2])
			require.True(t, p.acknowledgedHeights(tc.journal)[1] && p.acknowledgedHeights(tc.journal)[3], "the other blocks are not held back")
		})
	}
}
