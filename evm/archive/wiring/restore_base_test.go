package archivewiring

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	configuredadmission "github.com/unicitynetwork/bft-core/evm/admission/configured"
	configuredprogress "github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-go-base/types"
)

type baseFixture struct {
	*retryRestoreFixture
	chain      *wiringFixture
	n          uint64
	intent     configuredprogress.RestoreCheckpoint
	base       shardnode.BlockRef
	admitted   int
	admitErr   error
	bindingErr error
	// starts are the activation rounds of the fixture's root epochs, as a verified history knows them
	starts map[uint64]uint64
}

// ordinary is RootIntervals.Ordinary over the fixture's epochs.
func (f *baseFixture) ordinary(epoch, round uint64) error {
	start, ok := f.starts[epoch]
	if next, ended := f.starts[epoch+1]; !ok || round < start || ended && round >= next {
		return fmt.Errorf("%w: epoch %d round %d", q3format.ErrOutsideInterval, epoch, round)
	}
	return nil
}

type baseExecutorFixture struct {
	*restoreExecutorFixture
	f *baseFixture
}

func (e baseExecutorFixture) CheckBlockBinding(context.Context, shardnode.Block, shardnode.RoundParams) error {
	return e.f.bindingErr
}

// newBaseFixture is a served chain of eight blocks (epoch 1: 1-3, epoch 2: 4-6, epoch 3: 7-8), an execution client that holds only blocks n-1
// and n, and an empty journal that carries the durable base request for n.
func newBaseFixture(t *testing.T, n uint64, mutate func(*wiringFixture, *types.UnicityCertificate)) *baseFixture {
	t.Helper()
	chain := newWiringFixtureOpts(t, wiringOpts{blocks: 8, epochs: joinerEpochs,
		limits: configuredprogress.JournalLimits{Candidates: 16, Observations: 32, Bytes: 16 << 20}})
	var served func(int, *wiringFixture, *types.UnicityCertificate)
	if mutate != nil {
		served = func(_ int, w *wiringFixture, uc *types.UnicityCertificate) { mutate(w, uc) }
	}
	f := &baseFixture{retryRestoreFixture: serveRetryRestoreFixture(t, chain, 0, fastRetry(300*time.Millisecond), served, nil), chain: chain, n: n}
	require.NoError(t, f.journal.Close())
	for _, e := range chain.entries {
		ref := shardnode.BlockRef{Number: e.Candidate.Number, Hash: e.Candidate.Hash, StateRoot: e.Candidate.StateRoot}
		if ref.Number == n {
			f.base = ref
			f.restore.TipUC, f.restore.TipTR = e.ResultingUC, e.ResultingTR
		}
		if ref.Number == n || ref.Number == n-1 {
			f.executor.blocks[string(ref.Hash)], f.executor.parents[string(ref.Hash)] = ref, e.Candidate.ParentHash
		}
	}
	f.executor.head, f.executor.finalized = f.base, f.base
	chain.epoch.epoch.Store(joinerEpochs(int(n)))
	f.restore.ResumeScope = [32]byte{1}
	executor := baseExecutorFixture{f.executor, f}
	f.restore.Adapter = executor
	f.restore.Base = &CertifiedBase{Executor: executor, Admit: func(context.Context) error { f.admitted++; return f.admitErr }, Ordinary: f.ordinary}
	f.starts = map[uint64]uint64{}
	for _, e := range chain.entries {
		for _, uc := range []*types.UnicityCertificate{e.Candidate.AuthorizingUC, e.ResultingUC} { // the first one of an epoch authorizes its first block
			if epoch := uc.GetRootEpoch(); f.starts[epoch] == 0 {
				f.starts[epoch] = uc.GetRootRoundNumber()
			}
		}
	}
	f.starts[1] = 1
	f.request(t)
	return f
}

// request makes the base request for the current pin durable in a new journal, as the command does before anything else.
func (f *baseFixture) request(t *testing.T) {
	t.Helper()
	intent, err := CertifiedBaseIntent(f.restore.TipUC, f.restore.TipTR, f.restore.ResumeScope)
	require.NoError(t, err)
	f.journalPath = filepath.Join(t.TempDir(), "base.db")
	if dir := os.Getenv("CERTIFIED_BASE_CRASH_DIR"); dir != "" {
		f.journalPath = filepath.Join(dir, "base.db")
	}
	f.intent, err = configuredprogress.CreateCrossEpochRestore(context.Background(), f.journalPath, configuredprogress.Settings{Retain: 16}, f.restore.Context, intent)
	require.NoError(t, err)
	f.journal, err = configuredprogress.OpenConfiguredV2(f.journalPath, configuredprogress.Settings{Retain: 16})
	require.NoError(t, err)
	journal := f.journal
	t.Cleanup(func() { _ = journal.Close() })
	f.restore.Journal = f.journal
	require.NoError(t, f.journal.EnableJournal(context.Background(), f.restore.Context, f.limits))
}

// unfinished: no base, the request is as it was, and an ordinary start refuses the journal.
func (f *baseFixture) unfinished(t *testing.T) {
	t.Helper()
	stored, err := f.journal.RestoreCheckpoint()
	require.NoError(t, err)
	require.Equal(t, f.intent, stored)
	require.ErrorIs(t, f.journal.CheckArchiveRestoreComplete(), configuredprogress.ErrUnavailable)
	image, err := f.journal.LoadJournal(context.Background(), f.restore.Context, f.limits)
	require.NoError(t, err)
	require.Nil(t, image.RestoreBase)
	base, requested, err := f.journal.CertifiedBase()
	require.NoError(t, err)
	require.True(t, requested, "the kind is durable from the request on")
	require.Nil(t, base)
	require.Empty(t, image.Candidates)
	require.Empty(t, image.Observations)
}

func TestCertifiedBaseInstallsTheVerifiedBlock(t *testing.T) {
	t.Parallel()
	for _, n := range []uint64{3, 4, 5} { // inside the genesis epoch, at the first block of an epoch, inside a later epoch
		f := newBaseFixture(t, n, nil)
		ctx := context.Background()
		require.NoError(t, f.restore.Restore(ctx))
		require.Equal(t, 1, f.admitted)
		require.NoError(t, f.journal.CheckArchiveRestoreComplete())
		image, err := f.journal.LoadJournal(ctx, f.restore.Context, f.limits)
		require.NoError(t, err)
		require.Equal(t, n, image.RestoreBase.Height)
		require.Equal(t, image.RestoreBase, image.Restored)
		require.Equal(t, n, image.CoverageBase.Height)
		base, requested, err := f.journal.CertifiedBase()
		require.NoError(t, err)
		require.True(t, requested)
		require.Equal(t, image.RestoreBase, base)
		require.True(t, base.CertifiedBase)
		require.Len(t, image.Candidates, 1)
		require.Equal(t, []byte(f.base.Hash), []byte(image.Candidates[0].Candidate.Hash))
		for _, e := range f.chain.entries {
			_, err = f.local.Get(archive.Request{Context: f.restore.Subject, BlockHash: [32]byte(e.Candidate.Hash)})
			require.Equal(t, e.Candidate.Number == n, err == nil, "only the base itself is archived: block %d", e.Candidate.Number)
		}
		// What others are told: the base as the newest record, and nothing at all for an earlier round (never the base as a first record).
		q, _, err := f.local.GetLatest(archive.RoundRequest{Context: f.restore.Subject, Round: math.MaxUint64})
		require.NoError(t, err)
		require.Equal(t, [32]byte(f.base.Hash), q.BlockHash)
		_, _, err = f.local.GetLatest(archive.RoundRequest{Context: f.restore.Subject, Round: image.Candidates[0].Candidate.Round - 1})
		require.ErrorIs(t, err, archive.ErrUnavailable)
		status, err := ReadOperatorStatus(ctx, f.journal, f.restore.Context, f.limits, f.local, f.restore.Subject, nil, 1, nil, nil, nil)
		require.NoError(t, err)
		require.Equal(t, StartedFromCertifiedBase, status.StartedFrom)
		require.Equal(t, n, status.HistoryFrom)
		require.True(t, status.FollowOnly)
		require.Equal(t, n, status.RestoreBase.Height)
		require.Zero(t, status.Archive.UncoveredBlocks, "blocks below the base are not a backlog of this node")

		// The ordinary recovery starts from it, and its conflict rule is the same as ever.
		recovery := &configuredadmission.ExecutionRecovery{Store: f.journal, Context: f.restore.Context, JournalLimits: f.limits,
			Executor: baseExecutorFixture{f.executor, f}, Gate: shardnode.NewFinalityGate(), Genesis: f.executor.genesis, Limits: configuredadmission.DefaultRecoveryLimits()}
		got, err := recovery.Recover(ctx, nil)
		require.NoError(t, err)
		require.True(t, sameBlockRef(f.base, got))
		ahead := shardnode.BlockRef{Number: n + 1, Hash: bytes.Repeat([]byte{9}, 32), StateRoot: bytes.Repeat([]byte{8}, 32)}
		f.executor.blocks[string(ahead.Hash)], f.executor.parents[string(ahead.Hash)] = ahead, f.base.Hash
		f.executor.head, f.executor.finalized = ahead, ahead
		_, err = recovery.Recover(ctx, nil)
		require.ErrorIs(t, err, configuredadmission.ErrRecoveryConflict, "a client ahead of the base is still a conflict")

		f.executor.head, f.executor.finalized = f.base, f.base
		require.ErrorContains(t, f.restore.Restore(ctx), "empty BFT journal", "no second base")

		// Removing the journal does not make the node a validator: a client that is ahead of an empty journal is a conflict, as ever.
		empty, err := configuredprogress.OpenConfiguredV2(filepath.Join(t.TempDir(), "empty.db"), configuredprogress.Settings{Retain: 16})
		require.NoError(t, err)
		_, _, err = empty.Initialize(ctx, f.restore.Context)
		require.NoError(t, err)
		require.NoError(t, empty.EnableJournal(ctx, f.restore.Context, f.limits))
		recovery.Store = empty
		_, err = recovery.Recover(ctx, nil)
		require.ErrorIs(t, err, configuredadmission.ErrRecoveryConflict)
		require.NoError(t, empty.Close())
	}
}

func TestCertifiedBaseRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ref := func(number uint64, b byte) shardnode.BlockRef {
		return shardnode.BlockRef{Number: number, Hash: bytes.Repeat([]byte{b}, 32), StateRoot: bytes.Repeat([]byte{b}, 32)}
	}
	client := map[string]struct {
		change func(*baseFixture)
		want   string
	}{
		"client at genesis": {func(f *baseFixture) { f.executor.head, f.executor.finalized = f.executor.genesis, f.executor.genesis }, "exactly at the certified block"},
		"client one ahead":  {func(f *baseFixture) { f.executor.head = ref(6, 7) }, "exactly at the certified block"},
		"finality one ahead": {func(f *baseFixture) { f.executor.head, f.executor.finalized = ref(6, 7), ref(6, 7) },
			"exactly at the certified block"},
		"finality behind": {func(f *baseFixture) { f.executor.finalized = ref(4, 7) }, "exactly at the certified block"},
		"another block at the same height": {func(f *baseFixture) { f.executor.head, f.executor.finalized = ref(5, 7), ref(5, 7) },
			"exactly at the certified block"},
		"another state at the block": {func(f *baseFixture) {
			f.executor.head.StateRoot, f.executor.finalized.StateRoot = ref(5, 7).StateRoot, ref(5, 7).StateRoot
		}, "exactly at the certified block"},
		"another state at the parent": {func(f *baseFixture) {
			parent := f.executor.blocks[string(f.executor.parents[string(f.base.Hash)])]
			parent.StateRoot = ref(4, 7).StateRoot
			f.executor.blocks[string(parent.Hash)] = parent
		}, "parent of block 5 differs"},
		"no parent":              {func(f *baseFixture) { delete(f.executor.blocks, string(f.executor.parents[string(f.base.Hash)])) }, "parent of block 5 differs"},
		"admission refused":      {func(f *baseFixture) { f.admitErr = errors.New("another companion") }, "not admitted"},
		"an unusable import":     {func(f *baseFixture) { f.admitErr = engineapi.ErrAdmissionRefused }, "import the block again into a new data directory"},
		"binding refused":        {func(f *baseFixture) { f.bindingErr = errors.New("another root input") }, "root input"},
		"epoch not yet verified": {func(f *baseFixture) { f.chain.epoch.epoch.Store(1) }, "tip pin"},
		"epoch already past":     {func(f *baseFixture) { f.chain.epoch.epoch.Store(3) }, "tip pin"},
		"no admission": {func(f *baseFixture) {
			f.restore.Base = &CertifiedBase{Executor: f.restore.Base.Executor, Ordinary: f.ordinary}
		}, "restart admission"},
		"no intervals": {func(f *baseFixture) {
			f.restore.Base = &CertifiedBase{Executor: f.restore.Base.Executor, Admit: f.restore.Base.Admit}
		}, "intervals"},
	}
	for name, tt := range client {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newBaseFixture(t, 5, nil)
			want, base := *f.executor, f.restore.Base
			parents := map[string]shardnode.BlockRef{}
			for k, v := range f.executor.blocks {
				parents[k] = v
			}
			tt.change(f)
			require.ErrorContains(t, f.restore.Restore(ctx), tt.want)
			f.unfinished(t)
			// the same request, with the cause removed, completes
			f.executor.head, f.executor.finalized, f.executor.blocks = want.head, want.finalized, parents
			f.admitErr, f.bindingErr, f.restore.Base = nil, nil, base
			f.chain.epoch.epoch.Store(2)
			require.NoError(t, f.restore.Restore(ctx))
		})
	}

	clone := func(t *testing.T, uc *types.UnicityCertificate) *types.UnicityCertificate {
		raw, err := types.Cbor.Marshal(uc)
		require.NoError(t, err)
		var out types.UnicityCertificate
		require.NoError(t, types.Cbor.Unmarshal(raw, &out))
		return &out
	}
	for name, change := range map[string]func(*types.UnicityCertificate){
		"too little weight":     func(uc *types.UnicityCertificate) { clear(uc.UnicitySeal.Signatures) },
		"wrong epoch":           func(uc *types.UnicityCertificate) { uc.UnicitySeal.Epoch = 1 },
		"another block":         func(uc *types.UnicityCertificate) { uc.InputRecord.BlockHash = bytes.Repeat([]byte{7}, 32) },
		"another state":         func(uc *types.UnicityCertificate) { uc.InputRecord.Hash = bytes.Repeat([]byte{7}, 32) },
		"another network":       func(uc *types.UnicityCertificate) { uc.UnicitySeal.NetworkID++ },
		"another configuration": func(uc *types.UnicityCertificate) { uc.ShardConfHash = bytes.Repeat([]byte{7}, 32) },
		"another partition":     func(uc *types.UnicityCertificate) { uc.UnicityTreeCertificate.Partition++ },
	} {
		t.Run("pin "+name, func(t *testing.T) {
			t.Parallel()
			f := newBaseFixture(t, 5, nil)
			f.restore.TipUC = clone(t, f.restore.TipUC)
			change(f.restore.TipUC)
			f.request(t)
			require.ErrorContains(t, f.restore.Restore(ctx), "tip pin")
			f.unfinished(t)
			require.Zero(t, f.admitted)
		})
	}

	t.Run("a valid pin of another block", func(t *testing.T) { // everything verifies, but the client holds the state of block 5
		t.Parallel()
		f := newBaseFixture(t, 5, nil)
		for _, e := range f.chain.entries {
			if e.Candidate.Number == 6 {
				f.restore.TipUC, f.restore.TipTR = e.ResultingUC, e.ResultingTR
			}
		}
		f.request(t)
		require.ErrorContains(t, f.restore.Restore(ctx), "exactly at the certified block 6")
		f.unfinished(t)
	})
	t.Run("a served record that differs", func(t *testing.T) {
		t.Parallel()
		f := newBaseFixture(t, 5, func(_ *wiringFixture, uc *types.UnicityCertificate) { uc.InputRecord.SummaryValue = []byte{1} })
		require.ErrorIs(t, f.restore.Restore(ctx), ErrRestore)
		f.unfinished(t)
	})
	t.Run("a pin that certifies no block", func(t *testing.T) {
		t.Parallel()
		f := newBaseFixture(t, 5, nil)
		quiet := *f.restore.TipUC.InputRecord
		quiet.RoundNumber++
		quiet.PreviousHash, quiet.BlockHash = bytes.Clone(quiet.Hash), nil
		f.restore.TipUC, f.restore.TipTR = signWiringEpoch(t, f.chain.chain, f.chain.signers[2], &quiet, quiet.RoundNumber+1, f.restore.TipUC.GetRootRoundNumber()+1, 2)
		f.request(t)
		require.ErrorContains(t, f.restore.Restore(ctx), "does not certify a block")
		f.unfinished(t)
	})
	t.Run("another request", func(t *testing.T) {
		t.Parallel()
		f := newBaseFixture(t, 5, nil)
		f.restore.ResumeScope = [32]byte{2}
		require.ErrorContains(t, f.restore.Restore(ctx), "does not hold this base request")
		f.unfinished(t)
	})
	t.Run("a base over the request of a replay", func(t *testing.T) {
		t.Parallel()
		f := newBaseFixture(t, 5, nil)
		intent, err := CrossEpochRestoreIntent(f.restore.TipUC, f.restore.TipTR, f.restore.ResumeScope)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "replay.db")
		_, err = configuredprogress.CreateCrossEpochRestore(ctx, path, configuredprogress.Settings{Retain: 16}, f.restore.Context, intent)
		require.NoError(t, err)
		replay, err := configuredprogress.OpenConfiguredV2(path, configuredprogress.Settings{Retain: 16})
		require.NoError(t, err)
		defer replay.Close()
		require.NoError(t, replay.EnableJournal(ctx, f.restore.Context, f.limits))
		f.restore.Journal = replay
		require.ErrorContains(t, f.restore.Restore(ctx), "does not hold this base request")
		_, requested, err := replay.CertifiedBase()
		require.NoError(t, err)
		require.False(t, requested)
	})
	t.Run("a replay of the base request", func(t *testing.T) {
		t.Parallel()
		f := newBaseFixture(t, 5, nil)
		f.restore.Base, f.restore.ResumeScope = nil, [32]byte{2}
		require.ErrorContains(t, f.restore.Restore(ctx), "another restore pin")
		f.restore.ResumeScope = [32]byte{1} // the same pin and paths: the request is of another kind
		require.ErrorContains(t, f.restore.Restore(ctx), "another restore pin")
		f.unfinished(t)
	})
}

// A certificate of the old committee from after the next activation is genuine and no ordinary certificate: neither of the block's two
// certificates nor the pin may be one. In a running epoch no activation bounds it, however far the block is from the last one.
func TestCertifiedBaseNeedsCertificatesOfOrdinaryRounds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	entry := func(f *baseFixture, n uint64) configuredprogress.JournalEntry {
		for _, e := range f.chain.entries {
			if e.Candidate.Number == n {
				return e
			}
		}
		t.Fatalf("no block %d", n)
		panic("unreachable")
	}
	// repin is another genuine certificate of block n in its own epoch, some rounds later (a repeat of the same input record)
	repin := func(t *testing.T, f *baseFixture, n, later uint64) uint64 {
		uc := entry(f, n).ResultingUC
		round := uc.GetRootRoundNumber() + later
		f.restore.TipUC, f.restore.TipTR = signWiringEpoch(t, f.chain.chain, f.chain.signers[uc.GetRootEpoch()], uc.InputRecord, n+1, round, uc.GetRootEpoch())
		f.request(t)
		return round
	}
	for name, tt := range map[string]struct {
		n       uint64
		prepare func(*testing.T, *baseFixture)
		want    string // "" is accepted
	}{
		"the authorizing certificate is of the suffix": {5, func(_ *testing.T, f *baseFixture) {
			f.starts[3] = entry(f, 5).Candidate.AuthorizingUC.GetRootRoundNumber()
		}, "authorizing certificate"},
		"the resulting certificate is of the suffix": {5, func(_ *testing.T, f *baseFixture) {
			f.starts[3] = entry(f, 5).ResultingUC.GetRootRoundNumber()
		}, "resulting certificate"},
		"the pin is of the suffix":                 {5, func(t *testing.T, f *baseFixture) { f.starts[3] = repin(t, f, 5, 4) }, "pin"},
		"the pin is of the genesis epoch's suffix": {3, func(t *testing.T, f *baseFixture) { f.starts[2] = repin(t, f, 3, 4) }, "pin"},
		"the pin is the last ordinary round":       {5, func(t *testing.T, f *baseFixture) { f.starts[3] = repin(t, f, 5, 4) + 1 }, ""},
		"a round before the epoch":                 {5, func(_ *testing.T, f *baseFixture) { f.starts[2] = entry(f, 5).ResultingUC.GetRootRoundNumber() + 1 }, "authorizing certificate"},
		"the middle of a running epoch":            {5, func(t *testing.T, f *baseFixture) { delete(f.starts, 3); repin(t, f, 5, 1<<40) }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newBaseFixture(t, tt.n, nil)
			tt.prepare(t, f)
			err := f.restore.Restore(ctx)
			if tt.want == "" {
				require.NoError(t, err)
				require.NoError(t, f.journal.CheckArchiveRestoreComplete())
				return
			}
			require.ErrorIs(t, err, q3format.ErrOutsideInterval)
			require.ErrorContains(t, err, "the "+tt.want+" of the base")
			f.unfinished(t)
			_, err = f.local.Get(archive.Request{Context: f.restore.Subject, BlockHash: [32]byte(f.base.Hash)})
			require.ErrorIs(t, err, archive.ErrUnavailable, "a refused record is not retained")
		})
	}
}

// A record of the block with a certificate from after the pin cannot be the base's. It hides no other source's record, neither on the way here nor
// when an earlier run has left it in the local archive.
func TestCertifiedBasePassesOverARecordWithALaterCertificate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	late := func(f *wiringFixture, uc *types.UnicityCertificate) *types.UnicityCertificate {
		out, _ := signWiringEpoch(t, f.chain, f.signers[uc.GetRootEpoch()], uc.InputRecord, 6, uc.GetRootRoundNumber()+4, uc.GetRootEpoch())
		return out
	}
	for _, where := range []string{"the first source", "the local archive"} {
		t.Run(where, func(t *testing.T) {
			t.Parallel()
			first := true
			f := newBaseFixture(t, 5, func(w *wiringFixture, uc *types.UnicityCertificate) {
				if where == "the first source" && first && uc.GetRoundNumber() == 5 { // the sources are filled one after the other
					first, *uc = false, *late(w, uc)
				}
			})
			q := archive.Request{Context: f.restore.Subject, BlockHash: [32]byte(f.base.Hash)}
			want, err := f.stores[1].Get(q)
			require.NoError(t, err)
			if where == "the local archive" {
				rec := *want
				rec.ResultingUC, err = types.Cbor.Marshal(late(f.chain, f.restore.TipUC))
				require.NoError(t, err)
				require.NoError(t, f.local.Put(q, &rec))
			} else {
				require.False(t, first)
			}
			require.NoError(t, f.restore.Restore(ctx))
			require.NoError(t, f.journal.CheckArchiveRestoreComplete())
			digest, err := archive.ManifestDigest(q, want)
			require.NoError(t, err)
			_, err = f.local.GetExact(q, digest)
			require.NoError(t, err, "the base's own record is retained")
		})
	}
}

// countedReplicas replaces the fixture's replicas by two whose stores hold the chain up to N, with receipt lists or without, and counts the records that
// are offered to them.
func (f *baseFixture) countedReplicas(t *testing.T, receipts bool) ([]*archive.Store, *atomic.Int64) {
	t.Helper()
	ctx := context.Background()
	stores, offered := make([]*archive.Store, 2), new(atomic.Int64)
	for i := range stores {
		var err error
		stores[i], err = archive.Open(t.TempDir())
		require.NoError(t, err)
		for _, e := range f.chain.entries {
			if e.Candidate.Number > f.n {
				continue
			}
			q, rec, err := FromJournal(ctx, f.chain.context, f.chain.subject, nil, e)
			require.NoError(t, err)
			if !receipts {
				rec = withoutReceipts(rec)
			}
			require.NoError(t, stores[i].Put(q, rec))
		}
		server, err := NewServer(stores[i], f.chain.subject, func(context.Context, archive.Request, *archive.Record) error { offered.Add(1); return nil }, []peer.ID{f.senderID}, DefaultLimits())
		require.NoError(t, err)
		replica := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
		server.Register(ctx, replica)
		f.host.EvidenceHost.(*network.Peer).Network().Peerstore().AddAddrs(replica.ID(), replica.MultiAddresses(), peerstore.PermanentAddrTTL)
		f.restore.Replicas[i] = replica.ID()
	}
	return stores, offered
}

// receiptExecutor is an execution client that answers for the receipts of the fixture's empty blocks.
type receiptExecutor struct{ baseExecutorFixture }

func (receiptExecutor) GetBlockReceipts(context.Context, [32]byte) ([][]byte, error) {
	return [][]byte{}, nil
}

// A record without its receipt list is completed here. It reaches the replicas only after it was checked, and a base's not at all: a replica
// would serve it without this node's rule.
func TestARefusedRecordReachesNoReplica(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tt := range map[string]struct{ receipts, replay, refused, seatless bool }{
		"base, complete record, refused":       {receipts: true, refused: true},
		"base, completed here, refused":        {refused: true},
		"base, complete record, accepted":      {receipts: true},
		"base, completed here, accepted":       {},
		"replay, complete record, refused":     {receipts: true, replay: true, refused: true},
		"replay, completed here, refused":      {replay: true, refused: true},
		"replay, completed here, backfills it": {replay: true},
		"seatless replay, completed locally":   {replay: true, seatless: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newBaseFixture(t, 5, nil)
			stores, offered := f.countedReplicas(t, tt.receipts)
			f.restore.Adapter = receiptExecutor{baseExecutorFixture{f.executor, f}}
			q := archive.Request{Context: f.restore.Subject, BlockHash: [32]byte(f.base.Hash)}
			if tt.replay {
				f.restore.Base = nil
				if tt.seatless {
					host, err := NewPeerGatedHost(f.restore.Host, f.restore.Limits.PerPeer)
					require.NoError(t, err)
					host.SetPublicationAllowed(func() bool { return false })
					f.restore.Host = host
				}
				if tt.refused {
					for _, e := range f.chain.entries {
						if e.Candidate.Number == 1 {
							f.restore.TipUC = e.ResultingUC // the record is of a later epoch than this pin
						}
					}
				}
				_, rec, _, _, _, _, err := f.restore.fetchCheckedOnce(ctx, q.BlockHash)
				if tt.refused {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
					require.True(t, archive.HasReceiptList(rec))
				}
			} else {
				if tt.refused {
					f.starts[3] = f.restore.TipUC.GetRootRoundNumber()
				}
				err := f.restore.Restore(ctx)
				if tt.refused {
					require.ErrorIs(t, err, q3format.ErrOutsideInterval)
					f.unfinished(t)
				} else {
					require.NoError(t, err)
					_, err = f.local.GetReceiptComplete(q)
					require.NoError(t, err)
				}
			}
			backfilled := tt.replay && !tt.refused && !tt.seatless
			if !backfilled {
				require.Zero(t, offered.Load())
			}
			for _, store := range stores {
				_, err := store.GetReceiptComplete(q)
				require.Equal(t, tt.receipts || backfilled, err == nil)
			}
		})
	}
}

// While the base's epoch runs, as far as the node knows, its record may still turn out to be handoff evidence. It is served once a later state of
// the same epoch or the authenticated handoff shows that it is ordinary history, and never if the handoff shows the opposite.
func TestTheBasesRecordIsServedOnceItIsKnownToBeOrdinary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newBaseFixture(t, 5, nil)
	q := archive.Request{Context: f.restore.Subject, BlockHash: [32]byte(f.base.Hash)}
	other := archive.Request{Context: f.restore.Subject, BlockHash: [32]byte{1}}
	rec, err := f.stores[0].Get(q)
	require.NoError(t, err)
	delete(f.starts, 3)
	serving := func() *BaseServing { // as after a restart: nothing is remembered
		return &BaseServing{Journal: f.journal, Context: f.restore.Context, Ended: func(epoch uint64) bool { return f.starts[epoch+1] != 0 }, Ordinary: f.ordinary}
	}
	require.False(t, serving().Serves(ctx, q, rec), "no base yet")
	require.False(t, serving().Serves(ctx, other, rec), "no base yet")
	require.NoError(t, f.restore.Restore(ctx))
	require.False(t, serving().Serves(ctx, q, rec))
	require.True(t, serving().Serves(ctx, other, rec), "only the base is withheld")

	digest, err := archive.ManifestDigest(q, rec)
	require.NoError(t, err)
	server, err := NewServer(f.local, f.restore.Subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{f.senderID}, DefaultLimits())
	require.NoError(t, err)
	s := serving()
	server.SetServes(func(q archive.Request, rec *archive.Record) bool { return s.Serves(ctx, q, rec) })
	holder := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	server.Register(ctx, holder)
	f.host.EvidenceHost.(*network.Peer).Network().Peerstore().AddAddrs(holder.ID(), holder.MultiAddresses(), peerstore.PermanentAddrTTL)
	reads := func() (got []bool) {
		_, err := Fetch(ctx, f.host, holder.ID(), q, DefaultLimits())
		got = append(got, err == nil)
		_, err = FetchExact(ctx, f.host, holder.ID(), q, digest, DefaultLimits())
		got = append(got, err == nil)
		_, _, err = FetchLatest(ctx, f.host, holder.ID(), archive.RoundRequest{Context: f.restore.Subject, Round: math.MaxUint64}, DefaultLimits())
		return append(got, err == nil)
	}
	require.Equal(t, []bool{false, false, false}, reads())

	start := f.restore.TipUC.GetRootRoundNumber()
	f.starts[3] = start
	require.False(t, serving().Serves(ctx, q, rec), "the handoff came first: the certificate is of the suffix")
	f.starts[3] = start + 1
	require.True(t, serving().Serves(ctx, q, rec), "the certificate's round is inside its ended epoch")
	require.Equal(t, []bool{true, true, true}, reads())
	delete(f.starts, 3)

	// the publisher follows the same rule: what it gives to a replica is served there
	_, offered := f.countedReplicas(t, true)
	publisher := &Publisher{Journal: f.journal, Context: f.restore.Context, JournalLimits: f.restore.JournalLimits, Archive: f.local, Subject: f.restore.Subject,
		Host: f.host, Replicas: f.restore.Replicas, Limits: DefaultLimits(), ack: make(map[[32]byte]ackSet),
		Serves: func(q archive.Request, rec *archive.Record) bool { return s.Serves(ctx, q, rec) }}
	publish := func() int64 {
		for i := range publisher.Replicas {
			require.NoError(t, publisher.replicaPass(ctx, i))
		}
		return offered.Load()
	}
	require.Zero(t, publish(), "the base is provisional")
	f.starts[3] = start
	require.Zero(t, publish(), "the certificate is of the suffix")
	f.starts[3] = start + 1
	require.EqualValues(t, 2, publish())
	delete(f.starts, 3)

	observe := func(ir *types.InputRecord, assigned, round uint64) {
		t.Helper()
		uc, tr := signWiringEpoch(t, f.chain.chain, f.chain.signers[2], ir, assigned, round, 2)
		o, err := rootinput.AuthenticateObservationV2(ctx, f.restore.Context.Observation, uc, tr)
		require.NoError(t, err)
		prepared, _, err := f.journal.PrepareObservation(ctx, f.restore.Context, o)
		require.NoError(t, err)
		_, _, err = f.journal.CommitObservation(prepared)
		require.NoError(t, err)
	}
	observe(f.restore.TipUC.InputRecord, 6, start+1)
	require.False(t, serving().Serves(ctx, q, rec), "a repeat of the same state says nothing about the epoch")
	next := *f.restore.TipUC.InputRecord
	next.RoundNumber, next.PreviousHash, next.Hash, next.BlockHash = next.RoundNumber+1, next.Hash, bytes.Repeat([]byte{6}, 32), bytes.Repeat([]byte{7}, 32)
	observe(&next, 7, start+2)
	require.True(t, serving().Serves(ctx, q, rec), "a later state of the same epoch was certified")
}

// The base names its record as complete, so it waits until the record is durable: also when an earlier run published it, could not sync the
// directory, and left it readable.
func TestCertifiedBaseWaitsForADurableRecord(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	ctx := context.Background()
	f := newBaseFixture(t, 5, nil)
	// A run that ends before the commit shows where the record goes. Then that directory takes files and cannot be opened, so not synced either.
	f.journal.SetFaultHook(func(point string) error {
		if point == "before-replayed-tip-commit" {
			return errRestoreInterrupted
		}
		return nil
	})
	require.ErrorIs(t, f.restore.Restore(ctx), errRestoreInterrupted)
	var stored string
	require.NoError(t, archive.StoredNames(f.archivePath, 8, func(names []string) error { stored = names[0]; return nil }))
	path := filepath.Join(f.archivePath, filepath.FromSlash(stored))
	require.NoError(t, os.Remove(path))
	f.reopenRestoreStores(t)
	require.NoError(t, os.Chmod(filepath.Dir(path), 0o300))
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o700) })

	require.ErrorContains(t, f.restore.Restore(ctx), "retaining the base record")
	f.unfinished(t)
	require.FileExists(t, path, "published, not synced")
	_, err := f.local.Get(archive.Request{Context: f.restore.Subject, BlockHash: [32]byte(f.base.Hash)})
	require.NoError(t, err, "and readable")
	for range 2 { // in the same process and, with a new store, as in the next one
		f.host.failures = -1
		require.ErrorContains(t, f.restore.Restore(ctx), "retaining the base record", "a readable record is not yet a durable one")
		f.unfinished(t)
		f.reopenRestoreStores(t)
	}
	require.NoError(t, os.Chmod(filepath.Dir(path), 0o700))
	require.NoError(t, f.restore.Restore(ctx))
	require.NoError(t, f.journal.CheckArchiveRestoreComplete())
}

// The archive itself says that it has no history below the base, before it holds any record: in every copy, with the node gone.
func TestACertifiedBasesArchiveIsMarkedBeforeItsRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newBaseFixture(t, 5, nil)
	marked := func() bool {
		partial, err := archive.PartialHistory(f.archivePath)
		require.NoError(t, err)
		return partial
	}
	require.False(t, marked())
	stop := errors.New("stopped before the record")
	f.local.Fault = func(string) error {
		require.True(t, marked())
		return stop
	}
	require.ErrorContains(t, f.restore.Restore(ctx), stop.Error())
	f.unfinished(t)
	f.local.Fault = nil
	require.NoError(t, f.restore.Restore(ctx))
	require.True(t, marked())
	_, err := seed.Export(seed.ExportInput{ArchiveDir: f.archivePath}, filepath.Join(t.TempDir(), "seed"), false)
	require.ErrorIs(t, err, seed.ErrSeed)
	require.ErrorContains(t, err, "certified base")
}

// A crash at the last moment leaves the request, and the same request completes; a refused transaction leaves no part of the base.
func TestCertifiedBaseInterruptedBeforeTheCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newBaseFixture(t, 5, nil)
	f.journal.SetFaultHook(func(point string) error {
		if point == "before-replayed-tip-commit" {
			return errRestoreInterrupted
		}
		return nil
	})
	require.ErrorIs(t, f.restore.Restore(ctx), errRestoreInterrupted)
	f.unfinished(t)
	f.reopenRestoreStores(t)
	f.unfinished(t)
	f.host.failures = -1 // the record is already here
	require.NoError(t, f.restore.Restore(ctx))
	require.NoError(t, f.journal.CheckArchiveRestoreComplete())
	checkpoint, anchor, err := configuredprogress.ReadArchiveRestoreState(f.copyJournal(t))
	require.NoError(t, err)
	require.True(t, checkpoint.MatchesRequest(f.intent) && checkpoint.Finalizing)
	require.Equal(t, checkpoint.Target, anchor.Hash)
}

func (f *baseFixture) copyJournal(t *testing.T) string {
	t.Helper()
	require.NoError(t, f.journal.Close())
	return f.journalPath
}

// A process killed inside the base transaction, right before its commit, leaves the request and no part of the base; killed right after the
// commit, it leaves the finished base. The journal is read as the command reads it at the next start.
func TestCertifiedBaseSurvivesSIGKILLAroundTheCommit(t *testing.T) {
	t.Parallel()
	for _, point := range []string{"before-commit", "after-commit"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestCertifiedBaseCrashChild$", "-test.count=1")
			cmd.Env = append(os.Environ(), "CERTIFIED_BASE_CRASH_POINT="+point, "CERTIFIED_BASE_CRASH_DIR="+dir)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			require.True(t, errors.As(err, &exit) && exit.ProcessState.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL, "the child was not killed: %v\n%s", err, out)
			checkpoint, anchor, err := configuredprogress.ReadArchiveRestoreState(filepath.Join(dir, "base.db"))
			require.NoError(t, err)
			require.True(t, checkpoint.CertifiedBase)
			journal, err := configuredprogress.OpenConfiguredV2(filepath.Join(dir, "base.db"), configuredprogress.Settings{Retain: 16})
			require.NoError(t, err)
			defer journal.Close()
			if point == "before-commit" {
				require.Nil(t, anchor)
				require.Zero(t, checkpoint.Target)
				require.False(t, checkpoint.Finalizing)
				require.ErrorIs(t, journal.CheckArchiveRestoreComplete(), configuredprogress.ErrUnavailable)
				return
			}
			require.True(t, anchor.CertifiedBase)
			require.EqualValues(t, 5, anchor.Height)
			require.Equal(t, anchor.Hash, checkpoint.Target)
			require.NoError(t, journal.CheckArchiveRestoreComplete())
		})
	}
}

func TestCertifiedBaseCrashChild(t *testing.T) {
	point := os.Getenv("CERTIFIED_BASE_CRASH_POINT")
	if point == "" {
		return
	}
	f := newBaseFixture(t, 5, nil)
	if point == "before-commit" {
		f.journal.SetFaultHook(func(at string) error {
			if at == "before-replayed-tip-commit" {
				killSelf(t)
			}
			return nil
		})
	}
	require.NoError(t, f.restore.Restore(context.Background()))
	killSelf(t)
}
