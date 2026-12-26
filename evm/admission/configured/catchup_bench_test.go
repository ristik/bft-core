package configuredadmission

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-go-base/types"
)

// catchUpBenchExecutor is the execution client stand-in: every Verify waits delay before the fake executor's work.
type catchUpBenchExecutor struct {
	*replayExecutor
	delay    time.Duration
	wait     time.Duration
	verifies int
}

func (e *catchUpBenchExecutor) Verify(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error) {
	if e.delay > 0 {
		start := time.Now()
		time.Sleep(e.delay)
		e.wait += time.Since(start)
	}
	e.verifies++
	return e.replayExecutor.Verify(ctx, b, p)
}

type catchUpBenchFixture struct {
	chain      []benchBlock
	journalCtx configuredprogress.Context
	limits     configuredprogress.JournalLimits
	refs       []shardnode.BlockRef
	anchor     shardnode.BlockRef
	bootUC     *types.UnicityCertificate
	bootTR     *certification.TechnicalRecord
	served     JournalProvider
	provider   *configuredprogress.Store
}

type benchBlock struct {
	candidate configuredprogress.JournalCandidate
	uc        *types.UnicityCertificate
	tr        *certification.TechnicalRecord
	ref       shardnode.BlockRef
}

func newCatchUpBenchFixture(t *testing.T, blocks int) *catchUpBenchFixture {
	t.Helper()
	chain, _, journalCtx, _ := adapterFixtureBlocks(t, blocks)
	providerLimits := configuredprogress.JournalLimits{Candidates: 256, Observations: 512, Bytes: 128 << 20}
	provider, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/provider.db", configuredprogress.Settings{Retain: 8})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, provider.Close()) })
	_, _, err = provider.Initialize(context.Background(), journalCtx)
	require.NoError(t, err)
	require.NoError(t, provider.EnableJournal(context.Background(), journalCtx, providerLimits))
	boot, bootTR := journalBootstrap(t, chain)
	admitPeerObservation(t, provider, journalCtx, boot, bootTR)
	fx := &catchUpBenchFixture{journalCtx: journalCtx, limits: providerLimits, bootUC: boot, bootTR: bootTR}
	fx.refs = make([]shardnode.BlockRef, blocks+1)
	fx.chain = make([]benchBlock, blocks+1)
	for i, b := range chain.Blocks {
		fx.refs[i] = shardnode.BlockRef{Number: b.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes()}
	}
	uc := []*types.UnicityCertificate{boot}
	tr := []*certification.TechnicalRecord{bootTR}
	for i := 1; i <= blocks; i++ {
		u, r := signPeerBlock(t, chain, i)
		uc, tr = append(uc, u), append(tr, r)
	}
	for i := 1; i <= blocks; i++ {
		b, prev := chain.Blocks[i], chain.Blocks[i-1]
		candidate := configuredprogress.JournalCandidate{Round: b.Round, Number: b.Number, ParentNumber: prev.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: prev.Hash.Bytes(), ParentState: prev.StateRoot.Bytes(), Raw: []byte{byte(i)}, AuthorizingUC: uc[i-1], AuthorizingTR: tr[i-1]}
		require.NoError(t, provider.PutJournalCandidate(context.Background(), journalCtx, providerLimits, candidate))
		admitPeerObservation(t, provider, journalCtx, uc[i], tr[i])
		fx.chain[i] = benchBlock{candidate: candidate, uc: uc[i], tr: tr[i], ref: fx.refs[i]}
	}
	fx.anchor = fx.refs[1]
	fx.served = JournalProvider{Store: provider, Context: journalCtx, Limits: providerLimits}
	return fx
}

func (fx *catchUpBenchFixture) fetch(t *testing.T, target shardnode.BlockRef) ([]shardnode.JournalFetchEntry, time.Duration) {
	t.Helper()
	start := time.Now()
	entries, err := fx.served.FetchJournal(context.Background(), shardnode.JournalFetchRequest{TargetHash: target.Hash, AfterHash: fx.anchor.Hash})
	fetchTook := time.Since(start)
	require.NoError(t, err)
	return entries, fetchTook
}

func (fx *catchUpBenchFixture) freshStore(t *testing.T) (*configuredprogress.Store, configuredprogress.JournalLimits) {
	t.Helper()
	limits := configuredprogress.JournalLimits{Candidates: 128, Observations: 256, Bytes: 64 << 20}
	store, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/returning.db", configuredprogress.Settings{Retain: 8})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	_, _, err = store.Initialize(context.Background(), fx.journalCtx)
	require.NoError(t, err)
	require.NoError(t, store.EnableJournal(context.Background(), fx.journalCtx, limits))
	admitPeerObservation(t, store, fx.journalCtx, fx.bootUC, fx.bootTR)
	// The returning node holds block 1; the page starts at block 2.
	require.NoError(t, store.PutJournalCandidate(context.Background(), fx.journalCtx, limits, fx.chain[1].candidate))
	admitPeerObservation(t, store, fx.journalCtx, fx.chain[1].uc, fx.chain[1].tr)
	return store, limits
}

func (fx *catchUpBenchFixture) recovery(t *testing.T, store *configuredprogress.Store, limits configuredprogress.JournalLimits, entries []shardnode.JournalFetchEntry, advance bool, exec RecoveryExecutor) *ExecutionRecovery {
	t.Helper()
	known := map[string]bool{string(fx.refs[0].Hash): true, string(fx.refs[1].Hash): true}
	var executor RecoveryExecutor = exec
	if exec == nil {
		executor = &replayExecutor{head: fx.anchor, finalized: fx.anchor, refs: fx.refs, known: known}
	}
	return &ExecutionRecovery{Store: store, Context: fx.journalCtx, JournalLimits: limits, Gate: shardnode.NewFinalityGate(), Genesis: fx.refs[0], Executor: executor,
		Limits: RecoveryLimits{Blocks: 64, Bytes: 64 << 20, Deadline: 2 * time.Minute, Retries: 0}}
}

// TestCatchUpPageCost measures admitting one page of 64 fetched blocks in process, with the journal on disk and a
// stand-in execution client that waits 60 ms per Verify. It prints the share of fetching, certificate checks,
// execution-client waits, journal writes and other work. Skipped unless CATCHUP_BENCH is set.
func TestCatchUpPageCost(t *testing.T) {
	if os.Getenv("CATCHUP_BENCH") == "" {
		t.Skip("set CATCHUP_BENCH=1")
	}
	const pageBlocks = 64
	fx := newCatchUpBenchFixture(t, pageBlocks+1)
	entries, fetchTook := fx.fetch(t, fx.refs[pageBlocks+1])
	require.Len(t, entries, pageBlocks)

	// Actual page admission through admitFetched.
	{
		store, limits := fx.freshStore(t)
		exec := &catchUpBenchExecutor{replayExecutor: &replayExecutor{head: fx.anchor, finalized: fx.anchor, refs: fx.refs, known: map[string]bool{string(fx.refs[0].Hash): true, string(fx.refs[1].Hash): true}}, delay: 60 * time.Millisecond}
		r := fx.recovery(t, store, limits, entries, false, exec)
		start := time.Now()
		require.NoError(t, r.admitFetched(context.Background(), fx.anchor, fx.refs[pageBlocks+1].Hash, entries, false, "archive_catchup"))
		total := time.Since(start)
		t.Logf("RESULT actual total=%.1fms fetch=%.1fms execWait=%.1fms verifies=%d", ms(total), ms(fetchTook), ms(exec.wait), exec.verifies)
	}

	// Phase breakdown by running the same admission steps with timers around each part.
	{
		store, limits := fx.freshStore(t)
		exec := &catchUpBenchExecutor{replayExecutor: &replayExecutor{head: fx.anchor, finalized: fx.anchor, refs: fx.refs, known: map[string]bool{string(fx.refs[0].Hash): true, string(fx.refs[1].Hash): true}}, delay: 60 * time.Millisecond}
		r := fx.recovery(t, store, limits, entries, false, exec)
		ctx := context.Background()
		parent := fx.anchor
		f, err := r.Executor.Finalized(ctx)
		require.NoError(t, err)
		var verifyTook, journalTook, otherTook time.Duration
		var fetched []configuredprogress.FetchedJournalEntry
		startAll := time.Now()
		for _, e := range entries {
			b := e.Block
			verifyStart := time.Now()
			_, _, err := r.verifyFetched(ctx, parent, e)
			verifyTook += time.Since(verifyStart)
			require.NoError(t, err)
			candidate := configuredprogress.JournalCandidate{Round: e.Round, Number: b.Number, ParentNumber: parent.Number, Hash: b.Hash, StateRoot: b.StateRoot, ParentHash: b.ParentHash, ParentState: e.ParentState, Raw: b.Raw, BlockSize: b.BlockSize, StateSize: b.StateSize, AuthorizingUC: e.AuthorizingUC, AuthorizingTR: e.AuthorizingTR}
			fetched = append(fetched, configuredprogress.FetchedJournalEntry{Candidate: candidate, ResultUC: e.ResultingUC, ResultTR: e.ResultingTR})

			otherStart := time.Now()
			ref := shardnode.BlockRef{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot}
			if b.Number <= f.Number {
				parent = ref
			} else {
				parent, err = r.move(ctx, ref, f, false)
				require.NoError(t, err)
			}
			otherTook += time.Since(otherStart)
		}
		journalStart := time.Now()
		require.NoError(t, store.CommitFetchedPage(ctx, fx.journalCtx, limits, fetched, false))
		journalTook = time.Since(journalStart)
		total := time.Since(startAll)
		wait := exec.wait
		sig := verifyTook - wait
		t.Logf("RESULT breakdown total=%.1fms fetch=%.1fms signature+binding=%.1fms execWait=%.1fms journal=%.1fms other=%.1fms",
			ms(total+fetchTook), ms(fetchTook), ms(sig), ms(wait), ms(journalTook), ms(otherTook))
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
