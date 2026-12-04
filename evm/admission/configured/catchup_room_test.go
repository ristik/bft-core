package configuredadmission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
	"github.com/unicitynetwork/bft-go-base/types"
)

func signStallCertificate(t *testing.T, c *certifiedchain.Chain, ir *types.InputRecord, next, rootRound uint64) (*types.UnicityCertificate, *certification.TechnicalRecord) {
	t.Helper()
	tr := certifiedchain.Technical(next - 1)
	tr.Round = next
	uc := c.Certify(c.Signer, ir, tr, rootRound)
	uc.UnicitySeal.NetworkID = 3
	uc.UnicitySeal.Signatures = nil
	v, err := c.Signer.Verifier()
	require.NoError(t, err)
	pk, err := v.MarshalPublicKey()
	require.NoError(t, err)
	id, err := network.NodeIDFromPublicKeyBytes(pk)
	require.NoError(t, err)
	require.NoError(t, uc.UnicitySeal.Sign(id.String(), c.Signer))
	return uc, tr
}

// bft-core#1019 (review of #1021): a node that went through a long stall at one height holds, below the journal bounds, dead proposals for
// that height and repeat certificates of its parent. When it returns as its peers certify the height, the catch-up checks for room before it
// inserts anything, so no at-bound eviction can run, and the frontier cannot pass the stall's height without the blocks being fetched. The
// room check must first free the superseded history against durable progress.
func TestCatchUpRoomFreesStallHistoryBelowTheBounds(t *testing.T) {
	ctx := context.Background()
	chain, _, jc, _ := adapterFixtureBlocks(t, 1)
	limits := configuredprogress.JournalLimits{Candidates: 16, Observations: 24, Bytes: 64 << 20} // catch-up headroom 4
	store, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 8})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	_, _, err = store.Initialize(ctx, jc)
	require.NoError(t, err)
	require.NoError(t, store.EnableJournal(ctx, jc, limits))
	boot, bootTR := journalBootstrap(t, chain)
	admitPeerObservation(t, store, jc, boot, bootTR)
	b1, b0 := chain.Blocks[1], chain.Blocks[0]
	require.NoError(t, store.PutJournalCandidate(ctx, jc, limits, configuredprogress.JournalCandidate{Round: b1.Round, Number: 1, ParentNumber: 0, Hash: b1.Hash.Bytes(),
		StateRoot: b1.StateRoot.Bytes(), ParentHash: b0.Hash.Bytes(), ParentState: b0.StateRoot.Bytes(), Raw: []byte{1}, AuthorizingUC: boot, AuthorizingTR: bootTR}))
	uc1, tr1 := signPeerBlock(t, chain, 1)
	admitPeerObservation(t, store, jc, uc1, tr1)

	// The stall at height 2: every round's proposal fails and the root repeats block 1's certificate.
	type pair struct {
		uc *types.UnicityCertificate
		tr *certification.TechnicalRecord
	}
	auths := map[uint64]pair{tr1.Round: {uc1, tr1}}
	dead := func(round uint64, tag byte) configuredprogress.JournalCandidate {
		a := auths[round]
		return configuredprogress.JournalCandidate{Round: round, Number: 2, ParentNumber: 1, Hash: bytes.Repeat([]byte{tag}, 32), StateRoot: bytes.Repeat([]byte{tag ^ 0xff}, 32),
			ParentHash: b1.Hash.Bytes(), ParentState: b1.StateRoot.Bytes(), Raw: []byte{tag}, AuthorizingUC: a.uc, AuthorizingTR: a.tr}
	}
	round, rootRound := tr1.Round, uc1.GetRootRoundNumber()+1
	for i := 0; i < 18; i++ {
		require.NoError(t, store.PutJournalCandidate(ctx, jc, limits, dead(round, byte(0x20+i))))
		u, r := signStallCertificate(t, chain, uc1.InputRecord, round+1, rootRound)
		admitPeerObservation(t, store, jc, u, r)
		round++
		rootRound++
		auths[round] = pair{u, r}
	}
	// Late copies of earlier rounds' proposals (as a node restarted from a journal written before #1019 holds them).
	for r := tr1.Round; r < tr1.Round+12; r++ {
		require.NoError(t, store.PutJournalCandidate(ctx, jc, limits, dead(r, byte(0x80+r))))
	}
	image, err := store.LoadJournal(ctx, jc, limits)
	require.NoError(t, err)
	require.Len(t, image.Candidates, 13, "block 1 and 12 dead proposals, all below the candidate bound")
	require.Len(t, image.Observations, 20, "bootstrap, block 1 and 18 repeats, all below the observation bound")

	r := &ExecutionRecovery{Store: store, Context: jc, JournalLimits: limits}
	room, err := r.catchUpRoom(ctx, 1)
	require.NoError(t, err)
	require.True(t, room, "the catch-up gets room once the stall's superseded history is freed")
	image, err = store.LoadJournal(ctx, jc, limits)
	require.NoError(t, err)
	require.Len(t, image.Candidates, 1, "only the certified block 1 is left")
	require.True(t, image.Candidates[0].Certified)
	require.Len(t, image.Observations, 3, "bootstrap, block 1's association and the newest repeat")
	require.Equal(t, rootRound-1, image.Observations[2].UC.GetRootRoundNumber())

	// The node then admits the certificate of height 2 that its peers produced.
	b2 := chain.Executed(b1, round, rootRound)
	require.NoError(t, store.PutJournalCandidate(ctx, jc, limits, configuredprogress.JournalCandidate{Round: round, Number: 2, ParentNumber: 1, Hash: b2.Hash.Bytes(),
		StateRoot: b2.StateRoot.Bytes(), ParentHash: b1.Hash.Bytes(), ParentState: b1.StateRoot.Bytes(), Raw: []byte{2}, AuthorizingUC: auths[round].uc, AuthorizingTR: auths[round].tr}))
	u2, r2 := signStallCertificate(t, chain, &types.InputRecord{Version: 1, RoundNumber: round, Hash: b2.StateRoot.Bytes(), PreviousHash: b1.StateRoot.Bytes(), SummaryValue: []byte{},
		Timestamp: 1_700_000_000 + round, BlockHash: b2.Hash.Bytes()}, round+1, rootRound)
	admitPeerObservation(t, store, jc, u2, r2)
	_, err = store.LoadJournal(ctx, jc, limits)
	require.NoError(t, err)
}

// planOnce is an archive catch-up whose walk is counted: a plan is started (the archive walked) only when none is live.
type planOnce struct {
	entries  []shardnode.JournalFetchEntry
	live     bool
	walks    int
	dropped  int
	advanced []int // the sizes of the frontier advances asked for
	pages    []int // the sizes of the optional advances after a page
	pageErr  error // what the optional advance after a page returns
}

func (f *planOnce) Walk(context.Context, shardnode.BlockRef, []byte, time.Time) (bool, int, error) {
	if !f.live {
		f.walks++
		f.live = true
	}
	return true, 1, nil
}
func (f *planOnce) Live(shardnode.BlockRef) bool { return f.live }
func (f *planOnce) Page(context.Context, shardnode.BlockRef, int) ([]shardnode.JournalFetchEntry, int, error) {
	return f.entries, len(f.entries), nil
}
func (f *planOnce) Drop() { f.live = false; f.dropped++ }
func (f *planOnce) AdvanceFrontier(_ context.Context, n int) error {
	f.advanced = append(f.advanced, n)
	return nil
}
func (f *planOnce) AdvanceFrontierPage(_ context.Context, n int) error {
	f.pages = append(f.pages, n)
	return f.pageErr
}

// bft-core#1480: a page that ends because its call ran out of time keeps the walk plan. The blocks it admitted are durable and the next call
// continues from them; dropping the plan made every later call walk the archive back again (2000 to 3000 blocks, a third of its time) and
// left less time for the page, until the node no longer closed the gap. A page the data refuses drops the plan.
func TestCatchUpKeepsThePlanWhenACallRunsOutOfTime(t *testing.T) {
	ctx := context.Background()
	chain, _, jc, _ := adapterFixtureBlocks(t, 1)
	limits := configuredprogress.JournalLimits{Candidates: 64, Observations: 128, Bytes: 64 << 20}
	store, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 8})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	_, _, err = store.Initialize(ctx, jc)
	require.NoError(t, err)
	require.NoError(t, store.EnableJournal(ctx, jc, limits))
	boot, bootTR := journalBootstrap(t, chain)
	admitPeerObservation(t, store, jc, boot, bootTR)

	b0 := chain.Blocks[0]
	after := shardnode.BlockRef{Number: b0.Number, Hash: b0.Hash.Bytes(), StateRoot: b0.StateRoot.Bytes()}
	target := bytes.Repeat([]byte{7}, 32)
	entry := shardnode.JournalFetchEntry{Block: shardnode.Block{Number: 1, Hash: target}} // the page fails before the entry is read
	newRecovery := func(cu *planOnce) *ExecutionRecovery {
		cu.entries = []shardnode.JournalFetchEntry{entry}
		return &ExecutionRecovery{Store: store, Context: jc, JournalLimits: limits, ArchiveCatchUp: cu, Limits: RecoveryLimits{Blocks: 8, Bytes: 1 << 20, Deadline: 30 * time.Second, Retries: 0},
			Executor: &replayExecutor{head: after, finalized: after}}
	}
	t.Run("deadline", func(t *testing.T) {
		cu := &planOnce{}
		r := newRecovery(cu)
		timedOut, cancel := context.WithCancel(ctx)
		r.Prefetch = func(context.Context, []shardnode.JournalFetchEntry) func() { cancel(); return func() {} } // the call's time ends as the page starts
		require.ErrorIs(t, r.catchUpPage(timedOut, after, target, nil, true), ErrRecoveryUnavailable)
		require.Zero(t, cu.dropped, "running out of time is not a reason to forget the walk")
		r.Prefetch = nil
		_ = r.catchUpPage(ctx, after, target, nil, true) // the next call continues the plan; this page's data is nothing, so it ends there
		require.Equal(t, 1, cu.walks, "the page needed two calls and the archive was walked once")
	})
	t.Run("data", func(t *testing.T) {
		cu := &planOnce{}
		r := newRecovery(cu)
		require.Error(t, r.catchUpPage(ctx, after, target, nil, true))
		require.Equal(t, 1, cu.dropped, "a page the data refuses is not kept")
	})
}

// pageFixture: a returning node that holds blocks 0 and 1 and a provider's page of blocks 2 and 3, with the executor at block 1.
type pageFixture struct {
	store   *configuredprogress.Store
	jc      configuredprogress.Context
	limits  configuredprogress.JournalLimits
	refs    []shardnode.BlockRef
	known   map[string]bool
	entries []shardnode.JournalFetchEntry
}

func newPageFixture(t *testing.T) *pageFixture {
	t.Helper()
	chain, _, journalCtx, _ := adapterFixtureBlocks(t, 3)
	ctx := context.Background()
	limits := configuredprogress.JournalLimits{Candidates: 64, Observations: 64, Bytes: 16 << 20}
	open := func() *configuredprogress.Store {
		s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 8})
		require.NoError(t, err)
		_, _, err = s.Initialize(ctx, journalCtx)
		require.NoError(t, err)
		require.NoError(t, s.EnableJournal(ctx, journalCtx, limits))
		t.Cleanup(func() { require.NoError(t, s.Close()) })
		return s
	}
	provider, returning := open(), open()
	boot, bootTR := journalBootstrap(t, chain)
	admitPeerObservation(t, provider, journalCtx, boot, bootTR)
	admitPeerObservation(t, returning, journalCtx, boot, bootTR)
	uc, tr := []*types.UnicityCertificate{boot}, []*certification.TechnicalRecord{bootTR}
	for i := 1; i <= 3; i++ {
		u, r := signPeerBlock(t, chain, i)
		uc, tr = append(uc, u), append(tr, r)
	}
	for i := 1; i <= 3; i++ {
		b, prev := chain.Blocks[i], chain.Blocks[i-1]
		candidate := configuredprogress.JournalCandidate{Round: b.Round, Number: b.Number, ParentNumber: prev.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: prev.Hash.Bytes(), ParentState: prev.StateRoot.Bytes(), Raw: []byte{byte(i)}, AuthorizingUC: uc[i-1], AuthorizingTR: tr[i-1]}
		require.NoError(t, provider.PutJournalCandidate(ctx, journalCtx, limits, candidate))
		admitPeerObservation(t, provider, journalCtx, uc[i], tr[i])
		if i == 1 {
			require.NoError(t, returning.PutJournalCandidate(ctx, journalCtx, limits, candidate))
			admitPeerObservation(t, returning, journalCtx, uc[i], tr[i])
		}
	}
	fx := &pageFixture{store: returning, jc: journalCtx, limits: limits, refs: make([]shardnode.BlockRef, 4), known: map[string]bool{}}
	for i, b := range chain.Blocks {
		fx.refs[i] = shardnode.BlockRef{Number: b.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes()}
		if i <= 1 {
			fx.known[string(fx.refs[i].Hash)] = true
		}
	}
	served := JournalProvider{Store: provider, Context: journalCtx, Limits: limits}
	entries, err := served.FetchJournal(ctx, shardnode.JournalFetchRequest{TargetHash: fx.refs[3].Hash, AfterHash: fx.refs[1].Hash})
	require.NoError(t, err)
	require.Len(t, entries, 2)
	fx.entries = entries
	return fx
}

func (fx *pageFixture) recovery(cu ArchiveCatchUp, exec RecoveryExecutor) *ExecutionRecovery {
	return &ExecutionRecovery{Store: fx.store, Context: fx.jc, JournalLimits: fx.limits, ArchiveCatchUp: cu, Gate: shardnode.NewFinalityGate(), Genesis: fx.refs[0], Executor: exec,
		Limits: RecoveryLimits{Blocks: 64, Bytes: 1 << 20, Deadline: 3 * time.Second, Retries: 0}}
}

func (fx *pageFixture) executor() *replayExecutor {
	return &replayExecutor{head: fx.refs[1], finalized: fx.refs[1], refs: fx.refs, known: fx.known}
}

// bft-core#1480: a page admitted by a catch-up is covered by the frontier at once, so the journal keeps the page and not the whole gap. The frontier
// worker covers 4 blocks every 2 seconds (16 when the journal is more than half full), less than a catch-up admits, so the journal filled to
// the point where every full journal load cost more than the page it followed. The advance is the optional one (never more than the page).
func TestCatchUpAsksTheFrontierToCoverAnAdmittedPage(t *testing.T) {
	fx := newPageFixture(t)
	cu := &planOnce{entries: fx.entries}
	require.NoError(t, fx.recovery(cu, fx.executor()).catchUpPage(context.Background(), fx.refs[1], fx.refs[3].Hash, nil, false))
	require.Equal(t, []int{2}, cu.pages, "the admitted page of two blocks is offered to the frontier at once")
	require.Empty(t, cu.advanced, "and the mandatory advance (the no-room path) is not what a page uses")
}

// bft-core#1481 review 1: after the page, a frontier condition that can wait (missing replica copies, stale work, archive binding or
// acknowledgment) is only logged, but a confirmed local journal error keeps its class: the page stays admitted either way.
func TestCatchUpAfterAPageKeepsALocalJournalErrorsClass(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		terminal bool
		class    error
	}{
		{"transient replica error", fmt.Errorf("frontier advance: %w: replica copies", errors.New("no two matching copies")), false, nil},
		{"transient archive binding", fmt.Errorf("frontier advance: archive binding: %w", errors.New("binding differs")), false, nil},
		{"untrusted store", fmt.Errorf("frontier advance: reading the restore pin: %w", configuredprogress.ErrUntrusted), true, configuredprogress.ErrUntrusted},
		{"bounds from durable state", fmt.Errorf("frontier advance: decoding frontier state: %w", configuredprogress.ErrBounds), true, configuredprogress.ErrBounds},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPageFixture(t)
			cu := &planOnce{entries: fx.entries, pageErr: tc.err}
			r := fx.recovery(cu, fx.executor())
			err := r.catchUpPage(context.Background(), fx.refs[1], fx.refs[3].Hash, nil, false)
			if tc.class == nil {
				require.NoError(t, err, "the page reached the target; a frontier that waits is not an error")
			} else {
				require.ErrorIs(t, err, tc.class)
				require.True(t, r.Terminal(err))
			}
			image, loadErr := fx.store.LoadJournal(context.Background(), fx.jc, fx.limits)
			require.NoError(t, loadErr)
			var top uint64
			for _, e := range image.Candidates {
				if e.Certified {
					top = max(top, e.Candidate.Number)
				}
			}
			require.EqualValues(t, 3, top, "the page stays admitted")
		})
	}
}

// slowExecutor wraps the replay executor with the failures of a real one.
type slowExecutor struct {
	*replayExecutor
	finalizedErr error  // returned by Finalized when set
	afterVerify  func() // runs after each Verify
}

func (e *slowExecutor) Finalized(ctx context.Context) (shardnode.BlockRef, error) {
	if e.finalizedErr != nil {
		return shardnode.BlockRef{}, e.finalizedErr
	}
	return e.replayExecutor.Finalized(ctx)
}

func (e *slowExecutor) Verify(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error) {
	s, err := e.replayExecutor.Verify(ctx, b, p)
	if e.afterVerify != nil {
		e.afterVerify()
	}
	return s, err
}

// bft-core#1481 review 3: the plan is kept only when this recovery call itself ran out of time or was canceled (its own context), and an
// independently established data refusal has priority over a timeout in the same error chain.
func TestCatchUpPlanRetentionFollowsTheCallsOwnContext(t *testing.T) {
	t.Run("an inner timeout with a live caller drops the plan", func(t *testing.T) {
		fx := newPageFixture(t)
		cu := &planOnce{entries: fx.entries}
		exec := &slowExecutor{replayExecutor: fx.executor(), finalizedErr: fmt.Errorf("executor: %w", context.DeadlineExceeded)} // the HTTP client's own 10 s
		r := fx.recovery(cu, exec)
		err := r.catchUpPage(context.Background(), fx.refs[1], fx.refs[3].Hash, nil, false)
		require.Error(t, err)
		require.Equal(t, 1, cu.dropped, "the caller is live: a failing executor is not the call running out of time")
	})
	t.Run("a call canceled after a committed prefix keeps it", func(t *testing.T) {
		fx := newPageFixture(t)
		cu := &planOnce{entries: fx.entries}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		exec := &slowExecutor{replayExecutor: fx.executor(), afterVerify: cancel} // the first block is admitted, then the call ends
		r := fx.recovery(cu, exec)
		err := r.catchUpPage(ctx, fx.refs[1], fx.refs[3].Hash, nil, false)
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
		require.ErrorIs(t, err, context.Canceled, "the cancellation stays in the chain")
		require.Zero(t, cu.dropped, "the call's own cancellation keeps the walk")
		image, loadErr := fx.store.LoadJournal(context.Background(), fx.jc, fx.limits)
		require.NoError(t, loadErr)
		var top uint64
		for _, e := range image.Candidates {
			top = max(top, e.Candidate.Number)
		}
		require.EqualValues(t, 2, top, "the prefix is durable")
	})
	t.Run("a refusal of the data wins over a timeout in the same chain", func(t *testing.T) {
		fx := newPageFixture(t)
		cu := &planOnce{entries: fx.entries}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		exec := &slowExecutor{replayExecutor: fx.executor(), finalizedErr: errors.Join(ErrRecoveryConflict, context.DeadlineExceeded)}
		r := fx.recovery(cu, exec)
		err := r.catchUpPage(ctx, fx.refs[1], fx.refs[3].Hash, nil, false)
		require.ErrorIs(t, err, ErrRecoveryConflict)
		require.Equal(t, 1, cu.dropped, "a conflict is not forgiven because a timeout came with it")
	})
}

// The last retry of an executor status keeps its cause in the chain (a deadline is not flattened by %v).
func TestStatusKeepsTheCauseOfItsLastRetry(t *testing.T) {
	r := &ExecutionRecovery{Limits: RecoveryLimits{Blocks: 8, Bytes: 1 << 20, Deadline: time.Second, Retries: 0}}
	err := r.status(context.Background(), "op", func() (shardnode.Status, error) {
		return shardnode.StatusSyncing, fmt.Errorf("rpc: %w", context.DeadlineExceeded)
	})
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// readExec fails its reads the way a call that ended does, or answers them with another identity.
type readExec struct {
	*replayExecutor
	cancelAfterForkchoice context.CancelFunc // the call ends right after forkchoice answered VALID
	cancelOnHeader        context.CancelFunc // the call ends while a header is read
	headerErr             error              // a header read that fails with the call live
	wrongHead             *shardnode.BlockRef
}

func (e *readExec) Head(ctx context.Context) (shardnode.BlockRef, error) {
	if err := ctx.Err(); err != nil {
		return shardnode.BlockRef{}, err
	}
	if e.wrongHead != nil {
		return *e.wrongHead, nil
	}
	return e.replayExecutor.Head(ctx)
}

func (e *readExec) Finalized(ctx context.Context) (shardnode.BlockRef, error) {
	if err := ctx.Err(); err != nil {
		return shardnode.BlockRef{}, err
	}
	return e.replayExecutor.Finalized(ctx)
}

func (e *readExec) RecoveryForkchoice(ctx context.Context, h, f shardnode.Hash) (shardnode.Status, error) {
	s, err := e.replayExecutor.RecoveryForkchoice(ctx, h, f)
	if e.cancelAfterForkchoice != nil {
		e.cancelAfterForkchoice()
	}
	return s, err
}

func (e *readExec) Header(ctx context.Context, h shardnode.Hash) (shardnode.BlockRef, shardnode.Hash, error) {
	if e.cancelOnHeader != nil {
		e.cancelOnHeader()
		return shardnode.BlockRef{}, nil, ctx.Err()
	}
	if e.headerErr != nil {
		return shardnode.BlockRef{}, nil, e.headerErr
	}
	return e.replayExecutor.Header(ctx, h)
}

// bft-core#1481 round 2, point 2: a call that ends while the executor's head or finality is read back after VALID, or while a historical
// header is read, keeps the cancellation as the cause: it is neither the terminal conflict nor an identity mismatch, and the plan stays. A read
// that succeeds and shows another identity is a proven mismatch and still drops the plan.
func TestCatchUpACanceledReadIsNotAProvenMismatch(t *testing.T) {
	t.Run("the call ends after forkchoice VALID", func(t *testing.T) {
		fx := newPageFixture(t)
		cu := &planOnce{entries: fx.entries}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := fx.recovery(cu, &readExec{replayExecutor: fx.executor(), cancelAfterForkchoice: cancel})
		err := r.catchUpPage(ctx, fx.refs[1], fx.refs[3].Hash, nil, false)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
		require.NotErrorIs(t, err, ErrRecoveryIdentity)
		require.NotErrorIs(t, err, ErrRecoveryConflict)
		require.False(t, r.Terminal(err))
		require.Zero(t, cu.dropped, "the call's own cancellation keeps the plan")
	})
	t.Run("a successful read of another identity drops the plan", func(t *testing.T) {
		fx := newPageFixture(t)
		cu := &planOnce{entries: fx.entries}
		other := fx.refs[0]
		r := fx.recovery(cu, &readExec{replayExecutor: fx.executor(), wrongHead: &other})
		err := r.catchUpPage(context.Background(), fx.refs[1], fx.refs[3].Hash, nil, false)
		require.ErrorIs(t, err, ErrRecoveryIdentity)
		require.Equal(t, 1, cu.dropped)
	})
	t.Run("the call ends while a historical header is read", func(t *testing.T) {
		fx := newPageFixture(t)
		cu := &planOnce{entries: fx.entries}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		exec := &readExec{replayExecutor: fx.executor(), cancelOnHeader: cancel}
		exec.finalized = fx.refs[3] // the page lies below finality: its exact headers are read
		r := fx.recovery(cu, exec)
		err := r.catchUpPage(ctx, fx.refs[1], fx.refs[3].Hash, nil, false)
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, ErrRecoveryConflict)
		require.False(t, r.Terminal(err))
		require.Zero(t, cu.dropped)
	})
	t.Run("a header that cannot be read with the call live is still a conflict", func(t *testing.T) {
		fx := newPageFixture(t)
		cu := &planOnce{entries: fx.entries}
		exec := &readExec{replayExecutor: fx.executor(), headerErr: errors.New("unknown header")}
		exec.finalized = fx.refs[3]
		r := fx.recovery(cu, exec)
		err := r.catchUpPage(context.Background(), fx.refs[1], fx.refs[3].Hash, nil, false)
		require.ErrorIs(t, err, ErrRecoveryConflict)
		require.Equal(t, 1, cu.dropped)
	})
}
