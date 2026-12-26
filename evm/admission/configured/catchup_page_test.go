package configuredadmission

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	configuredprogress "github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-go-base/types"
)

func pageFixtureWithLimits(t *testing.T, limits configuredprogress.JournalLimits) *pageFixture {
	t.Helper()
	chain, _, journalCtx, _ := adapterFixtureBlocks(t, 3)
	ctx := context.Background()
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
	fx := &pageFixture{uc: uc, tr: tr, store: returning, jc: journalCtx, limits: limits, refs: make([]shardnode.BlockRef, 4), known: map[string]bool{}}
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

// An invalid block in the middle of a page commits nothing of the page and the
// page's source is refused (the plan is dropped). The next page starts again
// from the durable prefix.
func TestCatchUpPageInvalidMiddleBlockCommitsNothingAndDropsPlan(t *testing.T) {
	ctx := context.Background()
	fx := newPageFixture(t)
	cu := &planOnce{entries: append([]shardnode.JournalFetchEntry(nil), fx.entries...)}
	// Corrupt the second entry's resulting technical record: it no longer
	// matches the certificate's TRHash.
	badTR := *cu.entries[1].ResultingTR
	badTR.Round++
	cu.entries[1].ResultingTR = &badTR
	r := fx.recovery(cu, fx.executor())
	err := r.catchUpPage(ctx, fx.refs[1], fx.refs[3].Hash, nil, false)
	require.ErrorIs(t, err, ErrRecoveryConflict)
	require.Equal(t, 1, cu.dropped, "a proven bad page is refused, not kept")
	image, loadErr := fx.store.LoadJournal(ctx, fx.jc, fx.limits)
	require.NoError(t, loadErr)
	require.Len(t, image.Candidates, 1, "the valid first block of the rejected page is not certified")
	require.EqualValues(t, 1, image.Candidates[0].Candidate.Number)
	require.Len(t, image.Observations, 2, "only the durable prefix remains")
}

// With the minimum journal byte limit (8 MiB) and two 4 MiB blocks, only one
// block fits a page. The catch-up cuts the page by bytes instead of failing at
// the journal bound; the remaining block waits for frontier room.
func TestCatchUpPageCutsAtTheJournalByteLimit(t *testing.T) {
	ctx := context.Background()
	limits := configuredprogress.JournalLimits{Candidates: 64, Observations: 64, Bytes: configuredprogress.MaxCandidateBytes}
	fx := pageFixtureWithLimits(t, limits)
	entries := append([]shardnode.JournalFetchEntry(nil), fx.entries...)
	for i := range entries {
		entries[i].Block.Raw = bytes.Repeat([]byte{byte(i + 2)}, 4<<20)
		entries[i].Block.BlockSize = uint64(len(entries[i].Block.Raw))
	}
	cu := &planOnce{entries: entries}
	r := fx.recovery(cu, largeRawExecutor{replayExecutor: fx.executor()})
	r.Limits.Bytes = 16 << 20
	err := r.catchUpPage(ctx, fx.refs[1], fx.refs[3].Hash, nil, false)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.NotErrorIs(t, err, configuredprogress.ErrBounds)
	image, loadErr := fx.store.LoadJournal(ctx, fx.jc, limits)
	require.NoError(t, loadErr)
	require.Len(t, image.Candidates, 2, "the retained block and one near-limit page block fit")
	var top uint64
	for _, e := range image.Candidates {
		if e.Certified {
			top = max(top, e.Candidate.Number)
		}
	}
	require.EqualValues(t, 2, top, "only one near-limit block of the page is admitted")
	_, _, used, usageErr := fx.store.JournalUsage()
	require.NoError(t, usageErr)
	require.LessOrEqual(t, used, limits.Bytes, "the whole page stays within the journal byte limit")

	// The next page cannot fit the second 4 MiB block until the frontier frees
	// the first; it waits instead of hitting a terminal bound.
	cu.entries = entries[1:]
	err = r.catchUpPage(ctx, fx.refs[2], fx.refs[3].Hash, nil, false)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.NotErrorIs(t, err, configuredprogress.ErrBounds)
}

type largeRawExecutor struct{ *replayExecutor }

func (e largeRawExecutor) Verify(_ context.Context, b shardnode.Block, _ shardnode.RoundParams) (shardnode.Status, error) {
	e.known[string(b.Hash)] = true
	return shardnode.StatusValid, nil
}
