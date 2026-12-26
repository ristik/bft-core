package configuredadmission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
	"github.com/unicitynetwork/bft-go-base/types"
)

type fixedJournalEpoch struct{ current uint64 }

func (e fixedJournalEpoch) CurrentRootEpoch() (uint64, bool) { return e.current, true }

type advancingJournalEpoch struct{ calls atomic.Uint32 }

func (e *advancingJournalEpoch) CurrentRootEpoch() (uint64, bool) {
	if e.calls.Add(1) == 1 {
		return 1, true
	}
	return 2, true
}

func TestProposalJournalDeclinesStaleSealedRoundAfterHandoff(t *testing.T) {
	chain, _, c, _ := adapterFixture(t)
	uc, _ := journalBootstrap(t, chain)
	c.Observation.EpochAuthority = fixedJournalEpoch{current: 2}
	j := ProposalJournal{Store: new(configuredprogress.Store), Context: c}
	p := shardnode.RoundParams{AuthorizingCertificate: uc}
	require.ErrorIs(t, j.RetainCandidate(context.Background(), shardnode.Block{}, p, true), shardnode.ErrLeaderProposalConflict)
	require.ErrorIs(t, j.RetainCandidate(context.Background(), shardnode.Block{}, p, false), shardnode.ErrProposalRejected)
	c.Observation.EpochAuthority = fixedJournalEpoch{current: 1}
	j.Context = c
	require.ErrorContains(t, j.RetainCandidate(context.Background(), shardnode.Block{ParentHash: []byte{1}}, p, true), "candidate parent differs",
		"a current-epoch candidate still reaches the ordinary binding check")
	require.ErrorIs(t, j.RetainCandidate(context.Background(), shardnode.Block{ParentHash: []byte{1}}, p, false), shardnode.ErrProposalRejected)
}

func TestProposalJournalDeclinesActivationDuringRetention(t *testing.T) {
	chain, _, c, _ := adapterFixture(t)
	uc, _ := journalBootstrap(t, chain)
	for _, locallyBuilt := range []bool{true, false} {
		epoch := &advancingJournalEpoch{}
		c.Observation.EpochAuthority = epoch
		j := ProposalJournal{Store: new(configuredprogress.Store), Context: c}
		p := shardnode.RoundParams{AuthorizingCertificate: uc}
		err := j.RetainCandidate(context.Background(), shardnode.Block{}, p, locallyBuilt)
		if locallyBuilt {
			require.ErrorIs(t, err, shardnode.ErrLeaderProposalConflict)
		} else {
			require.ErrorIs(t, err, shardnode.ErrProposalRejected)
		}
		require.EqualValues(t, 2, epoch.calls.Load(), "activation raced the store call")
	}
}

func TestProposalJournalPreservesCurrentEpochStoreFailure(t *testing.T) {
	chain, _, c, _ := adapterFixture(t)
	uc, _ := journalBootstrap(t, chain)
	c.Observation.EpochAuthority = fixedJournalEpoch{current: uc.GetRootEpoch()}
	j := ProposalJournal{Store: new(configuredprogress.Store), Context: c}
	for _, locallyBuilt := range []bool{true, false} {
		err := j.RetainCandidate(context.Background(), shardnode.Block{},
			shardnode.RoundParams{AuthorizingCertificate: uc}, locallyBuilt)
		require.ErrorIs(t, err, configuredprogress.ErrSettings,
			"a current-epoch store failure must not be treated as retired work")
	}
}

func TestJournalAdmissionReportsActivatedEpoch(t *testing.T) {
	a := &journalAdmission{epoch: 1, context: configuredprogress.Context{Observation: observation.ObservationContextV2{EpochAuthority: fixedJournalEpoch{current: 2}}}}
	require.EqualValues(t, 2, a.RootEpoch())
	a.context.Observation.EpochAuthority = fixedJournalEpoch{current: 0}
	require.EqualValues(t, 1, a.RootEpoch())
}

func TestJournalAdmissionDropsRetiredPendingResponse(t *testing.T) {
	chain, _, _, _ := adapterFixture(t)
	uc, tr := journalBootstrap(t, chain)
	newer := *uc
	newerSeal := *uc.UnicitySeal
	newerSeal.RootChainRoundNumber++
	newer.UnicitySeal = &newerSeal
	a := &journalAdmission{context: configuredprogress.Context{Observation: observation.ObservationContextV2{
		EpochAuthority: fixedJournalEpoch{current: 2},
	}}, pendingUC: &newer, pendingTR: tr, pendingSince: time.Now(), pendingAttempts: 1}
	require.NoError(t, a.Submit(context.Background(), uc, tr))
	_, pending := a.PendingAdmission()
	require.False(t, pending, "a retired response cannot keep catch-up unready")
	current := *uc
	currentSeal := *uc.UnicitySeal
	currentSeal.Epoch = 2
	current.UnicitySeal = &currentSeal
	require.ErrorIs(t, a.Submit(context.Background(), &current, tr), rootinput.ErrContextIncomplete,
		"the current epoch must reach authentication rather than being discarded as stale")
}

type movingJournalEpoch struct{ current uint64 }

func (e *movingJournalEpoch) CurrentRootEpoch() (uint64, bool) { return e.current, true }

func TestJournalAdmissionDoesNotDriveRetiredCertificateAfterActivationDuringDelivery(t *testing.T) {
	chain, origin, c, id := adapterFixture(t)
	ctx := t.Context()
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	store, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer store.Close()
	_, _, err = store.Initialize(ctx, c)
	require.NoError(t, err)
	require.NoError(t, store.EnableJournal(ctx, c, limits))
	uc, tr := journalBootstrap(t, chain)
	epoch := &movingJournalEpoch{current: uc.GetRootEpoch()}
	var fed, driven bool
	a, err := (JournalFactory{Store: store, Origin: origin, Limits: limits, EpochAuthority: epoch}).Start(ctx, id, adapterGate{}, shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {
			fed = true
			epoch.current++
		},
		DeliverDurable: func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error {
			driven = true
			return observation.ErrV2Context
		},
	})
	require.NoError(t, err)
	defer a.Close()
	require.NoError(t, a.Submit(ctx, uc, tr))
	require.True(t, fed, "the authenticated terminal observation is retained")
	require.False(t, driven, "the retired certificate never supplies live round input")
	require.False(t, a.(*journalAdmission).Pending())
}

func TestJournalFactoryCarriesCheckedExecutionIdentity(t *testing.T) {
	_, origin, c, id := adapterFixture(t)
	c.ExecutionConfigV2 = sha256.Sum256([]byte("checked execution identity"))
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), c)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), c, limits))
	callbacks := shardnode.AdmissionCallbacks{AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {}, DeliverDurable: func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error { return nil }}
	_, err = (JournalFactory{Store: s, Origin: origin, Limits: limits}).Start(context.Background(), id, adapterGate{}, callbacks)
	require.ErrorIs(t, err, configuredprogress.ErrVersion)
	authority := journalEpochAuthority{epoch: 2, ready: true}
	a, err := (JournalFactory{Store: s, Origin: origin, ExecutionConfigV2: c.ExecutionConfigV2, Limits: limits, EpochAuthority: authority}).Start(context.Background(), id, adapterGate{}, callbacks)
	require.NoError(t, err)
	journal := a.(*journalAdmission)
	require.Equal(t, authority, journal.context.Observation.EpochAuthority)
	require.Equal(t, authority, journal.context.Record.EpochAuthority)
	require.EqualValues(t, 2, journal.RootEpoch())
	require.True(t, journal.Profile2Ready(2))
	require.NoError(t, a.Close())
}

type journalEpochAuthority struct {
	epoch uint64
	ready bool
}

func (a journalEpochAuthority) CurrentRootEpoch() (uint64, bool) { return a.epoch, a.ready }

func TestJournalEpochGuards(t *testing.T) {
	uc := func(epoch, round, shardRound uint64, block []byte) *types.UnicityCertificate {
		return &types.UnicityCertificate{InputRecord: &types.InputRecord{RoundNumber: shardRound, BlockHash: block}, UnicitySeal: &types.UnicitySeal{Epoch: epoch, RootChainRoundNumber: round}}
	}
	older := uc(1, 100, 7, []byte{1})
	newer := uc(2, 50, 7, []byte{1})
	require.True(t, laterRootUC(newer, older), "a successor epoch advances even when its round is lower")
	require.False(t, laterRootUC(older, newer))
	require.True(t, laterRootUC(uc(1, 100, 7, []byte{1}), older), "the same root position clears a completed pending attempt")
	require.False(t, laterRootUC(uc(1, 99, 7, []byte{1}), older))
	entry := configuredprogress.JournalEntry{Certified: true, ResultingUC: older, Candidate: configuredprogress.JournalCandidate{Hash: []byte{1}}}
	require.True(t, matchesCertifiedCandidate(entry, older))
	require.False(t, matchesCertifiedCandidate(entry, uc(2, 100, 7, []byte{1})), "equal rounds in different epochs name different certificates")
	entry.Certified = false
	require.False(t, matchesCertifiedCandidate(entry, older))
	entry.Certified, entry.ResultingUC = true, nil
	require.False(t, matchesCertifiedCandidate(entry, older))

	a := &journalAdmission{epoch: 1}
	require.EqualValues(t, 1, a.RootEpoch())
	require.False(t, a.Profile2Ready(1))
	a.context.Observation.EpochAuthority = journalEpochAuthority{epoch: 2, ready: false}
	require.EqualValues(t, 1, a.RootEpoch(), "an unready authority cannot advance the visible epoch")
	require.False(t, a.Profile2Ready(2))
	a.context.Observation.EpochAuthority = journalEpochAuthority{epoch: 2, ready: true}
	require.EqualValues(t, 2, a.RootEpoch())
	require.False(t, a.Profile2Ready(1))
	require.True(t, a.Profile2Ready(2))
}

func TestJournalAdmissionRetriesUnavailablePeerWithoutNewRootDelivery(t *testing.T) {
	chain, origin, ctx, id := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	bootstrap, bootTR := journalBootstrap(t, chain)
	first, firstTR := signAdapterObservation(t, chain)
	var available, stopped atomic.Bool
	delivered := make(chan uint64, 2)
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := (JournalFactory{Store: s, Origin: origin, Limits: limits,
		CatchUp: func(callCtx context.Context, _ *types.UnicityCertificate, _ *certification.TechnicalRecord) error {
			if !available.Load() {
				return ErrRecoveryUnavailable
			}
			b, parent := chain.Blocks[1], chain.Blocks[0]
			return s.PutJournalCandidate(callCtx, ctx, limits, configuredprogress.JournalCandidate{Round: b.Round, Number: b.Number, ParentNumber: parent.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), ParentState: parent.StateRoot.Bytes(), Raw: []byte{1, 2, 3}, BlockSize: 3, AuthorizingUC: bootstrap, AuthorizingTR: bootTR})
		},
		OnStop: func(error) { stopped.Store(true) },
	}).Start(runCtx, id, adapterGate{}, shardnode.AdmissionCallbacks{AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {}, DeliverDurable: func(_ context.Context, uc *types.UnicityCertificate, _ *certification.TechnicalRecord) error {
		delivered <- uc.GetRootRoundNumber()
		return nil
	}})
	require.NoError(t, err)
	defer a.Close()
	require.NoError(t, a.Submit(runCtx, bootstrap, bootTR))
	require.Equal(t, bootstrap.GetRootRoundNumber(), <-delivered)
	require.ErrorIs(t, a.Submit(runCtx, first, firstTR), ErrRecoveryUnavailable)
	require.True(t, a.(interface{ Pending() bool }).Pending())
	pending, ok := a.(interface {
		PendingAdmission() (shardnode.PendingAdmission, bool)
	}).PendingAdmission()
	require.True(t, ok)
	require.Equal(t, first.GetRootRoundNumber(), pending.RootRound)
	require.Equal(t, first.GetRoundNumber(), pending.Round)
	require.True(t, bytes.Equal(first.InputRecord.BlockHash, pending.BlockHash))
	require.EqualValues(t, 1, pending.Attempts)
	require.WithinDuration(t, time.Now(), pending.Since, time.Second)
	require.Contains(t, pending.LastError, ErrRecoveryUnavailable.Error())
	require.Contains(t, pending.Detail(), "attempts=1")
	require.False(t, stopped.Load())
	available.Store(true)
	select {
	case round := <-delivered:
		require.Equal(t, first.GetRootRoundNumber(), round)
	case <-time.After(5 * time.Second):
		t.Fatal("authenticated certificate did not resume after peer became available")
	}
	require.False(t, a.(interface{ Pending() bool }).Pending())
	_, ok = a.(interface {
		PendingAdmission() (shardnode.PendingAdmission, bool)
	}).PendingAdmission()
	require.False(t, ok)
	require.False(t, stopped.Load())
}

func TestJournalAdmissionDoesNotRetryADeliveryThatEndedAsSuccess(t *testing.T) {
	chain, origin, ctx, id := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	bootstrap, bootTR := journalBootstrap(t, chain)
	first, firstTR := signAdapterObservation(t, chain)
	var available, stopped atomic.Bool
	delivered := make(chan uint64, 2)
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := (JournalFactory{Store: s, Origin: origin, Limits: limits,
		CatchUp: func(callCtx context.Context, _ *types.UnicityCertificate, _ *certification.TechnicalRecord) error {
			if !available.Load() {
				return ErrRecoveryUnavailable
			}
			b, parent := chain.Blocks[1], chain.Blocks[0]
			return s.PutJournalCandidate(callCtx, ctx, limits, configuredprogress.JournalCandidate{Round: b.Round, Number: b.Number, ParentNumber: parent.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), ParentState: parent.StateRoot.Bytes(), Raw: []byte{1, 2, 3}, BlockSize: 3, AuthorizingUC: bootstrap, AuthorizingTR: bootTR})
		},
		OnStop: func(error) { stopped.Store(true) },
	}).Start(runCtx, id, adapterGate{}, shardnode.AdmissionCallbacks{AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {}, DeliverDurable: func(_ context.Context, uc *types.UnicityCertificate, _ *certification.TechnicalRecord) error {
		delivered <- uc.GetRootRoundNumber()
		return nil
	}})
	require.NoError(t, err)
	defer a.Close()
	available.Store(true)
	require.NoError(t, a.Submit(runCtx, bootstrap, bootTR))
	require.Equal(t, bootstrap.GetRootRoundNumber(), <-delivered)
	require.NoError(t, a.Submit(runCtx, first, firstTR), "certified recovery succeeded and the delivery returned success")
	require.Equal(t, first.GetRootRoundNumber(), <-delivered)
	require.False(t, a.(interface{ Pending() bool }).Pending(), "nothing is left to retry")
	select {
	case round := <-delivered:
		t.Fatalf("the delivery was repeated for root round %d", round)
	case <-time.After(2500 * time.Millisecond): // longer than the journal's first retry delay
	}
	require.False(t, stopped.Load())
}

func TestPendingCatchUpEpisodeSurvivesNewAuthenticatedTarget(t *testing.T) {
	chain, origin, ctx, id := adapterFixtureBlocks(t, 2)
	limits := configuredprogress.JournalLimits{Candidates: 3, Observations: 4, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 3})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := (JournalFactory{Store: s, Origin: origin, Limits: limits,
		CatchUp: func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error {
			return ErrRecoveryUnavailable
		},
	}).Start(runCtx, id, adapterGate{}, shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {},
		DeliverDurable:    func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error { return nil },
	})
	require.NoError(t, err)
	defer a.Close()
	boot, bootTR := journalBootstrap(t, chain)
	require.NoError(t, a.Submit(runCtx, boot, bootTR))
	first, firstTR := signPeerBlock(t, chain, 1)
	require.ErrorIs(t, a.Submit(runCtx, first, firstTR), ErrRecoveryUnavailable)
	firstPending, ok := a.(interface {
		PendingAdmission() (shardnode.PendingAdmission, bool)
	}).PendingAdmission()
	require.True(t, ok)
	second, secondTR := signPeerBlock(t, chain, 2)
	require.ErrorIs(t, a.Submit(runCtx, second, secondTR), ErrRecoveryUnavailable)
	secondPending, ok := a.(interface {
		PendingAdmission() (shardnode.PendingAdmission, bool)
	}).PendingAdmission()
	require.True(t, ok)
	require.Equal(t, second.GetRootRoundNumber(), secondPending.RootRound)
	require.Equal(t, firstPending.Since, secondPending.Since, "episode age must not reset with a newer target")
	require.Greater(t, secondPending.Attempts, firstPending.Attempts)
}

func TestJournalAdmissionLogsDurableCertificateOnce(t *testing.T) {
	chain, origin, ctx, id := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	var output bytes.Buffer
	a, err := (JournalFactory{Store: s, Origin: origin, Limits: limits, Logger: slog.New(slog.NewTextHandler(&output, nil))}).Start(context.Background(), id, adapterGate{}, shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {},
		DeliverDurable:    func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error { return nil },
	})
	require.NoError(t, err)
	defer a.Close()
	bootstrap, bootTR := journalBootstrap(t, chain)
	require.NoError(t, a.Submit(context.Background(), bootstrap, bootTR))
	putAdapterB1(t, s, ctx, limits, chain, bootstrap, bootTR)
	first, firstTR := signAdapterObservation(t, chain)
	require.NoError(t, a.Submit(context.Background(), first, firstTR))
	require.NoError(t, a.Submit(context.Background(), first, firstTR))
	line := fmt.Sprintf("msg=\"certificate admitted\" block=%x height=1 round=%d rootRound=%d", chain.Blocks[1].Hash.Bytes(), first.GetRoundNumber(), first.GetRootRoundNumber())
	require.Contains(t, output.String(), line)
	require.Equal(t, 2, strings.Count(output.String(), "msg=\"certificate admitted\""), "bootstrap and B1 each admit once; duplicate delivery does not log again")
}

func journalBootstrap(t *testing.T, c *certifiedchain.Chain) (*types.UnicityCertificate, *certification.TechnicalRecord) {
	t.Helper()
	tr := certifiedchain.Technical(0)
	tr.Round = 1
	uc := c.Certify(c.Signer, &types.InputRecord{Version: 1}, tr, 4)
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

func putAdapterB1(t *testing.T, s *configuredprogress.Store, ctx configuredprogress.Context, limits configuredprogress.JournalLimits, chain *certifiedchain.Chain, bootstrap *types.UnicityCertificate, bootTR *certification.TechnicalRecord) {
	t.Helper()
	b, parent := chain.Blocks[1], chain.Blocks[0]
	require.NoError(t, s.PutJournalCandidate(context.Background(), ctx, limits, configuredprogress.JournalCandidate{
		Round: b.Round, Number: b.Number, ParentNumber: parent.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), ParentState: parent.StateRoot.Bytes(), Raw: []byte{1, 2, 3}, BlockSize: 3, AuthorizingUC: bootstrap, AuthorizingTR: bootTR,
	}))
}

func TestJournalAdmissionKeepsUCWithoutBodyDurableButUnready(t *testing.T) {
	chain, origin, ctx, id := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	delivered := 0
	factory := JournalFactory{Store: s, Origin: origin, Limits: limits}
	a, err := factory.Start(context.Background(), id, adapterGate{}, shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {},
		DeliverDurable: func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error {
			delivered++
			return nil
		},
	})
	require.NoError(t, err)
	defer a.Close()
	bootstrap, bootTR := journalBootstrap(t, chain)
	require.NoError(t, a.Submit(context.Background(), bootstrap, bootTR))
	require.Equal(t, 1, delivered)
	first, firstTR := signAdapterObservation(t, chain)
	err = a.Submit(context.Background(), first, firstTR)
	require.ErrorIs(t, err, configuredprogress.ErrUnavailable)
	require.Equal(t, 1, delivered, "the live certificate cursor/round sink cannot advance without a retained body")
	image, err := s.LoadJournal(context.Background(), ctx, limits)
	require.NoError(t, err)
	require.True(t, image.Observations[1].Unresolved)
	putAdapterB1(t, s, ctx, limits, chain, bootstrap, bootTR)
	require.NoError(t, a.Submit(context.Background(), first, firstTR))
	require.Equal(t, 2, delivered)
	image, err = s.LoadJournal(context.Background(), ctx, limits)
	require.NoError(t, err)
	require.False(t, image.Observations[1].Unresolved)
	require.True(t, image.Candidates[0].Certified)
}

func TestJournalAdmissionRetriesAfterLostExecutionReplyAndIgnoresStaleCursor(t *testing.T) {
	chain, origin, ctx, id := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	bootstrap, bootTR := journalBootstrap(t, chain)
	first, firstTR := signAdapterObservation(t, chain)
	factory := JournalFactory{Store: s, Origin: origin, Limits: limits}
	var attempted int
	a, err := factory.Start(context.Background(), id, adapterGate{}, shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {},
		DeliverDurable: func(_ context.Context, uc *types.UnicityCertificate, _ *certification.TechnicalRecord) error {
			if uc.GetRoundNumber() == 1 {
				attempted++
				if attempted == 1 {
					return errors.New("lost Engine reply")
				}
			}
			return nil
		},
	})
	require.NoError(t, err)
	require.NoError(t, a.Submit(context.Background(), bootstrap, bootTR))
	putAdapterB1(t, s, ctx, limits, chain, bootstrap, bootTR)
	require.ErrorContains(t, a.Submit(context.Background(), first, firstTR), "lost Engine reply")
	image, err := s.LoadJournal(context.Background(), ctx, limits)
	require.NoError(t, err)
	require.True(t, image.Candidates[0].Certified, "execution reply failure cannot undo durable certification")
	require.NoError(t, a.Submit(context.Background(), first, firstTR))
	require.Equal(t, 2, attempted, "redelivery reuses the same durable certificate and body")
	require.NoError(t, a.Close())
	var restoredRound uint64
	restarted, err := factory.Start(context.Background(), id, adapterGate{}, shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {},
		DeliverDurable: func(_ context.Context, uc *types.UnicityCertificate, _ *certification.TechnicalRecord) error {
			restoredRound = uc.GetRoundNumber()
			return nil
		},
	})
	require.NoError(t, err)
	defer restarted.Close()
	require.NoError(t, restarted.Submit(context.Background(), bootstrap, bootTR))
	require.Equal(t, uint64(1), restoredRound, "a stale bootstrap delivery cannot replace newer durable progress")
}

func TestJournalAdmissionRefusesForeignIdentity(t *testing.T) {
	_, origin, ctx, id := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	id.FullShardConfHash[0] ^= 1
	_, err = (JournalFactory{Store: s, Origin: origin, Limits: limits}).Start(context.Background(), id, adapterGate{}, shardnode.AdmissionCallbacks{AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {}, DeliverDurable: func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error { return nil }})
	require.Error(t, err)
	require.False(t, errors.Is(err, configuredprogress.ErrUnavailable))
}

func TestJournalAdmissionWriteFailurePreventsExecutionDelivery(t *testing.T) {
	chain, origin, ctx, id := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 1, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	deliveries := 0
	var stopped atomic.Bool
	a, err := (JournalFactory{Store: s, Origin: origin, Limits: limits, OnStop: func(error) { stopped.Store(true) }}).Start(context.Background(), id, adapterGate{}, shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {},
		DeliverDurable: func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error {
			deliveries++
			return nil
		},
	})
	require.NoError(t, err)
	defer a.Close()
	bootstrap, bootTR := journalBootstrap(t, chain)
	require.NoError(t, a.Submit(context.Background(), bootstrap, bootTR))
	putAdapterB1(t, s, ctx, limits, chain, bootstrap, bootTR)
	first, firstTR := signAdapterObservation(t, chain)
	err = a.Submit(context.Background(), first, firstTR)
	// A full journal is back-pressure (bft-core#876): the certificate is kept to be retried as the frontier frees room, and the node is NOT stopped for good
	require.ErrorIs(t, err, configuredprogress.ErrCapacity)
	require.NotErrorIs(t, err, configuredprogress.ErrBounds)
	require.False(t, stopped.Load(), "a full journal must not be a sticky stop")
	pending, ok := a.(interface{ Pending() bool })
	require.True(t, ok && pending.Pending(), "the authenticated certificate stays pending for the retry")
	require.Equal(t, 1, deliveries, "no execution Commit or signing callback after a failed durable write")
	state, _, err := s.Load(context.Background(), ctx)
	require.NoError(t, err)
	require.Equal(t, uint64(1), state.Revision(), "progress and journal association roll back together")
	image, err := s.LoadJournal(context.Background(), ctx, limits)
	require.NoError(t, err)
	require.False(t, image.Candidates[0].Certified)
}

// A full journal refuses the round, it does not stop the node (bft-core#876): the follower rejects the proposal, the leader abstains, both keep the
// capacity cause, neither is the terminal class; every other error passes through untouched.
func TestCapacityRefusalIsBackPressure(t *testing.T) {
	full := fmt.Errorf("durable: %w", configuredprogress.ErrCapacity)
	f := capacityRefusal(full, false)
	require.ErrorIs(t, f, shardnode.ErrProposalRejected)
	require.ErrorIs(t, f, configuredprogress.ErrCapacity)
	require.False(t, terminalAdmissionError(f))
	l := capacityRefusal(full, true)
	require.ErrorIs(t, l, shardnode.ErrLeaderProposalConflict)
	require.ErrorIs(t, l, configuredprogress.ErrCapacity)
	require.False(t, terminalAdmissionError(l))
	require.NoError(t, capacityRefusal(nil, false))
	require.Nil(t, capacityRefusal(configuredprogress.ErrBounds, false), "an entry that can never fit is not back-pressure")
	require.Nil(t, capacityRefusal(configuredprogress.ErrConflict, true))
}

// A candidate that does not fit is refused by a follower, which goes on, and by the leader, which leaves out the round (TestLeaderBodyTooLargeToRetainLeavesTheJournalUsable).
func TestRetainCandidateThatDoesNotFit(t *testing.T) {
	chain, _, ctx, _ := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 8, Bytes: configuredprogress.MaxCandidateBytes}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	bootstrap, bootTR := journalBootstrap(t, chain)
	b, parent := chain.Blocks[1], chain.Blocks[0]
	params := shardnode.RoundParams{Round: b.Round, Parent: shardnode.BlockRef{Number: parent.Number, Hash: parent.Hash.Bytes(), StateRoot: parent.StateRoot.Bytes()},
		AuthorizingCertificate: bootstrap, AuthorizingTechnicalRecord: bootTR}
	j := ProposalJournal{Store: s, Context: ctx, Limits: limits}
	for name, size := range map[string]int{
		"over the limit of one candidate":            configuredprogress.MaxCandidateBytes + 1,
		"with its certificates over the whole limit": configuredprogress.MaxCandidateBytes,
	} {
		block := shardnode.Block{Number: b.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), Raw: make([]byte, size)}
		err := j.RetainCandidate(context.Background(), block, params, false)
		require.ErrorIs(t, err, shardnode.ErrProposalRejected, name)
		require.False(t, terminalAdmissionError(err), name)
		err = j.RetainCandidate(context.Background(), block, params, true)
		require.ErrorIs(t, err, shardnode.ErrBlockTooLarge, name)
		require.False(t, terminalAdmissionError(err), name)
	}
	fits := shardnode.Block{Number: b.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), Raw: []byte{1}}
	require.NoError(t, j.RetainCandidate(context.Background(), fits, params, false))
}

// RetainCandidate at the candidate cap (bft-core#876): the real store refuses the insertion with ErrCapacity, and the round is refused, not the node stopped:
// a follower rejects the proposal, the leader abstains, both keep ErrCapacity and neither is the terminal class. Deleting the capacityRefusal call would
// leave the bare store error, which the round treats as a stop.
func TestRetainCandidateAtTheCandidateCapRefusesTheRound(t *testing.T) {
	chain, _, ctx, _ := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 8, Bytes: 16 << 20}
	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	bootstrap, bootTR := journalBootstrap(t, chain)
	b, parent := chain.Blocks[1], chain.Blocks[0]
	candidate := func(tag byte) shardnode.Block {
		return shardnode.Block{Number: b.Number, Hash: bytes.Repeat([]byte{tag}, 32), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), Raw: []byte{1, 2, 3}, BlockSize: 3}
	}
	params := shardnode.RoundParams{Round: b.Round, Parent: shardnode.BlockRef{Number: parent.Number, Hash: parent.Hash.Bytes(), StateRoot: parent.StateRoot.Bytes()},
		AuthorizingCertificate: bootstrap, AuthorizingTechnicalRecord: bootTR}
	j := ProposalJournal{Store: s, Context: ctx, Limits: limits}
	// fill the journal to its candidate cap with distinct proposals of one round (the follower path keeps each of them)
	filled := false
	for tag := byte(0xa0); tag < 0xa8; tag++ {
		err := j.RetainCandidate(context.Background(), candidate(tag), params, false)
		if err != nil {
			require.ErrorIs(t, err, configuredprogress.ErrCapacity, "the first refusal is the cap, not a conflict: %v", err)
			filled = true
			break
		}
	}
	require.True(t, filled, "the journal never reached its candidate cap")

	follower := j.RetainCandidate(context.Background(), candidate(0xb0), params, false)
	require.ErrorIs(t, follower, shardnode.ErrProposalRejected)
	require.ErrorIs(t, follower, configuredprogress.ErrCapacity)
	require.NotErrorIs(t, follower, configuredprogress.ErrBounds)
	require.False(t, terminalAdmissionError(follower))
	leader := j.RetainCandidate(context.Background(), candidate(0xb1), params, true)
	require.ErrorIs(t, leader, shardnode.ErrLeaderProposalConflict)
	require.ErrorIs(t, leader, configuredprogress.ErrCapacity)
	require.NotErrorIs(t, leader, configuredprogress.ErrBounds)
	require.False(t, terminalAdmissionError(leader))
}

// A leader's own body over the size the journal retains is refused for that attempt only: the refusal is not terminal, the journal is
// unchanged, and the same round can be retained afterwards, also by a node that restarted in between.
func TestLeaderBodyTooLargeToRetainLeavesTheJournalUsable(t *testing.T) {
	chain, _, ctx, _ := adapterFixture(t)
	bootstrap, bootTR := journalBootstrap(t, chain)
	b, parent := chain.Blocks[1], chain.Blocks[0]
	params := shardnode.RoundParams{Round: b.Round, Parent: shardnode.BlockRef{Number: parent.Number, Hash: parent.Hash.Bytes(), StateRoot: parent.StateRoot.Bytes()},
		AuthorizingCertificate: bootstrap, AuthorizingTechnicalRecord: bootTR}
	block := func(tag byte, size int) shardnode.Block {
		return shardnode.Block{Number: b.Number, Hash: bytes.Repeat([]byte{tag}, 32), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), Raw: make([]byte, size), BlockSize: 3}
	}
	for _, tc := range []struct {
		name         string
		journalBytes int64
		tooLarge     int
	}{
		{"over the body limit", 64 << 20, shardnode.MaxBlockBytes + 1},
		{"over the whole of the smallest journal", shardnode.MaxBlockBytes, shardnode.MaxBlockBytes - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := configuredprogress.JournalLimits{Candidates: 4, Observations: 8, Bytes: tc.journalBytes}
			path := t.TempDir() + "/journal.db"
			open := func() *configuredprogress.Store {
				s, err := configuredprogress.OpenConfiguredV2(path, configuredprogress.Settings{Retain: 2})
				require.NoError(t, err)
				_, _, err = s.Initialize(context.Background(), ctx)
				require.NoError(t, err)
				require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
				return s
			}
			s := open()
			err := ProposalJournal{Store: s, Context: ctx, Limits: limits}.RetainCandidate(context.Background(), block(0xc0, tc.tooLarge), params, true)
			require.ErrorIs(t, err, shardnode.ErrBlockTooLarge)
			require.False(t, terminalAdmissionError(err), "%v", err)
			candidates, _, _, err := s.JournalUsage()
			require.NoError(t, err)
			require.Zero(t, candidates)
			require.NoError(t, s.Close())

			s = open()
			defer s.Close()
			_, err = s.LoadJournal(context.Background(), ctx, limits)
			require.NoError(t, err)
			require.NoError(t, ProposalJournal{Store: s, Context: ctx, Limits: limits}.RetainCandidate(context.Background(), block(0xc1, 1000), params, true))
		})
	}
}

// Bodies retained before the build limits existed may be larger than a block built today, up to the body limit. They are still read after a
// restart.
func TestBodyUpToTheLimitIsReadAfterARestart(t *testing.T) {
	chain, _, ctx, _ := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 4, Observations: 8, Bytes: 64 << 20}
	bootstrap, bootTR := journalBootstrap(t, chain)
	b, parent := chain.Blocks[1], chain.Blocks[0]
	raw := bytes.Repeat([]byte{7}, shardnode.MaxBlockBytes)
	path := t.TempDir() + "/journal.db"
	s, err := configuredprogress.OpenConfiguredV2(path, configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	admitPeerObservation(t, s, ctx, bootstrap, bootTR)
	require.NoError(t, ProposalJournal{Store: s, Context: ctx, Limits: limits}.RetainCandidate(context.Background(),
		shardnode.Block{Number: b.Number, Hash: b.Hash.Bytes(), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), Raw: raw, BlockSize: 3},
		shardnode.RoundParams{Round: b.Round, Parent: shardnode.BlockRef{Number: parent.Number, Hash: parent.Hash.Bytes(), StateRoot: parent.StateRoot.Bytes()},
			AuthorizingCertificate: bootstrap, AuthorizingTechnicalRecord: bootTR}, true))
	require.NoError(t, s.Close())
	s, err = configuredprogress.OpenConfiguredV2(path, configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	image, err := s.LoadJournal(context.Background(), ctx, limits)
	require.NoError(t, err)
	require.Len(t, image.Candidates, 1)
	require.True(t, bytes.Equal(raw, image.Candidates[0].Candidate.Raw))
}

// The smallest journal a validator may run with holds six bodies of the largest size with their certificates, and a journal opened with other
// limits says which ones it was created with.
func TestTheSmallestValidatorJournalHoldsTheLargestBodies(t *testing.T) {
	chain, _, ctx, _ := adapterFixture(t)
	limits := configuredprogress.JournalLimits{Candidates: 16, Observations: 8, Bytes: configuredprogress.MinValidatorJournalBytes}
	require.NoError(t, limits.CheckValidator())
	small := limits
	small.Bytes--
	require.ErrorContains(t, small.CheckValidator(), "is too small")
	small = limits
	small.Candidates = 0
	require.ErrorIs(t, small.CheckValidator(), configuredprogress.ErrSettings)

	s, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	defer s.Close()
	_, _, err = s.Initialize(context.Background(), ctx)
	require.NoError(t, err)
	require.NoError(t, s.EnableJournal(context.Background(), ctx, limits))
	bootstrap, bootTR := journalBootstrap(t, chain)
	b, parent := chain.Blocks[1], chain.Blocks[0]
	params := shardnode.RoundParams{Round: b.Round, Parent: shardnode.BlockRef{Number: parent.Number, Hash: parent.Hash.Bytes(), StateRoot: parent.StateRoot.Bytes()},
		AuthorizingCertificate: bootstrap, AuthorizingTechnicalRecord: bootTR}
	raw := make([]byte, configuredprogress.MaxCandidateBytes)
	retain := func(tag byte) error {
		return ProposalJournal{Store: s, Context: ctx, Limits: limits}.RetainCandidate(context.Background(),
			shardnode.Block{Number: b.Number, Hash: bytes.Repeat([]byte{tag}, 32), StateRoot: b.StateRoot.Bytes(), ParentHash: parent.Hash.Bytes(), Raw: raw, BlockSize: 3}, params, false)
	}
	for tag := byte(1); tag <= 6; tag++ {
		require.NoError(t, retain(tag), "body %d", tag)
	}
	require.ErrorIs(t, retain(7), configuredprogress.ErrCapacity)

	other := limits
	other.Bytes = 64 << 20
	_, err = s.LoadJournal(context.Background(), ctx, other)
	for name, err := range map[string]error{"start": s.EnableJournal(context.Background(), ctx, other), "read": err} {
		require.ErrorIs(t, err, configuredprogress.ErrContext, name)
		require.ErrorContains(t, err, "the journal was created for 16 candidates, 8 observations and 50724864 bytes", name)
	}
}
