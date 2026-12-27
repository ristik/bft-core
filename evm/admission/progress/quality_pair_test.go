package configuredprogress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
	"github.com/unicitynetwork/bft-go-base/types"
)

func qualityFixture(t *testing.T) *fixture {
	f := newFixture(t, 2)
	// The historical-assignment verifier is isolated from persistence in this
	// test; native certificate authentication still uses the real signed UC.
	f.ctx.Observation.QualityVerifier = func(_ context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, raw []byte) error {
		_, err := certification.CheckQualityPair(uc, tr, raw)
		return err
	}
	return f
}

func qualityCertificate(t *testing.T, f *fixture, ir *types.InputRecord, assigned, rootRound uint64) (*types.UnicityCertificate, *certification.TechnicalRecord) {
	t.Helper()
	tr := certifiedchain.Technical(assigned - 1)
	summary := quality.Summary{Profile: quality.TestProfile, RootEpoch: 1, ShardEpoch: tr.Epoch, Rows: make([]quality.Row, 4)}
	for i := range summary.Rows {
		summary.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
	}
	previous, current := quality.Record{Summary: summary}, quality.Record{Summary: summary}
	if ir.RoundNumber != 0 {
		current.Counters[0], current.Summary.ObservationRound = ir.RoundNumber, rootRound
	}
	raw, err := quality.EncodePair(previous, current)
	require.NoError(t, err)
	hash := sha256.Sum256(raw[2:])
	tr.StatHash, tr.QualityPair = hash[:], raw
	uc := f.c.Certify(f.c.Signer, ir, tr, rootRound)
	uc.UnicitySeal.NetworkID, uc.UnicitySeal.Signatures = 3, nil
	verifier, err := f.c.Signer.Verifier()
	require.NoError(t, err)
	key, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	id, err := network.NodeIDFromPublicKeyBytes(key)
	require.NoError(t, err)
	require.NoError(t, uc.UnicitySeal.Sign(id.String(), f.c.Signer))
	return uc, tr
}

func qualityObservation(t *testing.T, f *fixture, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) rootinput.VerifiedObservationV2 {
	t.Helper()
	o, err := rootinput.AuthenticateObservationV2(context.Background(), f.ctx.Observation, uc, tr)
	require.NoError(t, err)
	return o
}

func TestQualityJournalAtomicRetentionAndReopen(t *testing.T) {
	ctx := context.Background()
	f := qualityFixture(t)
	s, path := openJournal(t, f, testJournalLimits)
	uc, tr := qualityCertificate(t, f, &types.InputRecord{Version: 1}, 1, 4)
	original := qualityObservation(t, f, uc, tr)
	key, err := qualityKey(uc)
	require.NoError(t, err)
	prepared, _, err := s.PrepareObservation(ctx, f.ctx, original)
	require.NoError(t, err)
	interrupted := errors.New("interrupted before commit")
	s.checkpoint = func(point string) error {
		if point == "before-observation-commit" {
			return interrupted
		}
		return nil
	}
	_, _, err = s.CommitObservation(prepared)
	require.ErrorIs(t, err, interrupted)
	_, err = s.QualityPair(key)
	require.ErrorIs(t, err, quality.ErrMissing)
	s.checkpoint = nil
	admitJournal(t, s, f, original)
	require.NoError(t, s.PutJournalCandidate(ctx, f.ctx, testJournalLimits, candidateB1(f, original)))
	firstUC, firstTR := qualityCertificate(t, f, f.first(1, 2, 5).Certificate().InputRecord, 2, 5)
	result := qualityObservation(t, f, firstUC, firstTR)
	admitJournal(t, s, f, result)
	require.NoError(t, s.Close())
	s, err = OpenConfiguredV2(path, Settings{Retain: 3})
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.EnableJournal(ctx, f.ctx, testJournalLimits))
	loaded, _, err := s.Load(ctx, f.ctx)
	require.NoError(t, err)
	observed, ok := loaded.Observed()
	require.True(t, ok)
	require.Equal(t, firstTR.QualityPair, observed.TechnicalRecord().QualityPair)
	image, err := s.LoadJournal(ctx, f.ctx, testJournalLimits)
	require.NoError(t, err)
	require.Len(t, image.Candidates, 1)
	e := image.Candidates[0]
	require.True(t, e.AuthorizingQuality)
	require.True(t, e.ResultingQuality)
	require.Equal(t, tr.QualityPair, e.Candidate.AuthorizingTR.QualityPair)
	require.Equal(t, firstTR.QualityPair, e.ResultingTR.QualityPair)
	// The persisted record is not an alias of the caller or a cached snapshot.
	e.Candidate.AuthorizingTR.QualityPair[0] ^= 1
	image, err = s.LoadJournal(ctx, f.ctx, testJournalLimits)
	require.NoError(t, err)
	require.Equal(t, tr.QualityPair, image.Candidates[0].Candidate.AuthorizingTR.QualityPair)
}

func TestQualityLatePairDoesNotAdvanceOrChangeArchiveRepresentation(t *testing.T) {
	ctx := context.Background()
	f := qualityFixture(t)
	s, _ := openJournal(t, f, testJournalLimits)
	defer s.Close()
	uc, tr := qualityCertificate(t, f, &types.InputRecord{Version: 1}, 1, 4)
	bare := *tr
	bare.QualityPair = nil
	bootstrap := qualityObservation(t, f, uc, &bare)
	admitJournal(t, s, f, bootstrap)
	require.NoError(t, s.PutJournalCandidate(ctx, f.ctx, testJournalLimits, candidateB1(f, bootstrap)))
	firstUC, firstTR := qualityCertificate(t, f, f.first(1, 2, 5).Certificate().InputRecord, 2, 5)
	admitJournal(t, s, f, qualityObservation(t, f, firstUC, firstTR))
	before, _, err := s.Load(ctx, f.ctx)
	require.NoError(t, err)
	// A different TR's pair is refused even when both were signed.
	require.Error(t, s.RememberQualityPair(ctx, f.ctx, uc, &bare, firstTR.QualityPair))
	stale := qualityObservation(t, f, uc, tr)
	prepared, outcome, err := s.PrepareObservation(ctx, f.ctx, stale)
	require.NoError(t, err)
	require.Equal(t, ObservationStale, outcome)
	_, _, err = s.CommitObservation(prepared)
	require.NoError(t, err)
	after, _, err := s.Load(ctx, f.ctx)
	require.NoError(t, err)
	require.Equal(t, before.Revision(), after.Revision())
	obs, _ := after.Observed()
	require.Equal(t, firstTR.QualityPair, obs.TechnicalRecord().QualityPair)
	key, err := qualityKey(uc)
	require.NoError(t, err)
	raw, err := s.QualityPair(key)
	require.NoError(t, err)
	require.True(t, bytes.Equal(raw, tr.QualityPair))
	image, err := s.LoadJournal(ctx, f.ctx, testJournalLimits)
	require.NoError(t, err)
	require.False(t, image.Candidates[0].AuthorizingQuality, "late repair cannot change a published archive manifest")
	require.Equal(t, tr.QualityPair, image.Candidates[0].Candidate.AuthorizingTR.QualityPair)
}

func TestBootstrapBeforeSavedQualityTerminal(t *testing.T) {
	ctx := t.Context()
	f := qualityFixture(t)
	uc, tr := qualityCertificate(t, f, &types.InputRecord{Version: 1}, 1, 4)
	original := qualityObservation(t, f, uc, tr)
	block := candidateB1(f, original)
	end, endTR := qualityCertificate(t, f, f.first(1, 2, 5).Certificate().InputRecord, 2, 5)
	// Recover installed the lineage before the fresh journal was opened.
	f.ctx.Observation.EpochAuthority = &currentEpoch{epoch: 2}
	s, _ := openJournal(t, f, testJournalLimits)
	defer s.Close()
	backfill := func(u *types.UnicityCertificate, r *certification.TechnicalRecord) error {
		return s.BackfillJournalObservation(ctx, f.ctx, testJournalLimits, u, r)
	}
	require.NoError(t, s.PutHistoricalCertifiedJournalCandidate(ctx, f.ctx, testJournalLimits, block, end, endTR))
	require.ErrorContains(t, backfill(end, endTR), "no current observation")
	_, _, err := s.PrepareObservation(ctx, f.ctx, original)
	require.Error(t, err, "retired bootstrap cannot enter live admission")
	missing := *tr
	missing.QualityPair = nil
	require.Error(t, backfill(uc, &missing))
	missing.QualityPair = endTR.QualityPair
	require.Error(t, backfill(uc, &missing))
	require.NoError(t, backfill(uc, tr))
	require.NoError(t, backfill(end, endTR))
	image, err := s.LoadJournal(ctx, f.ctx, testJournalLimits)
	require.NoError(t, err)
	require.Len(t, image.Observations, 2)
	require.Equal(t, tr.QualityPair, image.Observations[0].TR.QualityPair)
	require.Equal(t, end.TRHash, image.Observations[1].UC.TRHash)
}
