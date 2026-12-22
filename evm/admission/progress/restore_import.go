package configuredprogress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

// InstallReplayedTip imports the one hot certified body after an empty-disk
// archive replay. The caller has checked every archived ancestor in the
// paired executor. This transaction starts a fresh journal at the verified
// current tip, with the replay target as its durable recovery anchor.
func (s *Store) InstallReplayedTip(ctx context.Context, c Context, limits JournalLimits, candidate JournalCandidate,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord,
	tipUC *types.UnicityCertificate, tipTR *certification.TechnicalRecord, anchor RestoreAnchor) error {
	return s.installReplayedTip(ctx, c, limits, candidate, resultUC, resultTR, tipUC, tipTR, anchor, RestoreCheckpoint{}, nil, nil, nil)
}

// InstallSameEpochReplayedTip retains the original bootstrap observation and
// installs the certified tip, progress and recovery anchor in one transaction.
func (s *Store) InstallSameEpochReplayedTip(ctx context.Context, c Context, limits JournalLimits, candidate JournalCandidate,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord,
	tipUC *types.UnicityCertificate, tipTR *certification.TechnicalRecord, anchor RestoreAnchor,
	checkpoint RestoreCheckpoint, firstUC *types.UnicityCertificate, firstTR *certification.TechnicalRecord) error {
	if checkpoint.CrossEpoch() || !checkpoint.names(anchor) || firstUC == nil || firstTR == nil {
		return ErrConflict
	}
	return s.installReplayedTip(ctx, c, limits, candidate, resultUC, resultTR, tipUC, tipTR, anchor, checkpoint, nil, firstUC, firstTR)
}

// InstallCrossEpochReplayedTip binds completion of this exact restore request
// to the new recovery anchor, using the historical tip installation path.
func (s *Store) InstallCrossEpochReplayedTip(ctx context.Context, c Context, limits JournalLimits, candidate JournalCandidate,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord,
	tipUC *types.UnicityCertificate, tipTR *certification.TechnicalRecord, anchor RestoreAnchor, checkpoint RestoreCheckpoint) error {
	if !checkpoint.CrossEpoch() || !checkpoint.names(anchor) || tipUC == nil || tipUC.GetRootEpoch() <= c.Observation.RootEpoch {
		return ErrConflict
	}
	uc, tr, err := pairBytes(tipUC, tipTR)
	if err != nil {
		return err
	}
	if string(uc) != checkpoint.UC || string(tr) != checkpoint.TR {
		return ErrConflict
	}
	return s.installReplayedTip(ctx, c, limits, candidate, resultUC, resultTR, tipUC, tipTR, anchor, checkpoint, nil, nil, nil)
}

// ErrBaseRounds is the refusal of a base whose certificates are not of the ordinary rounds they must be of.
var ErrBaseRounds = fmt.Errorf("%w: root rounds of the base", ErrConflict)

// CheckBaseRounds refuses a certified base unless its three certificates are of ordinary rounds of their epochs and the pin is not older than the
// certificate it stands for. The install checks it last; a caller checks it before it retains the block's record.
func CheckBaseRounds(ordinary func(epoch, round uint64) error, authorizing, result, pin *types.UnicityCertificate) error {
	if ordinary == nil || authorizing == nil || result == nil || pin == nil {
		return ErrConflict
	}
	for _, cert := range []struct {
		name string
		uc   *types.UnicityCertificate
	}{{"authorizing certificate", authorizing}, {"resulting certificate", result}, {"pin", pin}} {
		if err := ordinary(cert.uc.GetRootEpoch(), cert.uc.GetRootRoundNumber()); err != nil {
			return fmt.Errorf("%w: the %s of the base: %w", ErrBaseRounds, cert.name, err)
		}
	}
	if result.GetRootEpoch() == pin.GetRootEpoch() && result.GetRootRoundNumber() > pin.GetRootRoundNumber() {
		return fmt.Errorf("%w: the resulting certificate is of root round %d, after the pin's %d", ErrBaseRounds, result.GetRootRoundNumber(), pin.GetRootRoundNumber())
	}
	return nil
}

// InstallCertifiedBase installs a certified block that was not replayed here as the journal's base: the execution client holds its imported
// state, and the caller has verified the block's record under this node's own trust and confirmed that the client's head and finality are
// exactly this block. intent is the durable, still unresolved request. It completes in the same transaction as the base, so a crash
// leaves either the request alone (repeat it) or the finished base, and never a base that another request could have written. Both records
// carry the certified-base kinds (CertifiedBase).
func (s *Store) InstallCertifiedBase(ctx context.Context, c Context, limits JournalLimits, candidate JournalCandidate,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord,
	tipUC *types.UnicityCertificate, tipTR *certification.TechnicalRecord, anchor RestoreAnchor, intent RestoreCheckpoint, manifest [32]byte,
	ordinary func(epoch, round uint64) error) error {
	if !intent.CertifiedBase || !intent.CrossEpoch() || intent.Pin == ([32]byte{}) || intent.Target != ([32]byte{}) || intent.VerifiedHeight != 0 || intent.Finalizing ||
		manifest == ([32]byte{}) || anchor.Height < 2 || tipUC == nil || tipUC.GetRootEpoch() < c.Observation.RootEpoch {
		return ErrConflict
	}
	if err := CheckBaseRounds(ordinary, candidate.AuthorizingUC, resultUC, tipUC); err != nil {
		return err
	}
	uc, tr, err := pairBytes(tipUC, tipTR)
	if err != nil {
		return err
	}
	if string(uc) != intent.UC || string(tr) != intent.TR {
		return ErrConflict
	}
	anchor.CertifiedBase = true
	done := intent
	done.Target, done.VerifiedHeight, done.Finalizing = anchor.Hash, anchor.Height, true
	done.VerifiedPrefix = sha256.Sum256(append([]byte("certified-base/v1"), manifest[:]...)) // the one record this base rests on
	if !done.names(anchor) {
		return ErrConflict
	}
	return s.installReplayedTip(ctx, c, limits, candidate, resultUC, resultTR, tipUC, tipTR, anchor, intent, &done, nil, nil)
}

func (s *Store) installReplayedTip(ctx context.Context, c Context, limits JournalLimits, candidate JournalCandidate,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord,
	tipUC *types.UnicityCertificate, tipTR *certification.TechnicalRecord, anchor RestoreAnchor,
	checkpoint RestoreCheckpoint, completed *RestoreCheckpoint, firstUC *types.UnicityCertificate, firstTR *certification.TechnicalRecord) error {
	s.vm.reset() // an install: whatever the memo holds was verified under the previous state (bft-core#728)
	if anchor.CertifiedBase != (completed != nil) {
		return ErrConflict // a base and a replay finish through their own installs only
	}
	if !s.journal || limits.check() != nil || candidate.LocallyBuilt || candidate.AuthorizingUC == nil || candidate.AuthorizingTR == nil ||
		resultUC == nil || resultTR == nil || tipUC == nil || tipTR == nil || resultUC.InputRecord == nil || tipUC.InputRecord == nil ||
		candidate.Number == 0 || candidate.Number != candidate.ParentNumber+1 || candidate.Round == 0 ||
		len(candidate.Hash) != 32 || len(candidate.StateRoot) != 32 || len(candidate.ParentHash) != 32 || len(candidate.ParentState) != 32 || len(candidate.Raw) == 0 || len(candidate.Raw) > MaxCandidateBytes ||
		candidate.Round != resultUC.InputRecord.RoundNumber || candidate.AuthorizingTR.Round != candidate.Round ||
		!bytes.Equal(candidate.Hash, resultUC.InputRecord.BlockHash) || !bytes.Equal(candidate.StateRoot, resultUC.InputRecord.Hash) ||
		!bytes.Equal(candidate.StateRoot, tipUC.InputRecord.Hash) || anchor.Height != candidate.Number || anchor.RootRound != resultUC.GetRootRoundNumber() ||
		!bytes.Equal(anchor.Hash[:], candidate.Hash) || !bytes.Equal(anchor.StateRoot[:], candidate.StateRoot) {
		return ErrConflict
	}
	if rootinput.CheckEpochCertificates(candidate.AuthorizingUC, resultUC) != nil ||
		candidate.AuthorizingUC.GetRootEpoch() == resultUC.GetRootEpoch() && candidate.AuthorizingUC.GetRootRoundNumber() >= resultUC.GetRootRoundNumber() ||
		resultUC.GetRootEpoch() > tipUC.GetRootEpoch() || resultUC.GetRootEpoch() == tipUC.GetRootEpoch() && resultUC.GetRootRoundNumber() > tipUC.GetRootRoundNumber() ||
		resultUC.GetRoundNumber() > tipUC.GetRoundNumber() {
		return ErrConflict
	}
	authorizing, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, candidate.AuthorizingUC, candidate.AuthorizingTR)
	if err != nil {
		return err
	}
	result, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, resultUC, resultTR)
	if err != nil {
		return err
	}
	tip, err := rootinput.AuthenticateObservationV2(ctx, c.Observation, tipUC, tipTR)
	if err != nil {
		return err
	}
	if completed != nil && (result.Class() == observation.OriginBootstrapV2 || tip.Class() == observation.OriginBootstrapV2) {
		return ErrConflict // a journal's first ordinary certificate cannot be the bootstrap one
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	if state.i.control.Revision != 0 || state.i.observed != nil {
		return ErrConflict
	}
	tipPair, _, err := pairFromObservation(tip)
	if err != nil {
		return err
	}
	au, at, err := pairBytes(candidate.AuthorizingUC, candidate.AuthorizingTR)
	if err != nil {
		return err
	}
	ru, rt, err := pairBytes(resultUC, resultTR)
	if err != nil {
		return err
	}
	cr := journalCandidateWire{Version: journalQualityVersion, Descriptor: state.i.descriptorDigest[:], Status: 1,
		Round: candidate.Round, Number: candidate.Number, ParentNumber: candidate.ParentNumber, Hash: bytes.Clone(candidate.Hash), StateRoot: bytes.Clone(candidate.StateRoot),
		ParentHash: bytes.Clone(candidate.ParentHash), ParentState: bytes.Clone(candidate.ParentState), Raw: bytes.Clone(candidate.Raw), BlockSize: candidate.BlockSize, StateSize: candidate.StateSize,
		AuthorizingUC: au, AuthorizingTR: at, ResultingUC: ru, ResultingTR: rt, AuthorizingQuality: len(authorizing.TechnicalRecord().QualityPair) != 0, ResultingQuality: len(result.TechnicalRecord().QualityPair) != 0}
	candidateRaw, err := encodeCandidate(cr)
	if err != nil {
		return err
	}
	observations := make(map[string][]byte)
	type observationPair struct {
		uc      *types.UnicityCertificate
		u, tr   []byte
		quality bool
	}
	pairs := []observationPair{{resultUC, ru, rt, len(result.TechnicalRecord().QualityPair) != 0}, {tipUC, tipPair.UC, tipPair.TR, len(tip.TechnicalRecord().QualityPair) != 0}}
	archivePair := pairWire{UC: ru, TR: rt}
	cw := state.i.control
	cw.Revision, cw.First, cw.Observed = 1, &tipPair, &tipPair
	var firstObservation rootinput.VerifiedObservationV2
	if firstUC != nil {
		if firstUC.GetRootEpoch() != c.Observation.RootEpoch ||
			resultUC.GetRootEpoch() != firstUC.GetRootEpoch() || tipUC.GetRootEpoch() != firstUC.GetRootEpoch() {
			return ErrConflict
		}
		first, err := rootinput.AuthenticateObservationV2(ctx, c.Observation, firstUC, firstTR)
		if err != nil {
			return err
		}
		firstObservation = first
		if first.Class() != observation.OriginBootstrapV2 || result.Class() == observation.OriginBootstrapV2 {
			return ErrConflict
		}
		if rel, err := compareObservations(first, result); err != nil || rel != relationAdvance {
			return fmt.Errorf("%w: bootstrap to restored result: %v", ErrConflict, err)
		}
		cw.First = &archivePair
	}
	samePosition := resultUC.GetRootEpoch() == tipUC.GetRootEpoch() &&
		resultUC.GetRootRoundNumber() == tipUC.GetRootRoundNumber() && resultUC.GetRoundNumber() == tipUC.GetRoundNumber()
	if firstUC != nil || checkpoint.CrossEpoch() && samePosition {
		rel, err := compareObservations(result, tip)
		if err != nil || rel == relationStale {
			return fmt.Errorf("%w: restored result to tip: %v", ErrConflict, err)
		}
		if rel == relationDuplicate {
			// Keep the archived pair for the candidate and its observation
			// and progress. The checkpoint still binds the exact operator pin.
			pairs = pairs[:1]
			cw.First, cw.Observed = &archivePair, &archivePair
		}
	}
	if firstUC != nil {
		fu, ft, err := pairBytes(firstUC, firstTR)
		if err != nil {
			return err
		}
		pairs = append(pairs, observationPair{firstUC, fu, ft, len(firstObservation.TechnicalRecord().QualityPair) != 0})
	}
	for _, pair := range pairs {
		w := journalObservationWire{Version: journalQualityVersion, Descriptor: state.i.descriptorDigest[:], Round: pair.uc.GetRoundNumber(), RootRound: pair.uc.GetRootRoundNumber(),
			TargetHash: bytes.Clone(pair.uc.InputRecord.BlockHash), UC: pair.u, TR: pair.tr, Quality: pair.quality}
		if len(w.TargetHash) != 0 && !bytes.Equal(w.TargetHash, candidate.Hash) {
			return ErrConflict
		}
		raw, e := encodeObservation(w)
		if e != nil {
			return e
		}
		key := journalEpochObservationKey(pair.uc.GetRootEpoch(), w.RootRound, w.Round)
		if old, exists := observations[string(key)]; exists && !bytes.Equal(old, raw) {
			return ErrConflict
		}
		observations[string(key)] = raw
	}
	if len(observations) > limits.Observations || len(candidateRaw) > int(limits.Bytes) {
		return ErrBounds
	}
	if firstUC != nil {
		cw.Revision = uint64(len(observations))
	}
	controlPayload, err := marshal(cw)
	if err != nil {
		return err
	}
	controlRaw, err := encodeEnvelope(kindControl, controlPayload, MaxControlBytes)
	if err != nil {
		return err
	}
	anchorRaw, err := encodeRestoreAnchor(state.i.descriptorDigest, anchor)
	if err != nil {
		return err
	}
	coverageRaw, err := encodeCoverageBase(state.i.descriptorDigest, CoverageBase{Height: anchor.Height, Hash: anchor.Hash})
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) || b.Get(restoreAnchorKey) != nil || b.Get(journalCoverageBaseKey) != nil {
			return ErrStale
		}
		for _, o := range []rootinput.VerifiedObservationV2{authorizing, result, tip, firstObservation} {
			if !o.Valid() {
				continue
			}
			if err := retainQualityPair(b, o.Certificate(), o.TechnicalRecord()); err != nil {
				return err
			}
		}
		storedCheckpoint, err := readRestoreCheckpoint(b)
		if err != nil {
			return err
		}
		if storedCheckpoint != checkpoint {
			return ErrConflict
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		count, observed, size, err := journalCount(b)
		if err != nil {
			return err
		}
		if count != 0 || observed != 0 || size != 0 {
			return ErrConflict
		}
		total := int64(len(journalCandidateKey(candidate.Hash)) + len(candidateRaw))
		for key, raw := range observations {
			total += int64(len(key) + len(raw))
		}
		if total > limits.Bytes {
			return fmt.Errorf("%w: restored hot tip exceeds journal capacity", ErrBounds)
		}
		if err := b.Put(controlKey, controlRaw); err != nil {
			return err
		}
		if err := b.Put(journalCandidateKey(candidate.Hash), candidateRaw); err != nil {
			return err
		}
		for key, raw := range observations {
			if err := b.Put([]byte(key), raw); err != nil {
				return err
			}
		}
		if err := b.Put(restoreAnchorKey, anchorRaw); err != nil {
			return err
		}
		if err := b.Put(journalCoverageBaseKey, coverageRaw); err != nil {
			return err
		}
		if completed != nil {
			if err := writeRestoreCheckpoint(b, *completed); err != nil {
				return err
			}
		}
		return s.at("before-replayed-tip-commit")
	})
}
