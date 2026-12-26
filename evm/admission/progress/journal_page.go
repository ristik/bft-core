package configuredprogress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

// FetchedJournalEntry is one certified block fetched by a catch-up page. Both the
// original authorization and the resulting certificate are authenticated before
// the page commits.
type FetchedJournalEntry struct {
	Candidate JournalCandidate
	ResultUC  *types.UnicityCertificate
	ResultTR  *certification.TechnicalRecord
}

// FetchedEntryBytes returns the encoded journal key and value bytes a fetched
// certified block adds when neither its candidate nor its resulting observation
// is retained yet. It is used by the catch-up to cut a page by the journal's
// byte limit (#1867).
func FetchedEntryBytes(v JournalCandidate, resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord) (int64, error) {
	if resultUC == nil || resultTR == nil || v.AuthorizingUC == nil || v.AuthorizingTR == nil {
		return 0, ErrUntrusted
	}
	if len(v.Hash) != sha256.Size || len(v.StateRoot) != sha256.Size || len(v.ParentHash) != sha256.Size || len(v.ParentState) != sha256.Size ||
		len(v.Raw) == 0 || len(v.Raw) > MaxCandidateBytes || v.Number == 0 || v.Round == 0 || v.Number != v.ParentNumber+1 {
		return 0, ErrBounds
	}
	u, t, err := pairBytes(v.AuthorizingUC, v.AuthorizingTR)
	if err != nil {
		return 0, err
	}
	ru, rt, err := pairBytes(resultUC, resultTR)
	if err != nil {
		return 0, err
	}
	var dd [32]byte // digest bytes have a fixed length, so the encoded size does not depend on their value
	w := journalCandidateWire{Version: journalQualityVersion, Descriptor: dd[:], Round: v.Round, Number: v.Number, ParentNumber: v.ParentNumber,
		Hash: bytes.Clone(v.Hash), StateRoot: bytes.Clone(v.StateRoot), ParentHash: bytes.Clone(v.ParentHash), ParentState: bytes.Clone(v.ParentState),
		Raw: bytes.Clone(v.Raw), BlockSize: v.BlockSize, StateSize: v.StateSize, LocallyBuilt: v.LocallyBuilt,
		AuthorizingUC: u, AuthorizingTR: t, AuthorizingQuality: len(v.AuthorizingTR.QualityPair) != 0,
		Status: 1, ResultingUC: ru, ResultingTR: rt, ResultingQuality: len(resultTR.QualityPair) != 0}
	raw, err := encodeCandidate(w)
	if err != nil {
		return 0, err
	}
	o := journalObservationWire{Version: journalQualityVersion, Descriptor: dd[:], Round: v.Round, RootRound: resultUC.GetRootRoundNumber(),
		TargetHash: bytes.Clone(v.Hash), UC: ru, TR: rt, Quality: len(resultTR.QualityPair) != 0}
	oraw, err := encodeObservation(o)
	if err != nil {
		return 0, err
	}
	key := journalCandidateKey(v.Hash)
	okeys := journalEpochObservationKey(resultUC.GetRootEpoch(), resultUC.GetRootRoundNumber(), resultUC.GetRoundNumber())
	return int64(len(key) + len(raw) + len(okeys) + len(oraw)), nil
}

type pageCandidatePrep struct {
	v         JournalCandidate
	resultUC  *types.UnicityCertificate
	resultTR  *certification.TechnicalRecord
	w         journalCandidateWire
	key       []byte
	hasResult bool
}

func (s *Store) preparePageCandidate(ctx context.Context, c Context, state *durableImage, v JournalCandidate,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord) (pageCandidatePrep, error) {
	if resultUC == nil || resultTR == nil {
		return pageCandidatePrep{}, ErrUntrusted
	}
	if len(v.Hash) != sha256.Size || len(v.StateRoot) != sha256.Size || len(v.ParentHash) != sha256.Size || len(v.ParentState) != sha256.Size ||
		len(v.Raw) == 0 || len(v.Raw) > MaxCandidateBytes || v.Number == 0 || v.Round == 0 || v.Number != v.ParentNumber+1 {
		return pageCandidatePrep{}, ErrBounds
	}
	if v.AuthorizingUC == nil || v.AuthorizingTR == nil {
		return pageCandidatePrep{}, ErrUntrusted
	}
	authorized, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, v.AuthorizingUC, v.AuthorizingTR)
	if err != nil {
		return pageCandidatePrep{}, err
	}
	v.AuthorizingTR = authorized.TechnicalRecord()
	if v.AuthorizingTR.Round != v.Round {
		return pageCandidatePrep{}, fmt.Errorf("%w: candidate round differs from authorizing TR", ErrConflict)
	}
	u, t, err := pairBytes(v.AuthorizingUC, v.AuthorizingTR)
	if err != nil {
		return pageCandidatePrep{}, err
	}
	w := journalCandidateWire{Version: journalQualityVersion, Descriptor: state.descriptorDigest[:], Round: v.Round, Number: v.Number, ParentNumber: v.ParentNumber,
		Hash: bytes.Clone(v.Hash), StateRoot: bytes.Clone(v.StateRoot), ParentHash: bytes.Clone(v.ParentHash), ParentState: bytes.Clone(v.ParentState),
		Raw: bytes.Clone(v.Raw), BlockSize: v.BlockSize, StateSize: v.StateSize, LocallyBuilt: v.LocallyBuilt,
		AuthorizingUC: u, AuthorizingTR: t, AuthorizingQuality: len(v.AuthorizingTR.QualityPair) != 0}
	if resultUC.InputRecord == nil ||
		resultUC.GetRoundNumber() != v.Round || resultUC.InputRecord.RoundNumber != v.Round ||
		!bytes.Equal(resultUC.InputRecord.BlockHash, v.Hash) || !bytes.Equal(resultUC.InputRecord.Hash, v.StateRoot) ||
		rootinput.CheckEpochCertificates(v.AuthorizingUC, resultUC) != nil ||
		v.AuthorizingUC.GetRootEpoch() == resultUC.GetRootEpoch() && v.AuthorizingUC.GetRootRoundNumber() >= resultUC.GetRootRoundNumber() {
		return pageCandidatePrep{}, fmt.Errorf("%w: historical resulting certificate does not bind candidate after its authorization", ErrConflict)
	}
	result, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, resultUC, resultTR)
	if err != nil {
		return pageCandidatePrep{}, err
	}
	resultTR = result.TechnicalRecord()
	resultBytes, resultTRBytes, err := pairBytes(resultUC, resultTR)
	if err != nil {
		return pageCandidatePrep{}, err
	}
	w.Status, w.ResultingUC, w.ResultingTR = 1, resultBytes, resultTRBytes
	w.ResultingQuality = len(resultTR.QualityPair) != 0
	return pageCandidatePrep{v: v, resultUC: resultUC, resultTR: resultTR, w: w, key: journalCandidateKey(v.Hash), hasResult: true}, nil
}

type pageObsMode uint8

const (
	pageObsAdvanceMutate pageObsMode = iota
	pageObsAdvanceNoop
	pageObsBackfill
)

type pageObsPrep struct {
	mode        pageObsMode
	pair        *verifiedPair
	uc          *types.UnicityCertificate
	tr          *certification.TechnicalRecord
	u, t        []byte
	target      []byte
	obsKey      []byte
	legacyKey   []byte
	nextControl []byte
	qualityUC   *types.UnicityCertificate
	qualityTR   *certification.TechnicalRecord
}

type pageEntryPrep struct {
	cand pageCandidatePrep
	obs  pageObsPrep
}

func applySimObservation(sim *durableImage, pair *verifiedPair, nextControl []byte) {
	cw := sim.control
	cw.Observed = &pair.wire
	if pair.observation.Class() != observation.OriginBootstrapV2 && cw.First == nil {
		p := pair.wire
		cw.First = &p
		sim.first = pair
	}
	sim.control = cw
	sim.observed = pair
	sim.controlRaw = nextControl
}

func (s *Store) preparePageObservation(ctx context.Context, c Context, sim *durableImage,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord, advance bool) (pageObsPrep, error) {
	if resultUC == nil || resultTR == nil {
		return pageObsPrep{}, ErrUntrusted
	}
	if advance {
		hist, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, resultUC, resultTR)
		if err != nil {
			return pageObsPrep{}, err
		}
		current, err := rootinput.AuthenticateObservationV2(ctx, c.Observation, resultUC, resultTR)
		if err != nil {
			return pageObsPrep{}, err
		}
		if current.OriginIdentity() != hist.OriginIdentity() {
			return pageObsPrep{}, ErrContext
		}
		pair, err := authenticateHandle(ctx, c, hist)
		if err != nil {
			return pageObsPrep{}, err
		}
		if sim.observed == nil {
			if sim.control.Revision != 0 {
				return pageObsPrep{}, fmt.Errorf("%w: missing observed", ErrUntrusted)
			}
			if s.journal && hist.Class() != observation.OriginBootstrapV2 {
				return pageObsPrep{}, fmt.Errorf("%w: a fresh execution journal must begin with the configured bootstrap certificate", ErrUnavailable)
			}
			prepared, _, err := s.prepareObservationMutation(sim, pair, ObservationAdvanced)
			if err != nil {
				return pageObsPrep{}, err
			}
			next := prepared.p.next
			applySimObservation(sim, pair, next)
			return pageObsPrep{mode: pageObsAdvanceMutate, pair: pair, nextControl: next}, nil
		}
		rel, err := compareObservations(sim.observed.observation, pair.observation)
		if err != nil {
			return pageObsPrep{}, err
		}
		switch rel {
		case relationDuplicate:
			return pageObsPrep{mode: pageObsAdvanceNoop, pair: pair}, nil
		case relationStale:
			return pageObsPrep{mode: pageObsAdvanceNoop, pair: pair}, nil
		case relationRepeat:
			prepared, _, err := s.prepareObservationMutation(sim, pair, ObservationRepeated)
			if err != nil {
				return pageObsPrep{}, err
			}
			next := prepared.p.next
			applySimObservation(sim, pair, next)
			return pageObsPrep{mode: pageObsAdvanceMutate, pair: pair, nextControl: next}, nil
		default:
			prepared, _, err := s.prepareObservationMutation(sim, pair, ObservationAdvanced)
			if err != nil {
				return pageObsPrep{}, err
			}
			next := prepared.p.next
			applySimObservation(sim, pair, next)
			return pageObsPrep{mode: pageObsAdvanceMutate, pair: pair, nextControl: next}, nil
		}
	}
	hist, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, resultUC, resultTR)
	if err != nil {
		return pageObsPrep{}, err
	}
	pair, err := authenticateHandle(ctx, c, hist)
	if err != nil {
		return pageObsPrep{}, err
	}
	if sim.observed == nil {
		if sim.control.Revision != 0 || hist.Class() != observation.OriginBootstrapV2 || resultUC.GetRootEpoch() != c.Observation.RootEpoch ||
			!bytes.Equal(resultUC.ShardConfHash, c.Observation.ShardConfHash) {
			return pageObsPrep{}, fmt.Errorf("%w: no current observation for historical backfill", ErrUnavailable)
		}
		if c.Observation.QualityVerifier != nil && len(hist.TechnicalRecord().QualityPair) == 0 {
			return pageObsPrep{}, fmt.Errorf("%w: bootstrap quality evidence missing", ErrUnavailable)
		}
		prepared, _, err := s.prepareObservationMutation(sim, pair, ObservationAdvanced)
		if err != nil {
			return pageObsPrep{}, err
		}
		next := prepared.p.next
		applySimObservation(sim, pair, next)
		return pageObsPrep{mode: pageObsAdvanceMutate, pair: pair, nextControl: next, qualityUC: hist.Certificate(), qualityTR: hist.TechnicalRecord()}, nil
	}
	rel, err := compareCumulativeObservations(sim.observed.observation, hist)
	if err != nil || rel != relationAdvance && rel != relationDuplicate && rel != relationRepeat && rel != relationStale {
		return pageObsPrep{}, fmt.Errorf("%w: historical certificate conflicts with current progress: %v", ErrConflict, err)
	}
	var next []byte
	if rel == relationAdvance || rel == relationRepeat {
		outcome := ObservationAdvanced
		if rel == relationRepeat {
			outcome = ObservationRepeated
		}
		prepared, _, err := s.prepareObservationMutation(sim, pair, outcome)
		if err != nil {
			return pageObsPrep{}, err
		}
		next = prepared.p.next
		applySimObservation(sim, pair, next)
	}
	target := resultUC.InputRecord.BlockHash
	if len(target) != sha256.Size {
		return pageObsPrep{}, fmt.Errorf("%w: backfill needs a non-quiet target hash", ErrUntrusted)
	}
	u, t, err := pairBytes(resultUC, resultTR)
	if err != nil {
		return pageObsPrep{}, err
	}
	return pageObsPrep{mode: pageObsBackfill, pair: pair, uc: resultUC, tr: resultTR, u: u, t: t, target: target,
		obsKey:      journalEpochObservationKey(resultUC.GetRootEpoch(), resultUC.GetRootRoundNumber(), resultUC.GetRoundNumber()),
		legacyKey:   journalObservationKey(resultUC.GetRootRoundNumber(), resultUC.GetRoundNumber()),
		nextControl: next, qualityUC: hist.Certificate(), qualityTR: hist.TechnicalRecord()}, nil
}

type journalPageTx struct {
	s      *Store
	tx     *bolt.Tx
	b      *bolt.Bucket
	jx     *journalTx
	ctx    context.Context
	c      Context
	state  *durableImage
	limits JournalLimits
}

// CommitFetchedPage commits every candidate and resulting observation of a
// catch-up page in one Bolt transaction, on the catch-up path only. Either the
// whole page is durable or none of it is; verification of every entry and every
// certificate precedes the transaction. The live admission path keeps its
// synced write before a signature unchanged.
func (s *Store) CommitFetchedPage(ctx context.Context, c Context, limits JournalLimits, entries []FetchedJournalEntry, advance bool) error {
	if !s.journal {
		return fmt.Errorf("%w: journal not enabled", ErrSettings)
	}
	if err := limits.check(); err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	fp := s.frontierP()
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	preps := make([]pageEntryPrep, len(entries))
	sim := *state.i
	for i, e := range entries {
		cand, err := s.preparePageCandidate(ctx, c, state.i, e.Candidate, e.ResultUC, e.ResultTR)
		if err != nil {
			return err
		}
		obs, err := s.preparePageObservation(ctx, c, &sim, e.ResultUC, e.ResultTR, advance)
		if err != nil {
			return err
		}
		preps[i] = pageEntryPrep{cand: cand, obs: obs}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		jx, err := s.journalTx(tx, b)
		if err != nil {
			return err
		}
		w := &journalPageTx{s: s, tx: tx, b: b, jx: jx, ctx: ctx, c: c, state: state.i, limits: limits}
		txObs := state.i.observed
		for i := range preps {
			if err := w.writeCandidate(&preps[i].cand, txObs, fp); err != nil {
				return err
			}
			mutated, err := w.applyObservation(&preps[i].obs)
			if err != nil {
				return err
			}
			if mutated && preps[i].obs.pair != nil {
				txObs = preps[i].obs.pair
			}
		}
		return nil
	})
}

func (w *journalPageTx) writeCandidate(prep *pageCandidatePrep, observed *verifiedPair, fp *frontier.Policy) error {
	s, b, jx, ctx, c, limits := w.s, w.b, w.jx, w.ctx, w.c, w.limits
	v, resultUC, resultTR := prep.v, prep.resultUC, prep.resultTR
	wc := prep.w
	key := prep.key
	if err := retainQualityPair(b, v.AuthorizingUC, v.AuthorizingTR); err != nil {
		return err
	}
	if err := retainQualityPair(b, resultUC, resultTR); err != nil {
		return err
	}
	if fp != nil {
		frontierImage, e := readFrontier(b, w.state.descriptorDigest, *fp)
		if e != nil {
			return e
		}
		if frontierImage.Anchor != nil {
			anchorUC, _, e := verifiedPairBytes(ctx, c, frontierImage.Record.ResultingUC, frontierImage.Record.ResultingTR)
			if e != nil {
				return e
			}
			if supersededCandidate(v.Number, v.Round, frontierImage.Anchor.Height, anchorUC.InputRecord.RoundNumber) {
				return fmt.Errorf("%w: candidate was superseded by the certified frontier", ErrConflict)
			}
		}
	}
	if old := b.Get(key); old != nil {
		prior, e := decodeCandidate(old)
		if e != nil {
			return e
		}
		if !sameCandidateBody(wc, prior) {
			return fmt.Errorf("%w: same candidate hash has different bytes", ErrConflict)
		}
		wc.AuthorizingQuality = prior.AuthorizingQuality
		switch prior.Status {
		case 0:
			if len(prior.ResultingUC) != 0 || len(prior.ResultingTR) != 0 {
				return ErrUntrusted
			}
			if resultUC == nil || prior.LocallyBuilt {
				wc.Status, wc.ResultingUC, wc.ResultingTR = prior.Status, nil, nil
				wc.ResultingQuality = false
			}
		case 1:
			priorUC, _, verifyErr := verifiedPairBytes(ctx, c, prior.ResultingUC, prior.ResultingTR)
			if verifyErr != nil {
				return fmt.Errorf("%w: existing candidate result pair: %v", ErrUntrusted, verifyErr)
			}
			if priorUC.InputRecord == nil || priorUC.GetRoundNumber() != v.Round || priorUC.InputRecord.RoundNumber != v.Round ||
				!bytes.Equal(priorUC.InputRecord.BlockHash, v.Hash) || !bytes.Equal(priorUC.InputRecord.Hash, v.StateRoot) ||
				rootinput.CheckEpochCertificates(v.AuthorizingUC, priorUC) != nil ||
				v.AuthorizingUC.GetRootEpoch() == priorUC.GetRootEpoch() && v.AuthorizingUC.GetRootRoundNumber() >= priorUC.GetRootRoundNumber() {
				return fmt.Errorf("%w: existing candidate result pair does not bind after its authorization", ErrConflict)
			}
			wc.Status, wc.ResultingUC, wc.ResultingTR = prior.Status, bytes.Clone(prior.ResultingUC), bytes.Clone(prior.ResultingTR)
			wc.ResultingQuality = prior.ResultingQuality
		default:
			return ErrUntrusted
		}
		wc.LocallyBuilt = prior.LocallyBuilt
		raw, e := encodeCandidate(wc)
		if e != nil {
			return e
		}
		candidateChanged := !bytes.Equal(old, raw)
		if candidateChanged {
			count, observedCount, total, countErr := jx.count()
			if countErr != nil {
				return countErr
			}
			if count > limits.Candidates || observedCount > limits.Observations || total-int64(len(old))+int64(len(raw)) > limits.Bytes {
				return journalFull(limits, int64(len(raw)))
			}
		}
		if resultUC != nil {
			for _, k := range jx.observationsOf(v.Hash) {
				o, decodeErr := decodeObservation(b.Get(k))
				if decodeErr != nil {
					return decodeErr
				}
				if !bytes.Equal(o.TargetHash, v.Hash) {
					continue
				}
				observedUC, _, verifyErr := verifiedPairBytes(ctx, c, o.UC, o.TR)
				if verifyErr != nil || o.Round != v.Round || observedUC.InputRecord == nil || !bytes.Equal(observedUC.InputRecord.Hash, v.StateRoot) {
					return fmt.Errorf("%w: observed certificate differs from historical candidate: %v", ErrConflict, verifyErr)
				}
				o.Unresolved = false
				updated, encodeErr := encodeObservation(o)
				if encodeErr != nil {
					return encodeErr
				}
				if putErr := b.Put(k, updated); putErr != nil {
					return putErr
				}
				if putErr := jx.putObservation(k, updated); putErr != nil {
					return putErr
				}
			}
		}
		if candidateChanged {
			if e = b.Put(key, raw); e != nil {
				return e
			}
			if e = jx.putCandidate(key, raw); e != nil {
				return e
			}
		}
		return nil
	}
	if v.LocallyBuilt {
		for _, k := range jx.locallyBuilt() {
			prior, e := decodeCandidate(b.Get(k))
			if e != nil {
				return e
			}
			if !prior.LocallyBuilt || prior.Round != v.Round {
				continue
			}
			pu, _, e := verifiedPairBytes(ctx, c, prior.AuthorizingUC, prior.AuthorizingTR)
			if e != nil {
				return e
			}
			if pu.GetRootEpoch() == v.AuthorizingUC.GetRootEpoch() && pu.GetRootRoundNumber() == v.AuthorizingUC.GetRootRoundNumber() && pu.GetRoundNumber() == v.AuthorizingUC.GetRoundNumber() {
				return fmt.Errorf("%w: %w: a different local proposal was already retained for this authorization; refusing publication after restart", ErrConflict, ErrLocalProposalConflict)
			}
		}
	}
	for _, k := range jx.observationsOf(v.Hash) {
		o, e := decodeObservation(b.Get(k))
		if e != nil {
			return e
		}
		if !bytes.Equal(o.TargetHash, v.Hash) {
			continue
		}
		if o.Round != v.Round {
			return fmt.Errorf("%w: certificate round and candidate round differ", ErrConflict)
		}
		result, _, e := verifiedPairBytes(ctx, c, o.UC, o.TR)
		if e != nil || !bytes.Equal(result.InputRecord.Hash, v.StateRoot) {
			return fmt.Errorf("%w: resulting certificate state differs from candidate: %v", ErrConflict, e)
		}
		if wc.Status == 0 {
			wc.Status, wc.ResultingUC, wc.ResultingTR = 1, bytes.Clone(o.UC), bytes.Clone(o.TR)
			wc.ResultingQuality = o.Quality
		}
		o.Unresolved = false
		updated, e := encodeObservation(o)
		if e != nil {
			return e
		}
		if e = b.Put(k, updated); e != nil {
			return e
		}
		if e = jx.putObservation(k, updated); e != nil {
			return e
		}
	}
	var durableUC *types.UnicityCertificate
	var durableTR *certification.TechnicalRecord
	if observed != nil {
		durableUC, durableTR = observed.observation.Certificate(), observed.observation.TechnicalRecord()
	}
	if v.LocallyBuilt && wc.Status == 0 && durableUC != nil && durableUC.InputRecord != nil && v.Round < durableTR.Round && v.Round != durableUC.InputRecord.RoundNumber {
		return fmt.Errorf("%w: %w: local proposal for round %d is in a round the durable certificate closed (certified round %d, next round %d); refusing publication",
			ErrConflict, ErrLocalProposalConflict, v.Round, durableUC.InputRecord.RoundNumber, durableTR.Round)
	}
	raw, err := encodeCandidate(wc)
	if err != nil {
		return err
	}
	count, observedCount, n, err := jx.count()
	if err != nil {
		return err
	}
	if (count >= limits.Candidates || n+int64(len(key)+len(raw)) > limits.Bytes) && durableUC != nil {
		evicted, e := evictDeadCandidates(b, jx, durableUC, durableTR)
		if e != nil {
			return e
		}
		if evicted > 0 {
			if count, observedCount, n, err = jx.count(); err != nil {
				return err
			}
		}
	}
	if count >= limits.Candidates || observedCount > limits.Observations || n+int64(len(key)+len(raw)) > limits.Bytes {
		return journalFull(limits, int64(len(key)+len(raw)))
	}
	if err := s.at("before-candidate-put"); err != nil {
		return err
	}
	if err = b.Put(key, raw); err != nil {
		return err
	}
	if err = jx.putCandidate(key, raw); err != nil {
		return err
	}
	return s.at("before-candidate-commit")
}

// applyObservation writes one prepared observation and its progress advance in
// the page transaction. It reports whether the durable observed pair moved.
func (w *journalPageTx) applyObservation(prep *pageObsPrep) (bool, error) {
	s, b := w.s, w.b
	switch prep.mode {
	case pageObsAdvanceNoop:
		if prep.pair != nil {
			if err := retainQualityPair(b, prep.pair.observation.Certificate(), prep.pair.observation.TechnicalRecord()); err != nil {
				return false, err
			}
		}
		return false, nil
	case pageObsAdvanceMutate:
		if prep.pair == nil {
			return false, ErrUntrusted
		}
		if err := retainQualityPair(b, prep.pair.observation.Certificate(), prep.pair.observation.TechnicalRecord()); err != nil {
			return false, err
		}
		if len(prep.nextControl) != 0 {
			if err := b.Put(controlKey, prep.nextControl); err != nil {
				return false, err
			}
		}
		if err := w.appendObservation(prep.pair); err != nil {
			return false, err
		}
		if err := s.at("before-observation-commit"); err != nil {
			return false, err
		}
		return true, nil
	case pageObsBackfill:
		if err := retainQualityPair(b, prep.qualityUC, prep.qualityTR); err != nil {
			return false, err
		}
		for _, existingKey := range [][]byte{prep.obsKey, prep.legacyKey} {
			old := b.Get(existingKey)
			if old == nil {
				continue
			}
			ow, decodeErr := decodeObservation(old)
			if decodeErr != nil {
				return false, decodeErr
			}
			if bytes.Equal(ow.UC, prep.u) && bytes.Equal(ow.TR, prep.t) {
				return false, nil
			}
			return false, fmt.Errorf("%w: handoff terminal certificate differs at the same root/partition round", ErrConflict)
		}
		candidate := b.Get(journalCandidateKey(prep.target))
		if candidate == nil {
			return false, fmt.Errorf("%w: backfill body %x is missing", ErrUnavailable, prep.target)
		}
		cw, e := decodeCandidate(candidate)
		if e != nil {
			return false, e
		}
		if cw.Round != prep.uc.InputRecord.RoundNumber || !bytes.Equal(cw.StateRoot, prep.uc.InputRecord.Hash) {
			return false, fmt.Errorf("%w: backfill body differs from certificate", ErrConflict)
		}
		if len(prep.nextControl) != 0 {
			if err := b.Put(controlKey, prep.nextControl); err != nil {
				return false, err
			}
		}
		if err := w.appendObservation(prep.pair); err != nil {
			return false, err
		}
		if len(prep.nextControl) != 0 {
			if err := s.at("before-observation-commit"); err != nil {
				return false, err
			}
		}
		return len(prep.nextControl) != 0, nil
	}
	return false, errors.New("configuredprogress: unknown page observation mode")
}

// appendObservation is appendJournalObservation for the shared page transaction.
func (w *journalPageTx) appendObservation(pair *verifiedPair) error {
	s, b, jx := w.s, w.b, w.jx
	if pair == nil {
		return ErrUntrusted
	}
	limits := w.limits
	uc, tr := pair.observation.Certificate(), pair.observation.TechnicalRecord()
	if err := retainQualityPair(b, uc, tr); err != nil {
		return err
	}
	u, t, err := pairBytes(uc, tr)
	if err != nil {
		return err
	}
	ir := uc.InputRecord
	target := bytes.Clone(ir.BlockHash)
	if len(target) != 0 && len(target) != sha256.Size {
		return ErrUntrusted
	}
	owire := journalObservationWire{Version: journalQualityVersion, Descriptor: w.state.descriptorDigest[:], Round: ir.RoundNumber, RootRound: uc.GetRootRoundNumber(), TargetHash: target, UC: u, TR: t, Quality: len(tr.QualityPair) != 0}
	key := journalEpochObservationKey(uc.GetRootEpoch(), owire.RootRound, owire.Round)
	if old := b.Get(journalObservationKey(owire.RootRound, owire.Round)); old != nil {
		ow, e := decodeObservation(old)
		if e != nil {
			return e
		}
		if bytes.Equal(ow.UC, u) && bytes.Equal(ow.TR, t) {
			return nil
		}
	}
	if old := b.Get(key); old != nil {
		ow, e := decodeObservation(old)
		if e != nil {
			return e
		}
		if !bytes.Equal(ow.UC, u) || !bytes.Equal(ow.TR, t) {
			return fmt.Errorf("%w: resulting certificate differs at same root/partition round", ErrConflict)
		}
		return nil
	}
	if len(target) > 0 {
		ck := journalCandidateKey(target)
		if raw := b.Get(ck); raw != nil {
			cw, e := decodeCandidate(raw)
			if e != nil {
				return e
			}
			if cw.Round != owire.Round || !bytes.Equal(cw.StateRoot, ir.Hash) {
				return fmt.Errorf("%w: resulting certificate disagrees with candidate", ErrConflict)
			}
			if cw.Status == 0 {
				cw.Status, cw.ResultingUC, cw.ResultingTR = 1, bytes.Clone(u), bytes.Clone(t)
				cw.ResultingQuality = len(tr.QualityPair) != 0
				updated, e := encodeCandidate(cw)
				if e != nil {
					return e
				}
				if e = b.Put(ck, updated); e != nil {
					return e
				}
				if e = jx.putCandidate(ck, updated); e != nil {
					return e
				}
			}
		} else {
			owire.Unresolved = true
		}
	}
	raw, err := encodeObservation(owire)
	if err != nil {
		return err
	}
	count, observed, n, err := jx.count()
	if err != nil {
		return err
	}
	evicted, err := evictDeadCandidates(b, jx, uc, tr)
	if err != nil {
		return err
	}
	superseded := 0
	if observed >= limits.Observations || n+int64(len(key)+len(raw)) > limits.Bytes {
		irBytes, e := canonicalIR(uc)
		if e != nil {
			return e
		}
		if superseded, e = evictSupersededObservations(b, jx, key, uc.GetRootEpoch(), owire.RootRound, !owire.Unresolved, target, irBytes); e != nil {
			return e
		}
	}
	if evicted+superseded > 0 {
		if count, observed, n, err = jx.count(); err != nil {
			return err
		}
	}
	if count > limits.Candidates || observed >= limits.Observations || n+int64(len(key)+len(raw)) > limits.Bytes {
		return journalFull(limits, int64(len(key)+len(raw)))
	}
	if err = s.at("before-journal-observation-put"); err != nil {
		return err
	}
	if err = b.Put(key, raw); err != nil {
		return err
	}
	if err = jx.putObservation(key, raw); err != nil {
		return err
	}
	return s.at("before-journal-observation-commit")
}
