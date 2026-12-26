package configuredprogress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"time"

	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

// The journal shares the configured-progress transaction domain. A resulting certificate and
// its candidate association are published by CommitObservation's single Bolt transaction, before
// configured admission can deliver the certificate to a round or advance the live LUC.
const journalVersion uint64 = 1

// Version 2 changes only records carrying quality-pair presence and the
// journal meta that selects their generation. Restore anchors and other
// unchanged records retain their original canonical bytes.
const journalQualityVersion uint64 = 2
const (
	journalCandidateKind   uint64 = 3
	journalObservationKind uint64 = 4
	journalMetaKind        uint64 = 5
	MaxCandidateBytes             = shardnode.MaxBlockBytes
	MaxJournalCandidates          = 4096
	MaxJournalObservations        = 8192
	MaxJournalBytes               = 128 << 20
)

var (
	// ErrLocalProposalConflict identifies the safe-to-decline case where a
	// leader already retained different bytes for this exact authorization.
	ErrLocalProposalConflict = errors.New("configured progress: local proposal already retained")
	journalMetaKey           = []byte("journal/meta")
	journalCandidatePrefix   = []byte("journal/c/")
	journalObservationPrefix = []byte("journal/o/")
)

type JournalLimits struct {
	Candidates   int
	Observations int
	Bytes        int64
}

const (
	// pendingBodies is the number of largest bodies the smallest journal has room for: the last archived block, which stays as the
	// journal's base; three certified blocks waiting to be archived; the proposal of the current round; and one to spare. It is a minimum
	// to run with, not what a journal holds while it keeps up: a block leaves only after the local record, the replicas and the frontier,
	// each done by a pass every two seconds, so with one block a second about six can wait. When the journal is full, the node declines
	// rounds until the archive has caught up.
	pendingBodies = 1 + 3 + 1 + 1
	// certificateBytes is the allowance for the certificates retained with one body: about 10 KiB with 16 root signatures, 40 KiB with 100.
	certificateBytes = 64 << 10
	// MinValidatorJournalBytes is the smallest journal a validator may run with: bodies of the largest size in every place.
	MinValidatorJournalBytes = pendingBodies * (MaxCandidateBytes + certificateBytes)
)

// CheckValidator refuses a journal in which blocks of the largest size would leave no room for the next one. Smaller limits stay possible
// for the store itself.
func (l JournalLimits) CheckValidator() error {
	if l.Bytes < MinValidatorJournalBytes {
		return fmt.Errorf("%w: a journal of %d bytes is too small: %d blocks of the largest size (%d bytes) with their certificates need %d",
			ErrSettings, l.Bytes, pendingBodies, MaxCandidateBytes, MinValidatorJournalBytes)
	}
	return l.check()
}

func (l JournalLimits) check() error {
	if l.Candidates < 1 || l.Candidates > MaxJournalCandidates || l.Observations < 1 || l.Observations > MaxJournalObservations || l.Bytes < MaxCandidateBytes || l.Bytes > MaxJournalBytes {
		return fmt.Errorf("%w: journal limits outside candidates 1..%d, observations 1..%d, bytes %d..%d", ErrSettings, MaxJournalCandidates, MaxJournalObservations, MaxCandidateBytes, MaxJournalBytes)
	}
	return nil
}

type journalMetaWire struct {
	_            struct{} `cbor:",toarray"`
	Version      uint64
	Descriptor   []byte
	Candidates   uint64
	Observations uint64
	Bytes        uint64
}
type journalCandidateWire struct {
	_                                             struct{} `cbor:",toarray"`
	Version                                       uint64
	Descriptor                                    []byte
	Status                                        uint64 // 0 candidate, 1 certified
	Round, Number, ParentNumber                   uint64
	Hash, StateRoot, ParentHash, ParentState, Raw []byte
	BlockSize, StateSize                          uint64
	LocallyBuilt                                  bool
	AuthorizingUC, AuthorizingTR                  []byte
	ResultingUC, ResultingTR                      []byte
	AuthorizingQuality, ResultingQuality          bool // presence in the immutable archive representation
}
type journalObservationWire struct {
	_                struct{} `cbor:",toarray"`
	Version          uint64
	Descriptor       []byte
	Round, RootRound uint64
	TargetHash       []byte // nil for a quiet or bootstrap certificate
	Unresolved       bool
	UC, TR           []byte
	Quality          bool
}

// JournalCandidate retains the executor's exact dissemination bytes and its original authorizing
// pair. The resulting certificate is a different pair and is filled only by admission.
type JournalCandidate struct {
	Round, Number, ParentNumber                   uint64
	Hash, StateRoot, ParentHash, ParentState, Raw []byte
	BlockSize, StateSize                          uint64
	LocallyBuilt                                  bool
	AuthorizingUC                                 *types.UnicityCertificate
	AuthorizingTR                                 *certification.TechnicalRecord
}

func makeCandidateWire(dd [32]byte, v JournalCandidate, aUC, aTR []byte, aq bool) journalCandidateWire {
	return journalCandidateWire{Version: journalQualityVersion, Descriptor: dd[:], Round: v.Round, Number: v.Number, ParentNumber: v.ParentNumber,
		Hash: bytes.Clone(v.Hash), StateRoot: bytes.Clone(v.StateRoot), ParentHash: bytes.Clone(v.ParentHash), ParentState: bytes.Clone(v.ParentState),
		Raw: bytes.Clone(v.Raw), BlockSize: v.BlockSize, StateSize: v.StateSize, LocallyBuilt: v.LocallyBuilt,
		AuthorizingUC: aUC, AuthorizingTR: aTR, AuthorizingQuality: aq}
}

func makeObservationWire(dd [32]byte, uc *types.UnicityCertificate, u, t []byte, quality bool) journalObservationWire {
	ir := uc.InputRecord
	return journalObservationWire{Version: journalQualityVersion, Descriptor: dd[:], Round: ir.RoundNumber, RootRound: uc.GetRootRoundNumber(),
		TargetHash: bytes.Clone(ir.BlockHash), UC: u, TR: t, Quality: quality}
}

func validJournalCandidate(v JournalCandidate) bool {
	return len(v.Hash) == sha256.Size && len(v.StateRoot) == sha256.Size && len(v.ParentHash) == sha256.Size && len(v.ParentState) == sha256.Size &&
		len(v.Raw) != 0 && len(v.Raw) <= MaxCandidateBytes && v.Number != 0 && v.Round != 0 && v.Number == v.ParentNumber+1
}

type JournalEntry struct {
	Candidate                            JournalCandidate
	Certified                            bool
	ResultingUC                          *types.UnicityCertificate
	ResultingTR                          *certification.TechnicalRecord
	AuthorizingQuality, ResultingQuality bool
	// Archive is the resulting pair the ARCHIVE representation of this block carries when it differs from the association above (bft-core#876): nil until a selection
	// is made. The association (ResultingUC/TR) is never changed by it.
	Archive *ArchiveSelection
}

// ArchiveResult is the resulting pair the archive representation of this block carries: the selected pair if one was selected (bft-core#876), else the association.
func (e JournalEntry) ArchiveResult() (*types.UnicityCertificate, *certification.TechnicalRecord) {
	if e.Archive != nil {
		return e.Archive.UC, e.Archive.TR
	}
	return e.ResultingUC, e.ResultingTR
}

type JournalObservation struct {
	UC         *types.UnicityCertificate
	TR         *certification.TechnicalRecord
	TargetHash []byte
	Unresolved bool
}
type JournalSnapshot struct {
	Candidates               []JournalEntry
	Observations             []JournalObservation
	Bytes                    int64
	Frontier                 *FrontierSnapshot
	Restored                 *RestoreAnchor
	RestoreBase              *RestoreAnchor
	CoverageBase             *CoverageBase
	coverageBaseNeedsPersist bool
}

func journalCandidateKey(hash []byte) []byte {
	return append(bytes.Clone(journalCandidatePrefix), hash...)
}

func sameCandidateBody(a, b journalCandidateWire) bool {
	return a.Version == b.Version && bytes.Equal(a.Descriptor, b.Descriptor) && a.Round == b.Round && a.Number == b.Number &&
		a.ParentNumber == b.ParentNumber && bytes.Equal(a.Hash, b.Hash) && bytes.Equal(a.StateRoot, b.StateRoot) &&
		bytes.Equal(a.ParentHash, b.ParentHash) && bytes.Equal(a.ParentState, b.ParentState) && bytes.Equal(a.Raw, b.Raw) &&
		a.BlockSize == b.BlockSize && a.StateSize == b.StateSize && bytes.Equal(a.AuthorizingUC, b.AuthorizingUC) &&
		bytes.Equal(a.AuthorizingTR, b.AuthorizingTR)
}
func journalObservationKey(root, round uint64) []byte {
	k := make([]byte, len(journalObservationPrefix)+16)
	copy(k, journalObservationPrefix)
	binary.BigEndian.PutUint64(k[len(journalObservationPrefix):], root)
	binary.BigEndian.PutUint64(k[len(journalObservationPrefix)+8:], round)
	return k
}

func journalEpochObservationKey(epoch, root, round uint64) []byte {
	k := make([]byte, len(journalObservationPrefix)+24)
	copy(k, journalObservationPrefix)
	binary.BigEndian.PutUint64(k[len(journalObservationPrefix):], epoch)
	binary.BigEndian.PutUint64(k[len(journalObservationPrefix)+8:], root)
	binary.BigEndian.PutUint64(k[len(journalObservationPrefix)+16:], round)
	return k
}

// EnableJournal requires an initialized, fresh configured-origin v2 store. There is no implicit
// migration from a legacy LUC/record or from an already advanced configured-progress database.
// Reopening requires the identical limits and descriptor; no history is discarded at capacity.
func (s *Store) EnableJournal(ctx context.Context, c Context, limits JournalLimits) error {
	s.vm.reset() // an install: whatever the memo holds was verified under the previous state (bft-core#728)
	if err := limits.check(); err != nil {
		return err
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	dd := state.i.descriptorDigest
	meta := journalMetaWire{Version: journalQualityVersion, Descriptor: dd[:], Candidates: uint64(limits.Candidates), Observations: uint64(limits.Observations), Bytes: uint64(limits.Bytes)}
	p, err := marshal(meta)
	if err != nil {
		return err
	}
	raw, err := encodeEnvelope(journalMetaKind, p, MaxDescriptorBytes)
	if err != nil {
		return err
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		old := b.Get(journalMetaKey)
		if old != nil {
			if !bytes.Equal(old, raw) {
				if err := readJournalMeta(b, dd, limits); errors.Is(err, ErrContext) {
					return err // another origin, or other limits: the error names both sets
				}
				return fmt.Errorf("%w: journal version changed or its record is damaged", ErrContext)
			}
			return nil
		}
		if state.i.control.Revision != 0 {
			return fmt.Errorf("%w: existing progress lacks a complete proposal history; use fresh D2 lane state", ErrVersion)
		}
		return b.Put(journalMetaKey, raw)
	})
	if err != nil {
		return err
	}
	s.journal = true
	if present, err := s.frontierPresent(); err != nil {
		return err
	} else if present {
		return nil // EnableFrontier must authenticate the anchor before a reader starts.
	}
	_, err = s.LoadJournal(ctx, c, limits)
	return err
}

func readJournalMeta(b *bolt.Bucket, dd [32]byte, limits JournalLimits) error {
	if b == nil {
		return ErrUnavailable
	}
	raw := b.Get(journalMetaKey)
	if raw == nil {
		return fmt.Errorf("%w: journal marker absent", ErrUnavailable)
	}
	p, err := decodeEnvelope(raw, journalMetaKind, MaxDescriptorBytes)
	if err != nil {
		return err
	}
	var m journalMetaWire
	if err := decodePayload(p, &m); err != nil {
		return err
	}
	if m.Version != journalQualityVersion {
		return ErrVersion
	}
	if !bytes.Equal(m.Descriptor, dd[:]) {
		return ErrContext
	}
	if m.Candidates != uint64(limits.Candidates) || m.Observations != uint64(limits.Observations) || m.Bytes != uint64(limits.Bytes) {
		return fmt.Errorf("%w: the journal was created for %d candidates, %d observations and %d bytes and cannot be opened with %d, %d and %d",
			ErrContext, m.Candidates, m.Observations, m.Bytes, limits.Candidates, limits.Observations, limits.Bytes)
	}
	return nil
}

// journalFull classifies a refused insertion: an entry that would not fit an EMPTY journal (or a journal with no room for any entry of its
// kind) can never be admitted, which is ErrBounds: it stops the node, unless the entry is the candidate of another leader, whose round the node
// then sits out. Otherwise the journal is only full for now, ErrCapacity (back-pressure).
func journalFull(limits JournalLimits, entry int64) error {
	if entry > limits.Bytes || limits.Candidates <= 0 || limits.Observations <= 0 {
		return fmt.Errorf("%w: the entry cannot fit the journal's limits", ErrBounds)
	}
	return ErrCapacity
}

func journalCount(b *bolt.Bucket) (candidates, observations int, n int64, err error) {
	c := b.Cursor()
	for k, v := c.Seek(journalCandidatePrefix); k != nil && bytes.HasPrefix(k, journalCandidatePrefix); k, v = c.Next() {
		candidates++
		n += int64(len(k) + len(v))
		if candidates > MaxJournalCandidates || n > MaxJournalBytes {
			return 0, 0, 0, ErrBounds
		}
	}
	for k, v := c.Seek(journalObservationPrefix); k != nil && bytes.HasPrefix(k, journalObservationPrefix); k, v = c.Next() {
		observations++
		n += int64(len(k) + len(v))
		if observations > MaxJournalObservations || n > MaxJournalBytes {
			return 0, 0, 0, ErrBounds
		}
	}
	return
}

func encodeCandidate(w journalCandidateWire) ([]byte, error) {
	p, err := marshal(w)
	if err != nil {
		return nil, err
	}
	return encodeEnvelope(journalCandidateKind, p, MaxCandidateBytes+MaxPairBytes*3)
}
func decodeCandidate(raw []byte) (journalCandidateWire, error) {
	p, err := decodeEnvelope(raw, journalCandidateKind, MaxCandidateBytes+MaxPairBytes*3)
	if err != nil {
		return journalCandidateWire{}, err
	}
	var w journalCandidateWire
	err = decodePayload(p, &w)
	return w, err
}
func encodeObservation(w journalObservationWire) ([]byte, error) {
	p, err := marshal(w)
	if err != nil {
		return nil, err
	}
	return encodeEnvelope(journalObservationKind, p, MaxPairBytes*2+4096)
}
func decodeObservation(raw []byte) (journalObservationWire, error) {
	p, err := decodeEnvelope(raw, journalObservationKind, MaxPairBytes*2+4096)
	if err != nil {
		return journalObservationWire{}, err
	}
	var w journalObservationWire
	err = decodePayload(p, &w)
	return w, err
}
func pairBytes(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) ([]byte, []byte, error) {
	u, err := types.Cbor.Marshal(uc)
	if err != nil {
		return nil, nil, err
	}
	t, err := types.Cbor.Marshal(tr)
	if err != nil {
		return nil, nil, err
	}
	if len(u) == 0 || len(t) == 0 || len(u)+len(t) > MaxPairBytes {
		return nil, nil, ErrBounds
	}
	return u, t, nil
}
func verifiedPairBytes(ctx context.Context, c Context, u, t []byte) (*types.UnicityCertificate, *certification.TechnicalRecord, error) {
	if len(u) == 0 || len(t) == 0 || len(u)+len(t) > MaxPairBytes {
		return nil, nil, ErrBounds
	}
	var uc types.UnicityCertificate
	var tr certification.TechnicalRecord
	if err := types.Cbor.Unmarshal(u, &uc); err != nil {
		return nil, nil, err
	}
	if err := types.Cbor.Unmarshal(t, &tr); err != nil {
		return nil, nil, err
	}
	if _, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, &uc, &tr); err != nil {
		return nil, nil, err
	}
	return &uc, &tr, nil
}

// PutJournalCandidate is the fsync barrier before publication or signing. It also resolves a
// previously durable UC whose body arrived later. Repeated identical candidates are idempotent;
// a hash reused for different bytes is a conflict. The configured origin is checked on every call.
func (s *Store) PutJournalCandidate(ctx context.Context, c Context, limits JournalLimits, v JournalCandidate) error {
	return s.putJournalCandidate(ctx, c, limits, v, false, nil, nil, nil)
}

// PutHistoricalJournalCandidate retains a peer-recovered body whose original
// authorization was signed before the installed root epoch. This grants no
// current admission authority; the caller must verify the resulting certificate
// and the block binding before retaining the body.
func (s *Store) PutHistoricalJournalCandidate(ctx context.Context, c Context, limits JournalLimits, v JournalCandidate) error {
	return s.putJournalCandidate(ctx, c, limits, v, true, nil, nil, nil)
}

// PutHistoricalCertifiedJournalCandidate retains a historical body with the
// exact resulting certificate pair from its independently verified archive
// record. A later repeat observation for the same input record does not replace
// this immutable archive association.
func (s *Store) PutHistoricalCertifiedJournalCandidate(ctx context.Context, c Context, limits JournalLimits, v JournalCandidate,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord) error {
	if resultUC == nil || resultTR == nil {
		return ErrUntrusted
	}
	return s.putJournalCandidate(ctx, c, limits, v, true, resultUC, resultTR, nil)
}

func (s *Store) putJournalCandidate(ctx context.Context, c Context, limits JournalLimits, v JournalCandidate, historical bool,
	resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord, page *pageTx) error {
	fp := s.frontierP()
	if !s.journal {
		return fmt.Errorf("%w: journal not enabled", ErrSettings)
	}
	if err := limits.check(); err != nil {
		return err
	}
	state, err := s.stateFor(ctx, c, page)
	if err != nil {
		return err
	}
	if !validJournalCandidate(v) {
		if len(v.Raw) > MaxCandidateBytes {
			return fmt.Errorf("%w: %d bytes, limit %d", ErrCandidateTooLarge, len(v.Raw), MaxCandidateBytes)
		}
		return ErrBounds
	}
	if v.AuthorizingUC == nil || v.AuthorizingTR == nil {
		return ErrUntrusted
	}
	authenticate := rootinput.AuthenticateObservationV2
	if historical {
		authenticate = rootinput.AuthenticateHistoricalObservationV2
	}
	authorized, err := authenticate(ctx, c.Observation, v.AuthorizingUC, v.AuthorizingTR)
	if err != nil {
		return err
	}
	v.AuthorizingTR = authorized.TechnicalRecord()
	if v.AuthorizingTR.Round != v.Round {
		return fmt.Errorf("%w: candidate round differs from authorizing TR", ErrConflict)
	}
	u, t, err := pairBytes(v.AuthorizingUC, v.AuthorizingTR)
	if err != nil {
		return err
	}
	w := makeCandidateWire(state.i.descriptorDigest, v, u, t, len(v.AuthorizingTR.QualityPair) != 0)
	if resultUC != nil || resultTR != nil {
		if !historical || resultUC == nil || resultTR == nil || resultUC.InputRecord == nil ||
			resultUC.GetRoundNumber() != v.Round || resultUC.InputRecord.RoundNumber != v.Round ||
			!bytes.Equal(resultUC.InputRecord.BlockHash, v.Hash) || !bytes.Equal(resultUC.InputRecord.Hash, v.StateRoot) ||
			rootinput.CheckEpochCertificates(v.AuthorizingUC, resultUC) != nil ||
			v.AuthorizingUC.GetRootEpoch() == resultUC.GetRootEpoch() && v.AuthorizingUC.GetRootRoundNumber() >= resultUC.GetRootRoundNumber() {
			return fmt.Errorf("%w: historical resulting certificate does not bind candidate after its authorization", ErrConflict)
		}
		result, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, resultUC, resultTR)
		if err != nil {
			return err
		}
		resultTR = result.TechnicalRecord()
		resultBytes, resultTRBytes, err := pairBytes(resultUC, resultTR)
		if err != nil {
			return err
		}
		w.Status, w.ResultingUC, w.ResultingTR = 1, resultBytes, resultTRBytes
		w.ResultingQuality = len(resultTR.QualityPair) != 0
	}
	key := journalCandidateKey(v.Hash)
	update := func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		if err := retainQualityPair(b, v.AuthorizingUC, v.AuthorizingTR); err != nil {
			return err
		}
		if err := retainQualityPair(b, resultUC, resultTR); err != nil {
			return err
		}
		var jx *journalTx
		if page != nil {
			jx = page.jx
		} else if jx, err = s.journalTx(tx, b); err != nil {
			return err
		}
		if fp != nil {
			frontierImage, e := readFrontier(b, state.i.descriptorDigest, *fp)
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
			if !sameCandidateBody(w, prior) {
				return fmt.Errorf("%w: same candidate hash has different bytes", ErrConflict)
			}
			w.AuthorizingQuality = prior.AuthorizingQuality
			switch prior.Status {
			case 0:
				if len(prior.ResultingUC) != 0 || len(prior.ResultingTR) != 0 {
					return ErrUntrusted
				}
				// Local proposals become certified in the observation transaction.
				// Recovery may fetch their result before that transaction can commit.
				if resultUC == nil || prior.LocallyBuilt {
					w.Status, w.ResultingUC, w.ResultingTR = prior.Status, nil, nil
					w.ResultingQuality = false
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
				// The first verified result pair is the immutable archive association.
				// A later, valid repeat UC is still admitted as an observation, but it
				// cannot change the certificate that originally certified this body.
				w.Status, w.ResultingUC, w.ResultingTR = prior.Status, bytes.Clone(prior.ResultingUC), bytes.Clone(prior.ResultingTR)
				w.ResultingQuality = prior.ResultingQuality
			default:
				return ErrUntrusted
			}
			// The first retained candidate record owns its provenance; a peer or
			// local retry cannot reclassify the source on a repeated insertion.
			w.LocallyBuilt = prior.LocallyBuilt
			raw, e := encodeCandidate(w)
			if e != nil {
				return e
			}
			candidateChanged := !bytes.Equal(old, raw)
			if candidateChanged {
				count, observed, total, countErr := jx.count()
				if countErr != nil {
					return countErr
				}
				if count > limits.Candidates || observed > limits.Observations || total-int64(len(old))+int64(len(raw)) > limits.Bytes {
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
				if err = b.Put(key, raw); err != nil {
					return err
				}
				if err = jx.putCandidate(key, raw); err != nil {
					return err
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
		// A root certificate may be durable before its candidate body arrives.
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
			if w.Status == 0 {
				w.Status, w.ResultingUC, w.ResultingTR = 1, bytes.Clone(o.UC), bytes.Clone(o.TR)
				w.ResultingQuality = o.Quality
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
		if state.i.observed != nil {
			durableUC, durableTR = state.i.observed.observation.Certificate(), state.i.observed.observation.TechnicalRecord()
		}
		// A local proposal for a round the root has closed (below the durable TR round) and that is not the round of the durable certified input
		// record can never be certified, and it may stand in for a dead local proposal that evictDeadCandidates removed for the same
		// authorization: every evicted round r has IR.RoundNumber < r < TR.Round at eviction, and since the root accepts no request for r after
		// that, no later durable certificate has IR.RoundNumber == r. Declining it keeps the one-local-proposal-per-authorization rule across
		// eviction (bft-core#1019).
		if v.LocallyBuilt && !historical && w.Status == 0 && durableUC != nil && durableUC.InputRecord != nil && v.Round < durableTR.Round && v.Round != durableUC.InputRecord.RoundNumber {
			return fmt.Errorf("%w: %w: local proposal for round %d is in a round the durable certificate closed (certified round %d, next round %d); refusing publication",
				ErrConflict, ErrLocalProposalConflict, v.Round, durableUC.InputRecord.RoundNumber, durableTR.Round)
		}
		raw, err := encodeCandidate(w)
		if err != nil {
			return err
		}
		count, observed, n, err := jx.count()
		if err != nil {
			return err
		}
		if (count >= limits.Candidates || n+int64(len(key)+len(raw)) > limits.Bytes) && durableUC != nil {
			// At the bound, first free the uncertified candidates the durable certificate proves dead (bft-core#1019).
			evicted, e := evictDeadCandidates(b, jx, durableUC, durableTR)
			if e != nil {
				return e
			}
			if evicted > 0 {
				if count, observed, n, err = jx.count(); err != nil {
					return err
				}
			}
		}
		if int64(len(key)+len(raw)) > limits.Bytes {
			return fmt.Errorf("%w: the entry has %d bytes, the whole journal %d", ErrCandidateTooLarge, len(key)+len(raw), limits.Bytes)
		}
		if count >= limits.Candidates || observed > limits.Observations || n+int64(len(key)+len(raw)) > limits.Bytes {
			return journalFull(limits, int64(len(key)+len(raw)))
		}
		if err := s.at("before-candidate-put"); err != nil {
			return err
		}
		if err := b.Put(key, raw); err != nil {
			return err
		}
		if err := jx.putCandidate(key, raw); err != nil {
			return err
		}
		return s.at("before-candidate-commit")
	}
	if page != nil {
		return update(page.tx)
	}
	return s.db.Update(update)
}

func (s *Store) appendJournalObservation(tx *bolt.Tx, pair *verifiedPair, dd [32]byte, page *pageTx) error {
	b := tx.Bucket(bucketName)
	var jx *journalTx
	var err error
	if page != nil {
		jx = page.jx
	} else if jx, err = s.journalTx(tx, b); err != nil {
		return err
	}
	if pair == nil {
		return ErrUntrusted
	}
	// Limits are stored in the durable marker, so a changed process setting cannot silently relax it.
	metaRaw := b.Get(journalMetaKey)
	if metaRaw == nil {
		return ErrUnavailable
	}
	mp, err := decodeEnvelope(metaRaw, journalMetaKind, MaxDescriptorBytes)
	if err != nil {
		return err
	}
	var meta journalMetaWire
	if err = decodePayload(mp, &meta); err != nil {
		return err
	}
	if meta.Version != journalQualityVersion || !bytes.Equal(meta.Descriptor, dd[:]) || meta.Candidates > math.MaxInt || meta.Observations > math.MaxInt || meta.Bytes > math.MaxInt64 {
		return ErrContext
	}
	limits := JournalLimits{Candidates: int(meta.Candidates), Observations: int(meta.Observations), Bytes: int64(meta.Bytes)}
	if err = limits.check(); err != nil {
		return err
	}
	uc, tr := pair.observation.Certificate(), pair.observation.TechnicalRecord()
	if err := retainQualityPair(b, uc, tr); err != nil {
		return err
	}
	u, t, err := pairBytes(uc, tr)
	if err != nil {
		return err
	}
	ir := uc.InputRecord
	w := makeObservationWire(dd, uc, u, t, len(tr.QualityPair) != 0)
	if len(w.TargetHash) != 0 && len(w.TargetHash) != sha256.Size {
		return ErrUntrusted
	}
	key := journalEpochObservationKey(uc.GetRootEpoch(), w.RootRound, w.Round)
	// A journal written before epoch-qualified keys may already hold this
	// exact observation under the legacy coordinate.
	if old := b.Get(journalObservationKey(w.RootRound, w.Round)); old != nil {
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
	if len(w.TargetHash) > 0 {
		ck := journalCandidateKey(w.TargetHash)
		if raw := b.Get(ck); raw != nil {
			cw, e := decodeCandidate(raw)
			if e != nil {
				return e
			}
			if cw.Round != w.Round || !bytes.Equal(cw.StateRoot, ir.Hash) {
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
			w.Unresolved = true
		}
	}
	raw, err := encodeObservation(w)
	if err != nil {
		return err
	}
	count, observed, n, err := jx.count()
	if err != nil {
		return err
	}
	// Every committed certificate frees the uncertified candidates it proves dead (bft-core#1019, rule 1), not only at the bound: once a
	// certificate of the stuck height is admitted no single certificate can prove them dead any more, so candidates left for later could
	// only be freed by the frontier, which cannot pass the stuck height on a node that must first catch up to it. Their authorizing
	// observations become evictable with them.
	evicted, err := evictDeadCandidates(b, jx, uc, tr)
	if err != nil {
		return err
	}
	superseded := 0
	if observed >= limits.Observations || n+int64(len(key)+len(raw)) > limits.Bytes {
		// At the observation bound, also free the earlier repeats of the same certified input record (rule 2). Their supersession does not
		// depend on progress, so it can wait for the bound (or for EvictSuperseded, which a catch-up calls before it checks for room).
		irBytes, e := canonicalIR(uc)
		if e != nil {
			return e
		}
		if superseded, e = evictSupersededObservations(b, jx, key, uc.GetRootEpoch(), w.RootRound, !w.Unresolved, w.TargetHash, irBytes); e != nil {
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

// BackfillJournalObservation admits an independently authenticated certificate
// for a fetched body. A cumulative successor repairs progress as well as the
// journal; an older certificate is retained without moving progress backwards.
// The candidate association, observation, and any progress advance are one
// Bolt transaction.
func (s *Store) BackfillJournalObservation(ctx context.Context, c Context, limits JournalLimits, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	return s.backfillJournalObservation(ctx, c, limits, uc, tr, nil)
}

func (s *Store) backfillJournalObservation(ctx context.Context, c Context, limits JournalLimits, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, page *pageTx) error {
	if !s.journal {
		return ErrSettings
	}
	if err := limits.check(); err != nil {
		return err
	}
	state, err := s.stateFor(ctx, c, page)
	if err != nil {
		return err
	}
	o, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, uc, tr)
	if err != nil {
		return err
	}
	pair, err := authenticateHandle(ctx, c, o)
	if err != nil {
		return err
	}
	if state.i.observed == nil {
		// A saved handoff can be replayed before the first bootstrap offer
		// reached disk. Only the authenticated origin may start that journal.
		// This is historical repair: never deliver retired work to a driver.
		if state.i.control.Revision != 0 || o.Class() != observation.OriginBootstrapV2 || uc.GetRootEpoch() != c.Observation.RootEpoch ||
			!bytes.Equal(uc.ShardConfHash, c.Observation.ShardConfHash) {
			return fmt.Errorf("%w: no current observation for historical backfill", ErrUnavailable)
		}
		if c.Observation.QualityVerifier != nil && len(o.TechnicalRecord().QualityPair) == 0 {
			return fmt.Errorf("%w: bootstrap quality evidence missing", ErrUnavailable)
		}
		prepared, _, err := s.prepareObservationMutation(state.i, pair, ObservationAdvanced)
		if err != nil {
			return err
		}
		_, _, err = s.commitObservation(prepared, page)
		return err
	}
	rel, err := compareCumulativeObservations(state.i.observed.observation, o)
	if err != nil || rel != relationAdvance && rel != relationDuplicate && rel != relationRepeat && rel != relationStale {
		return fmt.Errorf("%w: historical certificate conflicts with current progress: %v", ErrConflict, err)
	}
	var nextControl []byte
	if rel == relationAdvance || rel == relationRepeat {
		outcome := ObservationAdvanced
		if rel == relationRepeat {
			outcome = ObservationRepeated
		}
		prepared, _, prepareErr := s.prepareObservationMutation(state.i, pair, outcome)
		if prepareErr != nil {
			return prepareErr
		}
		nextControl = prepared.p.next
	}
	target := uc.InputRecord.BlockHash
	if len(target) != sha256.Size {
		return fmt.Errorf("%w: backfill needs a non-quiet target hash", ErrUntrusted)
	}
	u, t, err := pairBytes(uc, tr)
	if err != nil {
		return err
	}
	update := func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := retainQualityPair(b, o.Certificate(), o.TechnicalRecord()); err != nil {
			return err
		}
		key := journalEpochObservationKey(uc.GetRootEpoch(), uc.GetRootRoundNumber(), uc.GetRoundNumber())
		for _, existingKey := range [][]byte{key, journalObservationKey(uc.GetRootRoundNumber(), uc.GetRoundNumber())} {
			old := b.Get(existingKey)
			if old == nil {
				continue
			}
			ow, decodeErr := decodeObservation(old)
			if decodeErr != nil {
				return decodeErr
			}
			if bytes.Equal(ow.UC, u) && bytes.Equal(ow.TR, t) {
				return nil
			}
			return fmt.Errorf("%w: handoff terminal certificate differs at the same root/partition round", ErrConflict)
		}
		candidate := b.Get(journalCandidateKey(target))
		if candidate == nil {
			return fmt.Errorf("%w: backfill body %x is missing", ErrUnavailable, target)
		}
		cw, e := decodeCandidate(candidate)
		if e != nil {
			return e
		}
		if cw.Round != uc.InputRecord.RoundNumber || !bytes.Equal(cw.StateRoot, uc.InputRecord.Hash) {
			return fmt.Errorf("%w: backfill body differs from certificate", ErrConflict)
		}
		if len(nextControl) != 0 {
			if err := b.Put(controlKey, nextControl); err != nil {
				return err
			}
		}
		if err := s.appendJournalObservation(tx, pair, state.i.descriptorDigest, page); err != nil {
			return err
		}
		if len(nextControl) != 0 {
			if err := s.at("before-observation-commit"); err != nil {
				return err
			}
			if page != nil {
				return page.observe(pair, nextControl)
			}
		}
		return nil
	}
	if page != nil {
		return update(page.tx)
	}
	return s.db.Update(update)
}

// LoadJournal verifies every retained byte against the caller's configured origin and root trust.
// It is intentionally a capped full-history scan for the private D2 lane, never a readiness grant.
func (s *Store) LoadJournal(ctx context.Context, c Context, limits JournalLimits) (JournalSnapshot, error) {
	return s.loadJournal(ctx, c, limits, true)
}

// loadJournal is LoadJournal with the choice of the production path (useMemo: the snapshot cache and the verification memo) or a plain full load with neither,
// which is what the sampler and the equivalence tests compare against.
func (s *Store) loadJournal(ctx context.Context, c Context, limits JournalLimits, useMemo bool) (JournalSnapshot, error) {
	if err := limits.check(); err != nil {
		return JournalSnapshot{}, err
	}
	if useMemo {
		if snap, ok := s.cachedJournal(c, limits); ok {
			return snap, nil
		}
		s.jc.misses.Add(1)
	}
	id, identified := identityOf(c) // read before the load: if the authority moves during it, the next lookup misses
	image, stamp, consistent, err := s.loadJournalFull(ctx, c, limits, useMemo)
	if err == nil && useMemo && identified {
		s.storeJournal(id, limits, stamp, consistent, image)
	}
	return image, err
}

// loadJournalFull reads and verifies the whole journal. It also reports the commit id and progress stamp of the transaction that read it, and whether the
// progress image it had verified was still the one in that transaction.
func (s *Store) loadJournalFull(ctx context.Context, c Context, limits JournalLimits, useMemo bool) (JournalSnapshot, journalStamp, bool, error) {
	// Progress and journal are read in separate Bolt transactions because progress
	// verification runs outside a transaction. A certificate can commit between
	// those reads. Retry that moving snapshot instead of treating it as damage.
	for attempt := 0; attempt < 3; attempt++ {
		image, token, stamp, consistent, err := s.loadJournalOnce(ctx, c, limits, useMemo)
		if err == nil && image.coverageBaseNeedsPersist {
			if persistErr := s.persistCoverageBase(ctx, c, image.CoverageBase); persistErr != nil {
				if errors.Is(persistErr, ErrStale) {
					continue
				}
				return JournalSnapshot{}, journalStamp{}, false, persistErr
			}
			image.coverageBaseNeedsPersist = false
			consistent = false // the persist was a write: this snapshot is not the one at the stamped commit id
		}
		if token.t == nil || s.Unchanged(token) {
			return image, stamp, consistent, err
		}
	}
	return JournalSnapshot{}, journalStamp{}, false, ErrStale
}

// coveredParentAuthorization verifies the authorizing observation against
// durable coverage of the proposal's certified parent. The UC/TR itself is
// authenticated by the caller before consulting the journal index.
func coveredParentAuthorization(b *bolt.Bucket, policy frontier.Policy, anchor *frontier.Record, currentEpoch uint64, candidate JournalCandidate) bool {
	auth := candidate.AuthorizingUC
	if anchor == nil || candidate.Number >= anchor.Height ||
		!bytes.Equal(candidate.ParentHash, auth.InputRecord.BlockHash) ||
		!bytes.Equal(candidate.ParentState, auth.InputRecord.Hash) {
		return false
	}
	raw := b.Get(coverageKey(candidate.ParentNumber))
	if raw == nil {
		return false
	}
	covered, err := frontier.DecodeMigrating(raw, policy)
	if err != nil {
		return false
	}
	epoch := covered.Epoch
	if epoch == 0 {
		epoch = currentEpoch
	}
	return covered.Height == candidate.ParentNumber && covered.Sequence < anchor.Sequence &&
		epoch == auth.GetRootEpoch() && covered.Round == auth.GetRootRoundNumber() &&
		bytes.Equal(covered.Subject.BlockHash[:], candidate.ParentHash) &&
		bytes.Equal(covered.StateRoot[:], candidate.ParentState)
}

func (s *Store) loadJournalOnce(ctx context.Context, c Context, limits JournalLimits, useMemo bool) (JournalSnapshot, ProgressToken, journalStamp, bool, error) {
	fp := s.frontierP()
	loadStart := time.Now()
	state, token, err := s.load(ctx, c, useMemo)
	if err == nil && useMemo {
		c = s.memoContext(c)
	}
	if err != nil {
		return JournalSnapshot{}, ProgressToken{}, journalStamp{}, false, err
	}
	if err := s.at("after-journal-progress-load"); err != nil {
		return JournalSnapshot{}, token, journalStamp{}, false, err
	}
	var out JournalSnapshot
	var stamp journalStamp
	consistent := false
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		stamp = stampOf(tx)
		consistent = imageMatches(b, state.i) // the progress image verified above is the one in this transaction
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		if err := s.requireFrontierPolicy(b); err != nil {
			return err
		}
		var anchorUC *types.UnicityCertificate
		if fp != nil {
			frontierImage, e := readFrontier(b, state.i.descriptorDigest, *fp)
			if e != nil {
				return e
			}
			if frontierImage.Anchor != nil {
				out.Frontier = &frontierImage
				anchorUC, _, e = verifiedPairBytes(ctx, c, frontierImage.Record.ResultingUC, frontierImage.Record.ResultingTR)
				if e != nil {
					return e
				}
				out.Frontier.ResultingUC = anchorUC
			}
		}
		count, observed, n, err := journalCount(b)
		if err != nil {
			return err
		}
		if count > limits.Candidates || observed > limits.Observations || n > limits.Bytes {
			return ErrBounds
		}
		out.Bytes = n
		curs := b.Cursor()
		for k, raw := curs.Seek(journalCandidatePrefix); k != nil && bytes.HasPrefix(k, journalCandidatePrefix); k, raw = curs.Next() {
			w, e := decodeCandidate(raw)
			if e != nil {
				return e
			}
			if w.Version != journalQualityVersion || !bytes.Equal(w.Descriptor, state.i.descriptorDigest[:]) {
				return ErrContext
			}
			if len(k) != len(journalCandidatePrefix)+sha256.Size || !bytes.Equal(k[len(journalCandidatePrefix):], w.Hash) || len(w.Hash) != sha256.Size || len(w.StateRoot) != sha256.Size || len(w.ParentHash) != sha256.Size || len(w.ParentState) != sha256.Size || len(w.Raw) == 0 || len(w.Raw) > MaxCandidateBytes || w.Number == 0 || w.Number != w.ParentNumber+1 || w.Round == 0 {
				return ErrUntrusted
			}
			uc, tr, e := verifiedPairBytes(ctx, c, w.AuthorizingUC, w.AuthorizingTR)
			if e != nil {
				return e
			}
			attachJournalQuality(ctx, b, c, uc, tr)
			if tr.Round != w.Round {
				return ErrConflict
			}
			entry := JournalEntry{Candidate: JournalCandidate{Round: w.Round, Number: w.Number, ParentNumber: w.ParentNumber, Hash: bytes.Clone(w.Hash), StateRoot: bytes.Clone(w.StateRoot), ParentHash: bytes.Clone(w.ParentHash), ParentState: bytes.Clone(w.ParentState), Raw: bytes.Clone(w.Raw), BlockSize: w.BlockSize, StateSize: w.StateSize, LocallyBuilt: w.LocallyBuilt, AuthorizingUC: uc, AuthorizingTR: tr}, AuthorizingQuality: w.AuthorizingQuality, ResultingQuality: w.ResultingQuality}
			if w.Status == 1 {
				resultUC, resultTR, e := verifiedPairBytes(ctx, c, w.ResultingUC, w.ResultingTR)
				if e != nil {
					return e
				}
				if resultUC.InputRecord.RoundNumber != w.Round || !bytes.Equal(resultUC.InputRecord.BlockHash, w.Hash) || !bytes.Equal(resultUC.InputRecord.Hash, w.StateRoot) {
					return ErrConflict
				}
				attachJournalQuality(ctx, b, c, resultUC, resultTR)
				entry.Certified, entry.ResultingUC, entry.ResultingTR = true, resultUC, resultTR
				sel, e := readArchiveSelection(ctx, b, c, state.i.descriptorDigest, w)
				if e != nil {
					return e
				}
				entry.Archive = sel
			} else if w.Status != 0 || len(w.ResultingUC) != 0 || len(w.ResultingTR) != 0 {
				return ErrUntrusted
			}
			out.Candidates = append(out.Candidates, entry)
		}
		for k, raw := curs.Seek(journalObservationPrefix); k != nil && bytes.HasPrefix(k, journalObservationPrefix); k, raw = curs.Next() {
			w, e := decodeObservation(raw)
			if e != nil {
				return e
			}
			if w.Version != journalQualityVersion || !bytes.Equal(w.Descriptor, state.i.descriptorDigest[:]) {
				return ErrContext
			}
			uc, tr, e := verifiedPairBytes(ctx, c, w.UC, w.TR)
			if e != nil {
				return e
			}
			attachJournalQuality(ctx, b, c, uc, tr)
			if !bytes.Equal(k, journalObservationKey(w.RootRound, w.Round)) && !bytes.Equal(k, journalEpochObservationKey(uc.GetRootEpoch(), w.RootRound, w.Round)) {
				return ErrContext
			}
			if w.Round != uc.GetRoundNumber() || w.RootRound != uc.GetRootRoundNumber() || !bytes.Equal(w.TargetHash, uc.InputRecord.BlockHash) {
				return ErrUntrusted
			}
			if len(w.TargetHash) > 0 {
				cr := b.Get(journalCandidateKey(w.TargetHash))
				coveredByFrontier := cr == nil && !w.Unresolved && anchorUC != nil &&
					(uc.GetRootEpoch() < anchorUC.GetRootEpoch() || uc.GetRootEpoch() == anchorUC.GetRootEpoch() && uc.GetRootRoundNumber() <= anchorUC.GetRootRoundNumber()) &&
					uc.InputRecord.RoundNumber <= anchorUC.InputRecord.RoundNumber
				// Pruning may retain an older authenticated observation because
				// it authorizes a hot local candidate, while deleting that
				// observation's own covered body. The contiguous frontier is
				// then the proof that the body was previously resolved.
				if w.Unresolved != (cr == nil) && !coveredByFrontier {
					return ErrUntrusted
				}
				if cr != nil {
					cw, e := decodeCandidate(cr)
					if e != nil {
						return e
					}
					if cw.Status != 1 || cw.Round != w.Round || !bytes.Equal(cw.StateRoot, uc.InputRecord.Hash) {
						return ErrConflict
					}
				}
			} else if w.Unresolved {
				return ErrUntrusted
			}
			out.Observations = append(out.Observations, JournalObservation{UC: uc, TR: tr, TargetHash: bytes.Clone(w.TargetHash), Unresolved: w.Unresolved})
		}
		sort.Slice(out.Observations, func(i, j int) bool {
			a, b := out.Observations[i].UC, out.Observations[j].UC
			if a.GetRootEpoch() != b.GetRootEpoch() {
				return a.GetRootEpoch() < b.GetRootEpoch()
			}
			if a.GetRootRoundNumber() != b.GetRootRoundNumber() {
				return a.GetRootRoundNumber() < b.GetRootRoundNumber()
			}
			return a.GetRoundNumber() < b.GetRoundNumber()
		})
		out.RestoreBase, err = readRestoreAnchor(b, state.i.descriptorDigest, out)
		if err != nil {
			return err
		}
		out.Restored = out.RestoreBase
		if out.RestoreBase != nil && out.Frontier != nil && out.Frontier.Anchor != nil && out.Frontier.Anchor.Height > out.RestoreBase.Height {
			out.Restored = nil // the later replica-acknowledged frontier is the active recovery base
		}
		out.CoverageBase, out.coverageBaseNeedsPersist, err = readCoverageBase(b, state.i.descriptorDigest, [32]byte(c.Origin.BlockHash()))
		if err != nil {
			return err
		}
		if state.i.observed == nil && len(out.Observations) != 0 || state.i.observed != nil && len(out.Observations) == 0 && anchorUC == nil {
			return fmt.Errorf("%w: journal and progress observation count disagree", ErrUntrusted)
		}
		if state.i.observed != nil {
			var lu, lt []byte
			var e error
			if len(out.Observations) != 0 && (anchorUC == nil || out.Observations[len(out.Observations)-1].UC.GetRootEpoch() > anchorUC.GetRootEpoch() || out.Observations[len(out.Observations)-1].UC.GetRootEpoch() == anchorUC.GetRootEpoch() && out.Observations[len(out.Observations)-1].UC.GetRootRoundNumber() > anchorUC.GetRootRoundNumber()) {
				latest := out.Observations[len(out.Observations)-1]
				lu, lt, e = pairBytes(latest.UC, latest.TR)
			} else {
				lu, lt = out.Frontier.Record.ResultingUC, out.Frontier.Record.ResultingTR
			}
			if e != nil || !bytes.Equal(lu, state.i.observed.wire.UC) || !bytes.Equal(lt, state.i.observed.wire.TR) {
				return fmt.Errorf("%w: latest journal certificate differs from durable progress", ErrUntrusted)
			}
		}
		localAuthorizations := make(map[[4]uint64]struct{})
		for _, candidate := range out.Candidates {
			if candidate.Candidate.LocallyBuilt {
				key := [4]uint64{candidate.Candidate.AuthorizingUC.GetRootEpoch(), candidate.Candidate.AuthorizingUC.GetRootRoundNumber(), candidate.Candidate.AuthorizingUC.GetRoundNumber(), candidate.Candidate.Round}
				if _, repeated := localAuthorizations[key]; repeated {
					return fmt.Errorf("%w: two local proposals for one authorization", ErrConflict)
				}
				localAuthorizations[key] = struct{}{}
			}
			foundAuthorization, foundResult := false, !candidate.Certified
			for _, observed := range out.Observations {
				if candidate.Candidate.AuthorizingUC.GetRootEpoch() == observed.UC.GetRootEpoch() && candidate.Candidate.AuthorizingUC.GetRootRoundNumber() == observed.UC.GetRootRoundNumber() && candidate.Candidate.AuthorizingUC.GetRoundNumber() == observed.UC.GetRoundNumber() && candidate.Candidate.AuthorizingTR.Round == observed.TR.Round {
					foundAuthorization = true
				}
				if candidate.Certified && candidate.Candidate.Round == observed.UC.InputRecord.RoundNumber && bytes.Equal(candidate.Candidate.Hash, observed.TargetHash) && bytes.Equal(candidate.Candidate.StateRoot, observed.UC.InputRecord.Hash) {
					foundResult = true
				}
			}
			if anchorUC != nil && candidate.Candidate.AuthorizingUC.GetRootEpoch() == anchorUC.GetRootEpoch() && candidate.Candidate.AuthorizingUC.GetRootRoundNumber() == anchorUC.GetRootRoundNumber() && candidate.Candidate.AuthorizingUC.GetRoundNumber() == anchorUC.GetRoundNumber() {
				foundAuthorization = true
			}
			// The pair a coverage is committed against is the one the ARCHIVE representation carries: the selected pair if a selection was made (bft-core#876, checkCoveredCandidate),
			// else the association. Comparing the association alone makes a covered, selected block fail here once its observations are pruned (bft-core#991).
			archiveUC, archiveTR := candidate.ArchiveResult()
			if anchorUC != nil && candidate.Certified && archiveUC.GetRootEpoch() == anchorUC.GetRootEpoch() && archiveUC.GetRootRoundNumber() == anchorUC.GetRootRoundNumber() && archiveUC.GetRoundNumber() == anchorUC.GetRoundNumber() && bytes.Equal(candidate.Candidate.Hash, anchorUC.InputRecord.BlockHash) {
				// Pruning removes the anchor body's authorizing observation while
				// retaining the body itself. The frontier transaction checked the
				// exact original and resulting pairs against this candidate.
				originalUC, originalTR, originalErr := pairBytes(candidate.Candidate.AuthorizingUC, candidate.Candidate.AuthorizingTR)
				resultUC, resultTR, resultErr := pairBytes(archiveUC, archiveTR)
				if originalErr == nil && resultErr == nil &&
					bytes.Equal(originalUC, out.Frontier.Record.OriginalUC) && bytes.Equal(originalTR, out.Frontier.Record.OriginalTR) &&
					bytes.Equal(resultUC, out.Frontier.Record.ResultingUC) && bytes.Equal(resultTR, out.Frontier.Record.ResultingTR) {
					foundAuthorization = true
					foundResult = true
				}
			}
			if !foundResult && candidate.Certified && out.Frontier != nil && candidate.Candidate.Number < out.Frontier.Anchor.Height {
				// A repeat certificate can keep an older covered body hot after
				// its resulting observation is pruned. Coverage was committed
				// with the frontier after checking this exact candidate and both
				// replica acknowledgments. Recheck every certified coordinate.
				if raw := b.Get(coverageKey(candidate.Candidate.Number)); raw != nil {
					covered, e := frontier.DecodeMigrating(raw, *fp)
					if e == nil && covered.Height == candidate.Candidate.Number && (covered.Epoch == archiveUC.GetRootEpoch() || covered.Epoch == 0 && archiveUC.GetRootEpoch() == c.Observation.RootEpoch) && covered.Round == archiveUC.GetRootRoundNumber() &&
						covered.Sequence < out.Frontier.Anchor.Sequence && bytes.Equal(covered.Subject.BlockHash[:], candidate.Candidate.Hash) &&
						bytes.Equal(covered.StateRoot[:], candidate.Candidate.StateRoot) {
						foundResult = true
					}
				}
			}
			// A local proposal may have used the then-current frontier's result
			// after pruning removed its observation. Keep recognizing that exact
			// parent certificate when a new frontier supersedes the old one but
			// the certified proposal is still retained (between advance and prune).
			if candidate.Candidate.LocallyBuilt && candidate.Certified && !foundAuthorization && out.Frontier != nil {
				foundAuthorization = coveredParentAuthorization(b, *fp, out.Frontier.Anchor, c.Observation.RootEpoch, candidate.Candidate)
			}
			// Historical recovery persists a peer body and its authenticated
			// result before committing or backfilling the observation. A crash
			// or handoff can interrupt that interval. The candidate's own
			// result still certifies its body, but must not advance progress
			// or synthesize an observation on load.
			if !foundResult && !candidate.Candidate.LocallyBuilt {
				auth, result := candidate.Candidate.AuthorizingUC, candidate.ResultingUC
				if rootinput.CheckEpochCertificates(auth, result) != nil ||
					!rootPositionLater(result.GetRootEpoch(), result.GetRootRoundNumber(), auth.GetRootEpoch(), auth.GetRootRoundNumber()) {
					return fmt.Errorf("%w: detached result does not follow its authorization: height=%d round=%d",
						ErrConflict, candidate.Candidate.Number, candidate.Candidate.Round)
				}
				foundResult = true
			}
			// A peer candidate can also arrive before the observation for its
			// authenticated authorization. Local proposals still need a
			// durable witness to their authorization as well as their result.
			if candidate.Candidate.LocallyBuilt && !foundAuthorization || !foundResult {
				anchorHeight, anchorRound := uint64(0), uint64(0)
				if out.Frontier != nil {
					anchorHeight, anchorRound = out.Frontier.Anchor.Height, out.Frontier.Anchor.Round
				}
				return fmt.Errorf("%w: candidate lacks its retained authorizing or resulting certificate: height=%d round=%d local=%t certified=%t auth=(%d,%d) authorization=%t result=%t frontier=(%d,%d)",
					ErrUntrusted, candidate.Candidate.Number, candidate.Candidate.Round, candidate.Candidate.LocallyBuilt, candidate.Certified,
					candidate.Candidate.AuthorizingUC.GetRootRoundNumber(), candidate.Candidate.AuthorizingUC.GetRoundNumber(), foundAuthorization, foundResult, anchorHeight, anchorRound)
			}
		}
		return nil
	})
	if l := s.db.log.Load(); l != nil && time.Since(loadStart) >= s.db.threshold() {
		l.LogAttrs(ctx, slog.LevelDebug, "configuredprogress: journal load",
			slog.Duration("took", time.Since(loadStart)), slog.Int("candidates", len(out.Candidates)), slog.Int("observations", len(out.Observations)),
			slog.Uint64("bytes", uint64(out.Bytes)))
	}
	return out, token, stamp, consistent, err
}
