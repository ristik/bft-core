package configuredprogress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	bfttypes "github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

const journalFrontierKind uint64 = 6
const journalFloorKind uint64 = 8
const journalCoverageBaseKind uint64 = 10

var journalFrontierKey = []byte("journal/frontier")
var journalFloorKey = []byte("journal/floor")
var journalFloorEpochKey = []byte("journal/floor-epoch")
var journalCoveragePrefix = []byte("journal/coverage/")
var journalCoverageBaseKey = []byte("journal/coverage-base")

// The frontier, its certified anchor and every covered request live in the
// journal's Bolt bucket. The separate file Store in frontier is never opened.
type journalFrontierWire struct {
	_          struct{} `cbor:",toarray"`
	Version    uint64
	Descriptor []byte
	Frontier   []byte
	Anchor     []byte
}

type journalFloorWire struct {
	_          struct{} `cbor:",toarray"`
	Version    uint64
	Descriptor []byte
	Sequence   uint64
	Round      uint64
	Height     uint64
}

type journalCoverageBaseWire struct {
	_          struct{} `cbor:",toarray"`
	Version    uint64
	Descriptor []byte
	Height     uint64
	Hash       []byte
}

// CoverageBase is the first height for which this journal promises local
// archive coverage. A restored journal starts at its verified archive pin;
// ordinary journals start at the configured genesis block.
type CoverageBase struct {
	Height uint64
	Hash   [32]byte
}

type FrontierSnapshot struct {
	Anchor       *frontier.Record
	Record       *archive.Record
	ResultingUC  *bfttypes.UnicityCertificate
	Floor        uint64
	CoverageBase *CoverageBase
}

func coverageKey(height uint64) []byte {
	k := make([]byte, len(journalCoveragePrefix)+8)
	copy(k, journalCoveragePrefix)
	binary.BigEndian.PutUint64(k[len(journalCoveragePrefix):], height)
	return k
}

func encodeFrontierState(w journalFrontierWire) ([]byte, error) {
	p, err := marshal(w)
	if err != nil {
		return nil, err
	}
	return encodeEnvelope(journalFrontierKind, p, archive.MaxWireBytes+frontier.MaxBytes+4096)
}

func encodeFloor(w journalFloorWire) ([]byte, error) {
	p, err := marshal(w)
	if err != nil {
		return nil, err
	}
	return encodeEnvelope(journalFloorKind, p, 4096)
}

func sameFrontierContext(c Context, p frontier.Policy) bool {
	r, pc := c.Origin.Record(), c.Origin.ProofContext()
	a := p.Context
	return a.NetworkID == bfttypes.NetworkID(r.NetworkID) && a.PartitionID == bfttypes.PartitionID(r.PartitionID) && bytes.Equal(a.ShardID.Bytes(), r.ShardID) &&
		a.ShardEpoch == pc.ShardEpoch && a.RootEpoch == pc.RootEpoch && bytes.Equal(a.FullShardConfHash[:], c.Origin.FullShardConfHash().Bytes()) &&
		bytes.Equal(a.RegistryAddress[:], pc.RegistryAddress[:]) && bytes.Equal(a.RegistryCodeHash[:], pc.RegistryCodeHash[:]) &&
		bytes.Equal(a.GenesisCommitment[:], pc.GenesisCommitment[:]) && bytes.Equal(a.EVMGenesisHash[:], pc.EVMGenesisHash[:]) &&
		len(a.ExecutionIdentity) != 0 && sha256.Sum256(a.ExecutionIdentity) == c.ExecutionConfigV2
}

// EnableFrontier checks the exact configured subject and both replica names
// before activating pruning. The local anchor is authenticated against the
// certified journal; replica availability is checked only before advancement.
func (s *Store) EnableFrontier(ctx context.Context, c Context, limits JournalLimits, p frontier.Policy) error {
	return s.setFrontier(ctx, c, limits, p, false)
}

// ReplaceFrontierPolicy switches an enabled frontier to another archive policy of the same writer and subject (bft-core#1030: the replicas
// re-derived from a newly installed assignment). The durable frontier must authenticate under the new policy, its lineage included,
// before the switch; a refusal keeps the policy in force. Nothing durable is rewritten: records of the old policy stay as they are and
// decode as historical evidence.
func (s *Store) ReplaceFrontierPolicy(ctx context.Context, c Context, limits JournalLimits, p frontier.Policy) error {
	if s.frontierP() == nil {
		return ErrSettings
	}
	return s.setFrontier(ctx, c, limits, p, true)
}

func (s *Store) setFrontier(ctx context.Context, c Context, limits JournalLimits, p frontier.Policy, replace bool) error {
	if !s.journal || p.Binding == nil || p.Availability == nil || !sameFrontierContext(c, p) || !p.ReplicasValid() {
		return ErrContext
	}
	if err := limits.check(); err != nil {
		return err
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	p.Context.ExecutionIdentity = bytes.Clone(p.Context.ExecutionIdentity)
	var persisted FrontierSnapshot
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		var err error
		persisted, err = readFrontier(b, state.i.descriptorDigest, p)
		return err
	})
	if err == nil && persisted.Anchor != nil && persisted.Anchor.Migrated() && len(p.Eligible) == 0 {
		err = s.migrateReplicaPair(persisted.Anchor, p)
	}
	if err != nil {
		return err
	}
	previous := s.frontier.Swap(&p)
	s.DropJournalView() // a cached image decoded its anchor under the previous policy
	if _, err = s.LoadJournal(ctx, c, limits); err != nil {
		if replace {
			s.frontier.Store(previous)
		} else {
			s.frontier.Store(nil)
		}
		s.DropJournalView()
	}
	return err
}

// migrateReplicaPair accepts a configured replica pair that replaces exactly one
// of the replicas that acknowledged the durable position. Replacing the pair is a
// policy change: the position and its pruned prefix stay valid because two
// replicas acknowledged them at the time, the retired replica's acknowledgments
// are dropped on every read, and pruning resumes only after the configured pair
// has acknowledged beyond the position. Replacing both replicas is refused.
func (s *Store) migrateReplicaPair(anchor *frontier.Record, p frontier.Policy) error {
	if anchor.Acks[0].Dropped() && anchor.Acks[1].Dropped() {
		return fmt.Errorf("%w: replica pair change must retain one acknowledging replica", frontier.ErrContext)
	}
	if s.log != nil {
		s.log.Warn("archive replica pair changed; durable frontier position kept, retired acknowledgments dropped, pruning waits for the new pair to acknowledge beyond it",
			"previous", anchor.PersistedReplicas(), "configured", p.Replicas, "eligible", p.Eligible, "height", anchor.Height, "round", anchor.Round)
	}
	return nil
}

func readFrontier(b *bolt.Bucket, dd [32]byte, policy frontier.Policy) (FrontierSnapshot, error) {
	var out FrontierSnapshot
	if b == nil {
		return out, ErrUnavailable
	}
	var floor journalFloorWire
	if raw := b.Get(journalFloorKey); raw != nil {
		p, err := decodeEnvelope(raw, journalFloorKind, 4096)
		if err != nil {
			return out, err
		}
		if err = decodePayload(p, &floor); err != nil {
			return out, err
		}
		if floor.Version != journalVersion || !bytes.Equal(floor.Descriptor, dd[:]) || floor.Sequence == 0 || floor.Round == 0 || floor.Height == 0 {
			return out, frontier.ErrStale
		}
		out.Floor = floor.Height
	}
	raw := b.Get(journalFrontierKey)
	if raw == nil {
		if floor.Sequence != 0 {
			return out, frontier.ErrStale
		}
		return out, nil
	}
	payload, err := decodeEnvelope(raw, journalFrontierKind, archive.MaxWireBytes+frontier.MaxBytes+4096)
	if err != nil {
		return out, err
	}
	var w journalFrontierWire
	if err = decodePayload(payload, &w); err != nil {
		return out, err
	}
	if w.Version != journalVersion || !bytes.Equal(w.Descriptor, dd[:]) {
		return out, frontier.ErrContext
	}
	policy.MinimumSequence = floor.Sequence
	r, err := frontier.DecodeMigrating(w.Frontier, policy)
	if err != nil {
		return out, err
	}
	floorEpoch := policy.Context.RootEpoch
	if raw := b.Get(journalFloorEpochKey); raw != nil {
		if len(raw) != 8 {
			return out, frontier.ErrStale
		}
		floorEpoch = binary.BigEndian.Uint64(raw)
	}
	rEpoch := r.Epoch
	if rEpoch == 0 {
		rEpoch = policy.Context.RootEpoch
	}
	if floor.Sequence > r.Sequence || floorEpoch > rEpoch || floorEpoch == rEpoch && floor.Round > r.Round || floor.Height > r.Height {
		return out, frontier.ErrStale
	}
	if !bytes.Equal(b.Get(coverageKey(r.Height)), w.Frontier) {
		return out, frontier.ErrInvalid
	}
	response, err := archive.DecodeFor(r.Subject, w.Anchor)
	if err != nil || response.Outcome != archive.OK || response.Record == nil {
		return out, frontier.ErrInvalid
	}
	digest, err := archive.ManifestDigest(r.Subject, response.Record)
	if err != nil || digest != r.Acks[0].ManifestDigest || digest != r.Acks[1].ManifestDigest || policy.Binding.VerifyCertified(r, response.Record) != nil {
		return out, frontier.ErrInvalid
	}
	out.Anchor, out.Record = &r, response.Record
	return out, nil
}

func (s *Store) LoadFrontier(ctx context.Context, c Context, limits JournalLimits) (FrontierSnapshot, error) {
	fp := s.frontierP()
	if fp == nil {
		return FrontierSnapshot{}, ErrSettings
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return FrontierSnapshot{}, err
	}
	var out FrontierSnapshot
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		out, err = readFrontier(b, state.i.descriptorDigest, *fp)
		if err != nil {
			return err
		}
		out.CoverageBase, _, err = readCoverageBase(b, state.i.descriptorDigest, [32]byte(c.Origin.BlockHash()))
		return err
	})
	return out, err
}

// VerifyFrontierCopies refuses an advance while a previously promised anchor
// has lost its durability: either acknowledging replica under a legacy pair, or
// fewer than two copies over the configured replicas under an Eligible policy.
func (s *Store) VerifyFrontierCopies(ctx context.Context, c Context, limits JournalLimits) error {
	fp := s.frontierP()
	f, err := s.LoadFrontier(ctx, c, limits)
	if err != nil || f.Anchor == nil {
		return err
	}
	if len(fp.Eligible) != 0 {
		// Any two configured replicas holding the promised copy keep the promise, whoever acknowledged it: one stopped acknowledger
		// (or one outside the current set) must not freeze the frontier while another configured replica still holds the record.
		// A replica of an earlier policy that still holds promised copies (Retained, bft-core#1030) counts too, until the current
		// replicas are verified to hold them.
		copies := 0
		var last error
		for _, name := range append(slices.Clone(fp.Eligible), fp.Retained...) {
			if err := fp.Availability.VerifyAvailable(name, f.Anchor.Subject, f.Anchor.Acks[0].ManifestDigest); err != nil {
				last = err
				continue
			}
			if copies++; copies == 2 {
				return nil
			}
		}
		return fmt.Errorf("%w: %d of %d configured or retained replicas hold the promised copy, two required: %v", frontier.ErrUnavailable, copies, len(fp.Eligible)+len(fp.Retained), last)
	}
	for _, ack := range f.Anchor.Acks {
		if ack.Dropped() {
			continue // a retired replica's acknowledgment no longer counts
		}
		if err := fp.Availability.VerifyAvailable(ack.Replica, f.Anchor.Subject, ack.ManifestDigest); err != nil {
			return fmt.Errorf("%w: %v", frontier.ErrUnavailable, err)
		}
	}
	return nil
}

// LoadCoverage returns a bounded page of committed archive promises for paced
// audits. The cursor is an EVM height, not a journal entry index.
func (s *Store) LoadCoverage(ctx context.Context, c Context, limits JournalLimits, after uint64, max int) ([]frontier.Record, error) {
	fp := s.frontierP()
	if fp == nil || max < 1 || max > 64 {
		return nil, ErrSettings
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return nil, err
	}
	var out []frontier.Record
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		base, _, err := readCoverageBase(b, state.i.descriptorDigest, [32]byte(c.Origin.BlockHash()))
		if err != nil {
			return err
		}
		if after < base.Height {
			after = base.Height
		}
		f, err := readFrontier(b, state.i.descriptorDigest, *fp)
		if err != nil || f.Anchor == nil {
			return err
		}
		if after >= f.Anchor.Height {
			return nil
		}
		for h := after + 1; h <= f.Anchor.Height && len(out) < max; h++ {
			raw := b.Get(coverageKey(h))
			if raw == nil {
				return frontier.ErrInvalid
			}
			r, err := frontier.DecodeMigrating(raw, *fp)
			if err != nil || r.Height != h {
				return frontier.ErrInvalid
			}
			out = append(out, r)
		}
		return nil
	})
	return out, err
}

// VerifyCoveredArchive licenses repair of a pruned record only when the
// journal committed its exact request and manifest before deletion.
func (s *Store) VerifyCoveredArchive(ctx context.Context, c Context, limits JournalLimits, q archive.Request, rec *archive.Record) error {
	fp := s.frontierP()
	if fp == nil || rec == nil {
		return frontier.ErrUnavailable
	}
	var header gethtypes.Header
	if rlp.DecodeBytes(rec.Header, &header) != nil || header.Number == nil {
		return frontier.ErrInvalid
	}
	h := header.Number.Uint64()
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	return s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		f, err := readFrontier(b, state.i.descriptorDigest, *fp)
		if err != nil {
			return err
		}
		// Every refusal keeps its reason (bft-core#876): a replica that refuses a record as "no certified association" must say whether coverage is missing,
		// names another block, was made for another context, covered another manifest, or fails its certified binding.
		if f.Anchor == nil {
			return fmt.Errorf("%w: this journal has no frontier anchor yet", frontier.ErrUnavailable)
		}
		if h > f.Anchor.Height {
			return fmt.Errorf("%w: height %d is above the frontier anchor %d, not yet covered", frontier.ErrUnavailable, h, f.Anchor.Height)
		}
		raw := b.Get(coverageKey(h))
		if raw == nil {
			return fmt.Errorf("%w: no coverage record at height %d (coverage base %v)", frontier.ErrUnavailable, h, coverageBaseHeight(b, state.i.descriptorDigest, [32]byte(c.Origin.BlockHash())))
		}
		r, err := frontier.DecodeMigrating(raw, *fp)
		if err != nil {
			return fmt.Errorf("%w: the coverage record at height %d does not decode: %v", frontier.ErrInvalid, h, err)
		}
		if r.Subject.BlockHash != q.BlockHash {
			return fmt.Errorf("%w: the coverage at height %d names block %x, not %x", frontier.ErrInvalid, h, r.Subject.BlockHash[:8], q.BlockHash[:8])
		}
		if !sameCoverageSubject(r.Subject, q) {
			return fmt.Errorf("%w: the coverage at height %d was made for another archive context", frontier.ErrInvalid, h)
		}
		digest, err := archive.ManifestDigest(q, rec)
		if err != nil {
			return fmt.Errorf("%w: the offered record has no manifest digest: %v", frontier.ErrInvalid, err)
		}
		if digest != r.Acks[0].ManifestDigest || digest != r.Acks[1].ManifestDigest {
			return fmt.Errorf("%w: the offered record's manifest %x is not the covered manifest %x / %x at height %d (same block, other certificate or bytes)", frontier.ErrInvalid, digest[:8], r.Acks[0].ManifestDigest[:8], r.Acks[1].ManifestDigest[:8], h)
		}
		if err := fp.Binding.VerifyCertified(r, rec); err != nil {
			return fmt.Errorf("%w: the offered record fails the certified binding at height %d: %v", frontier.ErrInvalid, h, err)
		}
		return nil
	})
}

// coverageBaseHeight is the first height this journal promises coverage for, or "none" (diagnostics only).
func coverageBaseHeight(b *bolt.Bucket, descriptor [32]byte, origin [32]byte) string {
	base, _, err := readCoverageBase(b, descriptor, origin)
	if err != nil || base == nil {
		return "none"
	}
	return fmt.Sprintf("%d", base.Height)
}

func sameCoverageSubject(a, b archive.Request) bool {
	x, ex := archive.EncodeRequest(a)
	y, ey := archive.EncodeRequest(b)
	return ex == nil && ey == nil && bytes.Equal(x, y)
}

// AdvanceFrontier plans against live replica read-backs before the transaction.
// The transaction then rechecks every covered certified journal association,
// all local obligations and the previous frontier before committing the new
// frontier, anchor material and covered-range evidence together.
func (s *Store) AdvanceFrontier(ctx context.Context, c Context, limits JournalLimits, covered []frontier.Coverage) error {
	fp := s.frontierP()
	if fp == nil || len(covered) == 0 {
		return ErrSettings
	}
	image, err := s.LoadJournal(ctx, c, limits)
	if err != nil {
		return err
	}
	current, err := s.LoadFrontier(ctx, c, limits)
	if err != nil {
		return err
	}
	next := covered[len(covered)-1].Anchor
	if covered[len(covered)-1].Material == nil {
		return frontier.ErrInvalid
	}
	nextUC, _, err := verifiedPairBytes(ctx, c, covered[len(covered)-1].Material.ResultingUC, covered[len(covered)-1].Material.ResultingTR)
	if err != nil {
		return fmt.Errorf("%w: resulting certificate: %v", frontier.ErrInvalid, err)
	}
	if nextUC.GetRootRoundNumber() != next.Round || next.Epoch != 0 && nextUC.GetRootEpoch() != next.Epoch {
		return frontier.ErrInvalid
	}
	obligations := journalObligations(image)
	if current.Anchor == nil && image.Restored != nil {
		baseEpoch := c.Observation.RootEpoch
		for _, entry := range image.Candidates {
			if entry.Certified && entry.Candidate.Number == image.Restored.Height {
				baseEpoch = entry.ResultingUC.GetRootEpoch()
				break
			}
		}
		_, err = frontier.PlanAdvanceFromRestoreEpoch(image.Restored.Height, baseEpoch, image.Restored.RootRound, next, *fp, covered, obligations)
	} else {
		_, err = frontier.PlanAdvance(current.Anchor, next, *fp, covered, obligations)
	}
	if err != nil {
		return err
	}
	parent := common.Hash(c.Origin.BlockHash())
	if current.Anchor != nil {
		parent = common.Hash(current.Anchor.Subject.BlockHash)
	} else if image.Restored != nil {
		parent = common.Hash(image.Restored.Hash)
	}
	for _, item := range covered {
		var header gethtypes.Header
		if item.Material == nil || rlp.DecodeBytes(item.Material.Header, &header) != nil || header.ParentHash != parent {
			return frontier.ErrInvalid
		}
		parent = common.Hash(item.Anchor.Subject.BlockHash)
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	encoded := make([][]byte, len(covered))
	for i, item := range covered {
		encoded[i], err = frontier.Encode(item.Anchor, *fp)
		if err != nil {
			return err
		}
	}
	anchorWire, err := archive.EncodeResponse(archive.Response{Request: next.Subject, Outcome: archive.OK, Record: covered[len(covered)-1].Material})
	if err != nil {
		return err
	}
	frontierWire, err := encodeFrontierState(journalFrontierWire{Version: journalVersion, Descriptor: state.i.descriptorDigest[:], Frontier: encoded[len(encoded)-1], Anchor: anchorWire})
	if err != nil {
		return err
	}
	if err := s.at("before-frontier-transaction"); err != nil {
		return err
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		prior, err := readFrontier(b, state.i.descriptorDigest, *fp)
		if err != nil {
			return err
		}
		if frontierSnapshotChanged(prior, current) {
			return frontier.ErrStale
		}
		for _, item := range covered {
			if err := checkCoveredCandidate(b, ctx, c, item); err != nil {
				return err
			}
		}
		// A detached result can certify a candidate before its observation
		// advances durable progress. The loader treats the frontier's pair as
		// the latest observation when it is at or beyond the journal's latest.
		if state.i.observed == nil {
			return fmt.Errorf("%w: archive frontier requires a durable observation", frontier.ErrObligation)
		}
		observed := state.i.observed.observation.Certificate()
		if !rootPositionLater(observed.GetRootEpoch(), observed.GetRootRoundNumber(), nextUC.GetRootEpoch(), nextUC.GetRootRoundNumber()) {
			material := covered[len(covered)-1].Material
			if !bytes.Equal(material.ResultingUC, state.i.observed.wire.UC) || !bytes.Equal(material.ResultingTR, state.i.observed.wire.TR) {
				return fmt.Errorf("%w: archive frontier result is outside durable progress", frontier.ErrObligation)
			}
		}
		if err := checkPruneObligations(ctx, c, b, nextUC.GetRootEpoch(), nextUC.GetRootRoundNumber()); err != nil {
			return err
		}
		for i, item := range covered {
			if err := b.Put(coverageKey(item.Anchor.Height), encoded[i]); err != nil {
				return err
			}
		}
		if err := s.at("before-frontier-commit"); err != nil {
			return err
		}
		return b.Put(journalFrontierKey, frontierWire)
	})
	if err != nil {
		return err
	}
	return s.at("after-frontier-transaction")
}

func checkCoveredCandidate(b *bolt.Bucket, ctx context.Context, c Context, item frontier.Coverage) error {
	r := item.Anchor
	raw := b.Get(journalCandidateKey(r.Subject.BlockHash[:]))
	if raw == nil {
		return frontier.ErrUnavailable
	}
	w, err := decodeCandidate(raw)
	if err != nil {
		return err
	}
	// The pair the archive representation carries: the selected one if a selection was made for the block (bft-core#876), else the journal's own association. A coverage
	// planned against the other representation is stale: it fails here, inside the transaction that would commit it, and is replanned.
	wantUC, wantTR := w.ResultingUC, w.ResultingTR
	if raw := b.Get(archiveSelectionKey(w.Hash)); raw != nil {
		sw, serr := decodeArchiveSelection(raw)
		if serr != nil {
			return serr
		}
		wantUC, wantTR = sw.UC, sw.TR
	}
	if w.Status != 1 || w.Number != r.Height || !bytes.Equal(w.Hash, r.Subject.BlockHash[:]) || !bytes.Equal(w.StateRoot, r.StateRoot[:]) ||
		!bytes.Equal(w.AuthorizingUC, item.Material.OriginalUC) || !bytes.Equal(w.AuthorizingTR, item.Material.OriginalTR) || !bytes.Equal(wantUC, item.Material.ResultingUC) || !bytes.Equal(wantTR, item.Material.ResultingTR) {
		return frontier.ErrInvalid
	}
	resultUC, _, err := verifiedPairBytes(ctx, c, wantUC, wantTR)
	if err != nil {
		return fmt.Errorf("%w: %v", frontier.ErrInvalid, err)
	}
	if resultUC.GetRootRoundNumber() != r.Round || r.Epoch != 0 && resultUC.GetRootEpoch() != r.Epoch || resultUC.InputRecord.RoundNumber != w.Round {
		return frontier.ErrInvalid
	}
	return nil
}

func journalObligations(image JournalSnapshot) []frontier.Obligation {
	var out []frontier.Obligation
	for _, o := range image.Observations {
		if o.Unresolved {
			out = append(out, frontier.Obligation{Epoch: o.UC.GetRootEpoch(), Round: o.UC.GetRootRoundNumber(), UnresolvedBody: true})
		}
	}
	return out
}

// A different certified block at or above either coordinate makes this body
// impossible to certify. The independent signing authority retains this
// node's vote record; the journal body is not that safety record.
func supersededCandidate(number, round, certifiedHeight, certifiedRound uint64) bool {
	return number <= certifiedHeight || round <= certifiedRound
}

func rootPositionLater(epoch, round, otherEpoch, otherRound uint64) bool {
	return epoch > otherEpoch || epoch == otherEpoch && round > otherRound
}

func checkPruneObligations(ctx context.Context, c Context, b *bolt.Bucket, throughEpoch, throughRound uint64) error {
	curs := b.Cursor()
	for k, raw := curs.Seek(journalObservationPrefix); k != nil && bytes.HasPrefix(k, journalObservationPrefix); k, raw = curs.Next() {
		w, err := decodeObservation(raw)
		if err != nil {
			return err
		}
		if w.Unresolved {
			uc, _, err := verifiedPairBytes(ctx, c, w.UC, w.TR)
			if err != nil {
				return fmt.Errorf("%w: unresolved observation certificate: %v", frontier.ErrInvalid, err)
			}
			if !rootPositionLater(uc.GetRootEpoch(), uc.GetRootRoundNumber(), throughEpoch, throughRound) {
				return frontier.ErrObligation
			}
		}
	}
	return nil
}

func frontierSnapshotChanged(prior, current FrontierSnapshot) bool {
	return prior.Anchor == nil && current.Anchor != nil ||
		prior.Anchor != nil && current.Anchor == nil ||
		prior.Anchor != nil && prior.Anchor.Sequence != current.Anchor.Sequence
}

func observationCovered(epoch, root, round, anchorEpoch, anchorRoot, anchorRound uint64) bool {
	return round <= anchorRound && (epoch < anchorEpoch || epoch == anchorEpoch && root <= anchorRoot)
}

func retainedObservationBodies(b *bolt.Bucket, ctx context.Context, c Context, anchorHash []byte, anchorEpoch, anchorRound, anchorPartitionRound uint64) (map[string]struct{}, error) {
	retained := map[string]struct{}{string(anchorHash): {}}
	curs := b.Cursor()
	for k, raw := curs.Seek(journalObservationPrefix); k != nil && bytes.HasPrefix(k, journalObservationPrefix); k, raw = curs.Next() {
		w, err := decodeObservation(raw)
		if err != nil {
			return nil, err
		}
		uc, _, err := verifiedPairBytes(ctx, c, w.UC, w.TR)
		if err != nil {
			return nil, err
		}
		if observationCovered(uc.GetRootEpoch(), w.RootRound, w.Round, anchorEpoch, anchorRound, anchorPartitionRound) {
			continue
		}
		if len(w.TargetHash) == sha256.Size {
			retained[string(w.TargetHash)] = struct{}{}
		}
	}
	return retained, nil
}

func checkPruneCoverage(b *bolt.Bucket, policy frontier.Policy, baseHeight uint64, w journalCandidateWire) error {
	// Archive restore authenticated every ancestor through its pin. Those
	// heights are covered by the durable base and do not need local per-height
	// two-replica coverage entries.
	if w.Number <= baseHeight {
		return nil
	}
	covered := b.Get(coverageKey(w.Number))
	if covered == nil {
		return frontier.ErrObligation
	}
	claimed, err := frontier.DecodeMigrating(covered, policy)
	if err != nil || !bytes.Equal(claimed.Subject.BlockHash[:], w.Hash) {
		return frontier.ErrObligation
	}
	return nil
}

// PruneFrontier is a second Bolt transaction. The deletion and floor advance
// are atomic. Repeating it after a crash is safe.
func (s *Store) PruneFrontier(ctx context.Context, c Context, limits JournalLimits) error {
	fp := s.frontierP()
	if fp == nil {
		return ErrSettings
	}
	state, _, err := s.Load(ctx, c)
	if err != nil {
		return err
	}
	// Reuse signature checks from journal loads while rechecking the live
	// obligations and coverage in this transaction.
	c = s.memoContext(c)
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if !imageMatches(b, state.i) {
			return ErrStale
		}
		if err := readJournalMeta(b, state.i.descriptorDigest, limits); err != nil {
			return err
		}
		coverageBase, _, err := readCoverageBase(b, state.i.descriptorDigest, [32]byte(c.Origin.BlockHash()))
		if err != nil {
			return err
		}
		f, err := readFrontier(b, state.i.descriptorDigest, *fp)
		if err != nil || f.Anchor == nil {
			if err != nil {
				return err
			}
			return frontier.ErrUnavailable
		}
		if f.Floor == f.Anchor.Height {
			return nil
		}
		if f.Anchor.Migrated() {
			return fmt.Errorf("%w: pruning waits for the configured replicas to acknowledge beyond the migrated position", frontier.ErrAcknowledgment)
		}
		anchorUC, _, err := verifiedPairBytes(ctx, c, f.Record.ResultingUC, f.Record.ResultingTR)
		if err != nil {
			return err
		}
		if err := checkPruneObligations(ctx, c, b, anchorUC.GetRootEpoch(), anchorUC.GetRootRoundNumber()); err != nil {
			return err
		}
		// The anchor becomes the journal's new base, so keep its full candidate
		// body. A repeat observation can refer to that same block at a later root
		// round and is intentionally retained below.
		retainedBodies, err := retainedObservationBodies(b, ctx, c, f.Anchor.Subject.BlockHash[:], anchorUC.GetRootEpoch(), f.Anchor.Round, anchorUC.InputRecord.RoundNumber)
		if err != nil {
			return err
		}
		// A retained local body still needs its authorizing observation when
		// the frontier later moves past that body. A repeat certificate can
		// keep an older body hot after its own frontier record ceases to be
		// the anchor. Retaining at most one authorization per hot local body
		// preserves LoadJournal's non-equivocation check across pruning.
		retainedAuthorizations := make(map[[3]uint64]struct{})
		var restoredHash []byte
		if raw := b.Get(restoreAnchorKey); raw != nil {
			restored, _, e := decodeRestoreAnchorWire(raw)
			if e != nil {
				return e
			}
			if len(restored.Hash) != sha256.Size {
				return ErrUntrusted
			}
			restoredHash = restored.Hash
		}
		// Deleting from a bbolt leaf shifts the next entry into the current
		// slot. Finish both scans before deleting so Next cannot skip it.
		var pruneKeys [][]byte
		curs := b.Cursor()
		for k, raw := curs.Seek(journalCandidatePrefix); k != nil && bytes.HasPrefix(k, journalCandidatePrefix); k, raw = curs.Next() {
			w, e := decodeCandidate(raw)
			if e != nil {
				return e
			}
			prunable := w.Status == 1 && w.Number <= f.Anchor.Height || w.Status != 1 && supersededCandidate(w.Number, w.Round, f.Anchor.Height, anchorUC.InputRecord.RoundNumber)
			_, keep := retainedBodies[string(w.Hash)]
			if (!prunable || keep) && w.LocallyBuilt {
				auth, _, e := verifiedPairBytes(ctx, c, w.AuthorizingUC, w.AuthorizingTR)
				if e != nil {
					return e
				}
				retainedAuthorizations[[3]uint64{auth.GetRootEpoch(), auth.GetRootRoundNumber(), auth.GetRoundNumber()}] = struct{}{}
			}
			if prunable {
				if keep {
					continue
				}
				if w.Status == 1 {
					if !bytes.Equal(w.Hash, restoredHash) {
						if err := checkPruneCoverage(b, *fp, coverageBase.Height, w); err != nil {
							return err
						}
					}
				}
				pruneKeys = append(pruneKeys, bytes.Clone(k))
			}
		}
		for k, raw := curs.Seek(journalObservationPrefix); k != nil && bytes.HasPrefix(k, journalObservationPrefix); k, raw = curs.Next() {
			w, e := decodeObservation(raw)
			if e != nil {
				return e
			}
			if w.Unresolved {
				continue
			}
			observedUC, _, e := verifiedPairBytes(ctx, c, w.UC, w.TR)
			if e != nil {
				return e
			}
			if observationCovered(observedUC.GetRootEpoch(), w.RootRound, w.Round, anchorUC.GetRootEpoch(), f.Anchor.Round, anchorUC.InputRecord.RoundNumber) {
				if _, needed := retainedAuthorizations[[3]uint64{observedUC.GetRootEpoch(), w.RootRound, w.Round}]; needed {
					continue
				}
				pruneKeys = append(pruneKeys, bytes.Clone(k))
			}
		}
		for _, key := range pruneKeys {
			if err := b.Delete(key); err != nil {
				return err
			}
			if err := s.at("mid-prune"); err != nil {
				return err
			}
		}
		floor, err := encodeFloor(journalFloorWire{Version: journalVersion, Descriptor: state.i.descriptorDigest[:], Sequence: f.Anchor.Sequence, Round: f.Anchor.Round, Height: f.Anchor.Height})
		if err != nil {
			return err
		}
		if err := s.at("before-prune-commit"); err != nil {
			return err
		}
		if err := b.Put(journalFloorKey, floor); err != nil {
			return err
		}
		var epochRaw [8]byte
		binary.BigEndian.PutUint64(epochRaw[:], anchorUC.GetRootEpoch())
		return b.Put(journalFloorEpochKey, epochRaw[:])
	})
}

func (s *Store) frontierPresent() (bool, error) {
	var present bool
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		present = b != nil && (b.Get(journalFrontierKey) != nil || b.Get(journalFloorKey) != nil)
		return nil
	})
	return present, err
}

func (s *Store) requireFrontierPolicy(b *bolt.Bucket) error {
	fp := s.frontierP()
	if fp == nil && (b.Get(journalFrontierKey) != nil || b.Get(journalFloorKey) != nil) {
		return fmt.Errorf("%w: pruned journal requires authenticated frontier policy", ErrSettings)
	}
	return nil
}
