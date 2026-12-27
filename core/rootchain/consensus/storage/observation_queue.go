package storage

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// The durable observation queue (VT-07a, astra r11). The validator-registry source observer must see EVERY committed block's certified
// EVM block, in commit order, whatever the execution client or the process does meanwhile: a publication is recognised from the output
// state at the block that first shows it, and that block is pruned from the tree by the next commit. So the inputs of the observation are
// written in the SAME transaction that makes the committing block the new root (BoltDB.CommitBlock), oldest first, and the worker consumes
// them in order, acknowledging an entry only after its outcome (a recorded source, or an awaiting item) is durable. The result id and the
// output commitment are not known here (they come from the output read the worker makes); the in-memory commit notification is a wakeup only.

// ObservationID identifies a committed observation across root epoch changes, when old root rounds may be reused.
type ObservationID struct {
	Epoch, Round uint64
	BlockHash    [32]byte
}

// ObservationInput is what the observer needs of one committed block's certified EVM block.
type ObservationInput struct {
	RootEpoch, RootRound, ParentRound, RootUCTime uint64
	BlockHash, StateRoot                          [32]byte
	// ShardRound is the certified block's shard round (IR.RoundNumber): a label, never a block height.
	ShardRound uint64
	// Proof is the shard's certificate for this observation: the input record it carries and the unicity certificate that certified it,
	// with the technical record the certificate binds. An observation this root committed carries one whenever the shard's certified
	// response is still the one the record came with; nil means the position is known but no certificate proves it, and an archive's
	// importer will not stage it as certified.
	Proof *ObservationProof `cbor:",omitempty" json:"-"`
	// QC is the quorum certificate that certified the root block this observation was taken from (QC_r). Its vote info is the block's
	// round information: round, epoch, time and parent round, signed by the epoch's committee. It is what makes RootRound and ParentRound
	// evidence rather than a claim, so a replay set's parent links can be judged (VerifyObservationPosition): a set that drops a
	// committed block would need a certified block whose parent is not its real one. The local observer never needs it for its own
	// commits; a replay from anyone else does. Nil on an entry an older binary queued.
	QC *rctypes.QuorumCert `cbor:",omitempty" json:"-"`
}

// ObservationProof is the evidence that one observation occurred on the committed chain: the shard's input record as the shard state
// carried it, the unicity certificate that certifies exactly that record, and the technical record the certificate's TR hash commits. The
// certificate is signed by the root committee of the epoch it names, so it is verified under that epoch's entry, never the successor's.
type ObservationProof struct {
	_  struct{}                       `cbor:",toarray"`
	IR *basetypes.InputRecord         `json:"inputRecord"`
	UC *basetypes.UnicityCertificate  `json:"certificate"`
	TR *certification.TechnicalRecord `json:"technicalRecord"`
}

func (o ObservationInput) ID() ObservationID {
	return ObservationID{Epoch: o.RootEpoch, Round: o.RootRound, BlockHash: o.BlockHash}
}

// ObservationCursor holds the last acknowledged observation and its open Published result (zero when none).
type ObservationCursor struct {
	Set  bool
	ID   ObservationID
	Prev [32]byte
}

// ObservationQueue is the durable queue a store may offer.
type ObservationQueue interface {
	// PendingObservations returns up to max unacknowledged entries, oldest first, and the cursor of the last acknowledged one.
	PendingObservations(max int) ([]ObservationInput, ObservationCursor, error)
	// AckObservation deletes the exact entry at the front of the queue and advances the cursor in one transaction.
	AckObservation(id ObservationID, prev [32]byte) error
}

var (
	keyObsPrefix                 = []byte("vr/obs/")
	keyObsHistoryPrefix          = []byte("vr/obs-hist/")
	keyObsHistoryCount           = []byte("vr/obs-hist-count")
	keyObsCursor                 = []byte("vr/obs-cursor-v2")
	ErrNoAtomicObservationCommit = errors.New("the persistent store cannot commit the observation queue atomically")
	// ErrObservationHistory reports an export a store cannot serve from what it retains.
	ErrObservationHistory = errors.New("the store does not retain that observation history")
)

// ObservationHistoryLimit is how many acknowledged observations a root keeps for an archive export. It is the deepest replay one set may
// stage (MaxReplayInputs) plus that much headroom, so an operator can always export a full replay even while the live observer is
// acknowledging new ones behind the range. A store that keeps more is not more useful; one that keeps less cannot export the deepest
// boundary, so the window is fixed rather than configured.
const ObservationHistoryLimit = 2 * MaxReplayInputs

// observationHistoryLimit is ObservationHistoryLimit, overridden by tests so that eviction is exercised without thousands of
// acknowledgements.
var observationHistoryLimit = uint64(ObservationHistoryLimit)

func obsKey(id ObservationID) []byte {
	return obsKeyIn(keyObsPrefix, id)
}

func obsHistoryKey(id ObservationID) []byte {
	return obsKeyIn(keyObsHistoryPrefix, id)
}

func obsKeyIn(prefix []byte, id ObservationID) []byte {
	k := make([]byte, 0, len(prefix)+16+len(id.BlockHash))
	k = append(k, prefix...)
	k = binary.BigEndian.AppendUint64(k, id.Epoch)
	k = binary.BigEndian.AppendUint64(k, id.Round)
	return append(k, id.BlockHash[:]...)
}

func readObservationCursor(meta metadataBucket) (cur ObservationCursor, err error) {
	if raw := meta.Get(keyObsCursor); raw != nil {
		if err := basetypes.Cbor.Unmarshal(raw, &cur); err != nil {
			return cur, fmt.Errorf("reading the observation cursor: %w", err)
		}
	}
	return cur, nil
}

// appendObservationsTx retains every pending input until acknowledgement. The worker bounds its reads, and a slow
// execution client may grow the on-disk backlog without losing an unobserved publication boundary.
func appendObservationsTx(meta metadataBucket, reach obsReach, obs []ObservationInput) error {
	if len(obs) == 0 {
		return nil
	}
	cur, err := readObservationCursor(meta)
	if err != nil {
		return err
	}
	for _, o := range obs {
		// Recovery can reinstall a head already observed. Keep the cursor monotonic within each epoch.
		if cur.Set && (o.RootEpoch < cur.ID.Epoch || (o.RootEpoch == cur.ID.Epoch && o.RootRound <= cur.ID.Round)) {
			continue
		}
		// A gated store queues what it commits above the reach - the observer reaches it in order once the reconstruction covers the gap -
		// but only within a window: past it nothing is queued, and the rounds are owed instead (oweSkippedObservationsTx), so a follower
		// whose sources never answer does not grow its queue by one certified observation per committed round, forever (R2-P2).
		if reach.skips(o) {
			continue
		}
		raw, err := basetypes.Cbor.Marshal(o)
		if err != nil {
			return fmt.Errorf("serializing an observation: %w", err)
		}
		if err := meta.Put(obsKey(o.ID()), raw); err != nil {
			return err
		}
	}
	return nil
}

// obsReach is how far the observer may consume from the queue, and whether that bound applies at all.
type obsReach struct {
	epoch, round uint64
	gated        bool
}

// above reports whether an observation lies past the reach.
func (r obsReach) above(o ObservationInput) bool {
	return r.gated && (o.RootEpoch > r.epoch || (o.RootEpoch == r.epoch && o.RootRound > r.round))
}

// GatedQueueWindow is how many rounds above the reach a gated store still queues what it commits. A voting follower commits one round after
// another while its jump's range is being reconstructed: queued, those rounds are reached in order as soon as the range is staged, and
// nothing above it has to be fetched. Past the window the store owes the rounds instead, and its worker reconstructs them from the store's
// own anchor (ReadReplayGapHead), which bounds the queue of a store whose sources never answer. The window is a round distance whatever epoch
// the reach is in. Rounds do not strictly increase across a switch - the old epoch's sealed end can lie at or past the next epoch's anchor -
// so the distance from a reach in an earlier epoch can be shorter than the number of positions between them, by at most the overlap of the
// two epochs' rounds: the window then lets that many more observations in, and never skips one it should keep. A var so a test, in this package or a cluster test, can overflow it; nothing else sets it.
var GatedQueueWindow = uint64(MaxReplayInputs)

// skips reports whether a gated store leaves an observation out of the queue: it lies past the window above the reach.
func (r obsReach) skips(o ObservationInput) bool {
	return r.above(o) && o.RootRound > r.round+GatedQueueWindow
}

// observationReachTx is how far the observer may consume: the rounds a certified reconstruction has covered, or the round the store stood at
// before its first jump when nothing covers them yet.
//
// It applies to a store started from a checkpoint, and only while the rounds its jumps passed over are still unreconstructed. There, the head
// an install queues above an unreconstructed gap would otherwise be acknowledged and step over the rounds below it: the observer's derived state
// would be built on a hole, and a publication first seen inside the hole would be attributed to a later position. Holding it back until a
// certified replay covers the range is what makes "consumed" mean seen, and staging inserts the missing rounds ahead of the head in commit order
// so the observer then walks the whole range.
//
// Every other store observes exactly as before. A root that is not checkpoint-started (R2-P1) writes the same gap record when its recovery
// installs a peer's head, but it has no reconstruction to wait for: freezing it would stop its own duty derivation for good, and it has always
// observed past the rounds a jump passed over. A checkpoint-started store whose gap a reconstruction covers is not held back either: the range
// is whole, and the rounds above it were executed in order by adjacent installs.
func observationReachTx(tx *bbolt.Tx) (obsReach, error) {
	meta := tx.Bucket(bucketMetadata)
	if meta == nil {
		return obsReach{}, errors.New("metadata bucket not found")
	}
	if meta.Get(checkpointEntryKey) == nil {
		return obsReach{}, nil
	}
	safety := tx.Bucket(bucketSafety)
	if safety == nil {
		return obsReach{}, nil
	}
	raw := safety.Get(replayPositionKey)
	if raw == nil {
		return obsReach{}, nil
	}
	gap, err := decodeReplayGap(raw)
	if err != nil || gap == nil {
		return obsReach{}, err
	}
	if gap.BelowEpoch == 0 {
		// A gap recorded before it named its epoch cannot be reconstructed, and the backfill reports it as needing a re-import: holding the
		// observer back at a position no record can ever cover would only freeze a store whose duty already says so.
		return obsReach{}, nil
	}
	rec, err := readSuffixReplay(meta)
	if err != nil {
		return obsReach{}, err
	}
	if rec != nil && rec.BelowEpoch == gap.BelowEpoch && rec.Below == gap.Below {
		if replayCoversGap(rec, gap) {
			return obsReach{}, nil
		}
		return obsReach{epoch: rec.ToEpoch, round: rec.To, gated: true}, nil
	}
	return obsReach{epoch: gap.BelowEpoch, round: gap.Below, gated: true}, nil
}

// replayCoversGap reports whether a reconstruction covers every round of the gap's own range, so that what lies above it was executed in order
// by the installs that followed. A record written before the gap named the epoch of its highest round is compared by round, both ends belonging
// to the epoch the gap started in for any gap a store records today.
func replayCoversGap(rec *SuffixReplay, gap *CheckpointReplayGap) bool {
	roundEpoch, round := gap.top()
	return rec.ToEpoch > roundEpoch || (rec.ToEpoch == roundEpoch && rec.To >= round)
}

// PendingObservations implements ObservationQueue.
func (db BoltDB) PendingObservations(max int) (out []ObservationInput, cur ObservationCursor, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		var err error
		if cur, err = readObservationCursor(meta); err != nil {
			return err
		}
		// The queue is ordered by position, so the entries past the reach are the ones after the first one: stop reading there.
		reach, err := observationReachTx(tx)
		if err != nil {
			return err
		}
		c := meta.Cursor()
		for k, v := c.Seek(keyObsPrefix); bytes.HasPrefix(k, keyObsPrefix) && len(out) < max; k, v = c.Next() {
			if len(k) == len(keyObsPrefix)+8 {
				return errors.New("the observation queue predates epoch-aware observations; regenerate this development generation")
			}
			var o ObservationInput
			if err := basetypes.Cbor.Unmarshal(v, &o); err != nil {
				return fmt.Errorf("reading an observation: %w", err)
			}
			if !bytes.Equal(k, obsKey(o.ID())) {
				return errors.New("observation queue key does not match its entry")
			}
			if reach.above(o) {
				break
			}
			out = append(out, o)
		}
		return nil
	})
	return out, cur, err
}

// AckObservation implements ObservationQueue. The acknowledged entry moves to the store's observation history in the same transaction: the
// queue is what the observer still owes, the history is what the chain committed, and an archive export reads the latter. The history is
// bounded to ObservationHistoryLimit entries, oldest evicted first.
func (db BoltDB) AckObservation(id ObservationID, prev [32]byte) error {
	raw, err := basetypes.Cbor.Marshal(ObservationCursor{Set: true, ID: id, Prev: prev})
	if err != nil {
		return err
	}
	return db.updateReplica(func(tx *bbolt.Tx, meta metadataBucket) error {
		key := obsKey(id)
		first, _ := meta.Cursor().Seek(keyObsPrefix)
		if !bytes.Equal(first, key) {
			return errors.New("the acknowledged observation is no longer at the front of the queue")
		}
		entry := meta.Get(key)
		if entry == nil {
			return errors.New("the acknowledged observation has no entry")
		}
		reach, err := observationReachTx(tx)
		if err != nil {
			return err
		}
		if reach.gated && posBefore(reach.epoch, reach.round, id.Epoch, id.Round) {
			return fmt.Errorf("%w: observation (%d,%d) is past reconstructed history (%d,%d)",
				ErrSuffixReplay, id.Epoch, id.Round, reach.epoch, reach.round)
		}
		if err := meta.Put(obsHistoryKey(id), entry); err != nil {
			return err
		}
		if err := retainObservationHistoryTx(meta); err != nil {
			return err
		}
		if err := meta.Delete(key); err != nil {
			return err
		}
		return meta.Put(keyObsCursor, raw)
	})
}

// retainObservationHistoryTx counts the entry just retained and evicts the oldest ones beyond the window. The keys sort by (epoch, round,
// block hash), so eviction is always the bucket's prefix: the count is kept beside the entries in the same transaction, which makes the
// eviction a handful of cursor steps per acknowledgement instead of a walk of the window.
func retainObservationHistoryTx(meta metadataBucket) error {
	count := uint64(0)
	if raw := meta.Get(keyObsHistoryCount); raw != nil {
		if len(raw) != 8 {
			return errors.New("the observation history count is corrupt")
		}
		count = binary.BigEndian.Uint64(raw)
	}
	count++
	c := meta.Cursor()
	for count > observationHistoryLimit {
		oldest, _ := c.Seek(keyObsHistoryPrefix)
		if !bytes.HasPrefix(oldest, keyObsHistoryPrefix) {
			return errors.New("the observation history is marked longer than it is")
		}
		if err := meta.Delete(oldest); err != nil {
			return err
		}
		count--
	}
	return meta.Put(keyObsHistoryCount, binary.BigEndian.AppendUint64(nil, count))
}

// ObservationHistory returns the observations of a root position range that the store retains, oldest first: the acknowledged history and
// the queue's unacknowledged entries together, in commit order, repeats of one EVM block included. from and to are inclusive positions, and
// a zero epoch on either side means "no bound on that side". The result names the range it could not cover by the error, never by
// truncation: an export that silently dropped the oldest rounds would replay less of the chain than it claims.
func (db BoltDB) ObservationHistory(fromEpoch, fromRound, toEpoch, toRound uint64, max int) ([]ObservationInput, error) {
	if max <= 0 {
		return nil, fmt.Errorf("%w: no bound on the entries read", ErrObservationHistory)
	}
	var out []ObservationInput
	seen := make(map[ObservationID]struct{})
	err := db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		for _, prefix := range [][]byte{keyObsHistoryPrefix, keyObsPrefix} {
			c := meta.Cursor()
			for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
				var o ObservationInput
				if err := basetypes.Cbor.Unmarshal(v, &o); err != nil {
					return fmt.Errorf("reading an observation: %w", err)
				}
				if !observationInRange(o, fromEpoch, fromRound, toEpoch, toRound) {
					continue
				}
				if _, dup := seen[o.ID()]; dup {
					continue
				}
				seen[o.ID()] = struct{}{}
				out = append(out, o)
				if len(out) > max {
					return fmt.Errorf("%w: more than %d entries in the range", ErrObservationHistory, max)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.RootEpoch != b.RootEpoch {
			return a.RootEpoch < b.RootEpoch
		}
		if a.RootRound != b.RootRound {
			return a.RootRound < b.RootRound
		}
		return bytes.Compare(a.BlockHash[:], b.BlockHash[:]) < 0
	})
	return out, nil
}

// observationInRange is the inclusive position comparison the export uses; a zero epoch on a side means that side is unbounded.
func observationInRange(o ObservationInput, fromEpoch, fromRound, toEpoch, toRound uint64) bool {
	if fromEpoch != 0 {
		switch {
		case o.RootEpoch < fromEpoch:
			return false
		case o.RootEpoch == fromEpoch && o.RootRound < fromRound:
			return false
		}
	}
	if toEpoch != 0 {
		switch {
		case o.RootEpoch > toEpoch:
			return false
		case o.RootEpoch == toEpoch && o.RootRound > toRound:
			return false
		}
	}
	return true
}

var _ ObservationQueue = BoltDB{}

// SetObservedShard names the designated EVM shard whose certified blocks are queued at every commit (VR mode). Unset (the default) queues
// nothing, so a chain without the validator registry writes nothing extra.
func (x *BlockStore) SetObservedShard(key basetypes.PartitionShardID) { x.observed.Store(&key) }

// ObservationHistorySource is a store that can export a range of what it committed: the acknowledged history and the queue's pending
// entries, oldest first. A store without one cannot serve an archive export of duty inputs.
type ObservationHistorySource interface {
	ObservationHistory(fromEpoch, fromRound, toEpoch, toRound uint64, max int) ([]ObservationInput, error)
}

// ObservationHistory exposes the export of a store that retains observations, with the same range semantics as BoltDB.ObservationHistory.
func (x *BlockStore) ObservationHistory(fromEpoch, fromRound, toEpoch, toRound uint64, max int) ([]ObservationInput, error) {
	src, ok := x.storage.(ObservationHistorySource)
	if !ok {
		return nil, fmt.Errorf("%w: the persistent store retains no observation history", ErrObservationHistory)
	}
	return src.ObservationHistory(fromEpoch, fromRound, toEpoch, toRound, max)
}

// PendingObservations and AckObservation expose the durable queue of the store, when its persistent store keeps one.
func (x *BlockStore) PendingObservations(max int) ([]ObservationInput, ObservationCursor, error) {
	q, ok := x.storage.(ObservationQueue)
	if !ok {
		return nil, ObservationCursor{}, errors.New("the persistent store keeps no observation queue")
	}
	return q.PendingObservations(max)
}

func (x *BlockStore) AckObservation(id ObservationID, prev [32]byte) error {
	q, ok := x.storage.(ObservationQueue)
	if !ok {
		return errors.New("the persistent store keeps no observation queue")
	}
	return q.AckObservation(id, prev)
}

// observationsOf are the certified EVM observations of a commit path (newest block first), oldest first, of the observed shard; a block
// whose shard state carries no complete certified block contributes nothing (as the in-memory notification skipped it). Each carries the
// certificate of its own root block: the block's QC, or, where the block was committed before its own QC was attached (a recovery that
// replays a stale certificate), the QC its child carries for it. certified is the block the commit QC certifies (the newest block's child),
// nil where there is none (a recovered head carries its own).
func observationsOf(path []*ExecutedBlock, key *basetypes.PartitionShardID, certified ...*ExecutedBlock) []ObservationInput {
	if key == nil {
		return nil
	}
	var out []ObservationInput
	for i := len(path) - 1; i >= 0; i-- {
		b := path[i]
		if b == nil || b.BlockData == nil {
			continue
		}
		si := b.ShardState.States[*key]
		if si == nil || si.IR == nil || len(si.IR.BlockHash) != 32 || len(si.IR.Hash) != 32 {
			continue
		}
		qc := b.Qc
		if qc == nil {
			var child *ExecutedBlock
			if i > 0 {
				child = path[i-1]
			} else if len(certified) > 0 {
				child = certified[0]
			}
			if child != nil && child.BlockData != nil && child.BlockData.Qc != nil && child.BlockData.Qc.GetRound() == b.GetRound() {
				qc = child.BlockData.Qc
			}
		}
		out = append(out, ObservationInput{RootEpoch: b.BlockData.Epoch, RootRound: b.GetRound(), ParentRound: b.BlockData.GetParentRound(), RootUCTime: b.BlockData.Timestamp,
			BlockHash: [32]byte(si.IR.BlockHash), StateRoot: [32]byte(si.IR.Hash), ShardRound: si.IR.RoundNumber, Proof: observationProofOf(b, *key, si), QC: qc})
	}
	return out
}

// observationProofOf is the observed shard's leaf in the block's own unicity tree, with its paths: the input record and technical record the
// block's shard state carries and the configuration hash the leaf commits, under the shard and unicity tree certificates that lead from that
// leaf to the root the block's QC signs (verifyObservationInclusion). It is computed from the block itself, so a quiet shard's repeat is proved
// by the round that repeated it, not by the seal that first certified it. nil when the tree cannot be built (the observation then travels
// unproven, and an importer reports it rather than staging it).
func observationProofOf(b *ExecutedBlock, key basetypes.PartitionShardID, si *ShardInfo) *ObservationProof {
	if b == nil || si == nil || si.IR == nil {
		return nil
	}
	hashAlgo := b.HashAlgo
	if hashAlgo == 0 {
		hashAlgo = crypto.SHA256
	}
	ut, shardTrees, err := b.ShardState.UnicityTree(hashAlgo)
	if err != nil || !bytes.Equal(ut.RootHash(), b.RootHash) {
		return nil
	}
	utc, err := ut.Certificate(key.PartitionID)
	if err != nil {
		return nil
	}
	tree, ok := shardTrees[key.PartitionID]
	if !ok {
		return nil
	}
	stc, err := tree.Certificate(si.ShardID)
	if err != nil {
		return nil
	}
	trHash, err := si.TR.Hash()
	if err != nil {
		return nil
	}
	tr := si.TR
	return &ObservationProof{IR: si.IR, TR: &tr, UC: &basetypes.UnicityCertificate{Version: 1, InputRecord: si.IR, TRHash: trHash,
		ShardConfHash: si.ShardConfHash, ShardTreeCertificate: stc, UnicityTreeCertificate: utc}}
}
