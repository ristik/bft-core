package storage

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

// CutKey names the committed block a control cut belongs to by what the shards hold of it: the network, the root epoch and round of the
// block, and the root of its unicity tree (the one a certificate of that block authenticates). Rounds overlap across epochs, and a round
// alone names nothing a shard can verify, so the epoch and the tree root are part of every request and every stored entry.
type CutKey struct {
	Network, Epoch, Round uint64
	TreeRoot              [32]byte
}

func (k CutKey) bytes() []byte {
	b := append([]byte(nil), keyCut...)
	b = binary.BigEndian.AppendUint64(b, k.Network)
	b = binary.BigEndian.AppendUint64(b, k.Epoch)
	b = binary.BigEndian.AppendUint64(b, k.Round)
	return append(b, k.TreeRoot[:]...)
}

// DurableCut is one retained cut: the control state of a committed root block, the path of its leaf in that block's unicity tree and
// the block's certificates (its quorum certificate and the commit certificate that committed it), so an imported or restored cut can be
// authenticated independently against the historical authority of its epoch.
type DurableCut struct {
	_        struct{} `cbor:",toarray"`
	Control  *handoffstate.ControlState
	Path     *basetypes.UnicityTreeCertificate
	Qc       *rctypes.QuorumCert
	CommitQc *rctypes.QuorumCert
}

// CutEntry is a cut with its key.
type CutEntry struct {
	Key CutKey
	Cut DurableCut
}

var (
	keyCut = []byte("p85/cut/")

	// ErrCutConflict reports a cut that differs from the one already retained under the same key.
	ErrCutConflict = errors.New("P85 control cut: conflicts with the retained cut")
	// ErrNoCutStore reports a commit of a source-state-bearing block on a store that cannot retain its cut.
	ErrNoCutStore = errors.New("P85 control cut: the block store cannot retain cuts")
	// ErrCutCorrupt reports a retained or imported cut whose control leaf does not lead to the tree root of its key.
	ErrCutCorrupt = errors.New("P85 control cut: the control leaf does not lead to the tree root of its key")
)

// CutStore retains the control cuts of committed blocks durably. A cut is immutable once stored: the same cut again is a no-op, a
// different one is a conflict. The store is kept beside the record log, in metadata that block pruning and epoch-anchor installation
// do not touch.
type CutStore interface {
	PutCut(entry CutEntry) error
	GetCut(key CutKey) (DurableCut, error)
}

// BlockCommitter is a store that makes the commit of a block atomic with its records and its cut: either all three are retained or none.
type BlockCommitter interface {
	CommitBlock(block *ExecutedBlock, recs []rootrecords.Record, cut *CutEntry, obs []ObservationInput) error
}

// FreezeCommitter also finalizes the exact Freeze evidence on the committed path.
type FreezeCommitter interface {
	CommitBlockWithFreezes(*ExecutedBlock, []rootrecords.Record, *CutEntry, []ObservationInput, []FreezeEvidenceRef) error
}

// HandoffCommitter retains the canonical handoff checkpoint and promotes its staged output in the block's commit transaction.
type HandoffCommitter interface {
	CommitBlockWithHandoffCheckpoint(*ExecutedBlock, []rootrecords.Record, *CutEntry, []ObservationInput, []FreezeEvidenceRef, []byte) error
}

// cutEntryOf is the cut of a committed block that carries a source state, nil for one that does not. The key's coordinates come from the
// committed block itself (its epoch and round) and from the tree its control leaf belongs to, never from the possibly inherited epoch of
// the control state.
func cutEntryOf(b *ExecutedBlock) (*CutEntry, error) {
	if b == nil || b.ShardState.Control == nil || len(b.ShardState.Control.Pos) == 0 {
		return nil, nil
	}
	tree, _, err := b.ShardState.UnicityTree(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("building the unicity tree of block %d: %w", b.GetRound(), err)
	}
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	if err != nil {
		return nil, fmt.Errorf("control leaf path of block %d: %w", b.GetRound(), err)
	}
	root, err := handoff.ControlRoot(b.ShardState.Control, path)
	if err != nil || len(root) != 32 {
		return nil, fmt.Errorf("control leaf of block %d does not lead to its tree root: %w", b.GetRound(), errors.Join(ErrCutCorrupt, err))
	}
	key := CutKey{Network: b.ShardState.Control.Network, Epoch: b.BlockData.Epoch, Round: b.GetRound()}
	copy(key.TreeRoot[:], root)
	return &CutEntry{Key: key, Cut: DurableCut{Control: b.ShardState.Control, Path: path, Qc: b.Qc, CommitQc: b.CommitQc}}, nil
}

// VerifyDurableCut checks that the cut's control leaf leads to the tree root of its key: the integrity of a stored cut, and the first
// check of an imported one (the certificates it carries are then checked against the epoch's historical authority).
func VerifyDurableCut(key CutKey, cut DurableCut) error {
	root, err := handoff.ControlRoot(cut.Control, cut.Path)
	if err != nil || !bytes.Equal(root, key.TreeRoot[:]) {
		return ErrCutCorrupt
	}
	if cut.Control.Network != key.Network {
		return ErrCutCorrupt
	}
	return nil
}

func sameCut(a, b DurableCut) (bool, error) {
	x, err := basetypes.Cbor.Marshal([]any{a.Control, a.Path})
	if err != nil {
		return false, err
	}
	y, err := basetypes.Cbor.Marshal([]any{b.Control, b.Path})
	if err != nil {
		return false, err
	}
	return bytes.Equal(x, y), nil
}

// putCutTx stores a cut inside an open transaction; a stored cut equal in control and path is idempotent (a replayed commit may carry
// another valid signature subset of the same certificate), any other is a conflict.
func putCutTx(meta metadataBucket, e CutEntry) error {
	if err := VerifyDurableCut(e.Key, e.Cut); err != nil {
		return err
	}
	enc, err := basetypes.Cbor.Marshal(e.Cut)
	if err != nil {
		return fmt.Errorf("serializing the cut of round %d: %w", e.Key.Round, err)
	}
	old, err := cutHistoryOf(meta).value(e.Key.bytes())
	if err != nil {
		return err
	}
	if old != nil {
		prior, err := decodeCut(cutHistoryOf(meta), old)
		if err != nil {
			return fmt.Errorf("reading the retained cut of round %d: %w", e.Key.Round, err)
		}
		same, err := sameCut(prior, e.Cut)
		if err != nil {
			return err
		}
		if !same {
			return fmt.Errorf("%w: round %d of epoch %d", ErrCutConflict, e.Key.Round, e.Key.Epoch)
		}
		return nil
	}
	enc, err = internCut(meta, enc)
	if err != nil {
		return err
	}
	if err = meta.Put(e.Key.bytes(), enc); err != nil {
		return err
	}
	if meta.Get(cutSourceID) != nil {
		return indexCutCertificates(meta, e.Key.bytes(), e.Cut)
	}
	return nil
}

// PutCut retains a cut.
func (db BoltDB) PutCut(e CutEntry) error {
	return db.updateReplica(func(_ *bbolt.Tx, b metadataBucket) error {
		return putCutTx(b, e)
	})
}

// GetCut returns a retained cut after checking its integrity.
func (db BoltDB) GetCut(key CutKey) (cut DurableCut, err error) {
	err = db.viewHistory(func(history historySnapshot) error {
		raw, err := history.value(key.bytes())
		if err != nil {
			return err
		}
		if raw == nil {
			return ErrCutUnavailable
		}
		cut, err = decodeCut(history, raw)
		if err != nil {
			return fmt.Errorf("reading the retained cut of round %d: %w", key.Round, err)
		}
		return VerifyDurableCut(key, cut)
	})
	return cut, err
}

// CommitBlock persists a committed block together with the records it projected and its cut in one transaction. A crash leaves the prior
// state or the complete new one; a repeat after a crash is idempotent.
func (db BoltDB) CommitBlock(block *ExecutedBlock, recs []rootrecords.Record, cut *CutEntry, obs []ObservationInput) error {
	return db.CommitBlockWithFreezes(block, recs, cut, obs, nil)
}

func (db BoltDB) CommitBlockWithFreezes(block *ExecutedBlock, recs []rootrecords.Record, cut *CutEntry, obs []ObservationInput, freezes []FreezeEvidenceRef) error {
	return db.commitBlock(block, recs, cut, obs, freezes, nil, 0, false)
}

func (db BoltDB) CommitBlockWithHandoffCheckpoint(block *ExecutedBlock, recs []rootrecords.Record, cut *CutEntry, obs []ObservationInput, freezes []FreezeEvidenceRef, checkpoint []byte) error {
	if len(checkpoint) == 0 {
		return ErrHandoffRecord
	}
	return db.commitBlock(block, recs, cut, obs, freezes, checkpoint, 0, false)
}

// CommitBlockReplay commits a root block with its observations and, in the same transaction, the replay position installing it implies: a head
// reached over rounds this store never executed is never durable without that fact.
func (db BoltDB) CommitBlockReplay(block *ExecutedBlock, below uint64, obs []ObservationInput) error {
	return db.commitBlock(block, nil, nil, obs, nil, nil, below, true)
}

// CommitBlockReplayWithHandoffCheckpoint also keeps the canonical checkpoint
// when recovery installs H itself as the committed root.
func (db BoltDB) CommitBlockReplayWithHandoffCheckpoint(block *ExecutedBlock, below uint64, obs []ObservationInput, checkpoint []byte) error {
	if len(checkpoint) == 0 {
		return ErrHandoffRecord
	}
	if len(obs) != 0 {
		return db.commitBlock(block, nil, nil, obs, nil, checkpoint, below, true)
	}
	record, ok := committedRecord(block)
	if !ok {
		return ErrHandoffRecord
	}
	data, err := basetypes.Cbor.Marshal(block)
	if err != nil {
		return fmt.Errorf("serializing block: %w", err)
	}
	return db.updateRootBoundary(func(tx *bbolt.Tx, meta metadataBucket) error {
		if err := storeHandoffCheckpointTx(meta, record.Epoch+1, checkpoint); err != nil {
			return err
		}
		if err := retainQualityPairs(meta, block); err != nil {
			return err
		}
		if below != 0 {
			return writeRootReplayTx(tx, meta, block, data, below)
		}
		return writeBlockTx(tx, block, data, true)
	})
}

func (db BoltDB) commitBlock(block *ExecutedBlock, recs []rootrecords.Record, cut *CutEntry, obs []ObservationInput, freezes []FreezeEvidenceRef, checkpoint []byte, below uint64, replay bool) error {
	data, err := basetypes.Cbor.Marshal(block)
	if err != nil {
		return fmt.Errorf("serializing block: %w", err)
	}
	var successorEpoch uint64
	if checkpoint != nil {
		record, ok := committedRecord(block)
		if !ok {
			return ErrHandoffRecord
		}
		successorEpoch = record.Epoch + 1
	}
	write := func(tx *bbolt.Tx, meta metadataBucket) error {
		if err := retainQualityPairs(meta, block); err != nil {
			return err
		}
		if checkpoint != nil {
			if err := storeHandoffCheckpointTx(meta, successorEpoch, checkpoint); err != nil {
				return err
			}
		}
		if err := appendRecordsTx(meta, recs); err != nil {
			return err
		}
		if cut != nil {
			if err := putCutTx(meta, *cut); err != nil {
				return err
			}
		}
		// How far the observer may consume, before this install replaces the store: a store that owes a reconstruction queues nothing past the
		// range it has covered.
		reach, err := observationReachTx(tx)
		if err != nil {
			return err
		}
		if err := appendObservationsTx(meta, reach, obs); err != nil {
			return err
		}
		var pruneEpoch, pruneAttempt uint64
		var closed bool
		if c := block.ShardState.Control; c != nil {
			pruneEpoch, pruneAttempt = c.Epoch, c.Attempt
			closed = c.Phase == "aborted" || c.Phase == "committed" || PrepareLapsed(c, backoff.StateMoment(block.GetRound()))
		}
		// The commit path may be newest first. Finalize every reference before
		// pruning the staging area shared by all attempts in the transaction.
		for _, ref := range freezes {
			if err := finalizeFreezeTx(meta, ref); err != nil {
				return err
			}
			if ref.Epoch > pruneEpoch || ref.Epoch == pruneEpoch && ref.Attempt >= pruneAttempt {
				pruneEpoch, pruneAttempt, closed = ref.Epoch, ref.Attempt, true
			}
		}
		if pruneEpoch != 0 {
			if closed {
				pruneAttempt++
			}
			if err := pruneStagedFreezes(meta, pruneEpoch, pruneAttempt, block.GetRound()); err != nil {
				return err
			}
		}
		if err := retainCommittedPrepare(tx, meta, block); err != nil {
			return err
		}
		belowEpoch := rootBlockEpochTx(tx, below)
		if err := writeBlockTx(tx, block, data, true); err != nil {
			return err
		}
		if below != 0 {
			if err := mergeReplayGapTx(tx, meta, belowEpoch, below, block.GetRound()); err != nil {
				return err
			}
		}
		if err := oweSkippedObservationsTx(tx, reach, obs); err != nil {
			return err
		}
		return recordReplayGapHeadTx(tx, obs)
	}
	boundary := checkpoint != nil || len(recs) != 0 || replay || len(freezes) != 0 || ordersHandoffBoundary(block) || block.BlockData.Anchor != nil
	return db.updateCommittedReplica(write, boundary)
}

func ordersHandoffBoundary(block *ExecutedBlock) bool {
	control := block.ShardState.Control
	if control == nil || control.OrderedRound != block.GetRound() {
		return false
	}
	switch control.Phase {
	case "prepared", "endorsed", "frozen", "committed", "aborted":
		return true
	default:
		return false
	}
}

// oweSkippedObservationsTx extends the gap over the observations a gated store did not queue (appendObservationsTx: the ones past the window
// above the reach): those rounds are owed to the observer exactly like the ones a jump passed over, and only a reconstruction stages them.
// Without this the gate would be released once the reconstruction reached the last jump's round, and the observer would step from there to
// the next queued commit, over the rounds committed while it was gated: they would land nowhere, and the duty would call a broken run
// complete. The worker names the rounds owed this way itself (recordReplayGapHeadTx keeps the anchor it judges them against), so they are
// reconstructed without waiting for an install.
func oweSkippedObservationsTx(tx *bbolt.Tx, reach obsReach, obs []ObservationInput) error {
	var last *ObservationInput
	for i := range obs {
		if reach.skips(obs[i]) && (last == nil || obs[i].RootEpoch > last.RootEpoch ||
			obs[i].RootEpoch == last.RootEpoch && obs[i].RootRound > last.RootRound) {
			last = &obs[i]
		}
	}
	if last == nil {
		return nil
	}
	b := tx.Bucket(bucketSafety)
	if b == nil {
		return errNoSafetyBucket
	}
	raw := b.Get(replayPositionKey)
	if raw == nil {
		return nil // gated means a gap is recorded; nothing to extend otherwise
	}
	gap, err := decodeReplayGap(raw)
	if err != nil || gap == nil {
		return err
	}
	if roundEpoch, round := gap.top(); last.RootEpoch < roundEpoch || last.RootEpoch == roundEpoch && last.RootRound <= round {
		return nil
	}
	gap.Round, gap.RoundEpoch = last.RootRound, last.RootEpoch
	encoded, err := basetypes.Cbor.Marshal(gap)
	if err != nil {
		return err
	}
	return b.Put(replayPositionKey, encoded)
}

// replayGapHeadKey holds the observation at the top of the recorded gap: the committed state of the round the gap ends at, as this store
// committed it. It is what a reconstruction of the gap is judged against when no install names the range (the head of the last jump, or the
// last round owed past the window), so the worker can name the rounds a store owes from the store alone.
var replayGapHeadKey = []byte("checkpoint/replay-gap-head")

// recordReplayGapHeadTx keeps the observation at the gap's top when this commit is what put the top there. A top set without one (a head
// whose block carries no certified state of the observed shard) leaves the previous entry, which no longer matches the gap and is not used.
func recordReplayGapHeadTx(tx *bbolt.Tx, obs []ObservationInput) error {
	if len(obs) == 0 {
		return nil
	}
	b := tx.Bucket(bucketSafety)
	if b == nil {
		return nil
	}
	raw := b.Get(replayPositionKey)
	if raw == nil {
		return nil
	}
	gap, err := decodeReplayGap(raw)
	if err != nil || gap == nil {
		return err
	}
	epoch, round := gap.top()
	for i := len(obs) - 1; i >= 0; i-- {
		if obs[i].RootEpoch == epoch && obs[i].RootRound == round {
			encoded, err := basetypes.Cbor.Marshal(obs[i])
			if err != nil {
				return err
			}
			return b.Put(replayGapHeadKey, encoded)
		}
	}
	return nil
}

// ReadReplayGapHead returns the observation at the recorded gap's top, or nil when the store holds none for the gap it records now.
func (db BoltDB) ReadReplayGapHead() (*ObservationInput, error) {
	var out *ObservationInput
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return nil
		}
		rawGap, rawHead := b.Get(replayPositionKey), b.Get(replayGapHeadKey)
		if rawGap == nil || rawHead == nil {
			return nil
		}
		gap, err := decodeReplayGap(rawGap)
		if err != nil || gap == nil {
			return err
		}
		var head ObservationInput
		if err := basetypes.Cbor.Unmarshal(rawHead, &head); err != nil {
			return fmt.Errorf("reading the replay gap's head: %w", err)
		}
		if epoch, round := gap.top(); head.RootEpoch != epoch || head.RootRound != round {
			return nil
		}
		out = &head
		return nil
	})
	return out, err
}

var (
	_ CutStore        = BoltDB{}
	_ BlockCommitter  = BoltDB{}
	_ FreezeCommitter = BoltDB{}
)

// MaxCutPage bounds a page of exported cuts.
const MaxCutPage = 64

// CutPage returns up to max (at most MaxCutPage) retained cuts in key order, strictly after the given key (from the first when nil):
// the bounded export of the immutable cut history for backup, recovery and archive publication.
func (db BoltDB) CutPage(after *CutKey, max int) ([]CutEntry, error) {
	return db.CutPageContext(context.Background(), after, max)
}

// CutPageContext checks cancellation before decoding each retained cut.
func (db BoltDB) CutPageContext(ctx context.Context, after *CutKey, max int) (out []CutEntry, err error) {
	max = min(max, MaxCutPage)
	err = db.viewHistory(func(history historySnapshot) error {
		if err := ctx.Err(); err != nil || max <= 0 {
			return err
		}
		start := keyCut
		if after != nil {
			start = after.bytes()
		}
		if err := history.walk(keyCut, start, after != nil, func(k, v []byte) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			key, err := parseCutKey(k)
			if err != nil {
				return false, err
			}
			cut, err := decodeCut(history, v)
			if err != nil {
				return false, fmt.Errorf("reading the retained cut of round %d: %w", key.Round, err)
			}
			out = append(out, CutEntry{Key: key, Cut: cut})
			return len(out) < max, nil
		}); err != nil {
			return err
		}
		return ctx.Err()
	})
	return out, err
}

func parseCutKey(k []byte) (CutKey, error) {
	if len(k) != len(keyCut)+24+32 {
		return CutKey{}, errors.New("malformed cut key")
	}
	k = k[len(keyCut):]
	key := CutKey{Network: binary.BigEndian.Uint64(k), Epoch: binary.BigEndian.Uint64(k[8:]), Round: binary.BigEndian.Uint64(k[16:])}
	copy(key.TreeRoot[:], k[24:])
	return key, nil
}

// RestoreCuts stores a page of imported cuts. Every cut is first checked to lead to the tree root of its key and, when an authority is
// given, to be certified by the original committee of its epoch (the certificates it carries against the historical trust base); a cut
// that fails either, or conflicts with a retained one, fails the whole page and nothing of it is kept.
func RestoreCuts(store CutStore, page []CutEntry, authority func(CutEntry) error) error {
	if len(page) > MaxCutPage {
		return fmt.Errorf("%w: a page of %d cuts exceeds %d", ErrCutCorrupt, len(page), MaxCutPage)
	}
	for _, e := range page {
		if err := VerifyDurableCut(e.Key, e.Cut); err != nil {
			return err
		}
		if authority != nil {
			if err := authority(e); err != nil {
				return fmt.Errorf("cut of round %d, epoch %d: %w", e.Key.Round, e.Key.Epoch, err)
			}
		}
	}
	if committer, ok := store.(interface{ putCuts([]CutEntry) error }); ok {
		return committer.putCuts(page)
	}
	for _, e := range page {
		if err := store.PutCut(e); err != nil {
			return err
		}
	}
	return nil
}

// putCuts stores a page in one transaction.
func (db BoltDB) putCuts(page []CutEntry) error {
	return db.updateReplica(func(_ *bbolt.Tx, b metadataBucket) error {
		for _, e := range page {
			if err := putCutTx(b, e); err != nil {
				return err
			}
		}
		return nil
	})
}
