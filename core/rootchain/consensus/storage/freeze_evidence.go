package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

var (
	keyStagedFreeze    = []byte("handoff/staged-freeze/")
	keyFinalizedFreeze = []byte("handoff/finalized-freeze/")
)

// FreezeEvidenceRef identifies one executed Freeze, including the exact
// companion and the registry support state produced on that branch.
type FreezeEvidenceRef struct {
	Block, Companion, Body, Support [32]byte
	Epoch, Attempt, Round           uint64
}

// FreezeEvidence is validator storage. Its companion contains precisely the
// envelopes, witness and rule evidence that the branch executed.
type FreezeEvidence struct {
	Ref                     FreezeEvidenceRef
	Companion, Receipts, VR []byte
}

type FreezeEvidenceStore interface {
	StageFreezeEvidence(FreezeEvidence) error
}

func freezeEvidenceRef(block *ExecutedBlock) (FreezeEvidenceRef, bool, error) {
	if block == nil || block.BlockData == nil || block.BlockData.Payload == nil || len(block.BlockData.Payload.HandoffRecords) != 2 {
		return FreezeEvidenceRef{}, false, nil
	}
	payload := block.BlockData.Payload.HandoffRecords
	r, err := decodeOrderedRecord(payload[0])
	if err != nil || r.Kind != "freeze" && r.Kind != "commit" {
		return FreezeEvidenceRef{}, false, err
	}
	phase := "endorsed"
	if r.Kind == "commit" { // the handoff of a registry result, whose one block carries the companion
		phase = "committed"
	}
	control := block.ShardState.Control
	if control == nil || control.Phase != phase || len(r.NextBodyID) != 32 || !validFreezeCompanionSize(len(payload[1])) {
		return FreezeEvidenceRef{}, false, ErrHandoffRecord
	}
	id, err := block.BlockData.Hash(crypto.SHA256)
	if err != nil {
		return FreezeEvidenceRef{}, false, err
	}
	companion := sha256.Sum256(payload[1])
	if !bytes.Equal(control.FreezeCompanionHash, companion[:]) {
		return FreezeEvidenceRef{}, false, ErrHandoffRecord
	}
	return FreezeEvidenceRef{Block: [32]byte(id), Companion: companion, Body: [32]byte(r.NextBodyID),
		Support: sha256.Sum256(control.VR), Epoch: r.Epoch, Attempt: r.Attempt, Round: r.OrderedRound}, true, nil
}

func (r FreezeEvidenceRef) stageKey() []byte {
	key := append(stagedFreezePrefix(r.Epoch, r.Attempt, r.Round), r.Block[:]...)
	return append(key, r.Companion[:]...)
}

func stagedFreezePrefix(epoch, attempt, round uint64) []byte {
	key := binary.BigEndian.AppendUint64(bytes.Clone(keyStagedFreeze), epoch)
	key = binary.BigEndian.AppendUint64(key, attempt)
	return binary.BigEndian.AppendUint64(key, round)
}

func (e FreezeEvidence) encode() ([]byte, error) {
	if e.Ref.Epoch == 0 || !validFreezeCompanionSize(len(e.Companion)) ||
		e.Ref.Companion != sha256.Sum256(e.Companion) || e.Ref.Support != sha256.Sum256(e.VR) {
		return nil, ErrHandoffRecord
	}
	return types.Cbor.Marshal(e)
}

func (x *BlockStore) stageFreezeEvidence(block *ExecutedBlock, receipts []byte) error {
	store, ok := x.storage.(FreezeEvidenceStore)
	if !ok {
		return fmt.Errorf("%w: branch-specific Freeze storage is unavailable", ErrHandoffRecord)
	}
	ref, found, err := freezeEvidenceRef(block)
	if err != nil || !found {
		return errors.Join(ErrHandoffRecord, err)
	}
	return store.StageFreezeEvidence(FreezeEvidence{Ref: ref, Companion: block.BlockData.Payload.HandoffRecords[1],
		Receipts: receipts, VR: block.ShardState.Control.VR})
}

func (db BoltDB) StageFreezeEvidence(e FreezeEvidence) error {
	data, err := e.encode()
	if err != nil {
		return err
	}
	return db.updateBoundaryValue(bucketMetadata, e.Ref.stageKey(), func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return ErrHandoffRecord
		}
		if previous, err := finalizedFreeze(meta, e.Ref.Body[:]); err != nil {
			return err
		} else if previous != nil && previous.Ref == e.Ref {
			held, err := previous.encode()
			if err != nil || !bytes.Equal(held, data) {
				return errors.Join(ErrHandoffRecord, err)
			}
			return nil
		} else if previous != nil {
			return fmt.Errorf("%w: a different Freeze is finalized for this body", ErrHandoffRecord)
		}
		return putExactFreeze(meta, e.Ref.stageKey(), data)
	})
}

func putExactFreeze(meta metadataBucket, key, data []byte) error {
	if previous := meta.Get(key); previous != nil {
		if !bytes.Equal(previous, data) {
			return fmt.Errorf("%w: different bytes for the same Freeze evidence", ErrHandoffRecord)
		}
		return nil
	}
	return meta.Put(key, data)
}

func finalizeFreezeTx(meta metadataBucket, ref FreezeEvidenceRef) error {
	if previous, err := finalizedFreeze(meta, ref.Body[:]); err != nil {
		return err
	} else if previous != nil {
		if previous.Ref != ref {
			return fmt.Errorf("%w: a different Freeze is finalized for this body", ErrHandoffRecord)
		}
		return nil
	}
	data := meta.Get(ref.stageKey())
	var evidence FreezeEvidence
	if data == nil || types.Cbor.Unmarshal(data, &evidence) != nil || evidence.Ref != ref {
		return fmt.Errorf("%w: no matching evidence for the committed Freeze", ErrHandoffRecord)
	}
	if err := putExactFreeze(meta, witnessKey(ref.Companion), evidence.Companion); err != nil {
		return err
	}
	// The witness store owns the companion bytes. The index retains its
	// digest, the exact receipts and the committed support state.
	evidence.Companion = nil
	index, err := types.Cbor.Marshal(evidence)
	if err != nil {
		return err
	}
	if err := putExactFreeze(meta, handoffMetadataKey(keyFinalizedFreeze, ref.Body[:]), index); err != nil {
		return err
	}
	return nil
}

// Prune what the commit of the block of a round leaves without use: every
// attempt before the open one, and the blocks up to that round, which can no
// longer be committed. So a leader that orders handoffs and withholds them
// cannot fill the disk. The finalized index and its witness were written in the
// same transaction.
func pruneStagedFreezes(meta metadataBucket, epoch, attempt, round uint64) error {
	limit := stagedFreezePrefix(epoch, attempt, round+1)
	c := meta.Cursor()
	for k, _ := c.Seek(keyStagedFreeze); bytes.HasPrefix(k, keyStagedFreeze); k, _ = c.Seek(keyStagedFreeze) {
		if bytes.Compare(k, limit) >= 0 {
			break
		}
		if err := meta.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// CommittedFreezeReceipts follows the authenticated checkpoint to its exact
// Freeze companion. A recovered old-epoch checkpoint can hold the named
// companion as a witness even when this node never executed the Freeze itself.
func (x *BlockStore) CommittedFreezeReceipts(control *handoffstate.ControlState, r handoffstate.OrderedHandoffRecord) ([]byte, error) {
	if control == nil || len(control.FreezeCompanionHash) != sha256.Size || len(r.NextBodyID) != sha256.Size ||
		control.Epoch != r.Epoch || control.Attempt != r.Attempt {
		return nil, ErrHandoffRecord
	}
	hash := [32]byte(control.FreezeCompanionHash)
	if archive, ok := x.storage.(interface {
		FinalizedFreeze([]byte) (*FreezeEvidence, error)
	}); ok {
		e, err := archive.FinalizedFreeze(r.NextBodyID)
		if err != nil {
			return nil, err
		}
		if e != nil {
			if e.Ref.Epoch != r.Epoch || e.Ref.Attempt != r.Attempt || e.Ref.Companion != hash || sha256.Sum256(e.Companion) != hash {
				return nil, ErrHandoffRecord
			}
			return e.Receipts, nil
		}
	}
	companion, err := x.Witness(hash)
	if err != nil {
		return nil, err
	}
	if !validFreezeCompanionSize(len(companion)) || sha256.Sum256(companion) != hash {
		return nil, ErrHandoffRecord
	}
	if frozen, err := ParseFreezeCompanion(companion); err == nil {
		if frozen.Version < freezeV3Version {
			return nil, ErrHandoffRecord
		}
		return frozen.Receipts, nil
	}
	frozen, err := handoffview.DecodeFreezeV5(companion)
	if err != nil {
		return nil, err
	}
	rs := make([]q3format.Receipt, 0, len(frozen.Certificate.Readiness))
	for _, envelope := range frozen.Certificate.Readiness {
		receipt, err := handoffview.DecodeReadinessReceipt(envelope.Receipt)
		if err != nil {
			return nil, err
		}
		rs = append(rs, receipt)
	}
	return q3format.EncodeReceipts(rs)
}

// FinalizedFreeze reads only the Freeze selected by the commit transaction.
func (db BoltDB) FinalizedFreeze(body []byte) (evidence *FreezeEvidence, err error) {
	if len(body) != 32 {
		return nil, ErrHandoffRecord
	}
	err = db.db.View(func(tx *bbolt.Tx) error {
		var err error
		evidence, err = finalizedFreeze(tx.Bucket(bucketMetadata), body)
		return err
	})
	return evidence, err
}

func finalizedFreeze(meta metadataBucket, body []byte) (*FreezeEvidence, error) {
	if meta == nil {
		return nil, ErrHandoffRecord
	}
	data := meta.Get(handoffMetadataKey(keyFinalizedFreeze, body))
	if data == nil {
		return nil, nil
	}
	var evidence FreezeEvidence
	if err := types.Cbor.Unmarshal(data, &evidence); err != nil || !bytes.Equal(evidence.Ref.Body[:], body) {
		return nil, errors.Join(ErrHandoffRecord, err)
	}
	if evidence.Companion == nil {
		evidence.Companion = bytes.Clone(meta.Get(witnessKey(evidence.Ref.Companion)))
	}
	if !validFreezeCompanionSize(len(evidence.Companion)) || sha256.Sum256(evidence.Companion) != evidence.Ref.Companion ||
		sha256.Sum256(evidence.VR) != evidence.Ref.Support {
		return nil, ErrHandoffRecord
	}
	return &evidence, nil
}
