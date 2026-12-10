package cmd

import (
	"fmt"
	"path/filepath"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

var rootCheckpointWatermarkKey = []byte("root-checkpoint-watermark")

type rootCheckpointWatermark struct {
	Network uint64
	Pins    checkpoint.Pins
	Epoch   uint64
	EntryID [32]byte
}

// The pin is retained next to the target, independent of unpublished staging
// directories. The database lock serializes imports into the same target and
// is released if an importer is interrupted.
func openRootCheckpointWatermark(target string) (*boltdb.BoltDB, error) {
	path := filepath.Join(filepath.Dir(target), "."+filepath.Base(target)+".checkpoint-watermark.db")
	return boltdb.New(path)
}

func retainRootCheckpointWatermark(db *boltdb.BoltDB, history *checkpoint.History, network uint64, entryID [32]byte, epoch uint64) ([32]byte, error) {
	var saved rootCheckpointWatermark
	found, err := db.Read(rootCheckpointWatermarkKey, &saved)
	if err != nil {
		return [32]byte{}, err
	}
	if found {
		if saved.Network != network || saved.Pins != history.Pins() {
			return [32]byte{}, fmt.Errorf("%w: stored checkpoint watermark belongs to another deployment", checkpoint.ErrPinned)
		}
		if err := checkRootCheckpointWatermark(history, saved.EntryID, saved.Epoch); err != nil {
			return [32]byte{}, err
		}
	}
	if err := checkRootCheckpointWatermark(history, entryID, epoch); err != nil {
		return [32]byte{}, err
	}
	if found && saved.Epoch >= epoch {
		return saved.EntryID, nil
	}
	watermark := rootCheckpointWatermark{Network: network, Pins: history.Pins(), Epoch: epoch, EntryID: entryID}
	return entryID, db.Write(rootCheckpointWatermarkKey, watermark)
}

func checkRootCheckpointWatermark(history *checkpoint.History, entryID [32]byte, epoch uint64) error {
	if epoch < 2 || entryID == ([32]byte{}) {
		return fmt.Errorf("%w: checkpoint watermark requires a successor entry", checkpoint.ErrPinned)
	}
	entry, ok := history.Entry(epoch)
	if !ok {
		return fmt.Errorf("%w: signed history does not reach checkpoint watermark epoch %d", checkpoint.ErrPinned, epoch)
	}
	id, err := entry.EntryID()
	if err != nil {
		return err
	}
	if id != entryID {
		return fmt.Errorf("%w: signed history conflicts with checkpoint watermark epoch %d", checkpoint.ErrPinned, epoch)
	}
	return nil
}
