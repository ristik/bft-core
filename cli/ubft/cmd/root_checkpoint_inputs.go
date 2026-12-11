package cmd

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"

	"github.com/unicitynetwork/bft-go-base/types"

	q3install "github.com/unicitynetwork/bft-core/core/epoch/install"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

const (
	rootArchiveHistoryLimit = 16 << 20
	// rootArchiveHistoryEntries bounds the whole history: a page carries at most checkpoint.RootArchiveHistoryPage entries, and a boundary
	// at epoch 1,024 needs 1,024 of them.
	rootArchiveHistoryEntries = 1 << 20
	rootArchiveRecordPage     = 256
	rootArchiveRecordBytes    = 256 << 10
	// rootArchiveReplayLimit bounds the duty-input object: MaxReplayInputs observations, each with its shard certificate and the
	// certificate of its root block, at the per-observation bound DecodeReplayInputs applies.
	rootArchiveReplayLimit = 32 << 20
)

type rootCheckpointInputs struct {
	// activations holds every epoch's bundle bytes, in epoch order, whichever form the manifest used: one file or bounded pages. A page is
	// read once and its digests are the page's own, so a deep boundary costs pages, not files.
	activations map[uint64][]byte
	records     checkpointRecordSource
	// replay is the archive's bounded set of historical certified EVM observations: the observer's history from the earliest provable point
	// the archive reaches to the boundary. Absent, nothing is replayed and a duty that needs history stays missing.
	replay *storage.ReplayInputs
}

func loadRootCheckpointInputs(ctx context.Context, root *os.Root, manifest checkpoint.RootArchiveManifest,
	pins checkpoint.Pins, history *checkpoint.History, boundary, limit uint64,
) (rootCheckpointInputs, error) {
	in := rootCheckpointInputs{activations: make(map[uint64][]byte)}
	var historyFiles []checkpoint.RootArchiveObject
	for _, ref := range manifest.Files {
		if err := ctx.Err(); err != nil {
			return in, err
		}
		switch ref.Role {
		case checkpoint.RoleHistory, checkpoint.RoleHistoryPage:
			historyFiles = append(historyFiles, ref)
		case checkpoint.RoleActivationPage:
			raw, err := checkpoint.ReadRootArchiveObject(root, ref, q3install.MaxBundle*checkpoint.RootArchiveActivationPage)
			if err != nil {
				return in, err
			}
			var page [][]byte
			if err := types.Cbor.Unmarshal(raw, &page); err != nil {
				return in, fmt.Errorf("%w: activation page %q: %v", checkpoint.ErrArchiveInventory, ref.Path, err)
			}
			if len(page) == 0 || len(page) > checkpoint.RootArchiveActivationPage {
				return in, fmt.Errorf("%w: invalid activation page size %d", checkpoint.ErrArchiveInventory, len(page))
			}
			for _, raw := range page {
				if len(raw) == 0 || len(raw) > q3install.MaxBundle {
					return in, fmt.Errorf("%w: invalid activation bundle in %q", checkpoint.ErrArchiveInventory, ref.Path)
				}
				_, env, err := q3active.DecodeBundle(raw)
				if err != nil {
					return in, fmt.Errorf("%w: %q: %v", checkpoint.ErrArchiveInventory, ref.Path, err)
				}
				epoch := env.Links[len(env.Links)-1].Claim.Epoch
				if epoch < 2 || epoch > boundary {
					return in, fmt.Errorf("%w: %s names activation epoch %d for boundary %d", checkpoint.ErrArchiveInventory, ref.Path, epoch, boundary)
				}
				if _, ok := in.activations[epoch]; ok {
					return in, fmt.Errorf("%w: two activations for epoch %d in the archive", checkpoint.ErrArchiveInventory, epoch)
				}
				in.activations[epoch] = slices.Clone(raw)
			}
		case checkpoint.RoleActivation, checkpoint.RoleHistoricalEvidence:
			raw, err := checkpoint.ReadRootArchiveObject(root, ref, q3install.MaxBundle)
			if err != nil {
				return in, err
			}
			_, env, err := q3active.DecodeBundle(raw)
			if err != nil {
				return in, err
			}
			epoch := env.Links[len(env.Links)-1].Claim.Epoch
			if epoch < 2 || epoch > boundary || (ref.Role == checkpoint.RoleActivation) != (epoch == boundary) {
				return in, fmt.Errorf("%w: %s names activation epoch %d for boundary %d", checkpoint.ErrArchiveInventory, ref.Path, epoch, boundary)
			}
			if _, ok := in.activations[epoch]; ok {
				return in, fmt.Errorf("%w: two activations for epoch %d in the archive", checkpoint.ErrArchiveInventory, epoch)
			}
			in.activations[epoch] = slices.Clone(raw)
		case checkpoint.RoleDutyInput:
			if in.replay != nil {
				return in, fmt.Errorf("%w: two duty-input objects in the archive", checkpoint.ErrArchiveInventory)
			}
			raw, err := checkpoint.ReadRootArchiveObject(root, ref, rootArchiveReplayLimit)
			if err != nil {
				return in, err
			}
			replay, err := storage.DecodeReplayInputs(raw)
			if err != nil {
				return in, fmt.Errorf("%w: duty-input %q: %v", checkpoint.ErrArchiveInventory, ref.Path, err)
			}
			last := replay.Inputs[len(replay.Inputs)-1]
			if last.RootEpoch > boundary || (last.RootEpoch == boundary && last.RootRound > limit) {
				return in, fmt.Errorf("%w: duty-input %q reaches (%d,%d), past the boundary's (%d,%d)", checkpoint.ErrArchiveInventory,
					ref.Path, last.RootEpoch, last.RootRound, boundary, limit)
			}
			in.replay = &replay
		case checkpoint.RoleRecordPage:
			raw, err := checkpoint.ReadRootArchiveObject(root, ref, rootArchiveRecordBytes)
			if err != nil {
				return in, err
			}
			var page []rootrecords.Record
			if err := types.Cbor.Unmarshal(raw, &page); err != nil {
				return in, fmt.Errorf("%w: record page %q: %v", checkpoint.ErrArchiveInventory, ref.Path, err)
			}
			if len(page) == 0 || len(page) > rootArchiveRecordPage {
				return in, fmt.Errorf("%w: invalid record page size %d", checkpoint.ErrArchiveInventory, len(page))
			}
			in.records = append(in.records, page...)
		}
	}
	if len(historyFiles) == 0 {
		return in, fmt.Errorf("%w: the archive carries no signed history", checkpoint.ErrArchiveInventory)
	}
	if err := checkRootArchiveHistory(root, historyFiles, pins, history, boundary); err != nil {
		return in, err
	}
	sort.Slice(in.records, func(a, b int) bool { return in.records[a].Index < in.records[b].Index })
	if err := rootrecords.Verify(in.records); err != nil {
		return in, fmt.Errorf("%w: record prefix: %v", checkpoint.ErrArchiveInventory, err)
	}
	return in, nil
}

// checkRootArchiveHistory verifies the archive's signed history end to end, whether it arrived as one object or as bounded pages: the
// entries of every page in manifest order are the history, and the whole of it must verify against the independently supplied trust anchor.
func checkRootArchiveHistory(root *os.Root, refs []checkpoint.RootArchiveObject, pins checkpoint.Pins, want *checkpoint.History, boundary uint64) error {
	var encoded [][]byte
	for _, ref := range refs {
		raw, err := checkpoint.ReadRootArchiveObject(root, ref, rootArchiveHistoryLimit)
		if err != nil {
			return err
		}
		var page [][]byte
		if err := types.Cbor.Unmarshal(raw, &page); err != nil {
			return fmt.Errorf("%w: history file %q: %v", checkpoint.ErrArchiveInventory, ref.Path, err)
		}
		if len(page) == 0 {
			return fmt.Errorf("%w: empty history page %q", checkpoint.ErrArchiveInventory, ref.Path)
		}
		encoded = append(encoded, page...)
		if len(encoded) > rootArchiveHistoryEntries {
			return fmt.Errorf("%w: archive history has %d entries", checkpoint.ErrBounds, len(encoded))
		}
	}
	entries := make([]*types.RootTrustBaseV2, 0, len(encoded))
	for _, b := range encoded {
		e, err := types.DecodeRootTrustBaseV2(b)
		if err != nil {
			return fmt.Errorf("%w: signed entry: %v", checkpoint.ErrArchiveInventory, err)
		}
		entries = append(entries, e)
	}
	history, err := checkpoint.VerifyHistory(pins, entries)
	if err != nil {
		return err
	}
	if history.Tip() < boundary {
		return fmt.Errorf("%w: archive history ends before epoch %d", checkpoint.ErrRootArchiveUnavailable, boundary)
	}
	for e := uint64(1); e <= history.Tip(); e++ {
		got, _ := history.Entry(e)
		pinned, ok := want.Entry(e)
		if !ok {
			return fmt.Errorf("%w: archive history extends beyond verified epoch %d", checkpoint.ErrPinned, want.Tip())
		}
		gotID, err := got.EntryID()
		if err != nil {
			return err
		}
		wantID, err := pinned.EntryID()
		if err != nil {
			return err
		}
		if gotID != wantID {
			return fmt.Errorf("%w: archive history diverges at epoch %d", checkpoint.ErrConflict, e)
		}
	}
	return nil
}

type checkpointRecordSource []rootrecords.Record

func (r checkpointRecordSource) Records(_ context.Context, from uint64, max int) ([]rootrecords.Record, error) {
	if from >= uint64(len(r)) || max <= 0 {
		return nil, nil
	}
	return slices.Clone(r[from:min(from+uint64(max), uint64(len(r)))]), nil
}

func (r checkpointRecordSource) covers(head *abdrc.CommittedBlock) error {
	if head == nil || head.Control == nil || len(head.Control.Pos) == 0 {
		return nil
	}
	state, err := rootrecords.DecodeState(head.Control.Pos)
	if err != nil {
		return err
	}
	if state.Count > uint64(len(r)) {
		return fmt.Errorf("%w: archive provides %d of %d required records", checkpoint.ErrRootArchiveUnavailable, len(r), state.Count)
	}
	if state.Count != 0 && r[state.Count-1].ID != state.Tip {
		return fmt.Errorf("%w: record prefix differs from checkpoint control", checkpoint.ErrConflict)
	}
	return nil
}
