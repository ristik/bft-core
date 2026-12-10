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
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

const (
	rootArchiveHistoryLimit = 16 << 20
	rootArchiveRecordPage   = 256
	rootArchiveRecordBytes  = 256 << 10
)

type rootCheckpointInputs struct {
	activations map[uint64]checkpoint.RootArchiveObject
	records     checkpointRecordSource
}

func loadRootCheckpointInputs(ctx context.Context, root *os.Root, manifest checkpoint.RootArchiveManifest,
	pins checkpoint.Pins, history *checkpoint.History, boundary uint64,
) (rootCheckpointInputs, error) {
	in := rootCheckpointInputs{activations: make(map[uint64]checkpoint.RootArchiveObject)}
	for _, ref := range manifest.Files {
		if err := ctx.Err(); err != nil {
			return in, err
		}
		switch ref.Role {
		case "history":
			if err := checkRootArchiveHistory(root, ref, pins, history, boundary); err != nil {
				return in, err
			}
		case "activation", "historical-evidence":
			raw, err := checkpoint.ReadRootArchiveObject(root, ref, q3install.MaxBundle)
			if err != nil {
				return in, err
			}
			_, env, err := q3active.DecodeBundle(raw)
			if err != nil {
				return in, err
			}
			epoch := env.Links[len(env.Links)-1].Claim.Epoch
			if epoch < 2 || epoch > boundary || (ref.Role == "activation") != (epoch == boundary) {
				return in, fmt.Errorf("%w: %s names activation epoch %d for boundary %d", checkpoint.ErrConflict, ref.Path, epoch, boundary)
			}
			if _, ok := in.activations[epoch]; ok {
				return in, fmt.Errorf("%w: conflicting archive activation files for epoch %d", checkpoint.ErrConflict, epoch)
			}
			in.activations[epoch] = ref
		case "record-page":
			raw, err := checkpoint.ReadRootArchiveObject(root, ref, rootArchiveRecordBytes)
			if err != nil {
				return in, err
			}
			var page []rootrecords.Record
			if err := types.Cbor.Unmarshal(raw, &page); err != nil {
				return in, err
			}
			if len(page) == 0 || len(page) > rootArchiveRecordPage {
				return in, fmt.Errorf("%w: invalid record page size %d", checkpoint.ErrBounds, len(page))
			}
			in.records = append(in.records, page...)
		}
	}
	sort.Slice(in.records, func(a, b int) bool { return in.records[a].Index < in.records[b].Index })
	if err := rootrecords.Verify(in.records); err != nil {
		return in, err
	}
	return in, nil
}

func checkRootArchiveHistory(root *os.Root, ref checkpoint.RootArchiveObject, pins checkpoint.Pins, want *checkpoint.History, boundary uint64) error {
	raw, err := checkpoint.ReadRootArchiveObject(root, ref, rootArchiveHistoryLimit)
	if err != nil {
		return err
	}
	var encoded [][]byte
	if err := types.Cbor.Unmarshal(raw, &encoded); err != nil {
		return err
	}
	if len(encoded) > 1024 {
		return fmt.Errorf("%w: archive history has %d entries", checkpoint.ErrBounds, len(encoded))
	}
	entries := make([]*types.RootTrustBaseV2, 0, len(encoded))
	for _, b := range encoded {
		e, err := types.DecodeRootTrustBaseV2(b)
		if err != nil {
			return err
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
