package storage

import (
	"fmt"

	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
)

type registryDutyHead struct {
	block [32]byte
	read  func(uint64, int) ([]rootrecords.Record, error)
}

// The records duty verifies the append-only prefix from genesis. Re-read the
// unapplied part even on a cache hit. The first link must extend the exact tip
// the SealRegistry proves and the last must reach the committed root tip.
// Only retirements in this interval should still have a clear dedup bit.
func (h *registryDutyHead) pendingRetirements(src rootrecords.State, facts *CustodyFacts) (map[CustodyKey]bool, error) {
	next := facts.RecordCursor
	var prev *rootrecords.Record
	if next != 0 {
		page, err := h.read(next-1, 1)
		if err != nil {
			return nil, fmt.Errorf("read applied tip: %w", err)
		}
		if len(page) != 1 {
			return nil, fmt.Errorf("cannot read the applied tip at record %d", next-1)
		}
		r := page[0]
		if r.Index != next-1 || r.ID != facts.RecordTip || r.ID != rootrecords.RecordID(r.Index, r.Predecessor, r.Kind, r.Progress, r.UCTime, r.Data) {
			return nil, fmt.Errorf("registry tip does not match retained record %d", next-1)
		}
		if err := closedEpochMatches(r, src); err != nil {
			return nil, err
		}
		prev = &r
	}
	waiting := make(map[CustodyKey]bool)
	for next < src.Count {
		want := int(min(src.Count-next, recordDutyPageSize))
		page, err := h.read(next, want)
		if err != nil {
			return nil, fmt.Errorf("read outstanding records: %w", err)
		}
		if len(page) == 0 || len(page) > want {
			return nil, fmt.Errorf("invalid outstanding page at record %d (length %d)", next, len(page))
		}
		if err := rootrecords.VerifyAfter(prev, page); err != nil {
			return nil, err
		}
		for _, r := range page {
			switch r.Kind {
			case rootrecords.KindClosure:
				if err := closedEpochMatches(r, src); err != nil {
					return nil, err
				}
			case rootrecords.KindRetirement:
				return nil, fmt.Errorf("legacy retirement in registry record %d", r.Index)
			case rootrecords.KindHolderRetirement:
				m, err := recordcodec.DecodeHolderRetirement(r.Data)
				if err != nil {
					return nil, err
				}
				key := CustodyKey{Holder: m.Holder, ID: m.ID, Generation: m.Generation}
				ref, ok := src.IsHolderRetired(m.Holder, m.ID, m.Generation)
				if !ok || ref != m.RefDigest || waiting[key] {
					return nil, fmt.Errorf("inconsistent retirement in registry record %d", r.Index)
				}
				waiting[key] = true
			}
		}
		prev = &page[len(page)-1]
		next = prev.Index + 1
	}
	if prev == nil || prev.ID != src.Tip {
		return nil, fmt.Errorf("outstanding records do not reach the committed tip")
	}
	return waiting, nil
}
