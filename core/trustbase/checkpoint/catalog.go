package checkpoint

import (
	"fmt"
	"sort"
)

// The recovery catalog (design §3, "Recover after an implementation failure", step 3): the small evidence of every finalized boundary an operator
// keeps, and which of it may be pruned. The policy is deliberately conservative: the latest distinct recoverable boundary blocks are kept, the
// continuous suffix of the advertised outage horizon is kept, and an older base is dropped only when the operator has confirmed an independently
// restored copy of a newer alternative. A withheld or pruned snapshot never stops consensus; this only decides what to keep.

// Boundary is one exported checkpoint as the catalog holds it: what the sidecar says and where the copy is.
type Boundary struct {
	Epoch         uint64
	BlockHash     [hashLen]byte
	BlockNumber   uint64
	ReferenceTime uint64 // the descriptor's certified reference time: a claim until the sidecar is opened
	Digest        [hashLen]byte
	Storage       string // where this copy is, for the report (a file, an archive object, a site)
	// Recoverable: the operator has the state export of this boundary and has verified it can be restored.
	Recoverable bool
	// Restored: this boundary was restored from an independent copy and verified. An older base is dropped only against such an alternative.
	Restored bool
}

// Retention is the operator's policy.
type Retention struct {
	// Distinct is how many distinct, recoverable boundary blocks to keep besides the suffix. The design's pilot keeps three.
	Distinct int
	// Horizon is the continuous certified suffix, in blocks, between the oldest kept base and the newest boundary.
	Horizon uint64
}

// DefaultRetention is the design's pilot policy: the latest three distinct recoverable boundaries and a suffix of 1200 blocks (one 20-minute
// testnet epoch at a one-second block time). A mainnet operator sets the horizon from its real outage objective; epoch length is not a security
// window.
func DefaultRetention() Retention { return Retention{Distinct: 3, Horizon: 1200} }

// CatalogEntry is one boundary in the plan.
type CatalogEntry struct {
	Boundary
	Keep   bool
	Reason string
}

// Catalog is the plan: what to keep, what may be dropped, and what the operator has to look at.
type Catalog struct {
	Keep     []CatalogEntry
	Drop     []CatalogEntry
	Distinct int      // distinct block hashes kept
	Newest   uint64   // the newest boundary block number
	Suffix   uint64   // blocks between the oldest kept base and the newest boundary
	Problems []string // a boundary that cannot serve recovery, or a policy that cannot be met
}

// PlanCatalog orders the boundaries and applies the retention policy. It never drops the newest boundary, a boundary without a confirmed
// independent copy, or the only recoverable copy of a block.
func PlanCatalog(boundaries []Boundary, policy Retention) (Catalog, error) {
	if policy.Distinct == 0 {
		policy.Distinct = DefaultRetention().Distinct
	}
	if policy.Distinct < 1 {
		return Catalog{}, fmt.Errorf("%w: the policy keeps at least one boundary", ErrSidecar)
	}
	if len(boundaries) == 0 {
		return Catalog{}, fmt.Errorf("%w: the catalog is empty", ErrSidecar)
	}
	sorted := make([]Boundary, len(boundaries))
	copy(sorted, boundaries)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Epoch != sorted[j].Epoch {
			return sorted[i].Epoch < sorted[j].Epoch
		}
		return sorted[i].BlockNumber < sorted[j].BlockNumber
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i].BlockNumber < sorted[i-1].BlockNumber || (sorted[i].BlockNumber == sorted[i-1].BlockNumber && sorted[i].BlockHash != sorted[i-1].BlockHash) {
			return Catalog{}, fmt.Errorf("%w: boundaries out of order: block %d after %d", ErrSidecar, sorted[i].BlockNumber, sorted[i-1].BlockNumber)
		}
	}

	c := Catalog{Newest: sorted[len(sorted)-1].BlockNumber}
	keptBlocks := map[[hashLen]byte]bool{}
	plan := make([]CatalogEntry, 0, len(sorted))
	// newest first: the newest entry that names a block is the one that can serve it
	for i := len(sorted) - 1; i >= 0; i-- {
		b := sorted[i]
		entry := CatalogEntry{Boundary: b}
		switch {
		case keptBlocks[b.BlockHash]:
			entry.Reason = "the same block as a newer entry, which is kept"
		case b.BlockNumber == c.Newest:
			entry.Keep, entry.Reason = true, "the newest boundary"
			if !b.Recoverable {
				c.Problems = append(c.Problems, fmt.Sprintf("epoch %d block %d: the newest boundary has no verified state export", b.Epoch, b.BlockNumber))
			}
		case !b.Recoverable:
			entry.Reason = "not recoverable: no verified state export, so it cannot serve as a base"
			c.Problems = append(c.Problems, fmt.Sprintf("epoch %d block %d: %s", b.Epoch, b.BlockNumber, entry.Reason))
		case len(keptBlocks) < policy.Distinct:
			entry.Keep, entry.Reason = true, fmt.Sprintf("among the latest %d distinct recoverable boundaries", policy.Distinct)
		case policy.Horizon != 0 && c.Newest-b.BlockNumber <= policy.Horizon:
			entry.Keep, entry.Reason = true, fmt.Sprintf("inside the continuous suffix of %d blocks", policy.Horizon)
		case !b.Restored:
			entry.Keep, entry.Reason = true, "kept: no confirmed independent copy of a newer alternative"
		default:
			entry.Reason = "an older base with a confirmed independent copy and newer kept bases"
		}
		if entry.Keep {
			keptBlocks[b.BlockHash] = true
		}
		plan = append(plan, entry)
	}
	for i := len(plan) - 1; i >= 0; i-- { // oldest first, as an operator reads a catalog
		if plan[i].Keep {
			c.Keep = append(c.Keep, plan[i])
		} else {
			c.Drop = append(c.Drop, plan[i])
		}
	}
	c.Distinct = len(keptBlocks)
	if c.Distinct < policy.Distinct {
		c.Problems = append(c.Problems, fmt.Sprintf("only %d distinct recoverable boundaries are kept, the policy keeps %d", c.Distinct, policy.Distinct))
	}
	lowest := c.Newest
	for _, e := range c.Keep {
		if e.BlockNumber < lowest {
			lowest = e.BlockNumber
		}
	}
	c.Suffix = c.Newest - lowest
	if policy.Horizon != 0 && c.Suffix < policy.Horizon {
		c.Problems = append(c.Problems, fmt.Sprintf("the kept suffix is %d blocks, the policy asks for %d", c.Suffix, policy.Horizon))
	}
	return c, nil
}

// BoundaryOf is the catalog's view of one exported (not necessarily opened) sidecar: its epoch, block, certified reference time and height, and
// the file's digest. The reference time is a claim until the sidecar is opened against a pin; the height comes from the sidecar's own header.
func BoundaryOf(raw []byte, e Evidence, storage string, recoverable, restored bool) (Boundary, error) {
	d, err := Decode(e.Descriptor)
	if err != nil {
		return Boundary{}, err
	}
	h, err := HeaderFromRLP(e.Header)
	if err != nil {
		return Boundary{}, err
	}
	if h.Hash != d.BlockHash {
		return Boundary{}, fmt.Errorf("%w: the header is not the descriptor's frozen block", ErrEvidence)
	}
	return Boundary{Epoch: d.NextEpoch, BlockHash: d.BlockHash, BlockNumber: h.Number, ReferenceTime: d.Timestamp, Digest: Digest(raw),
		Storage: storage, Recoverable: recoverable, Restored: restored}, nil
}
