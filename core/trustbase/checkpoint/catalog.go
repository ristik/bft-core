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
	Distinct int      // distinct recoverable blocks kept: the copies that can serve recovery
	Newest   uint64   // the newest boundary block number
	Suffix   uint64   // blocks between the oldest kept base and the newest boundary, when the policy's horizon is covered
	Problems []string // a boundary that cannot serve recovery, or a policy that cannot be met
	// SuffixChecked says the span was verified link by link. It is false here: this plan counts block numbers, and only an ancestry check over the
	// headers can report *certified* continuity, so a span is reported as a span and never as a verified suffix.
	SuffixChecked bool
}

// PlanCatalog orders the boundaries and applies the retention policy. It never drops the newest boundary, the only recoverable copy of a block, a
// base the horizon needs, or an older base without a newer alternative that was itself verified recoverable and restored.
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
	// one entry per block, and the entry describes one copy that really exists: its location, digest and recovery flags stay together, because the plan
	// tells the operator which file to keep. A verified copy is preferred over a bare claim and never lends its `Restored` to another copy's file; among
	// equally verified copies the newer recovery is the one kept.
	byBlock := map[[hashLen]byte]int{}
	var distinct []Boundary
	for _, b := range boundaries {
		i, seen := byBlock[b.BlockHash]
		if !seen {
			byBlock[b.BlockHash] = len(distinct)
			distinct = append(distinct, b)
			continue
		}
		if betterCopy(b, distinct[i]) {
			distinct[i] = b
		}
	}
	sort.Slice(distinct, func(i, j int) bool {
		if distinct[i].BlockNumber != distinct[j].BlockNumber {
			return distinct[i].BlockNumber < distinct[j].BlockNumber
		}
		return distinct[i].Epoch < distinct[j].Epoch
	})
	// two different blocks at one height are a fork the plan cannot order, so it is refused rather than resolved by a tie-break
	for i := 1; i < len(distinct); i++ {
		if distinct[i].BlockNumber == distinct[i-1].BlockNumber {
			return Catalog{}, fmt.Errorf("%w: block %d has two hashes: %x and %x", ErrSidecar, distinct[i].BlockNumber, distinct[i-1].BlockHash,
				distinct[i].BlockHash)
		}
	}

	c := Catalog{Newest: distinct[len(distinct)-1].BlockNumber}
	// newest first, so that the first entries to be seen are the ones closest to the head
	keep := map[[hashLen]byte]string{}
	var recoverable []Boundary
	for i := len(distinct) - 1; i >= 0; i-- {
		if distinct[i].Recoverable {
			recoverable = append(recoverable, distinct[i])
		}
	}
	if len(distinct) > 0 {
		newest := distinct[len(distinct)-1]
		keep[newest.BlockHash] = "the newest boundary"
		if !newest.Recoverable {
			c.Problems = append(c.Problems, fmt.Sprintf("epoch %d block %d: the newest boundary has no verified state export", newest.Epoch, newest.BlockNumber))
		}
	}
	// the latest distinct recoverable boundaries
	for i, b := range recoverable {
		if i >= policy.Distinct {
			break
		}
		if _, ok := keep[b.BlockHash]; !ok {
			keep[b.BlockHash] = fmt.Sprintf("among the latest %d recoverable boundary blocks", policy.Distinct)
		}
	}
	// the continuous suffix: every boundary inside the horizon, and the newest base at or before the cutoff, so that dropping an entry never
	// shortens the span below the advertised horizon
	if policy.Horizon != 0 {
		cutoff := uint64(0)
		if c.Newest > policy.Horizon {
			cutoff = c.Newest - policy.Horizon
		}
		for _, b := range distinct {
			if b.BlockNumber > cutoff {
				if _, ok := keep[b.BlockHash]; !ok {
					keep[b.BlockHash] = fmt.Sprintf("inside the suffix of %d blocks", policy.Horizon)
				}
			}
		}
		// the base the horizon is measured from has to be able to restore: a sidecar without a verified state export is not a base, however close it is
		for i := len(distinct) - 1; i >= 0; i-- {
			if distinct[i].BlockNumber <= cutoff && distinct[i].Recoverable {
				if _, ok := keep[distinct[i].BlockHash]; !ok {
					keep[distinct[i].BlockHash] = fmt.Sprintf("the recoverable base that serves the suffix of %d blocks", policy.Horizon)
				}
				break
			}
		}
	}
	// an older base is dropped only against a newer boundary that is both recoverable and was restored from an independent copy: the copy that
	// remains has to be verified, not merely present
	replacement := func(b Boundary) (Boundary, bool) {
		for i := len(distinct) - 1; i >= 0; i-- {
			alt := distinct[i]
			if alt.BlockNumber <= b.BlockNumber {
				return Boundary{}, false
			}
			if _, kept := keep[alt.BlockHash]; kept && alt.Recoverable && alt.Restored {
				return alt, true
			}
		}
		return Boundary{}, false
	}

	var plan []CatalogEntry
	for _, b := range distinct {
		entry := CatalogEntry{Boundary: b}
		reason, kept := keep[b.BlockHash]
		switch {
		case kept:
			entry.Keep, entry.Reason = true, reason
		case !b.Recoverable:
			entry.Reason = "not recoverable: no verified state export, so it cannot serve as a base"
			c.Problems = append(c.Problems, fmt.Sprintf("epoch %d block %d: %s", b.Epoch, b.BlockNumber, entry.Reason))
		default:
			if alt, ok := replacement(b); ok {
				entry.Reason = fmt.Sprintf("an older base with a verified, independently restored newer alternative (epoch %d block %d)",
					alt.Epoch, alt.BlockNumber)
			} else {
				entry.Keep, entry.Reason = true, "kept: no newer boundary has a verified, independently restored copy"
			}
		}
		plan = append(plan, entry)
	}
	for _, entry := range plan {
		if entry.Keep {
			c.Keep = append(c.Keep, entry)
		} else {
			c.Drop = append(c.Drop, entry)
		}
	}
	for _, e := range c.Keep {
		if e.Recoverable {
			c.Distinct++
		}
	}
	if c.Distinct < policy.Distinct {
		c.Problems = append(c.Problems, fmt.Sprintf("only %d recoverable boundary blocks are kept, the policy keeps %d", c.Distinct, policy.Distinct))
	}
	// the recovery horizon is measured from the oldest kept boundary that can restore, not from a bare sidecar
	span := uint64(0)
	if len(c.Keep) > 0 {
		span = c.Newest - lowestOf(c.Keep, c.Newest)
	}
	if policy.Horizon == 0 || span >= policy.Horizon {
		c.Suffix = span
	}
	if policy.Horizon != 0 && span < policy.Horizon {
		if c.Newest < policy.Horizon {
			c.Problems = append(c.Problems, fmt.Sprintf("the chain is shorter than the %d-block horizon: its newest boundary is block %d",
				policy.Horizon, c.Newest))
		} else {
			c.Problems = append(c.Problems, fmt.Sprintf("the kept boundaries span %d blocks, the policy asks for %d: export or keep a recoverable "+
				"base at or before block %d", span, policy.Horizon, c.Newest-policy.Horizon))
		}
	}
	return c, nil
}

// lowestOf is the oldest kept recoverable block number, for the report; a boundary without an export is not the start of a recovery horizon.
func lowestOf(entries []CatalogEntry, fallback uint64) uint64 {
	lowest := fallback
	for _, e := range entries {
		if e.Recoverable && e.BlockNumber < lowest {
			lowest = e.BlockNumber
		}
	}
	return lowest
}

// betterCopy says which of two recoveries of one block the catalogue describes: a verified copy, then a restored one, then the newer recovery.
func betterCopy(a, b Boundary) bool {
	rank := func(x Boundary) int {
		r := 0
		if x.Recoverable {
			r += 2
			if x.Restored {
				r++
			}
		}
		return r
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		return ra > rb
	}
	return a.Epoch > b.Epoch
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
