package checkpoint_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

// boundary builds one catalog entry: a block hash that differs per height, and the flags the operator sets.
func boundary(number uint64, recoverable, restored bool) checkpoint.Boundary {
	hash := rep32(byte(number))
	return checkpoint.Boundary{Epoch: number / 100, BlockHash: hash, BlockNumber: number, ReferenceTime: number * 10, Digest: hash,
		Storage: "site-a", Recoverable: recoverable, Restored: restored}
}

func entries(c checkpoint.Catalog) []uint64 {
	out := make([]uint64, 0, len(c.Keep))
	for _, e := range c.Keep {
		out = append(out, e.BlockNumber)
	}
	return out
}

func dropped(c checkpoint.Catalog) []uint64 {
	out := make([]uint64, 0, len(c.Drop))
	for _, e := range c.Drop {
		out = append(out, e.BlockNumber)
	}
	return out
}

// The pilot policy: keep the latest three distinct recoverable boundaries and a continuous suffix, and drop an older base only against a confirmed
// independent copy.
func TestCatalogKeepsThreeDistinctBoundariesAndTheSuffix(t *testing.T) {
	var catalog []checkpoint.Boundary
	for n := uint64(100); n <= 1000; n += 100 {
		catalog = append(catalog, boundary(n, true, true))
	}
	// the policy: 3 distinct and a suffix of 250 blocks. The base at or before the cutoff (1000-250=750) is kept, so dropping the others does not
	// shorten the span below the horizon.
	plan, err := checkpoint.PlanCatalog(catalog, checkpoint.Retention{Distinct: 3, Horizon: 250})
	require.NoError(t, err)
	require.Equal(t, []uint64{700, 800, 900, 1000}, entries(plan))
	require.Equal(t, []uint64{100, 200, 300, 400, 500, 600}, dropped(plan))
	require.Equal(t, 4, plan.Distinct, "the three latest distinct recoverable blocks and the base")
	require.Equal(t, uint64(300), plan.Suffix)
	require.False(t, plan.SuffixChecked, "a block-number span is not a verified continuous suffix")
	require.Empty(t, plan.Problems)

	// a horizon of 700 keeps the base that serves it
	plan, err = checkpoint.PlanCatalog(catalog, checkpoint.Retention{Distinct: 3, Horizon: 700})
	require.NoError(t, err)
	require.Equal(t, []uint64{300, 400, 500, 600, 700, 800, 900, 1000}, entries(plan), "everything inside the horizon is kept")
	require.Equal(t, []uint64{100, 200}, dropped(plan))
	require.Equal(t, uint64(700), plan.Suffix)
	require.Empty(t, plan.Problems)

	// without a confirmed independent copy nothing older is dropped, whatever the policy asks
	unrestored := make([]checkpoint.Boundary, 0, len(catalog))
	for _, b := range catalog {
		b.Restored = false
		unrestored = append(unrestored, b)
	}
	plan, err = checkpoint.PlanCatalog(unrestored, checkpoint.Retention{Distinct: 3, Horizon: 250})
	require.NoError(t, err)
	require.Len(t, plan.Drop, 0)
	require.Len(t, plan.Keep, len(unrestored))
}

// A boundary without a verified state export cannot serve recovery, a repeated block counts once, and the newest is never dropped.
func TestCatalogNeverDropsWhatRecoveryNeeds(t *testing.T) {
	catalog := []checkpoint.Boundary{
		boundary(100, true, true),
		boundary(200, false, true), // no verified export
		boundary(300, true, true),
		boundary(400, true, true),
		boundary(500, true, true),
	}
	plan, err := checkpoint.PlanCatalog(catalog, checkpoint.Retention{Distinct: 2, Horizon: 0})
	require.NoError(t, err)
	require.Equal(t, []uint64{400, 500}, entries(plan))
	require.Equal(t, []uint64{100, 200, 300}, dropped(plan))
	require.Contains(t, plan.Problems, "epoch 2 block 200: not recoverable: no verified state export, so it cannot serve as a base")

	// the newest boundary is kept even without an export, and the gap is reported
	newestMissing := []checkpoint.Boundary{boundary(100, true, true), boundary(200, false, false)}
	plan, err = checkpoint.PlanCatalog(newestMissing, checkpoint.Retention{Distinct: 3})
	require.NoError(t, err)
	require.Equal(t, []uint64{100, 200}, entries(plan))
	require.Contains(t, plan.Problems, "epoch 2 block 200: the newest boundary has no verified state export")

	// a recovery that names the same block again is one boundary, and the newer entry is the copy that is kept
	repeated := []checkpoint.Boundary{boundary(100, true, true), boundary(200, true, true), boundary(300, true, true)}
	again := boundary(300, true, true)
	again.Epoch = 99
	repeated = append(repeated, again)
	plan, err = checkpoint.PlanCatalog(repeated, checkpoint.Retention{Distinct: 2})
	require.NoError(t, err)
	require.Equal(t, 2, plan.Distinct)
	kept300 := 0
	for _, e := range plan.Keep {
		if e.BlockNumber == 300 {
			kept300++
			require.Equal(t, uint64(99), e.Epoch, "the newer entry of the same block is the one kept")
		}
	}
	require.Equal(t, 1, kept300)

	// two different blocks at one height are a fork the plan refuses to order
	forked := []checkpoint.Boundary{boundary(100, true, true), boundary(200, true, true), boundary(200, true, true)}
	forked[2].BlockHash = rep32(0xfe)
	_, err = checkpoint.PlanCatalog(forked, checkpoint.Retention{Distinct: 2})
	require.ErrorIs(t, err, checkpoint.ErrSidecar)
}

// The catalog's view of an exported sidecar: its epoch, printed height, frozen block hash, certified reference time and transfer digest.
func TestCatalogBoundaryOfASidecar(t *testing.T) {
	f := newFixture(t)
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	e, err := checkpoint.Import(raw, checkpoint.Limits{})
	require.NoError(t, err)
	b, err := checkpoint.BoundaryOf(raw, e, "evidence/epoch-2.evidence", true, false)
	require.NoError(t, err)
	require.Equal(t, uint64(2), b.Epoch)
	require.Equal(t, uint64(blockNumber), b.BlockNumber)
	require.Equal(t, f.desc.BlockHash, b.BlockHash)
	require.Equal(t, uint64(certifiedAt), b.ReferenceTime)
	require.Equal(t, checkpoint.Digest(raw), b.Digest)
	require.Equal(t, "evidence/epoch-2.evidence", b.Storage)

	// a header that is not the descriptor's frozen block is refused, not catalogued
	other := *f.evidence.InputRecord
	other.Hash = rep(0x99)
	e.InputRecord = &other
	e.Header = headerWithParent(rep(0x71), rep(0x99), blockNumber+1, blockTime)
	_, err = checkpoint.BoundaryOf(raw, e, "x", true, false)
	require.ErrorIs(t, err, checkpoint.ErrEvidence)
}

// A recovery catalog may drop an older base only against a newer boundary that is itself verified and restored. The entry being dropped being
// restored says nothing about what remains; before this rule an operator could keep three unrestored copies and throw away the one base that
// actually restores.
func TestCatalogKeepsTheOnlyVerifiedCopyAndIsNotDisplacedByAnEmptyRepeatedHash(t *testing.T) {
	base := boundary(100, true, true) // verified and restored: the only copy that restores
	empty := boundary(200, false, false)
	empty2 := boundary(300, false, false)
	// a newer boundary has an export but was never restored, so it does not replace the older base that was
	newerEmpty := boundary(400, true, false)
	plan, err := checkpoint.PlanCatalog([]checkpoint.Boundary{base, empty, empty2, newerEmpty}, checkpoint.Retention{Distinct: 1})
	require.NoError(t, err)
	require.Contains(t, entries(plan), uint64(100), "the older base is kept: the newer copy was not restored")
	require.NotContains(t, dropped(plan), uint64(100))
	require.Equal(t, 2, plan.Distinct, "only the boundaries with a verified export are recoverable copies")

	// a newer boundary that is restored and recoverable does displace it, when the policy has no other reason to keep the older base
	newer := boundary(400, true, true)
	plan, err = checkpoint.PlanCatalog([]checkpoint.Boundary{base, empty, empty2, newer}, checkpoint.Retention{Distinct: 1})
	require.NoError(t, err)
	require.Contains(t, dropped(plan), uint64(100))
	for _, e := range plan.Drop {
		if e.BlockNumber == 100 {
			require.Contains(t, e.Reason, "verified, independently restored newer alternative")
		}
	}

	// a repeated hash without an export must not take the recoverable copy's place: the block stays recoverable, is kept once, and counts once
	thin := boundary(500, true, true)
	without := boundary(500, false, false)
	without.Epoch = 7
	plan, err = checkpoint.PlanCatalog([]checkpoint.Boundary{thin, without}, checkpoint.Retention{Distinct: 1})
	require.NoError(t, err)
	require.Equal(t, []uint64{500}, entries(plan))
	require.Len(t, plan.Keep, 1)
	require.Equal(t, 1, plan.Distinct)
	require.Empty(t, plan.Drop)
}

// The plan names one file per boundary, so a repeated block's kept row must be one copy: its location, digest and verified flags together. Carrying a
// verified flag over to another copy's file would tell an operator to keep a sidecar as "restored" and drop the copy that restores.
func TestCatalogKeepsOneCopyPerBlockWithItsOwnLocation(t *testing.T) {
	verified := boundary(500, true, true)
	verified.Epoch, verified.Storage, verified.Digest = 5, "verified-copy", rep32(0x51)
	sidecarOnly := boundary(500, false, false)
	sidecarOnly.Epoch, sidecarOnly.Storage, sidecarOnly.Digest = 6, "sidecar-only", rep32(0x52) // newer, but no state export
	plan, err := checkpoint.PlanCatalog([]checkpoint.Boundary{verified, sidecarOnly}, checkpoint.Retention{Distinct: 1})
	require.NoError(t, err)
	require.Len(t, plan.Keep, 1)
	kept := plan.Keep[0]
	require.Equal(t, "verified-copy", kept.Storage, "the kept row is the copy that is verified")
	require.True(t, kept.Recoverable)
	require.True(t, kept.Restored, "restored describes the verified copy, not the newer sidecar")
	require.Equal(t, rep32(0x51), kept.Digest)
	require.Empty(t, plan.Drop, "the bare copy of a kept block is not a separate file to drop")

	// with no verified copy at all the newer copy is the one described, and it is not reported as restored
	plan, err = checkpoint.PlanCatalog([]checkpoint.Boundary{sidecarOnly}, checkpoint.Retention{Distinct: 1})
	require.NoError(t, err)
	require.Len(t, plan.Keep, 1)
	require.Equal(t, "sidecar-only", plan.Keep[0].Storage)
	require.False(t, plan.Keep[0].Restored)
}

// The horizon is a recovery horizon: it is measured from a boundary that has a verified state export, and the base that serves it is kept. Counting a
// sidecar without an export as the base would report a short span as covered while the only restorable base sat far below the cutoff.
func TestCatalogMeasuresTheHorizonFromARecoverableBase(t *testing.T) {
	base := boundary(100, true, true)      // the only base that restores
	sidecar := boundary(750, false, false) // at the cutoff, but no state export
	head := boundary(1000, true, true)
	plan, err := checkpoint.PlanCatalog([]checkpoint.Boundary{base, sidecar, head}, checkpoint.Retention{Distinct: 3, Horizon: 250})
	require.NoError(t, err)
	require.Contains(t, entries(plan), uint64(100), "the restorable base is kept, not dropped against the newer copy")
	require.NotContains(t, entries(plan), uint64(750), "a boundary without an export is not the horizon base")
	require.Contains(t, dropped(plan), uint64(750))
	require.Equal(t, uint64(900), plan.Suffix, "the span is measured from the recoverable base")
	require.False(t, plan.SuffixChecked)
	joined := strings.Join(plan.Problems, "; ")
	require.NotContains(t, joined, "the policy asks for 250", "a 900-block span covers a 250-block horizon")
	require.Contains(t, joined, "block 750: not recoverable")
}

// A chain shorter than the policy's horizon is reported as such. The diagnostic must not wrap: a 250-block horizon over a chain whose newest
// boundary is block 100 has no cutoff, and printing one as a block number would be nonsense.
func TestCatalogReportsAShortChainWithoutWrapping(t *testing.T) {
	plan, err := checkpoint.PlanCatalog([]checkpoint.Boundary{boundary(50, true, true), boundary(100, true, true)},
		checkpoint.Retention{Distinct: 1, Horizon: 250})
	require.NoError(t, err)
	joined := strings.Join(plan.Problems, "; ")
	require.Contains(t, joined, "the chain is shorter than the 250-block horizon")
	require.NotContains(t, joined, "18446744073709551", "no wrapped cutoff is printed")
	require.NotContains(t, joined, "block 0:")
}
