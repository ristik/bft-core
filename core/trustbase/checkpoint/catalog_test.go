package checkpoint_test

import (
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
	// the default policy: 3 distinct and a suffix of 250 blocks
	plan, err := checkpoint.PlanCatalog(catalog, checkpoint.Retention{Distinct: 3, Horizon: 250})
	require.NoError(t, err)
	require.Equal(t, []uint64{800, 900, 1000}, entries(plan))
	require.Equal(t, []uint64{100, 200, 300, 400, 500, 600, 700}, dropped(plan))
	require.Equal(t, 3, plan.Distinct)
	require.Equal(t, uint64(200), plan.Suffix)
	require.NotEmpty(t, plan.Problems, "the kept suffix is shorter than the policy asks")
	require.Contains(t, plan.Problems[0], "the kept suffix is 200 blocks, the policy asks for 250")

	// a horizon of 700 keeps the base that serves it
	plan, err = checkpoint.PlanCatalog(catalog, checkpoint.Retention{Distinct: 3, Horizon: 700})
	require.NoError(t, err)
	require.Equal(t, []uint64{300, 400, 500, 600, 700, 800, 900, 1000}, entries(plan), "everything inside the horizon is kept")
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
