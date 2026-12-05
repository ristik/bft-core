package consensus

import (
	"context"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// Measure unique observed statements against the actual signature subsets in each
// durable control-cut history on an isolated network of real root managers.
func TestRetainedCertificateCoverageOnPrivateRootNetwork(t *testing.T) {
	q4Slot(t)
	transport := newLiveTransport(t)
	source, err := rootrecords.NewState(1, 1).Commit(4, 2, 7, false, [32]byte{})
	require.NoError(t, err)
	options := q3fixture.Options{SourceState: source.Bytes()}
	c := newEqualLiveRate(t, 2*time.Second, phaseLockBlockRate, options, transport.install, "H", "a", "b", "c")
	all := c.all()
	var journals []*rootevidence.Journal
	var observers []*rootevidence.Observer
	for _, n := range c.nodes {
		db, err := boltdb.New(filepath.Join(t.TempDir(), "evidence.db"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		j, err := rootevidence.NewJournal(db, 0)
		require.NoError(t, err)
		obs := rootevidence.NewObserver(j, n.r.trust, nil, 0).WithCertificates(n.r.db)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); obs.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		n.r.manager.evidence = obs
		journals, observers = append(journals, j), append(observers, obs)
	}
	transport.up(c, all...)
	c.start(all...)
	c.warm(32, all...)
	// Round numbers can skip, so the committed round alone does not determine how many cuts exist.
	const minCuts = 30
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		for _, n := range c.nodes {
			cuts, err := n.r.db.CutPageContext(t.Context(), nil, minCuts)
			if assert.NoError(collect, err, "%s durable cuts", n.name) {
				assert.Len(collect, cuts, minCuts, "%s durable cuts", n.name)
			}
		}
	}, q4bDeadline, 100*time.Millisecond)
	c.stopAll()
	end := uint64(math.MaxUint64)
	for _, name := range all {
		end = min(end, c.committedRound(name))
	}
	for _, obs := range observers {
		require.Zero(t, obs.Gaps())
	}
	for _, n := range c.nodes {
		_, err := n.r.db.BackfillCutCertificates()
		require.NoError(t, err)
	}
	col, err := rootevidence.Collect(journals...)
	require.NoError(t, err)
	require.Empty(t, col.Pairs())
	type counts struct{ observed, withoutCertificate, missingAuthor, differentStatement, covered int }
	var totals counts
	for _, r := range col.Slots {
		// Exclude the uncommitted tail. It cannot yet be expected in a durable cut.
		if r.Epoch != 2 || r.Round > end {
			continue
		}
		totals.observed++
		original := &rootevidence.Observation{Author: r.Author, Key: r.Key, Epoch: r.Epoch, Round: r.Round, S: r.First}
		var hasRound, hasAuthor, exact bool
		for _, n := range c.nodes {
			err := n.r.db.VisitCutCertificates(r.Epoch, r.Round, "", func(qc *rctypes.QuorumCert) bool {
				hasRound = true
				if len(qc.Signatures[r.Author]) == 0 {
					return true
				}
				hasAuthor = true
				rebuilt, err := rootevidence.Reconstruct(qc, r.Author, n.r.trust)
				require.NoError(t, err)
				exact = original.SameEvidence(rebuilt)
				return !exact
			})
			require.NoError(t, err)
			if exact {
				break
			}
		}
		switch {
		case exact:
			totals.covered++
		case !hasRound:
			totals.withoutCertificate++
		case !hasAuthor:
			totals.missingAuthor++
		default:
			totals.differentStatement++
		}
	}
	require.Greater(t, totals.observed, 60)
	require.Greater(t, totals.covered, 60)
	t.Logf("four authenticated roots through committed round %d: %+v", end, totals)
}
