package configuredprogress

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

// catchupChain is a synthetic certified chain of n blocks above the origin: block j is certified by observation j (partition round j, root round
// j+4) and authorized by observation j-1, the way a catch-up admits fetched blocks.
type catchupChain struct {
	f    *fixture
	obs  []rootinput.VerifiedObservationV2 // obs[0] is the bootstrap certificate
	hash [][]byte
	root [][]byte
}

func catchupDigest(tag byte, j int) []byte {
	var b [9]byte
	b[0] = tag
	binary.BigEndian.PutUint64(b[1:], uint64(j))
	d := sha256.Sum256(b[:])
	return d[:]
}

func newCatchupChain(f *fixture, n int) *catchupChain {
	c := &catchupChain{f: f}
	c.hash = append(c.hash, f.c.Blocks[0].Hash.Bytes())
	c.root = append(c.root, f.c.Blocks[0].StateRoot.Bytes())
	c.obs = append(c.obs, f.bootstrap(1, 4))
	for j := 1; j <= n; j++ {
		c.hash = append(c.hash, catchupDigest('h', j))
		c.root = append(c.root, catchupDigest('s', j))
		ir := &types.InputRecord{Version: 1, RoundNumber: uint64(j), Hash: c.root[j], BlockHash: c.hash[j], SummaryValue: []byte{}, Timestamp: 1_700_000_000 + uint64(j)}
		if j > 1 {
			ir.PreviousHash = c.root[j-1]
		}
		c.obs = append(c.obs, f.observation(ir, uint64(j)+1, uint64(j)+4))
	}
	return c
}

// admit stores block j the way admitFetched does for a catch-up that advances progress: the historical certified candidate, then the certificate.
func (c *catchupChain) admit(ctx context.Context, s *Store, limits JournalLimits, j int) error {
	cand := JournalCandidate{Round: uint64(j), Number: uint64(j), ParentNumber: uint64(j - 1), Hash: c.hash[j], StateRoot: c.root[j], ParentHash: c.hash[j-1], ParentState: c.root[j-1],
		Raw: make([]byte, 512), BlockSize: 512, StateSize: 64, AuthorizingUC: c.obs[j-1].Certificate(), AuthorizingTR: c.obs[j-1].TechnicalRecord()}
	if err := s.PutHistoricalCertifiedJournalCandidate(ctx, c.f.ctx, limits, cand, c.obs[j].Certificate(), c.obs[j].TechnicalRecord()); err != nil {
		return err
	}
	p, _, err := s.PrepareObservation(ctx, c.f.ctx, c.obs[j])
	if err != nil {
		return err
	}
	_, _, err = s.CommitObservation(p)
	return err
}

// TestCatchupAdmitCost measures the cost of admitting one fetched block when the journal already retains N blocks (bft-core#1480). It is
// skipped unless CATCHUP_BENCH is set. With nosync the database does not fsync, which separates the disk's cost from the computation.
func TestCatchupAdmitCost(t *testing.T) {
	if os.Getenv("CATCHUP_BENCH") == "" {
		t.Skip("set CATCHUP_BENCH=1")
	}
	const measured = 100
	limits := JournalLimits{Candidates: MaxJournalCandidates, Observations: MaxJournalObservations, Bytes: MaxJournalBytes}
	f := newFixture(t, 0)
	chain := newCatchupChain(f, 3000+measured)
	ctx := context.Background()
	for _, retained := range []int{0, 1000, 3000} {
		for _, nosync := range []bool{false, true} {
			s, _ := openJournal(t, f, limits)
			admitJournal(t, s, f, chain.obs[0])
			s.db.NoSync = true
			for j := 1; j <= retained; j++ {
				require.NoError(t, chain.admit(ctx, s, limits, j))
			}
			s.db.NoSync = nosync
			start := time.Now()
			for j := retained + 1; j <= retained+measured; j++ {
				require.NoError(t, chain.admit(ctx, s, limits, j))
			}
			if !nosync {
				ls := time.Now()
				_, err := s.LoadJournal(ctx, f.ctx, limits) // after a commit: the cache misses, the verification memo is cold for the new entries only
				require.NoError(t, err)
				t.Logf("RESULT retained=%d: LoadJournal after the page %.1f ms (once per page)", retained, float64(time.Since(ls).Microseconds())/1000)
			}
			t.Logf("RESULT retained=%d nosync=%v: %.2f ms/block", retained, nosync, float64(time.Since(start).Microseconds())/measured/1000)
			s.Close()
		}
	}
}
