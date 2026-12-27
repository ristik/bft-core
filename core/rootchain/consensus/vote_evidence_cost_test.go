package consensus

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// Run explicitly with BENCH_VOTE_EVIDENCE=1 go test -run TestVoteEvidenceRoundCost -v ./core/rootchain/consensus.
// The Q3 fixture drives the real round handlers without network or pacemaker waits.
func TestVoteEvidenceRoundCost(t *testing.T) {
	if os.Getenv("BENCH_VOTE_EVIDENCE") != "1" {
		t.Skip("set BENCH_VOTE_EVIDENCE=1 to measure the round handlers")
	}
	const rounds = 64
	for _, mode := range []string{"off", "on"} {
		t.Run(mode, func(t *testing.T) {
			c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
			anchor := c.activateAll()
			c.firstProposal(anchor.Slot)
			proposals := []*abdrc.ProposalMsg{c.proposal}
			var paths []string
			if mode == "on" {
				for _, r := range c.replicas {
					path := filepath.Join(t.TempDir(), "evidence.db")
					db, err := boltdb.New(path)
					require.NoError(t, err)
					t.Cleanup(func() { require.NoError(t, db.Close()) })
					j, err := rootevidence.NewJournal(db, 1<<30)
					require.NoError(t, err)
					cm := r.manager
					cm.evidence = rootevidence.NewObserver(j, cm.trustBaseStore, nil, 0).WithCertificates(*r.db)
					done := make(chan struct{})
					go func() {
						defer close(done)
						cm.evidence.Run(t.Context())
					}()
					t.Cleanup(func() { <-done })
					paths = append(paths, path)
				}
			}
			start := time.Now()
			for range rounds {
				c.advance(&proposals)
				for _, r := range c.replicas {
					select {
					case <-r.manager.ucSink:
					default:
					}
				}
			}
			elapsed := time.Since(start)
			var disk int64
			if mode == "on" {
				kept := func() uint64 {
					var total uint64
					for _, r := range c.replicas {
						total += r.manager.evidence.Stats().Kept
					}
					return total
				}
				require.Eventually(t, func() bool { return kept() == 3*rounds }, 5*time.Second, time.Millisecond)
				for _, r := range c.replicas {
					require.True(t, r.manager.evidence.Healthy())
				}
				for _, path := range paths {
					info, err := os.Stat(path)
					require.NoError(t, err)
					disk += info.Size()
				}
			}
			t.Logf("%d rounds, %v/round, %d journal bytes across four roots", rounds, elapsed/rounds, disk)
		})
	}
}
