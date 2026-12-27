package consensus

import (
	"context"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

// TestRootRecoveryRandomLoss: four roots with their own Run; at most one is cut off at any time, single messages are lost. Then one stays away, nothing is
// lost any more, and the other three must commit again.
func TestRootRecoveryRandomLoss(t *testing.T) {
	// Keep the full 240-seed run available without adding twenty minutes
	// to the serial CI lane. Seeds drive the link filter, not scheduling.
	seeds, duration := 4, 4*time.Second
	if os.Getenv("ROOT_RECOVERY_SOAK") == "1" {
		seeds, duration = 240, 20*time.Second
	}
	for i := range seeds {
		seed := int64(i + 1)
		t.Run(strconv.Itoa(i+1), func(t *testing.T) {
			t.Parallel()
			rnd := rand.New(rand.NewSource(seed))
			c := newAnchorCluster(t)
			c.advance()
			c.advance()
			n := newSkewedNet(t)
			var mu sync.Mutex
			var gone peer.ID
			loss := 25
			n.setFilter(func(from, to peer.ID, msg any) bool {
				mu.Lock()
				defer mu.Unlock()
				if from == to {
					return false
				}
				if from == gone || to == gone {
					return true
				}
				switch msg.(type) {
				case *abdrc.ProposalMsg, *abdrc.VoteMsg, *abdrc.StateMsg:
					return rnd.Intn(100) < loss
				}
				return rnd.Intn(100) < loss/3
			})
			ctx, cancel := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			defer func() { cancel(); wg.Wait() }()
			ids := []peer.ID{}
			for id, r := range c.replicas {
				ids = append(ids, id)
				r.manager.net = n.connect(id)
				// only the round clock is faster; the parameters also decide which shard timeouts are valid
				r.manager.pacemaker.maxRoundLen, r.manager.pacemaker.minRoundLen = 700*time.Millisecond, 50*time.Millisecond
			}
			slices.Sort(ids)
			for _, r := range c.replicas {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := r.manager.Run(ctx); ctx.Err() == nil {
						t.Errorf("Run of %s ended: %v", r.manager.id.ShortString(), err)
					}
				}()
			}
			for end := time.Now().Add(duration); time.Now().Before(end); {
				mu.Lock()
				gone = ids[rnd.Intn(4)]
				if rnd.Intn(4) == 0 {
					gone = ""
				}
				d := time.Duration(200+rnd.Intn(2500)) * time.Millisecond
				mu.Unlock()
				time.Sleep(d)
			}
			mu.Lock()
			gone, loss = ids[rnd.Intn(4)], 0
			away := gone
			mu.Unlock()
			for _, r := range c.replicas {
				rev2Marks(t, "healed", r)
			}
			var start uint64
			for _, r := range c.replicas {
				start = max(start, r.manager.blockStore().CommittedRound())
			}
			for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				all := true
				for id, r := range c.replicas {
					all = all && (id == away || r.manager.blockStore().CommittedRound() > start)
				}
				if all {
					t.Logf("committed %d, fine", start)
					return
				}
			}
			for id, r := range c.replicas {
				if id == away {
					t.Logf("away: %s", id.ShortString())
				}
				rev2Marks(t, "stuck", r)
			}
			t.Errorf("stuck at %d", start)
		})
	}
}
