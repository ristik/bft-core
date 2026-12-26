package vrroot

import (
	"sync"

	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
)

// witnessKey names the registry's proof of one intent's result at one certified EVM block.
type witnessKey struct{ at, root, intent [32]byte }

type witnessWanted struct {
	key  witnessKey
	plan vrschedule.PreparePlan
}

type witnessProof struct {
	key witnessKey
	raw []byte
}

// witnessProofs holds the last two proofs fetched and the newest one wanted. A leader needs the proof at the state its parent block
// certified. That is the newest state, or the one before it when the newest block did not get its certificate.
type witnessProofs struct {
	mu      sync.Mutex
	held    [2]witnessProof // newest first
	running bool            // a worker fetches until nothing is wanted
	current witnessKey
	wanted  *witnessWanted
}

func (c *witnessProofs) get(k witnessKey) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(k)
}

func (c *witnessProofs) getLocked(k witnessKey) []byte {
	for _, p := range c.held {
		if p.raw != nil && p.key == k {
			return p.raw
		}
	}
	return nil
}

// want notes a proof to fetch, in place of an older one that no fetch has taken yet. It reports whether the caller must start the worker.
func (c *witnessProofs) want(w witnessWanted) (start bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.getLocked(w.key) != nil || c.running && c.current == w.key {
		return false
	}
	c.wanted = &w
	start = !c.running
	c.running = true
	return start
}

// next takes the wanted proof. Without one the worker ends.
func (c *witnessProofs) next() (witnessWanted, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wanted == nil {
		c.running, c.current = false, witnessKey{}
		return witnessWanted{}, false
	}
	w := *c.wanted
	c.wanted, c.current = nil, w.key
	return w, true
}

// done keeps a fetched proof; a failed fetch (nil) keeps nothing, and the next request for it fetches it again.
func (c *witnessProofs) done(k witnessKey, raw []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current = witnessKey{}
	if raw != nil {
		c.held[0], c.held[1] = witnessProof{key: k, raw: raw}, c.held[0]
	}
}
