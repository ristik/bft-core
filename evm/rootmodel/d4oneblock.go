package evmroot

import (
	"errors"
	"fmt"
)

// The handoff of a registry result in one root block, explored exhaustively: every tree of certified blocks over a number of rounds that honest
// voters can produce, with an empty payload, a certification of the EVM shard or the handoff in every block.
//
// Consensus is taken as DiemBFT gives it: at most one block of a round has a certificate; a block with a certified child in the next round is
// committed; and because a quorum is locked on it, every later block extends it.

// D4OneBlockRules are the voter's rules of the block that orders the handoff. The tests switch each one off to show that the model needs it.
type D4OneBlockRules struct {
	// Idle: no handoff is ordered on the branch.
	Idle bool
	// Committed: the last certification of the EVM shard is committed at the block's parent.
	Committed bool
	// Empty: after the handoff the branch carries empty blocks only.
	Empty bool
}

// D4OneBlockResult counts what the exploration reached.
type D4OneBlockResult struct {
	States, Committed, Abandoned int
}

type d4Payload uint8

const (
	d4Empty d4Payload = iota
	d4EVM
	d4Handoff
)

// d4Block is a certified block with the state after it.
type d4Block struct {
	round, parent int // the parent's index
	payload       d4Payload
	evm           int // index of the block that last certified the EVM shard
	handoff       int // index of the block that ordered the handoff, or -1
	bound         int // the EVM certification that handoff names
}

type d4Tree []d4Block

func (t d4Tree) extends(b, ancestor int) bool {
	for t[b].round > t[ancestor].round {
		b = t[b].parent
	}
	return b == ancestor
}

// committed says whether some certified block shows b committed.
func (t d4Tree) committed(b int) bool {
	for i := range t {
		if i != 0 && t[i].parent == b && t[i].round == t[b].round+1 {
			return true
		}
	}
	return b == 0
}

// committedAt says whether the branch of parent itself shows b committed: it has b, its child of the next round, and the certificate of that child.
func (t d4Tree) committedAt(parent, b int) bool {
	if b == 0 {
		return true
	}
	for c := t[parent].parent; c != 0; c = t[c].parent {
		if t[c].parent == b {
			return t[c].round == t[b].round+1
		}
	}
	return false
}

func (r D4OneBlockRules) admits(t d4Tree, parent int, p d4Payload) bool {
	switch s := t[parent]; {
	case p == d4Handoff && s.handoff >= 0:
		return !r.Idle && !r.Empty
	case p == d4Handoff:
		return !r.Committed || t.committedAt(parent, s.evm)
	case p == d4EVM:
		return !r.Empty || s.handoff < 0
	}
	return true
}

func (t d4Tree) add(round, parent int, p d4Payload) d4Tree {
	b := t[parent]
	b.round, b.parent, b.payload = round, parent, p
	switch p {
	case d4EVM:
		b.evm = len(t)
	case d4Handoff:
		b.handoff, b.bound = len(t), t[parent].evm
	}
	return append(t[:len(t):len(t)], b)
}

// check judges the newest block of the tree and everything it commits.
func (t d4Tree) check() error {
	b := len(t) - 1
	if s := t[b]; s.payload == d4Handoff && !t.committed(s.bound) {
		return fmt.Errorf("round %d: the handoff names an EVM block that is not final", s.round)
	} else if s.handoff >= 0 && s.evm != s.bound {
		return fmt.Errorf("round %d: the EVM shard moved past the block that the handoff names", s.round)
	}
	record := -1
	for i := range t {
		if t[i].payload != d4Handoff || !t.committed(i) {
			continue
		}
		if record >= 0 {
			return errors.New("two handoffs of one epoch are committed")
		}
		record = i
	}
	for i := range t {
		if record >= 0 && t.committed(i) && !t.extends(max(i, record), min(i, record)) {
			return errors.New("committed blocks on two branches")
		}
	}
	return nil
}

// ExploreD4OneBlock explores every tree over the given number of rounds. It returns the first violated invariant.
func ExploreD4OneBlock(rounds int, rules D4OneBlockRules) (D4OneBlockResult, error) {
	var result D4OneBlockResult
	var walk func(t d4Tree, round int) error
	walk = func(t d4Tree, round int) error {
		result.States++
		if round > rounds {
			for i := range t {
				if t[i].payload == d4Handoff {
					if t.committed(i) {
						result.Committed++
					} else {
						result.Abandoned++
					}
				}
			}
			return nil
		}
		if err := walk(t, round+1); err != nil { // no block of this round gets a certificate
			return err
		}
		locked := 0
		for i := range t {
			if t.committed(i) {
				locked = max(locked, i)
			}
		}
		for parent := locked; parent < len(t); parent++ {
			for _, p := range []d4Payload{d4Empty, d4EVM, d4Handoff} {
				if !rules.admits(t, parent, p) {
					continue
				}
				next := t.add(round, parent, p)
				if err := next.check(); err != nil {
					return err
				}
				if err := walk(next, round+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return result, walk(d4Tree{{handoff: -1}}, 1)
}
