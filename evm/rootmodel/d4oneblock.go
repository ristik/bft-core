package evmroot

import (
	"errors"
	"fmt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The handoff of a registry result in one root block, explored exhaustively: every tree of certified blocks over a number of rounds that honest
// voters can produce, with an empty payload, a certification of the EVM shard or the handoff in every block.
//
// The model assumes the safety of the consensus and does not show it: at most one block of a round has a certificate; a block with a certified
// child in the next round is committed with its ancestors; and because a quorum is locked on it, every later block extends it. When the EVM's
// certification counts as committed is the rule of the code itself, rctypes.ShardReference.
//
// Not in the model: the other checks of the block (the open attempt, the record's contents, the registry admission, the first block of the next
// epoch), a request or a view in the same block, the exact recovery beside it, and what the shard does with its certificates.

// D4OneBlockRules are the voter's rules of the block that orders the handoff. The tests switch each one off to show that the model needs it.
type D4OneBlockRules struct {
	// Idle: no handoff is ordered on the branch.
	Idle bool
	// Committed: the last certification of the EVM shard is committed, at the latest by the certificate the block carries for its parent.
	Committed bool
	// Empty: after the handoff the branch carries empty blocks only.
	Empty bool
}

// D4OneBlockResult counts what the exploration reached.
type D4OneBlockResult struct {
	States, Committed, Abandoned int
	Next                         int // committed handoffs two rounds after the EVM's certification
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
	reference     rctypes.ShardReference
}

type d4Tree []d4Block

func (t d4Tree) extends(b, ancestor int) bool {
	for t[b].round > t[ancestor].round {
		b = t[b].parent
	}
	return b == ancestor
}

// commits is the block that the certificate for b commits, or -1.
func (t d4Tree) commits(b int) int {
	if b != 0 && t[b].round == t[t[b].parent].round+1 {
		return t[b].parent
	}
	return -1
}

// committed says whether the certificate of some block commits b.
func (t d4Tree) committed(b int) bool {
	for i := range t {
		if c := t.commits(i); c >= 0 && t.extends(c, b) {
			return true
		}
	}
	return b == 0
}

// child is the reference of the EVM shard in a child of parent, before the child changes anything.
func (t d4Tree) child(parent int) rctypes.ShardReference {
	qc := &rctypes.QuorumCert{LedgerCommitInfo: &types.UnicitySeal{}}
	if c := t.commits(parent); c >= 0 {
		qc.LedgerCommitInfo.RootChainRoundNumber = uint64(t[c].round)
	}
	return t[parent].reference.Next(qc)
}

func (r D4OneBlockRules) admits(t d4Tree, parent int, p d4Payload) bool {
	switch s := t[parent]; {
	case p == d4Handoff && s.handoff >= 0:
		return !r.Idle && !r.Empty
	case p == d4Handoff:
		return !r.Committed || t.child(parent).Committed()
	case p == d4EVM:
		return (!r.Empty || s.handoff < 0) && !t.child(parent).Inherited // as for every request
	}
	return true
}

func (t d4Tree) add(round, parent int, p d4Payload) d4Tree {
	b := t[parent]
	b.round, b.parent, b.payload, b.reference = round, parent, p, t.child(parent)
	switch p {
	case d4EVM:
		b.evm, b.reference.Own = len(t), true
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

// ExploreD4OneBlock explores every tree over the given number of rounds after a committed block. It returns the first violated invariant.
func ExploreD4OneBlock(rounds int, rules D4OneBlockRules) (D4OneBlockResult, error) {
	var result D4OneBlockResult
	var walk func(t d4Tree, round int) error
	walk = func(t d4Tree, round int) error {
		result.States++
		if round > rounds+1 {
			for i := range t {
				if t[i].payload == d4Handoff {
					if t.committed(i) {
						result.Committed++
						if p := t[t[i].bound]; p.payload == d4EVM && t[i].round == p.round+2 { // not the certification of the committed block at the start
							result.Next++
						}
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
	return result, walk(d4Tree{{round: 1, handoff: -1, reference: rctypes.ShardReference{Round: 1}}}, 2)
}
