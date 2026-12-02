package signingauthority

import (
	"bytes"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-go-base/types"
)

// HandoffPoPRequest asks the authority for the possession proof its own key owes a coupled handoff. Every field is checked against
// the authority's immutable enrollment: it carries no bytes to sign.
type HandoffPoPRequest struct {
	// Domain must be evmassign.PoPDomain.
	Domain string
	// Context is the attempt context the proof binds (network, predecessor root body, attempt, frozen parent), as printed by
	// `root handoff evm-context`.
	Context assignment.PoPContext
	// Successor is the candidate binding: the successor configuration of the enrolled shard (a later shard epoch within the
	// supersession span, or the enrolled one for a pending joiner; EpochStart zero) whose validator set names this authority's node
	// with this authority's key.
	Successor *types.PartitionDescriptionRecord
	// NodeID is the validator the proof is for; it must be the enrolled node.
	NodeID string
}

/*
SignHandoffPoP signs the one message a handoff possession proof is: evmassign.PoPMessage for this authority's own key, the given
candidate binding and the given attempt context. It is the single, narrow exception to "no generic signing":

  - the message is built here, by evmassign, from structured fields; the caller supplies no bytes and chooses no domain (a request
    naming another domain is refused with ErrPoPDomain);
  - the proof is for the enrolled node and the key this authority generated, for the enrolled network, partition and shard, and for
    a successor shard epoch from the enrolled one (a joining validator's authority may still be pending its configuration, which
    cannot name it before the handoff) up to handoff.MaxSupersessionSpan after it (the next handoff, or a supersession of an
    unacknowledged chain): anything else is ErrContextMismatch;
  - the successor must be a well-formed assignment that names this node with this key, and the context must name a nonzero
    predecessor and frozen parent.

It does not touch the signing record: a possession proof is not a certification round, cannot be mistaken for one (the message
begins with its own domain tag and a certification preimage cannot), and so cannot consume or replay a round. It is served on the
operator channel and on the possession-proof endpoint of the automated root member (its own credential, this operation only; see service);
a shard node's client channel never reaches it.
*/
func (a *Authority) SignHandoffPoP(req HandoffPoPRequest) (assignment.PoP, error) {
	if _, err := a.fenceGate(); err != nil {
		return assignment.PoP{}, err
	}
	if req.Domain != assignment.PoPDomain {
		return assignment.PoP{}, fmt.Errorf("%w: %q", ErrPoPDomain, req.Domain)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.signer == nil {
		return assignment.PoP{}, ErrKeyLost
	}
	if a.state != healthActive {
		return assignment.PoP{}, ErrStateUntrusted
	}
	if a.retired {
		return assignment.PoP{}, fmt.Errorf("%w: a retired authority attests no possession", ErrRetired)
	}
	enroll := a.enroll
	succ := req.Successor
	if err := a.checkPoPBinding(succ, req.NodeID, req.Context); err != nil {
		return assignment.PoP{}, err
	}
	proof, err := assignment.SignPoP(a.signer, req.Context, succ, enroll.NodeID)
	if err == nil {
		a.noteJoinScopeProof()
	}
	return proof, err
}

// popEpochInRange is the successor shard epochs a possession proof may name for an authority enrolled at the given shard epoch: that
// epoch itself (a joiner's pending enrollment) and the next handoff.MaxSupersessionSpan epochs, the same bound root validation puts on
// a folded acknowledgement. Nothing below the enrolled epoch and nothing further ahead.
func popEpochInRange(enrolled, successor uint64) bool {
	if successor == enrolled {
		return true
	}
	return successor > enrolled && successor-enrolled <= handoff.MaxSupersessionSpan
}

// checkPoPBinding is what both possession proofs check before the key signs: the authority's immutable enrollment against the candidate
// binding and the attempt context. The caller holds a.mu.
func (a *Authority) checkPoPBinding(succ *types.PartitionDescriptionRecord, nodeID string, ctx assignment.PoPContext) error {
	enroll := a.enroll
	switch {
	case succ == nil:
		return fmt.Errorf("%w: no successor binding", ErrContextMismatch)
	case nodeID != enroll.NodeID:
		return fmt.Errorf("%w: this authority signs for node %s, not %s", ErrContextMismatch, enroll.NodeID, nodeID)
	case ctx.Network != uint64(enroll.NetworkID) || succ.NetworkID != enroll.NetworkID:
		return fmt.Errorf("%w: another network", ErrContextMismatch)
	case succ.PartitionID != enroll.PartitionID || !succ.ShardID.Equal(enroll.ShardID):
		return fmt.Errorf("%w: another partition or shard", ErrContextMismatch)
	case a.pendingJoinScope && !enroll.complete() && succ.Epoch != enroll.ShardEpoch:
		return fmt.Errorf("%w: pending join scope is shard epoch %d, proof is for %d", ErrContextMismatch, enroll.ShardEpoch, succ.Epoch)
	case !popEpochInRange(enroll.ShardEpoch, succ.Epoch):
		// A retained validator is enrolled at the installed shard epoch and proves for the next one, or, when it supersedes an
		// unacknowledged chain of assignments, for one up to the supersession span ahead (the successor's epoch follows the latest
		// installed technical record, not the acknowledged one); a joining validator's authority is enrolled (possibly still pending)
		// for the successor epoch itself, which no installed configuration names yet. A proof is a forward commitment, so nothing
		// further ahead is signed: a compromised operator channel cannot pre-sign far-future proofs.
		return fmt.Errorf("%w: the successor is shard epoch %d, this authority is enrolled for %d (a proof covers the enrolled epoch and the next %d)", ErrContextMismatch, succ.Epoch, enroll.ShardEpoch, handoff.MaxSupersessionSpan)
	case ctx.Predecessor == [32]byte{}:
		return fmt.Errorf("%w: the context names no predecessor", ErrContextMismatch)
	}
	// The bounded weights, not the unit rule: a possession proof proves the key, and the root judges the assignment under the mode of the
	// epoch it is installed in. A weighted rotation out of a unit epoch asks this authority to sign weights the unit rule would refuse.
	if err := assignment.ValidateAssignmentWith(weightvalidation.EVMRules(weightvalidation.ModeWeighted), succ); err != nil {
		return fmt.Errorf("%w: %v", ErrContextMismatch, err)
	}
	pub, err := publicKeyOf(a.signer)
	if err != nil {
		return err
	}
	named := false
	for _, v := range succ.Validators {
		if v.NodeID == enroll.NodeID {
			named = bytes.Equal(v.SigKey, pub)
		}
	}
	if !named {
		return fmt.Errorf("%w: the successor does not name this node with this authority's key", ErrContextMismatch)
	}
	return nil
}

// noteJoinScopeProof freezes a pending shard target once the key has proved for it. The caller holds a.mu.
func (a *Authority) noteJoinScopeProof() {
	if a.pendingJoinScope && !a.enroll.complete() {
		a.joinScopeProved = true
	}
}
