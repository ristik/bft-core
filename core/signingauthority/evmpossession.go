package signingauthority

import (
	"bytes"
	"errors"
	"fmt"

	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
)

// The authority's key is the validator's EVM key in the P85 election as well: the contracts take a signature by it over two typed messages,
// the assignment possession proof (P85 v5 section 5: Election.popDigest) and the delegation possession (section 2:
// ElectionPolicy.delegationDigest). Both are Ethereum-style signatures over a keccak digest. A signing operation that took a digest from the
// caller would let the operator channel obtain the key's signature over any 32-byte value, among them the hash of a certification preimage.
// So neither method takes a digest: each takes the typed inputs, recomputes the digest here with evmassign (the functions the root's
// verifier and the contracts' vectors pin) and signs only that, for this authority's own key and node. Operator channel only.

type hashSigner interface {
	SignHash(hash []byte) ([]byte, error)
}

// ElectionPoPRequest asks for the EVM possession proof this authority's key owes a primary candidate.
type ElectionPoPRequest struct {
	Candidate  assignment.Candidate
	Deployment assignment.ElectionDeployment
	// Attempt is the attempt the election reserved the result under.
	Attempt uint64
}

// DelegationPossessionRequest asks for the possession signature this authority's key owes an admitDelegation payload.
type DelegationPossessionRequest struct {
	// Network is the election's network word, Chain the chain id, Election its address.
	Network, Chain [32]byte
	Election       [20]byte
	Request        possign.DelegationRequest
}

// ethSigner is the key for one Ethereum-style signature. returning is set for the statements a validator asks to be elected again with: an
// authority retired by exclusion alone (returnID) signs those and nothing else.
func (a *Authority) ethSigner(returning bool) (hashSigner, []byte, error) {
	if a.signer == nil {
		return nil, nil, ErrKeyLost
	}
	if a.state != healthActive {
		return nil, nil, ErrStateUntrusted
	}
	if a.retired && !(returning && a.returnID != nil) {
		// a retired key attests nothing it could not sign for
		return nil, nil, ErrRetired
	}
	hs, ok := a.signer.(hashSigner)
	if !ok {
		return nil, nil, ErrNoHashSigner
	}
	pub, err := publicKeyOf(a.signer)
	if err != nil {
		return nil, nil, err
	}
	return hs, pub, nil
}

func ethSign(hs hashSigner, digest [32]byte) ([]byte, error) {
	sig, err := hs.SignHash(digest[:])
	if err != nil {
		return nil, err
	}
	if len(sig) != 65 {
		return nil, fmt.Errorf("signing: a %d-byte recoverable signature", len(sig))
	}
	out := append([]byte(nil), sig...)
	out[64] += 27 // the contracts' v
	return out, nil
}

// SignElectionPoP signs Election.popDigest for this authority's own key: the candidate must be a primary candidate of the enrolled
// network whose successor binding names this node with this key (the same binding checks as SignHandoffPoP, which also bound the epoch),
// and the member that carries the key must name this node as its EVM validator.
func (a *Authority) SignElectionPoP(req ElectionPoPRequest) (assignment.EVMPoP, error) {
	if _, err := a.fenceGate(); err != nil {
		return assignment.EVMPoP{}, err
	}
	a.posPrepare()
	a.mu.Lock()
	defer a.mu.Unlock()
	hs, pub, err := a.ethSigner(false)
	if err != nil {
		return assignment.EVMPoP{}, err
	}
	pop, err := req.Candidate.PoPContext()
	if err != nil {
		return assignment.EVMPoP{}, fmt.Errorf("%w: %v", ErrContextMismatch, err)
	}
	succ, err := req.Candidate.Successor()
	if err != nil {
		return assignment.EVMPoP{}, fmt.Errorf("%w: %v", ErrContextMismatch, err)
	}
	if err := a.checkPoPBinding(succ, a.enroll.NodeID, pop); err != nil {
		return assignment.EVMPoP{}, err
	}
	digest, id, err := possign.ElectionPoPDigest(req.Candidate, req.Deployment, req.Attempt, pub, a.enroll.NodeID)
	if err != nil {
		return assignment.EVMPoP{}, fmt.Errorf("%w: %v", ErrContextMismatch, err)
	}
	// the same digest as SignPosPoP: the pin (when there is one, or when one is required) binds both entry points
	d := req.Deployment
	if err := a.checkPosScope(d.NetworkWord, d.ChainID, d.Election, id); err != nil {
		return assignment.EVMPoP{}, err
	}
	sig, err := ethSign(hs, digest)
	if err != nil {
		return assignment.EVMPoP{}, err
	}
	a.noteJoinScopeProof()
	return assignment.EVMPoP{ID: id, EVMKey: pub, Signature: sig}, nil
}

// SignDelegationPossession signs ElectionPolicy.delegationDigest for this authority's own key: the payload must nominate this key as the
// identity's EVM key and this node as its EVM validator, and nothing else is signed. An authority that may return signs it only under its verified
// P85 pin.
func (a *Authority) SignDelegationPossession(req DelegationPossessionRequest) ([]byte, error) {
	if _, err := a.fenceGate(); err != nil {
		return nil, err
	}
	a.posPrepare()
	a.mu.Lock()
	defer a.mu.Unlock()
	hs, pub, err := a.ethSigner(a.pos != nil)
	if err != nil {
		return nil, err
	}
	if err := a.checkPosScope(req.Network, req.Chain, req.Election, req.Request.Id); err != nil {
		return nil, err
	}
	word, err := possign.NodeIDWord(a.enroll.NodeID)
	if err != nil {
		return nil, errors.Join(ErrContextMismatch, err)
	}
	b := req.Request.Binding
	switch {
	case !bytes.Equal(b.EvmKey, pub):
		return nil, fmt.Errorf("%w: the delegation nominates another EVM key", ErrContextMismatch)
	case b.EvmNodeID != word:
		return nil, fmt.Errorf("%w: the delegation nominates another EVM validator", ErrContextMismatch)
	}
	return ethSign(hs, possign.DelegationDigest(req.Network, req.Chain, req.Election, req.Request))
}
