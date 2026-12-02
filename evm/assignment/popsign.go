package evmassign

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"fmt"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// SignEVMPoP is the member's side: its EVM key signs the possession digest of the candidate's identity record that names that key. The
// signature is canonical (low s, v = 27/28), the form the election stores and the root verifies.
func SignEVMPoP(key *ecdsa.PrivateKey, c assignment.Candidate, d assignment.ElectionDeployment, attempt uint64) (assignment.EVMPoP, error) {
	pub := ethcrypto.CompressPubkey(&key.PublicKey)
	for _, m := range c.Identities {
		if !bytes.Equal(m.EVMKey, pub) {
			continue
		}
		digest, id, err := possign.CandidatePoPDigest(c, d, attempt, m)
		if err != nil {
			return assignment.EVMPoP{}, err
		}
		sig, err := ethcrypto.Sign(digest[:], key)
		if err != nil {
			return assignment.EVMPoP{}, errors.Join(possign.ErrPoPSigning, err)
		}
		sig[64] += 27
		return assignment.EVMPoP{ID: id, EVMKey: pub, Signature: sig}, nil
	}
	return assignment.EVMPoP{}, fmt.Errorf("%w: the key is not a member's EVM key in this candidate", possign.ErrPoPSigning)
}

// AssemblePoPs is the relayer's side: it checks every collected proof against the candidate, requires exactly one per member, and returns
// them in ascending identity order together with the set digest the election will store.
func AssemblePoPs(c assignment.Candidate, d assignment.ElectionDeployment, attempt uint64, collected []assignment.EVMPoP) ([]assignment.EVMPoP, [32]byte, error) {
	var zero [32]byte
	ids, err := idsOf(c.Identities)
	if err != nil {
		return nil, zero, errors.Join(possign.ErrPoPSigning, err)
	}
	byID := map[uint64]assignment.EVMPoP{}
	for _, p := range collected {
		if _, dup := byID[p.ID]; dup {
			return nil, zero, fmt.Errorf("%w: two proofs for member %d", possign.ErrPoPSigning, p.ID)
		}
		byID[p.ID] = p
	}
	out := make([]assignment.EVMPoP, 0, len(ids))
	sigs := make([][]byte, 0, len(ids))
	for i, m := range c.Identities {
		p, ok := byID[ids[i]]
		if !ok {
			return nil, zero, fmt.Errorf("%w: no proof for member %d", possign.ErrPoPSigning, ids[i])
		}
		digest, _, err := possign.CandidatePoPDigest(c, d, attempt, m)
		if err != nil {
			return nil, zero, err
		}
		if !bytes.Equal(p.EVMKey, m.EVMKey) || !verifyEVMSignature(m.EVMKey, p.Signature, digest) {
			return nil, zero, fmt.Errorf("%w: member %d's proof does not verify", possign.ErrPoPSigning, ids[i])
		}
		out = append(out, p)
		sigs = append(sigs, p.Signature)
		delete(byID, ids[i])
	}
	if len(byID) != 0 {
		return nil, zero, fmt.Errorf("%w: %d proofs for non-members", possign.ErrPoPSigning, len(byID))
	}
	return out, PoPSetDigest(ids, sigs), nil
}
