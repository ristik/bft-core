// Package possign defines the typed signing messages for validator possession.
package possign

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

var (
	primaryAssignmentDomain = word.Keccak([]byte("unicity.p85.primary-assignment"))
	evmPoPDomain            = word.Keccak([]byte("unicity.p85.assignment-pop"))
	delegationDomain        = word.Keccak([]byte("unicity.p85.admitDelegation"))
)

func w64(v uint64) []byte {
	var w [32]byte
	binary.BigEndian.PutUint64(w[24:], v)
	return w[:]
}

func wAddr(a []byte) []byte {
	var w [32]byte
	copy(w[12:], a)
	return w[:]
}

func keccak256Bytes(b []byte) []byte {
	w := word.Keccak(b)
	return w[:]
}

// ErrCustodyDigest reports identity records the custody digests cannot be formed from.
var ErrCustodyDigest = errors.New("evmassign: identity records do not fit the custody digests")

// CustodyID is the identity's uint64 StakingID as custody keys it: the 32-byte root StakingID must carry the id in its low eight
// bytes, nonzero, with the high 24 bytes zero.
func CustodyID(stakingID []byte) (uint64, error) {
	if len(stakingID) != assignment.StakingIDLen || !bytes.Equal(stakingID[:24], make([]byte, 24)) {
		return 0, fmt.Errorf("%w: staking id %x does not fit a uint64", ErrCustodyDigest, stakingID)
	}
	var id uint64
	for _, b := range stakingID[24:] {
		id = id<<8 | uint64(b)
	}
	if id == 0 {
		return 0, fmt.Errorf("%w: staking id zero", ErrCustodyDigest)
	}
	return id, nil
}

// PrimaryAssignmentID is the EVM assignment identifier of an election result.
func PrimaryAssignmentID(resultID [32]byte) [32]byte {
	return word.Keccak(primaryAssignmentDomain[:], resultID[:])
}

// PoPDigest is the digest a member's EVM key signs to prove possession for one frozen result (Election.popDigest).
func PoPDigest(d assignment.ElectionDeployment, resultID, assignmentID, snapshot [32]byte, attempt, id, generation uint64, evmKey []byte) [32]byte {
	return word.Keccak(evmPoPDomain[:], d.NetworkWord[:], d.ChainID[:], wAddr(d.Election[:]), resultID[:], assignmentID[:], snapshot[:],
		w64(attempt), w64(id), w64(generation), keccak256Bytes(evmKey))
}

// ErrPoPSigning reports a possession proof that cannot be made or assembled.
var ErrPoPSigning = errors.New("evmassign: EVM possession proof")

// CandidatePoPDigest is the digest member id's EVM key signs for a primary candidate: Election.popDigest over what the candidate itself names
// (result, snapshot, generation, key) and the attempt the election reserved the result under.
func CandidatePoPDigest(c assignment.Candidate, d assignment.ElectionDeployment, attempt uint64, m assignment.Identity) ([32]byte, uint64, error) {
	var out [32]byte
	if c.Kind != assignment.KindPrimary || c.Authorization == nil || len(c.Authorization.ResultID) != 32 || len(c.Authorization.SnapshotDigest) != 32 {
		return out, 0, fmt.Errorf("%w: not a primary candidate", ErrPoPSigning)
	}
	id, err := CustodyID(m.StakingID)
	if err != nil {
		return out, 0, errors.Join(ErrPoPSigning, err)
	}
	var result, snapshot [32]byte
	copy(result[:], c.Authorization.ResultID)
	copy(snapshot[:], c.Authorization.SnapshotDigest)
	return PoPDigest(d, result, PrimaryAssignmentID(result), snapshot, attempt, id, m.Generation, m.EVMKey), id, nil
}

// DelegationBinding is the election's Delegation: the root entity, the EVM validator it nominates and the operator payee.
type DelegationBinding struct {
	RootNodeID    [32]byte
	RootKey       []byte
	EvmNodeID     [32]byte
	EvmKey        []byte
	OperatorPayee [20]byte
}

// DelegationRequest is the payload ElectionPolicy.admitDelegation takes (P85 v5 section 2).
type DelegationRequest struct {
	Id              uint64
	Generation      uint64
	Binding         DelegationBinding
	RoleNonce       uint64
	DelegationNonce uint64
	Expiry          uint64
}

// DelegationDigest is ElectionPolicy.delegationDigest: what both the identity's owner and its EVM key sign to admit a delegation. network is
// the election's network word, chain the chain id and election the election's address.
func DelegationDigest(network [32]byte, chain [32]byte, election [20]byte, r DelegationRequest) [32]byte {
	return word.Keccak(delegationDomain[:], network[:], chain[:], wAddr(election[:]), w64(r.Id), w64(r.Generation), r.Binding.RootNodeID[:],
		keccak256Bytes(r.Binding.RootKey), r.Binding.EvmNodeID[:], keccak256Bytes(r.Binding.EvmKey), wAddr(r.Binding.OperatorPayee[:]),
		w64(r.RoleNonce), w64(r.DelegationNonce), w64(r.Expiry))
}

// ElectionPoPDigest is the digest the EVM key evmKey owes a primary candidate (Election.popDigest over what the candidate names for the
// member that carries that key and the attempt the election reserved the result under), with the member's custody id. The key must be a
// member's EVM key in the candidate, and the candidate must name node evmNodeID for it.
func ElectionPoPDigest(c assignment.Candidate, d assignment.ElectionDeployment, attempt uint64, evmKey []byte, evmNodeID string) ([32]byte, uint64, error) {
	for _, m := range c.Identities {
		if !bytes.Equal(m.EVMKey, evmKey) {
			continue
		}
		if evmNodeID != "" && m.EVMNodeID != evmNodeID {
			return [32]byte{}, 0, fmt.Errorf("%w: the candidate names this key for validator %q, not %q", ErrPoPSigning, m.EVMNodeID, evmNodeID)
		}
		return CandidatePoPDigest(c, d, attempt, m)
	}
	return [32]byte{}, 0, errors.Join(ErrPoPSigning, errors.New("the key is not a member's EVM key in this candidate"))
}
