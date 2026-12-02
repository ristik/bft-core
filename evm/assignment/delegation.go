package evmassign

import (
	ethcommon "github.com/ethereum/go-ethereum/common"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
)

// DelegationBinding is the election's Delegation: the root entity, the EVM validator it nominates and the operator payee.
type DelegationBinding struct {
	RootNodeID    [32]byte
	RootKey       []byte
	EvmNodeID     [32]byte
	EvmKey        []byte
	OperatorPayee ethcommon.Address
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

// SigningMessage copies the ABI tuple into the typed signer request.
func (r DelegationRequest) SigningMessage() possign.DelegationRequest {
	return possign.DelegationRequest{Id: r.Id, Generation: r.Generation, RoleNonce: r.RoleNonce, DelegationNonce: r.DelegationNonce, Expiry: r.Expiry,
		Binding: possign.DelegationBinding{RootNodeID: r.Binding.RootNodeID, RootKey: r.Binding.RootKey, EvmNodeID: r.Binding.EvmNodeID,
			EvmKey: r.Binding.EvmKey, OperatorPayee: r.Binding.OperatorPayee}}
}

// DelegationDigest returns the message signed by the identity's owner and its validator key.
func DelegationDigest(network, chain [32]byte, election [20]byte, r DelegationRequest) [32]byte {
	return possign.DelegationDigest(network, chain, election, r.SigningMessage())
}
