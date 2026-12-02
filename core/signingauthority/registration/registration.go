// Package vrregistration defines the typed messages a validator key signs for registration.
package vrregistration

import (
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

const (
	RegisterDomainText = "unicity.vr.register"
	BindingDomainText  = "unicity.vr.binding"
)

var (
	RegisterDomain = vrword.Keccak([]byte(RegisterDomainText))
	BindingDomain  = vrword.Keccak([]byte(BindingDomainText))
)

func addressWord(a [20]byte) (w vrword.Word) {
	copy(w[12:], a[:])
	return w
}

// Registration is the VR registration struct.
type Registration struct {
	RootNodeID string   `json:"rootNodeId"`
	RootKey    []byte   `json:"rootKey"`
	EVMNodeID  string   `json:"evmNodeId"`
	EVMKey     []byte   `json:"evmKey"`
	Payee      [20]byte `json:"-"`
	Nonce      uint64   `json:"nonce"`
}

// ValidShape is the structural check of design section 3.1: node ids 1..128 bytes, 33-byte keys that differ, a nonzero payee. (Curve
// membership is checked by KeyLib at registration.)
func (r Registration) ValidShape() error {
	switch {
	case len(r.RootNodeID) < 1 || len(r.RootNodeID) > 128, len(r.EVMNodeID) < 1 || len(r.EVMNodeID) > 128:
		return fmt.Errorf("%w: node id length", vrword.ErrLength)
	case len(r.RootKey) != 33 || len(r.EVMKey) != 33 || (r.RootKey[0] != 2 && r.RootKey[0] != 3) || (r.EVMKey[0] != 2 && r.EVMKey[0] != 3):
		return fmt.Errorf("%w: key", vrword.ErrLength)
	case string(r.RootKey) == string(r.EVMKey):
		return fmt.Errorf("%w: rootKey == evmKey", vrword.ErrRange)
	case r.Payee == [20]byte{}:
		return fmt.Errorf("%w: zero payee", vrword.ErrRange)
	}
	return nil
}

// RegistrationDigest is the digest both keys sign (65-byte low-s r||s||v, v in {27, 28}, over the digest itself): keccak256(abi.encode(
// DOMAIN, network, chainid, VR, msg.sender, id_or_0, vrword.Keccak(rootNodeID), vrword.Keccak(rootKey), vrword.Keccak(evmNodeID), vrword.Keccak(evmKey), payee,
// nonce)) with DOMAIN = keccak256("unicity.vr.register") for register (id 0) or keccak256("unicity.vr.binding") for proposeBinding.
func RegistrationDigest(binding bool, network, chainID vrword.Word, registry, sender [20]byte, id uint64, r Registration) vrword.Word {
	d := RegisterDomain
	if binding {
		d = BindingDomain
	}
	return vrword.Keccak(vrword.Encode(d, network, chainID, addressWord(registry), addressWord(sender), vrword.U64(id), vrword.Keccak([]byte(r.RootNodeID)), vrword.Keccak(r.RootKey),
		vrword.Keccak([]byte(r.EVMNodeID)), vrword.Keccak(r.EVMKey), addressWord(r.Payee), vrword.U64(r.Nonce)))
}
