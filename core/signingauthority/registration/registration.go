// Package vrregistration defines the typed messages a validator key signs for registration.
package vrregistration

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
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

// The reasons ValidShape refuses a registration for, by VR's refusal code: ErrShapeNodeID is code 1 (REG_NODE_ID: a node id's length or
// its text), ErrShapeKey 2 (REG_KEY_SHAPE), ErrShapeEqualKeys 3 (REG_EQUAL_KEYS), ErrShapeZeroPayee 4 (REG_ZERO_PAYEE).
var (
	ErrShapeNodeID    = errors.New("node id shape")
	ErrShapeKey       = errors.New("key shape")
	ErrShapeEqualKeys = errors.New("equal keys")
	ErrShapeZeroPayee = errors.New("zero payee")
)

// ValidShape is VR's shape check (VRShared._shape) in its order: node ids 1..128 bytes, 33-byte keys that differ, a nonzero payee, and
// node ids that are canonical peer IDs of secp256k1 keys (ValidNodeID). (Curve membership is checked by KeyLib at registration.) The error
// names the first check that fails; ShapeCode is VR's code for it.
func (r Registration) ValidShape() error {
	switch {
	case len(r.RootNodeID) < 1 || len(r.RootNodeID) > 128, len(r.EVMNodeID) < 1 || len(r.EVMNodeID) > 128:
		return shapeError(ErrShapeNodeID, fmt.Errorf("%w: node id length", vrword.ErrLength))
	case len(r.RootKey) != 33 || len(r.EVMKey) != 33 || (r.RootKey[0] != 2 && r.RootKey[0] != 3) || (r.EVMKey[0] != 2 && r.EVMKey[0] != 3):
		return shapeError(ErrShapeKey, fmt.Errorf("%w: key", vrword.ErrLength))
	case string(r.RootKey) == string(r.EVMKey):
		return shapeError(ErrShapeEqualKeys, fmt.Errorf("%w: rootKey == evmKey", vrword.ErrRange))
	case r.Payee == [20]byte{}:
		return shapeError(ErrShapeZeroPayee, fmt.Errorf("%w: zero payee", vrword.ErrRange))
	}
	if err := ValidNodeID(r.RootNodeID); err != nil {
		return shapeError(ErrShapeNodeID, fmt.Errorf("root %w", err))
	}
	if err := ValidNodeID(r.EVMNodeID); err != nil {
		return shapeError(ErrShapeNodeID, fmt.Errorf("EVM %w", err))
	}
	return nil
}

// reasonError carries a shape refusal's reason for errors.Is without changing its text, which the shared vectors record (expect.error).
type reasonError struct{ reason, err error }

func (e reasonError) Error() string   { return e.err.Error() }
func (e reasonError) Unwrap() []error { return []error{e.reason, e.err} }

func shapeError(reason, err error) error { return reasonError{reason: reason, err: err} }

// ShapeCode is VR's refusal code for an error of ValidShape: 0 for nil, 1 to 4 for the reasons above.
func ShapeCode(err error) uint8 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrShapeNodeID):
		return 1
	case errors.Is(err, ErrShapeKey):
		return 2
	case errors.Is(err, ErrShapeEqualKeys):
		return 3
	case errors.Is(err, ErrShapeZeroPayee):
		return 4
	}
	return 2
}

// NodeIDLength is the length of the text of every node ID VR accepts.
const NodeIDLength = 53

// secp256k1PeerID is how the 39-byte peer ID of a compressed secp256k1 key starts: the identity multihash of length 37 (00 25) over the
// protobuf public key of type secp256k1 (08 02) with 33 data bytes (12 21).
var secp256k1PeerID = []byte{0x00, 0x25, 0x08, 0x02, 0x12, 0x21}

// ValidNodeID is VR's node ID rule (NodeId.valid in unicity-pos-contracts): the text is the canonical base58 peer ID of a compressed
// secp256k1 key, the only form the nodes use. Like VR it doesn't check that the key is a point of the curve: such an ID installs, nobody can
// connect to it.
func ValidNodeID(text string) error {
	if len(text) != NodeIDLength {
		return fmt.Errorf("%w: node id %q is not a peer ID of a secp256k1 key (%d characters, want %d)", vrword.ErrRange, text, len(text), NodeIDLength)
	}
	id, err := peer.Decode(text)
	if err != nil {
		return fmt.Errorf("%w: node id %q is not a peer ID: %v", vrword.ErrRange, text, err)
	}
	raw := []byte(id)
	if len(raw) != 39 || !bytes.HasPrefix(raw, secp256k1PeerID) || (raw[6] != 2 && raw[6] != 3) {
		return fmt.Errorf("%w: node id %q is not a peer ID of a compressed secp256k1 key", vrword.ErrRange, text)
	}
	if id.String() != text {
		return fmt.Errorf("%w: node id %q is not in its canonical form %q", vrword.ErrRange, text, id.String())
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

// CustodyRegisterDomainText is the domain of the root key's custody registration proof (StakeCustody.register).
const CustodyRegisterDomainText = "unicity.p85.pop.register"

// CustodyRegisterDigest is the digest the root key signs to register in custody: keccak256(abi.encode(keccak256("unicity.p85.pop.register"),
// network, chainid, custody, owner, withdrawal, keccak256(rootKey), nonce)).
func CustodyRegisterDigest(network, chainID vrword.Word, custody, owner, withdrawal [20]byte, rootKey []byte, nonce uint64) vrword.Word {
	return vrword.Keccak(vrword.Encode(vrword.Keccak([]byte(CustodyRegisterDomainText)), network, chainID, addressWord(custody), addressWord(owner),
		addressWord(withdrawal), vrword.Keccak(rootKey), vrword.U64(nonce)))
}
