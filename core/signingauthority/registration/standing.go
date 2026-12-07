package vrregistration

import (
	"bytes"
	"errors"

	dcrsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/libp2p/go-libp2p/core/peer"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

const StandingDomainText = "UNICITY_VALIDATOR_STANDING_SERVICE_V1"

var standingDomain = vrword.Keccak([]byte(StandingDomainText))

type StandingAction uint8

const (
	StandingEnroll StandingAction = iota + 1
	StandingReplace
	StandingResume
	StandingPause
)

// StandingDeployment names the genesis-pinned deployment. Custody and Election are zero in PoA.
type StandingDeployment struct {
	RootNetwork uint64
	RootGenesis vrword.Word
	Network     vrword.Word
	ChainID     vrword.Word
	Registry    [20]byte
	Custody     [20]byte
	Election    [20]byte
}

// StandingOffer names the exact service lifetime, binding version and action authorized by the owner.
type StandingOffer struct {
	Owner             [20]byte
	ID                uint64
	CustodyGeneration uint64
	Version           uint64
	Nonce             uint64
	Action            StandingAction
}

// StandingDigest is the raw Keccak-256 of the fixed-width ABI words in StandingConsent.digest.
func StandingDigest(d StandingDeployment, o StandingOffer, r Registration) vrword.Word {
	return vrword.Keccak(vrword.Encode(
		standingDomain, vrword.U64(d.RootNetwork), d.RootGenesis, d.Network, d.ChainID,
		addressWord(d.Registry), addressWord(d.Custody), addressWord(d.Election), addressWord(o.Owner),
		vrword.U64(o.ID), vrword.U64(o.CustodyGeneration), vrword.U64(o.Version), vrword.U64(o.Nonce), vrword.U64(uint64(o.Action)),
		vrword.Keccak([]byte(r.RootNodeID)), vrword.Keccak(r.RootKey),
		vrword.Keccak([]byte(r.EVMNodeID)), vrword.Keccak(r.EVMKey), addressWord(r.Payee),
	))
}

type StandingProofs struct {
	Root          []byte
	EVM           []byte
	RootTransport []byte
	EVMTransport  []byte
}

var ErrStandingProof = errors.New("validator registration: invalid standing-consent signature")

// VerifyStandingService checks the same four service credentials as the registry.
func VerifyStandingService(message vrword.Word, r Registration, p StandingProofs) error {
	rt, err1 := StandingPeerKey(r.RootNodeID)
	et, err2 := StandingPeerKey(r.EVMNodeID)
	if err1 != nil || err2 != nil {
		return ErrStandingProof
	}
	if bytes.Equal(r.RootKey, r.EVMKey) || bytes.Equal(rt, et) ||
		bytes.Equal(rt, r.EVMKey) || bytes.Equal(et, r.RootKey) {
		return ErrStandingProof
	}
	if !verifyStandingKey(message, r.RootKey, p.Root) || !verifyStandingKey(message, r.EVMKey, p.EVM) ||
		(!bytes.Equal(rt, r.RootKey) && !verifyStandingKey(message, rt, p.RootTransport)) ||
		(!bytes.Equal(et, r.EVMKey) && !verifyStandingKey(message, et, p.EVMTransport)) {
		return ErrStandingProof
	}
	return nil
}

func StandingPeerKey(s string) ([]byte, error) {
	id, err := peer.Decode(s)
	if err != nil || len(s) != 53 || id.String() != s {
		return nil, ErrStandingProof
	}
	k, err := id.ExtractPublicKey()
	if err != nil {
		return nil, err
	}
	return k.Raw()
}

func verifyStandingKey(message vrword.Word, rawKey, sig []byte) bool {
	if len(rawKey) != dcrsecp.PubKeyBytesLenCompressed {
		return false
	}
	pub, err := dcrsecp.ParsePubKey(rawKey)
	return err == nil && VerifyStandingOwner(message, standingAddress(pub), sig) == nil
}

func standingAddress(pub *dcrsecp.PublicKey) [20]byte {
	hash := vrword.Keccak(pub.SerializeUncompressed()[1:])
	return [20]byte(hash[12:])
}

// VerifyStandingOwner supplies the owner authorization for a genesis offer.
func VerifyStandingOwner(message vrword.Word, owner [20]byte, sig []byte) error {
	if owner == ([20]byte{}) || len(sig) != 65 || (sig[64] != 27 && sig[64] != 28) {
		return ErrStandingProof
	}
	var r, s dcrsecp.ModNScalar
	if r.SetByteSlice(sig[:32]) || r.IsZero() || s.SetByteSlice(sig[32:64]) || s.IsZero() || s.IsOverHalfOrder() {
		return ErrStandingProof
	}
	// The Ethereum v value is already the compact header for an uncompressed key.
	var compact [65]byte
	compact[0] = sig[64]
	copy(compact[1:], sig[:64])
	pub, _, err := dcrecdsa.RecoverCompact(compact[:], message[:])
	if err != nil || standingAddress(pub) != owner {
		return ErrStandingProof
	}
	return nil
}
