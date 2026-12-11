package signerjournal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
)

// Enrollment signatures: the membership process asks the root key for a few proofs of possession over contract statements (the standing
// statement's root proof, the VR registration proof and the custody registration proof). A custody home holds the key only in its fence,
// so the fence makes these signatures, and only through the typed operations below: each rebuilds its contract digest from typed, checked
// fields (the contracts' own domains, which no consensus statement shares: those are SHA-256 based and domain-tagged), and no operation
// signs a digest a caller supplies.
//
// Each signature is a journal decision of its own kind, at the statement's on-chain slot, the counters the contract consumes when it accepts
// the statement: the identity's binding version and action nonce for a standing offer, the sender's registration nonce (VR.register) or the
// identity's binding nonce with its owner (VR.proposeBinding), the owner's custody registration nonce. The slot is reserved with the
// statement before the key signs, and the signature is recorded before it is returned; the same statement again gets the recorded signature
// back, and another statement at a reserved slot is refused (ErrDecisionConflict).
//
// The rule is bound to the slot and the statement, not to the voting gate: a returning or long-serving key signs standing statements again
// after its enrollment (replace, resume and pause offers, a new EVM binding after a recovery), each at a new binding version or nonce, so a
// refusal once the gate was ever on would strand such keys. Enrollment signatures need no gate (the key need not vote yet) but an active
// journal: custody that was transferred out or latched a fault signs nothing.

// EnrollmentKind names one enrollment statement.
type EnrollmentKind byte

const (
	// EnrollStanding is the standing statement's root proof (VRStandingFacet.offerStandingBinding, StandingConsent.digest).
	EnrollStanding EnrollmentKind = 1
	// EnrollRegistration is the root proof of a VR registration (VR.register) or binding proposal (VR.proposeBinding).
	EnrollRegistration EnrollmentKind = 2
	// EnrollCustodyRegister is the root proof of StakeCustody.register.
	EnrollCustodyRegister EnrollmentKind = 3
)

func (k EnrollmentKind) String() string {
	switch k {
	case EnrollStanding:
		return "standing"
	case EnrollRegistration:
		return "registration"
	case EnrollCustodyRegister:
		return "custody-register"
	}
	return fmt.Sprintf("enrollment-%d", byte(k))
}

// ErrEnrollment refuses an enrollment statement whose fields are not this key's or not well formed.
var ErrEnrollment = errors.New("not an enrollment statement of this key")

// Enrollment is one typed enrollment statement. The set is closed: only this package's statement types implement it.
type Enrollment interface {
	slot(b Binding) (enrollmentSlot, error)
}

type enrollmentSlot struct {
	kind      EnrollmentKind
	key       [32]byte // the on-chain slot the statement occupies
	statement []byte   // the canonical encoding of the typed statement
	digest    [32]byte // the contract digest the key signs
}

// EnrollmentRegistration is a VR binding in a statement: vrregistration.Registration with every field encoded (that type leaves the payee
// out of its encodings).
type EnrollmentRegistration struct {
	_          struct{} `cbor:",toarray"`
	RootNodeID string
	RootKey    []byte
	EVMNodeID  string
	EVMKey     []byte
	Payee      [20]byte
	Nonce      uint64
}

// RegistrationOf is r as a statement carries it.
func RegistrationOf(r vrregistration.Registration) EnrollmentRegistration {
	return EnrollmentRegistration{RootNodeID: r.RootNodeID, RootKey: bytes.Clone(r.RootKey), EVMNodeID: r.EVMNodeID, EVMKey: bytes.Clone(r.EVMKey), Payee: r.Payee, Nonce: r.Nonce}
}

// Schema is the registration as the digests take it.
func (r EnrollmentRegistration) Schema() vrregistration.Registration {
	return vrregistration.Registration{RootNodeID: r.RootNodeID, RootKey: r.RootKey, EVMNodeID: r.EVMNodeID, EVMKey: r.EVMKey, Payee: r.Payee, Nonce: r.Nonce}
}

// StandingDeployment and StandingOffer are the standing statement's deployment and offer (vrregistration's), encoded as tuples.
type StandingDeployment struct {
	_           struct{} `cbor:",toarray"`
	RootNetwork uint64
	RootGenesis vrword.Word
	Network     vrword.Word
	ChainID     vrword.Word
	Registry    [20]byte
	Custody     [20]byte
	Election    [20]byte
}

type StandingOffer struct {
	_                 struct{} `cbor:",toarray"`
	Owner             [20]byte
	ID                uint64
	CustodyGeneration uint64
	Version           uint64
	Nonce             uint64
	Action            vrregistration.StandingAction
}

// StandingEnrollment is a standing statement this key signs as the root key of its registration.
type StandingEnrollment struct {
	_            struct{} `cbor:",toarray"`
	Deployment   StandingDeployment
	Offer        StandingOffer
	Registration EnrollmentRegistration
}

// StandingOf is the statement of a standing deployment, offer and registration.
func StandingOf(d vrregistration.StandingDeployment, o vrregistration.StandingOffer, r vrregistration.Registration) StandingEnrollment {
	return StandingEnrollment{
		Deployment: StandingDeployment{RootNetwork: d.RootNetwork, RootGenesis: d.RootGenesis, Network: d.Network, ChainID: d.ChainID, Registry: d.Registry,
			Custody: d.Custody, Election: d.Election},
		Offer:        StandingOffer{Owner: o.Owner, ID: o.ID, CustodyGeneration: o.CustodyGeneration, Version: o.Version, Nonce: o.Nonce, Action: o.Action},
		Registration: RegistrationOf(r)}
}

func (s StandingEnrollment) schema() (vrregistration.StandingDeployment, vrregistration.StandingOffer) {
	d, o := s.Deployment, s.Offer
	return vrregistration.StandingDeployment{RootNetwork: d.RootNetwork, RootGenesis: d.RootGenesis, Network: d.Network, ChainID: d.ChainID, Registry: d.Registry,
			Custody: d.Custody, Election: d.Election},
		vrregistration.StandingOffer{Owner: o.Owner, ID: o.ID, CustodyGeneration: o.CustodyGeneration, Version: o.Version, Nonce: o.Nonce, Action: o.Action}
}

// RegistrationEnrollment is a VR registration (Binding false, ID 0) or binding proposal (Binding true, the identity's ID) this key signs.
type RegistrationEnrollment struct {
	_            struct{} `cbor:",toarray"`
	Binding      bool
	Network      vrword.Word
	ChainID      vrword.Word
	Registry     [20]byte
	Sender       [20]byte
	ID           uint64
	Registration EnrollmentRegistration
}

// CustodyRegisterEnrollment is StakeCustody.register of this key by Owner, at Owner's custody registration nonce.
type CustodyRegisterEnrollment struct {
	_          struct{} `cbor:",toarray"`
	Network    vrword.Word
	ChainID    vrword.Word
	Custody    [20]byte
	Owner      [20]byte
	Withdrawal [20]byte
	Nonce      uint64
}

const enrollmentSlotDomain = "unicity/root-signer/enrollment-slot/1"

func slotKey(kind EnrollmentKind, parts ...[]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(enrollmentSlotDomain))
	h.Write([]byte{0, byte(kind)})
	for _, p := range parts {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p))))
		h.Write(p)
	}
	return [32]byte(h.Sum(nil))
}

func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// thisKey checks that a registration names this binding's root node and key, and is of VR's shape.
func thisKey(b Binding, r EnrollmentRegistration) error {
	if r.RootNodeID != b.NodeID || !bytes.Equal(r.RootKey, b.Key) {
		return fmt.Errorf("%w: the statement names root node %s and another key; this custody is node %s", ErrEnrollment, r.RootNodeID, b.NodeID)
	}
	if err := r.Schema().ValidShape(); err != nil {
		return fmt.Errorf("%w: %w", ErrEnrollment, err)
	}
	return nil
}

func nonzeroWord(w vrword.Word) bool { return w != vrword.Word{} }

func (s StandingEnrollment) slot(b Binding) (enrollmentSlot, error) {
	d, o := s.Deployment, s.Offer
	switch {
	case d.RootNetwork != uint64(b.Network):
		return enrollmentSlot{}, fmt.Errorf("%w: the deployment is of root network %d, this custody of %d", ErrEnrollment, d.RootNetwork, b.Network)
	case !nonzeroWord(d.RootGenesis) || !nonzeroWord(d.Network) || !nonzeroWord(d.ChainID) || d.Registry == [20]byte{}:
		return enrollmentSlot{}, fmt.Errorf("%w: an incomplete standing deployment", ErrEnrollment)
	case o.Owner == [20]byte{} || o.ID == 0 || o.Version == 0:
		return enrollmentSlot{}, fmt.Errorf("%w: an incomplete standing offer (owner, id and binding version are required)", ErrEnrollment)
	case o.Action < vrregistration.StandingEnroll || o.Action > vrregistration.StandingResume:
		// an offer only: a pause names an existing binding version, and the enrollment process never asks the root key for one
		return enrollmentSlot{}, fmt.Errorf("%w: standing action %d (an offer is enroll, replace or resume)", ErrEnrollment, o.Action)
	case s.Registration.Nonce != o.Nonce:
		return enrollmentSlot{}, fmt.Errorf("%w: the registration nonce %d is not the offer's action nonce %d", ErrEnrollment, s.Registration.Nonce, o.Nonce)
	}
	if err := thisKey(b, s.Registration); err != nil {
		return enrollmentSlot{}, err
	}
	raw, err := types.Cbor.Marshal(s)
	if err != nil {
		return enrollmentSlot{}, err
	}
	// one statement per (binding version, action nonce) of the identity in this deployment: offerStandingBinding consumes the pair
	// (version = state.version + 1, nonce = state.nonce). A pause moves the nonce alone, so the statement signed before it can no longer
	// land and the one after it is a new slot.
	key := slotKey(EnrollStanding, u64(d.RootNetwork), d.RootGenesis[:], d.Network[:], d.ChainID[:], d.Registry[:], u64(o.ID), u64(o.Version), u64(o.Nonce))
	sd, so := s.schema()
	return enrollmentSlot{kind: EnrollStanding, key: key, statement: raw, digest: vrregistration.StandingDigest(sd, so, s.Registration.Schema())}, nil
}

func (s RegistrationEnrollment) slot(b Binding) (enrollmentSlot, error) {
	switch {
	case !nonzeroWord(s.Network) || !nonzeroWord(s.ChainID) || s.Registry == [20]byte{} || s.Sender == [20]byte{}:
		return enrollmentSlot{}, fmt.Errorf("%w: an incomplete registration domain", ErrEnrollment)
	case s.Binding != (s.ID != 0):
		return enrollmentSlot{}, fmt.Errorf("%w: a registration names no identity, a binding proposal names its identity", ErrEnrollment)
	}
	if err := thisKey(b, s.Registration); err != nil {
		return enrollmentSlot{}, err
	}
	raw, err := types.Cbor.Marshal(s)
	if err != nil {
		return enrollmentSlot{}, err
	}
	kind := []byte{0}
	if s.Binding {
		kind[0] = 1
	}
	// one statement per (sender, identity) nonce of the registry
	key := slotKey(EnrollRegistration, kind, s.Network[:], s.ChainID[:], s.Registry[:], s.Sender[:], u64(s.ID), u64(s.Registration.Nonce))
	digest := vrregistration.RegistrationDigest(s.Binding, s.Network, s.ChainID, s.Registry, s.Sender, s.ID, s.Registration.Schema())
	return enrollmentSlot{kind: EnrollRegistration, key: key, statement: raw, digest: digest}, nil
}

func (s CustodyRegisterEnrollment) slot(b Binding) (enrollmentSlot, error) {
	if !nonzeroWord(s.Network) || !nonzeroWord(s.ChainID) || s.Custody == [20]byte{} || s.Owner == [20]byte{} || s.Withdrawal == [20]byte{} {
		return enrollmentSlot{}, fmt.Errorf("%w: an incomplete custody registration (network, chain, custody, owner and withdrawal are required)", ErrEnrollment)
	}
	if len(b.Key) != 33 {
		return enrollmentSlot{}, fmt.Errorf("%w: custody registers a 33-byte root key", ErrEnrollment)
	}
	raw, err := types.Cbor.Marshal(s)
	if err != nil {
		return enrollmentSlot{}, err
	}
	// one statement per owner nonce of the custody contract
	key := slotKey(EnrollCustodyRegister, s.Network[:], s.ChainID[:], s.Custody[:], s.Owner[:], u64(s.Nonce))
	digest := vrregistration.CustodyRegisterDigest(s.Network, s.ChainID, s.Custody, s.Owner, s.Withdrawal, b.Key, s.Nonce)
	return enrollmentSlot{kind: EnrollCustodyRegister, key: key, statement: raw, digest: digest}, nil
}

// ParseEnrollmentKind is the kind String names.
func ParseEnrollmentKind(s string) (EnrollmentKind, error) {
	for _, k := range []EnrollmentKind{EnrollStanding, EnrollRegistration, EnrollCustodyRegister} {
		if k.String() == s {
			return k, nil
		}
	}
	return 0, fmt.Errorf("%w: kind %q", ErrEnrollment, s)
}

// KindOf is the kind of a statement.
func KindOf(e Enrollment) EnrollmentKind {
	switch e.(type) {
	case StandingEnrollment, *StandingEnrollment:
		return EnrollStanding
	case RegistrationEnrollment, *RegistrationEnrollment:
		return EnrollRegistration
	case CustodyRegisterEnrollment, *CustodyRegisterEnrollment:
		return EnrollCustodyRegister
	}
	return 0
}

// EncodeEnrollment is a statement's canonical encoding, as an enrollment request carries it.
func EncodeEnrollment(e Enrollment) ([]byte, error) {
	if KindOf(e) == 0 {
		return nil, fmt.Errorf("%w: no statement", ErrEnrollment)
	}
	return types.Cbor.Marshal(e)
}

// DecodeEnrollment decodes a statement of kind from its canonical encoding; an encoding that is not exactly the canonical one is refused.
func DecodeEnrollment(kind EnrollmentKind, raw []byte) (Enrollment, error) {
	var e Enrollment
	var err error
	switch kind {
	case EnrollStanding:
		var s StandingEnrollment
		err = types.Cbor.Unmarshal(raw, &s)
		e = s
	case EnrollRegistration:
		var s RegistrationEnrollment
		err = types.Cbor.Unmarshal(raw, &s)
		e = s
	case EnrollCustodyRegister:
		var s CustodyRegisterEnrollment
		err = types.Cbor.Unmarshal(raw, &s)
		e = s
	default:
		return nil, fmt.Errorf("%w: kind %d", ErrEnrollment, kind)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s statement: %w", ErrEnrollment, kind, err)
	}
	again, err := types.Cbor.Marshal(e)
	if err != nil || !bytes.Equal(again, raw) {
		return nil, fmt.Errorf("%w: a non-canonical %s statement", ErrEnrollment, kind)
	}
	return e, nil
}

// EnrollmentDigest checks a statement against a custody binding as SignEnrollment does and returns the contract digest the key signs for it.
func EnrollmentDigest(b Binding, e Enrollment) ([32]byte, error) {
	if e == nil {
		return [32]byte{}, fmt.Errorf("%w: no statement", ErrEnrollment)
	}
	s, err := e.slot(b)
	return s.digest, err
}

// EnrollmentRecord is one enrollment decision: the statement reserved at its slot, the digest the key signs, and the signature once it is
// made (empty while only reserved).
type EnrollmentRecord struct {
	_         struct{} `cbor:",toarray"`
	Kind      EnrollmentKind
	Statement []byte
	Digest    [32]byte
	Signature []byte
	Session   uint64
}

func enrollmentKey(kind EnrollmentKind, slot [32]byte) []byte {
	return append([]byte{byte(kind)}, slot[:]...)
}

func readEnrollment(tx *bbolt.Tx, key []byte) (r EnrollmentRecord, ok bool, err error) {
	raw := tx.Bucket(bucketEnrollments).Get(key)
	if raw == nil {
		return r, false, nil
	}
	if err := types.Cbor.Unmarshal(raw, &r); err != nil {
		return r, false, fmt.Errorf("%w: enrollment record: %w", ErrCorrupt, err)
	}
	return r, true, nil
}

// SignEnrollment makes this key's proof of an enrollment statement in the contracts' format (65 bytes r || s || v over the digest, low s, v
// 27 or 28). The slot is reserved with the statement before the key signs, the signature is recorded before it is returned, and the same
// statement again gets the recorded signature back; another statement at a reserved slot is refused. Transferred or faulted custody signs
// nothing.
func (j *Journal) SignEnrollment(e Enrollment) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: no statement", ErrEnrollment)
	}
	j.sections.RLock() // a transfer out or a close waits for the signature, and none starts while one runs
	defer j.sections.RUnlock()
	h, err := j.Header()
	if err != nil {
		return nil, err
	}
	s, err := e.slot(h.Binding)
	if err != nil {
		return nil, err
	}
	key := enrollmentKey(s.kind, s.key)
	var recorded []byte
	// reserve: the slot holds this statement before anything is signed
	if err := j.write(func(h Header) error { return h.Usable() }, func(tx *bbolt.Tx, h *Header) error {
		cur, ok, err := readEnrollment(tx, key)
		if err != nil {
			return err
		}
		if ok {
			if cur.Kind != s.kind || !bytes.Equal(cur.Statement, s.statement) || cur.Digest != s.digest {
				return fmt.Errorf("%w: the %s slot holds another statement", ErrDecisionConflict, s.kind)
			}
			if len(cur.Signature) != 0 {
				recorded = cur.Signature
			}
			return errNoChange
		}
		raw, err := types.Cbor.Marshal(EnrollmentRecord{Kind: s.kind, Statement: s.statement, Digest: s.digest, Session: h.Session})
		if err != nil {
			return err
		}
		return tx.Bucket(bucketEnrollments).Put(key, raw)
	}); err != nil && !errors.Is(err, errNoChange) {
		return nil, err
	}
	if recorded != nil {
		return bytes.Clone(recorded), nil
	}
	sig, err := j.key.SignHash(s.digest[:])
	if err != nil {
		return nil, err
	}
	if len(sig) != 65 || sig[64] > 1 {
		return nil, fmt.Errorf("%w: the key's signature is not a recoverable secp256k1 signature", ErrCorrupt)
	}
	sig[64] += 27
	if err := checkLowS(sig); err != nil {
		return nil, err
	}
	// record: the signature is on disk before it is returned
	if err := j.write(func(h Header) error { return h.Usable() }, func(tx *bbolt.Tx, h *Header) error {
		cur, ok, err := readEnrollment(tx, key)
		if err != nil {
			return err
		}
		if !ok || cur.Kind != s.kind || !bytes.Equal(cur.Statement, s.statement) {
			return fmt.Errorf("%w: the %s slot's reservation changed while it was signed", ErrDecisionConflict, s.kind)
		}
		if len(cur.Signature) != 0 {
			sig = cur.Signature // a concurrent call recorded first: that one is the signature
			return errNoChange
		}
		cur.Signature = sig
		raw, err := types.Cbor.Marshal(cur)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketEnrollments).Put(key, raw)
	}); err != nil && !errors.Is(err, errNoChange) {
		return nil, err
	}
	return bytes.Clone(sig), nil
}

var secp256k1HalfN = new(big.Int).Rsh(new(big.Int).SetBytes([]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
	0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41}), 1)

// checkLowS refuses a high-s signature, which the contracts refuse (KeyLib.verify).
func checkLowS(sig []byte) error {
	if new(big.Int).SetBytes(sig[32:64]).Cmp(secp256k1HalfN) > 0 {
		return fmt.Errorf("%w: a high-s signature", ErrCorrupt)
	}
	return nil
}

// Enrollments lists the journal's enrollment decisions.
func (j *Journal) Enrollments() ([]EnrollmentRecord, error) {
	var out []EnrollmentRecord
	err := j.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketEnrollments).ForEach(func(k, v []byte) error {
			var r EnrollmentRecord
			if err := types.Cbor.Unmarshal(v, &r); err != nil {
				return fmt.Errorf("%w: enrollment record: %w", ErrCorrupt, err)
			}
			out = append(out, r)
			return nil
		})
	})
	return out, err
}
