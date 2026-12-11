package signerjournal

import (
	"bytes"
	"testing"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
)

func peerID(t *testing.T) string {
	t.Helper()
	_, pub, err := p2pcrypto.GenerateSecp256k1Key(nil)
	require.NoError(t, err)
	id, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)
	return id.String()
}

// newEnrollmentCustody is a first-use custody whose node id is a peer id, as enrollment statements carry it; the gate stays off.
func newEnrollmentCustody(t *testing.T) (*Journal, string, Binding) {
	t.Helper()
	dir := t.TempDir()
	_, err := InitHome(dir)
	require.NoError(t, err)
	b := Binding{Network: 3, Generation: [32]byte{1, 2, 3}, NodeID: peerID(t)}
	j, err := CreateFirstUse(dir, b, FirstUse{Statement: []byte("fresh key, held exclusively"), Epoch: 1})
	require.NoError(t, err)
	b.Key = j.PublicKey()
	require.Len(t, b.Key, 33)
	return j, dir, b
}

func testRegistration(t *testing.T, b Binding, nonce uint64) vrregistration.Registration {
	_, evm, err := p2pcrypto.GenerateSecp256k1Key(nil)
	require.NoError(t, err)
	evmPub, err := evm.Raw()
	require.NoError(t, err)
	r := vrregistration.Registration{RootNodeID: b.NodeID, RootKey: b.Key, EVMNodeID: peerID(t), EVMKey: evmPub, Payee: [20]byte{0xaa}, Nonce: nonce}
	require.NoError(t, r.ValidShape())
	return r
}

func testDeployment(b Binding) vrregistration.StandingDeployment {
	return vrregistration.StandingDeployment{RootNetwork: uint64(b.Network), RootGenesis: vrword.Word{7}, Network: vrword.Word{8}, ChainID: vrword.U64(1234),
		Registry: [20]byte{0x11}, Custody: [20]byte{0x22}, Election: [20]byte{0x33}}
}

func standingAt(t *testing.T, b Binding, version, nonce uint64, action vrregistration.StandingAction) StandingEnrollment {
	return StandingOf(testDeployment(b), vrregistration.StandingOffer{Owner: [20]byte{0x44}, ID: 5, CustodyGeneration: 1, Version: version, Nonce: nonce, Action: action},
		testRegistration(t, b, nonce))
}

// verifyContractProof checks a proof as the contracts do (KeyLib.verify): r || s || v over the digest itself, v 27 or 28, recovering key.
func verifyContractProof(t *testing.T, digest [32]byte, key, sig []byte) {
	t.Helper()
	require.Len(t, sig, 65)
	require.Contains(t, []byte{27, 28}, sig[64])
	pub, _, err := dcrecdsa.RecoverCompact(append([]byte{sig[64]}, sig[:64]...), digest[:])
	require.NoError(t, err)
	require.Equal(t, key, pub.SerializeCompressed())
	require.NoError(t, checkLowS(sig))
}

// Each statement's digest is rebuilt from its typed fields with the contract's own domain: the proof verifies against the digest the
// contract computes, and the three kinds never share a digest.
func TestEnrollmentSignsTheContractDigestRebuiltFromTypedFields(t *testing.T) {
	j, _, b := newEnrollmentCustody(t)
	defer j.Close()
	st := standingAt(t, b, 1, 0, vrregistration.StandingEnroll)
	reg := RegistrationEnrollment{Network: vrword.Word{8}, ChainID: vrword.U64(1234), Registry: [20]byte{0x11}, Sender: [20]byte{0x44}, Registration: RegistrationOf(testRegistration(t, b, 3))}
	cr := CustodyRegisterEnrollment{Network: vrword.Word{8}, ChainID: vrword.U64(1234), Custody: [20]byte{0x22}, Owner: [20]byte{0x44}, Withdrawal: [20]byte{0x55}, Nonce: 2}
	want := map[EnrollmentKind][32]byte{
		EnrollStanding: vrregistration.StandingDigest(testDeployment(b), vrregistration.StandingOffer{Owner: [20]byte{0x44}, ID: 5, CustodyGeneration: 1, Version: 1,
			Action: vrregistration.StandingEnroll}, st.Registration.Schema()),
		EnrollRegistration:    vrregistration.RegistrationDigest(false, reg.Network, reg.ChainID, reg.Registry, reg.Sender, 0, reg.Registration.Schema()),
		EnrollCustodyRegister: vrregistration.CustodyRegisterDigest(cr.Network, cr.ChainID, cr.Custody, cr.Owner, cr.Withdrawal, b.Key, cr.Nonce),
	}
	seen := map[[32]byte]bool{}
	for _, e := range []Enrollment{st, reg, cr} {
		d, err := EnrollmentDigest(b, e)
		require.NoError(t, err)
		require.Equal(t, want[KindOf(e)], d)
		require.False(t, seen[d], "two kinds share a digest")
		seen[d] = true
		sig, err := j.SignEnrollment(e)
		require.NoError(t, err)
		verifyContractProof(t, d, b.Key, sig)
	}
	// the custody registration digest names the fenced key itself: a statement cannot name another key
	other := cr
	other.Nonce = 3
	d, err := EnrollmentDigest(b, other)
	require.NoError(t, err)
	require.Equal(t, vrregistration.CustodyRegisterDigest(cr.Network, cr.ChainID, cr.Custody, cr.Owner, cr.Withdrawal, b.Key, 3), d)
	// the request's canonical encoding round-trips, and a re-encoded (non-canonical) one is refused
	raw, err := EncodeEnrollment(st)
	require.NoError(t, err)
	back, err := DecodeEnrollment(EnrollStanding, raw)
	require.NoError(t, err)
	require.Equal(t, st, back)
	_, err = DecodeEnrollment(EnrollRegistration, raw)
	require.ErrorIs(t, err, ErrEnrollment)
	_, err = DecodeEnrollment(EnrollStanding, append(bytes.Clone(raw), 0))
	require.ErrorIs(t, err, ErrEnrollment)
}

// A statement that names another root node, key or network, or whose fields do not hold together, is refused before anything is
// recorded or signed.
func TestEnrollmentRefusesMismatchedFields(t *testing.T) {
	j, _, b := newEnrollmentCustody(t)
	defer j.Close()
	other, _, _ := newEnrollmentCustody(t)
	defer other.Close()
	base := standingAt(t, b, 1, 0, vrregistration.StandingEnroll)
	cases := map[string]func(s *StandingEnrollment){
		"another root key":        func(s *StandingEnrollment) { s.Registration.RootKey = other.PublicKey() },
		"another root node":       func(s *StandingEnrollment) { s.Registration.RootNodeID = peerID(t) },
		"another root network":    func(s *StandingEnrollment) { s.Deployment.RootNetwork++ },
		"the nonce of no offer":   func(s *StandingEnrollment) { s.Registration.Nonce = 9 },
		"no identity":             func(s *StandingEnrollment) { s.Offer.ID = 0 },
		"no binding version":      func(s *StandingEnrollment) { s.Offer.Version = 0 },
		"an unknown action":       func(s *StandingEnrollment) { s.Offer.Action = 9 },
		"no registry":             func(s *StandingEnrollment) { s.Deployment.Registry = [20]byte{} },
		"the EVM key as the root": func(s *StandingEnrollment) { s.Registration.EVMKey = s.Registration.RootKey },
	}
	for name, change := range cases {
		s := base
		s.Registration.RootKey = bytes.Clone(base.Registration.RootKey)
		change(&s)
		_, err := j.SignEnrollment(s)
		require.ErrorIs(t, err, ErrEnrollment, name)
	}
	reg := RegistrationEnrollment{Network: vrword.Word{8}, ChainID: vrword.U64(1234), Registry: [20]byte{0x11}, Sender: [20]byte{0x44}, Registration: RegistrationOf(testRegistration(t, b, 0))}
	bad := reg
	bad.Binding = true // a binding proposal names its identity
	_, err := j.SignEnrollment(bad)
	require.ErrorIs(t, err, ErrEnrollment)
	bad = reg
	bad.ID = 4 // a registration names none
	_, err = j.SignEnrollment(bad)
	require.ErrorIs(t, err, ErrEnrollment)
	_, err = j.SignEnrollment(CustodyRegisterEnrollment{Network: vrword.Word{8}, ChainID: vrword.U64(1234), Custody: [20]byte{0x22}, Owner: [20]byte{0x44}})
	require.ErrorIs(t, err, ErrEnrollment) // no withdrawal
	_, err = j.SignEnrollment(nil)
	require.ErrorIs(t, err, ErrEnrollment)
	recs, err := j.Enrollments()
	require.NoError(t, err)
	require.Empty(t, recs, "a refused statement left a record")
}

// The same statement again gets the recorded signature back, also after a restart; another statement at the same slot is refused; the
// next slot (a later binding version, as a returning key's replace or resume offer) signs.
func TestEnrollmentRetryReturnsTheRecordedSignature(t *testing.T) {
	j, dir, b := newEnrollmentCustody(t)
	st := standingAt(t, b, 1, 0, vrregistration.StandingEnroll)
	sig, err := j.SignEnrollment(st)
	require.NoError(t, err)
	again, err := j.SignEnrollment(st)
	require.NoError(t, err)
	require.Equal(t, sig, again)
	require.NoError(t, j.Close())

	j, err = Open(dir, b)
	require.NoError(t, err)
	defer j.Close()
	again, err = j.SignEnrollment(st)
	require.NoError(t, err)
	require.Equal(t, sig, again)
	// another binding at the same version: refused
	conflict := standingAt(t, b, 1, 0, vrregistration.StandingEnroll)
	_, err = j.SignEnrollment(conflict)
	require.ErrorIs(t, err, ErrDecisionConflict)
	// the next binding version (a replace after a recovery, a resume): signs
	next := standingAt(t, b, 2, 1, vrregistration.StandingReplace)
	sig2, err := j.SignEnrollment(next)
	require.NoError(t, err)
	require.NotEqual(t, sig, sig2)
	recs, err := j.Enrollments()
	require.NoError(t, err)
	require.Len(t, recs, 2)
	for _, r := range recs {
		require.Equal(t, EnrollStanding, r.Kind)
		require.Len(t, r.Signature, 65)
	}
}

// A reservation without its signature (a crash between reserving and recording) blocks other statements at its slot; the same statement
// completes it.
func TestEnrollmentReservationHoldsTheSlot(t *testing.T) {
	j, _, b := newEnrollmentCustody(t)
	defer j.Close()
	st := standingAt(t, b, 1, 0, vrregistration.StandingEnroll)
	s, err := st.slot(b)
	require.NoError(t, err)
	require.NoError(t, j.write(nil, func(tx *bbolt.Tx, h *Header) error {
		raw, err := types.Cbor.Marshal(EnrollmentRecord{Kind: s.kind, Statement: s.statement, Digest: s.digest, Session: h.Session})
		if err != nil {
			return err
		}
		return tx.Bucket(bucketEnrollments).Put(enrollmentKey(s.kind, s.key), raw)
	}))
	_, err = j.SignEnrollment(standingAt(t, b, 1, 0, vrregistration.StandingEnroll))
	require.ErrorIs(t, err, ErrDecisionConflict)
	sig, err := j.SignEnrollment(st)
	require.NoError(t, err)
	verifyContractProof(t, s.digest, b.Key, sig)
}

// Custody that was transferred out signs no enrollment statement; the destination continues with the records, so a retry there gets the
// recorded signature and another statement at a recorded slot is refused. Faulted custody signs nothing either.
func TestEnrollmentAfterTransferAndFault(t *testing.T) {
	j, dir, b := newEnrollmentCustody(t)
	st := standingAt(t, b, 1, 0, vrregistration.StandingEnroll)
	sig, err := j.SignEnrollment(st)
	require.NoError(t, err)
	require.NoError(t, j.Close())

	dest := t.TempDir()
	destID, err := prepareDest(dest)
	require.NoError(t, err)
	pkg, err := ExportTransfer(dir, b, destID)
	require.NoError(t, err)
	_, err = Open(dir, b)
	require.ErrorIs(t, err, ErrTransferred)

	j2, err := Import(dest, pkg, b)
	require.NoError(t, err)
	again, err := j2.SignEnrollment(st)
	require.NoError(t, err)
	require.Equal(t, sig, again)
	_, err = j2.SignEnrollment(standingAt(t, b, 1, 0, vrregistration.StandingEnroll))
	require.ErrorIs(t, err, ErrDecisionConflict)

	require.NoError(t, j2.Fault("twin"))
	_, err = j2.SignEnrollment(standingAt(t, b, 2, 1, vrregistration.StandingResume))
	require.ErrorIs(t, err, ErrFaulted)
	_, err = j2.SignEnrollment(st)
	require.ErrorIs(t, err, ErrFaulted)
	require.NoError(t, j2.Close())
}

// A format-2 journal (before enrollment decisions) is upgraded when it is opened: it gains an empty set and keeps its write position.
func TestFormatTwoJournalIsUpgraded(t *testing.T) {
	j, dir, b := newEnrollmentCustody(t)
	require.NoError(t, j.Close())
	db, err := bbolt.Open(journalPath(dir), 0o600, nil)
	require.NoError(t, err)
	var seq uint64
	require.NoError(t, db.Update(func(tx *bbolt.Tx) error {
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		seq = h.Seq
		h.Version = formatVersionNoEnrollments
		if err := tx.DeleteBucket(bucketEnrollments); err != nil {
			return err
		}
		return writeHeader(tx, h)
	}))
	require.NoError(t, db.Close())
	h, err := ReadHeader(dir)
	require.NoError(t, err)
	require.EqualValues(t, formatVersionNoEnrollments, h.Version)

	j, err = Open(dir, b)
	require.NoError(t, err)
	defer j.Close()
	h, err = j.Header()
	require.NoError(t, err)
	require.EqualValues(t, formatVersion, h.Version)
	require.Equal(t, seq+1, h.Seq) // the open's session advance only
	_, err = j.SignEnrollment(standingAt(t, b, 1, 0, vrregistration.StandingEnroll))
	require.NoError(t, err)
}
