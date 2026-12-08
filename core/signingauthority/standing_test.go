package signingauthority

import (
	"testing"

	dcrsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/internal/testutils/signingfixture"
)

type standingFixture struct {
	a     *Authority
	pub   []byte
	depl  vrregistration.StandingDeployment
	req   StandingRequest
	entry StandingAuthorization
	reg   RegistrationDeployment
}

func newStandingFixture(t *testing.T, standing bool) *standingFixture {
	t.Helper()
	f := newFixture(t, 1)
	rootKey, err := dcrsecp.GeneratePrivateKey()
	require.NoError(t, err)
	rk := rootKey.PubKey().SerializeCompressed()
	owner, payee := [20]byte{0xaa, 1}, [20]byte{0xbb, 2}
	reg := RegistrationDeployment{Network: vrword.Keccak([]byte("net")), ChainID: vrword.U64(3), Registry: [20]byte{0: 0xff, 19: 3}}
	depl := vrregistration.StandingDeployment{RootNetwork: 3, RootGenesis: vrword.Keccak([]byte("root genesis")), Network: vrword.Word(reg.Network),
		ChainID: vrword.Word(reg.ChainID), Registry: reg.Registry, Custody: [20]byte{0xc1}, Election: [20]byte{0xe1}}
	root := "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ"
	entry := StandingAuthorization{Owner: owner, ID: 4, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll, RootNodeID: root, RootKey: rk, Payee: payee}
	p := RegistrationPolicy{Deployment: reg}
	if standing {
		p.Standing, p.StandingAuthorized = &depl, []StandingAuthorization{entry}
	}
	a, err := New(f.enroll, trustStub{tb: f.tb}, WithRegistrationPolicy(p))
	require.NoError(t, err)
	t.Cleanup(a.Close)
	pub, err := a.SigningPublicKey()
	require.NoError(t, err)
	req := StandingRequest{
		Offer:        vrregistration.StandingOffer{Owner: owner, ID: 4, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll},
		Registration: vrregistration.Registration{RootNodeID: root, RootKey: rk, EVMNodeID: testNodeID, EVMKey: pub, Payee: payee},
	}
	return &standingFixture{a: a, pub: pub, depl: depl, req: req, entry: entry, reg: reg}
}

func recoverStanding(t *testing.T, digest vrword.Word, sig []byte) []byte {
	t.Helper()
	require.Len(t, sig, 65)
	require.Contains(t, []byte{27, 28}, sig[64])
	got, err := signingfixture.RecoverPublicKey(digest[:], append(append([]byte(nil), sig[:64]...), sig[64]-27))
	require.NoError(t, err)
	return got
}

// The authority signs the statement it derived itself from its pinned standing deployment, and the registry's owner-style verification
// recovers its key from it.
func TestStandingSignatureIsTheStatementOfThePinnedDeployment(t *testing.T) {
	f := newStandingFixture(t, true)
	sig, err := f.a.SignStanding(f.req)
	require.NoError(t, err)
	digest := vrregistration.StandingDigest(f.depl, f.req.Offer, f.req.Registration)
	require.Equal(t, f.pub, recoverStanding(t, digest, sig))
	// the statement of another deployment (another root genesis: a replay onto another network) is not what was signed
	other := f.depl
	other.RootGenesis = vrword.Keccak([]byte("another root genesis"))
	d2 := vrregistration.StandingDigest(other, f.req.Offer, f.req.Registration)
	if got, err := signingfixture.RecoverPublicKey(d2[:], append(append([]byte(nil), sig[:64]...), sig[64]-27)); err == nil {
		require.NotEqual(t, f.pub, got)
	}
}

func TestStandingRefusals(t *testing.T) {
	f := newStandingFixture(t, true)
	other, err := dcrsecp.GeneratePrivateKey()
	require.NoError(t, err)
	for name, mutate := range map[string]func(*StandingRequest){
		"another version":     func(r *StandingRequest) { r.Offer.Version++ },
		"another nonce":       func(r *StandingRequest) { r.Offer.Nonce++ },
		"another generation":  func(r *StandingRequest) { r.Offer.CustodyGeneration++ },
		"another identity":    func(r *StandingRequest) { r.Offer.ID++ },
		"another owner":       func(r *StandingRequest) { r.Offer.Owner[0] ^= 1 },
		"another payee":       func(r *StandingRequest) { r.Registration.Payee[0] ^= 1 },
		"another root key":    func(r *StandingRequest) { r.Registration.RootKey = other.PubKey().SerializeCompressed() },
		"replace not enroll":  func(r *StandingRequest) { r.Offer.Action = vrregistration.StandingReplace },
		"pause is not signed": func(r *StandingRequest) { r.Offer.Action = vrregistration.StandingPause },
		"another EVM key":     func(r *StandingRequest) { r.Registration.EVMKey = other.PubKey().SerializeCompressed() },
		"another EVM node": func(r *StandingRequest) {
			r.Registration.EVMNodeID = "16Uiu2HAm2qoNCweXVbxXPHAQxdJnEPcYYCGRH9hLs9ZjU9yhdZh6"
		},
	} {
		req := f.req
		req.Registration.RootKey = append([]byte(nil), req.Registration.RootKey...)
		mutate(&req)
		_, err := f.a.SignStanding(req)
		require.Error(t, err, name)
	}
	// without a standing pin nothing is signed and nothing can be authorized
	g := newStandingFixture(t, false)
	_, err = g.a.SignStanding(g.req)
	require.ErrorIs(t, err, ErrRegistrationUnauthorized)
	require.ErrorIs(t, g.a.ReloadStandingAuthorizations(f.depl, []StandingAuthorization{f.entry}), ErrRegistrationUnauthorized)
}

// The reload replaces the list for the pinned deployment only; a registration reload keeps the standing list and pin.
func TestStandingReload(t *testing.T) {
	f := newStandingFixture(t, true)
	wrong := f.depl
	wrong.Custody[0] ^= 1
	require.ErrorIs(t, f.a.ReloadStandingAuthorizations(wrong, nil), ErrRegistrationDeployment)

	next := f.entry
	next.Version, next.Nonce, next.Action = 2, 1, vrregistration.StandingReplace
	require.NoError(t, f.a.ReloadStandingAuthorizations(f.depl, []StandingAuthorization{next}))
	_, err := f.a.SignStanding(f.req)
	require.ErrorIs(t, err, ErrRegistrationUnauthorized, "the replaced entry no longer authorizes")
	req := f.req
	req.Offer.Version, req.Offer.Nonce, req.Offer.Action = 2, 1, vrregistration.StandingReplace
	require.NoError(t, f.a.ReloadRegistrationAuthorizations(f.reg, nil))
	sig, err := f.a.SignStanding(req)
	require.NoError(t, err, "a registration reload keeps the standing list")
	require.Equal(t, f.pub, recoverStanding(t, vrregistration.StandingDigest(f.depl, req.Offer, req.Registration), sig))
}

func TestStandingPolicyPinIsTheRegistrationDeployment(t *testing.T) {
	f := newFixture(t, 1)
	reg := RegistrationDeployment{Network: vrword.Keccak([]byte("net")), ChainID: vrword.U64(3), Registry: [20]byte{0: 0xff, 19: 3}}
	good := vrregistration.StandingDeployment{RootNetwork: 3, RootGenesis: vrword.Keccak([]byte("g")), Network: vrword.Word(reg.Network),
		ChainID: vrword.Word(reg.ChainID), Registry: reg.Registry}
	for name, mutate := range map[string]func(*vrregistration.StandingDeployment){
		"another network":    func(d *vrregistration.StandingDeployment) { d.Network[0] ^= 1 },
		"another chain":      func(d *vrregistration.StandingDeployment) { d.ChainID = vrword.U64(4) },
		"another registry":   func(d *vrregistration.StandingDeployment) { d.Registry[0] ^= 1 },
		"no root genesis":    func(d *vrregistration.StandingDeployment) { d.RootGenesis = vrword.Word{} },
		"custody only (PoS)": func(d *vrregistration.StandingDeployment) { d.Custody = [20]byte{1} },
	} {
		d := good
		mutate(&d)
		_, err := New(f.enroll, trustStub{tb: f.tb}, WithRegistrationPolicy(RegistrationPolicy{Deployment: reg, Standing: &d}))
		require.Error(t, err, name)
	}
	_, err := New(f.enroll, trustStub{tb: f.tb}, WithRegistrationPolicy(RegistrationPolicy{Deployment: reg,
		StandingAuthorized: []StandingAuthorization{{ID: 1}}}))
	require.Error(t, err, "standing offers without a standing pin")
	a, err := New(f.enroll, trustStub{tb: f.tb}, WithRegistrationPolicy(RegistrationPolicy{Deployment: reg, Standing: &good}))
	require.NoError(t, err)
	a.Close()
}

// Before its fence a pre-genesis authority signs the genesis offer (the execution genesis it would fence on commits to that signature) and
// nothing else: a later offer, even an authorized one, waits for the fence.
func TestPreGenesisAuthoritySignsOnlyTheGenesisStandingOffer(t *testing.T) {
	f := newFixture(t, 1)
	rootKey, err := dcrsecp.GeneratePrivateKey()
	require.NoError(t, err)
	rk := rootKey.PubKey().SerializeCompressed()
	reg := RegistrationDeployment{Network: vrword.Keccak([]byte("net")), ChainID: vrword.U64(3), Registry: [20]byte{0: 0xff, 19: 3}}
	depl := vrregistration.StandingDeployment{RootNetwork: 3, RootGenesis: vrword.Keccak([]byte("g")), Network: vrword.Word(reg.Network),
		ChainID: vrword.Word(reg.ChainID), Registry: reg.Registry, Custody: [20]byte{0xc1}, Election: [20]byte{0xe1}}
	root := "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ"
	genesis := StandingAuthorization{Owner: [20]byte{0xaa}, ID: 1, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll,
		RootNodeID: root, RootKey: rk, Payee: [20]byte{0xbb}}
	later := genesis
	later.Version, later.Nonce, later.Action = 2, 1, vrregistration.StandingReplace
	a, err := New(f.enroll, trustStub{tb: f.tb}, WithFencePending(),
		WithRegistrationPolicy(RegistrationPolicy{Deployment: reg, Standing: &depl, StandingAuthorized: []StandingAuthorization{genesis, later}}))
	require.NoError(t, err)
	t.Cleanup(a.Close)
	pub, err := a.SigningPublicKey()
	require.NoError(t, err)
	req := StandingRequest{
		Offer:        vrregistration.StandingOffer{Owner: genesis.Owner, ID: 1, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll},
		Registration: vrregistration.Registration{RootNodeID: root, RootKey: rk, EVMNodeID: testNodeID, EVMKey: pub, Payee: genesis.Payee},
	}
	sig, err := a.SignStanding(req)
	require.NoError(t, err)
	require.Equal(t, pub, recoverStanding(t, vrregistration.StandingDigest(depl, req.Offer, req.Registration), sig))
	next := req
	next.Offer.Version, next.Offer.Nonce, next.Offer.Action = 2, 1, vrregistration.StandingReplace
	_, err = a.SignStanding(next)
	require.ErrorIs(t, err, ErrFencePending)
	_, err = a.SignHandoffPoP(HandoffPoPRequest{})
	require.ErrorIs(t, err, ErrFencePending, "and the rest of the authority still waits")
}
