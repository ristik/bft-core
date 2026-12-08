package signingauthority

import (
	gocrypto "crypto"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	dcrsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/internal/testutils/signingfixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// standingRoot is the root network and genesis id of tb, the lineage a standing pin must name.
func standingRoot(t *testing.T, tb *types.RootTrustBaseV1) (uint64, vrword.Word) {
	t.Helper()
	id, err := tb.Hash(gocrypto.SHA256)
	require.NoError(t, err)
	return uint64(tb.NetworkID), vrword.Word(id)
}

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
	rootNetwork, rootGenesis := standingRoot(t, f.tb)
	depl := vrregistration.StandingDeployment{RootNetwork: rootNetwork, RootGenesis: rootGenesis, Network: vrword.Word(reg.Network),
		ChainID: vrword.Word(reg.ChainID), Registry: reg.Registry, Custody: [20]byte{0xc1}, Election: [20]byte{0xe1}}
	root := "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ"
	entry := StandingAuthorization{Owner: owner, ID: 4, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll, RootNodeID: root, RootKey: rk, Payee: payee}
	p := RegistrationPolicy{Deployment: reg}
	if standing {
		p.Standing, p.StandingAuthorized = &depl, []StandingAuthorization{entry}
	}
	a, err := New(f.enroll, trustStub{tb: f.tb}, WithLineage(f.tb, false), WithRegistrationPolicy(p))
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
	rootNetwork, rootGenesis := standingRoot(t, f.tb)
	good := vrregistration.StandingDeployment{RootNetwork: rootNetwork, RootGenesis: rootGenesis, Network: vrword.Word(reg.Network),
		ChainID: vrword.Word(reg.ChainID), Registry: reg.Registry}
	for name, mutate := range map[string]func(*vrregistration.StandingDeployment){
		"another root genesis (not the authority's lineage)": func(d *vrregistration.StandingDeployment) { d.RootGenesis[0] ^= 1 },
		"another root network (not the authority's lineage)": func(d *vrregistration.StandingDeployment) { d.RootNetwork++ },
		"another network":    func(d *vrregistration.StandingDeployment) { d.Network[0] ^= 1 },
		"another chain":      func(d *vrregistration.StandingDeployment) { d.ChainID = vrword.U64(4) },
		"another registry":   func(d *vrregistration.StandingDeployment) { d.Registry[0] ^= 1 },
		"no root genesis":    func(d *vrregistration.StandingDeployment) { d.RootGenesis = vrword.Word{} },
		"custody only (PoS)": func(d *vrregistration.StandingDeployment) { d.Custody = [20]byte{1} },
	} {
		d := good
		mutate(&d)
		_, err := New(f.enroll, trustStub{tb: f.tb}, WithLineage(f.tb, false), WithRegistrationPolicy(RegistrationPolicy{Deployment: reg, Standing: &d}))
		require.Error(t, err, name)
	}
	_, err := New(f.enroll, trustStub{tb: f.tb}, WithLineage(f.tb, false), WithRegistrationPolicy(RegistrationPolicy{Deployment: reg,
		StandingAuthorized: []StandingAuthorization{{ID: 1}}}))
	require.Error(t, err, "standing offers without a standing pin")
	_, err = New(f.enroll, trustStub{tb: f.tb}, WithRegistrationPolicy(RegistrationPolicy{Deployment: reg, Standing: &good}))
	require.ErrorIs(t, err, ErrRegistrationDeployment, "a standing pin needs the authority's own root lineage to compare with")
	a, err := New(f.enroll, trustStub{tb: f.tb}, WithLineage(f.tb, false), WithRegistrationPolicy(RegistrationPolicy{Deployment: reg, Standing: &good}))
	require.NoError(t, err)
	a.Close()
}

type preGenesisStanding struct {
	f       *fixture
	reg     RegistrationDeployment
	depl    vrregistration.StandingDeployment
	genesis StandingAuthorization
	later   StandingAuthorization
	record  string
}

func newPreGenesisStanding(t *testing.T) *preGenesisStanding {
	t.Helper()
	f := newFixture(t, 1)
	rootKey, err := dcrsecp.GeneratePrivateKey()
	require.NoError(t, err)
	reg := RegistrationDeployment{Network: vrword.Keccak([]byte("net")), ChainID: vrword.U64(3), Registry: [20]byte{0: 0xff, 19: 3}}
	rootNetwork, rootGenesis := standingRoot(t, f.tb)
	depl := vrregistration.StandingDeployment{RootNetwork: rootNetwork, RootGenesis: rootGenesis, Network: vrword.Word(reg.Network),
		ChainID: vrword.Word(reg.ChainID), Registry: reg.Registry, Custody: [20]byte{0xc1}, Election: [20]byte{0xe1}}
	genesis := StandingAuthorization{Owner: [20]byte{0xaa}, ID: 1, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll,
		RootNodeID: "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ", RootKey: rootKey.PubKey().SerializeCompressed(), Payee: [20]byte{0xbb}}
	later := genesis
	later.Version, later.Nonce, later.Action = 2, 1, vrregistration.StandingReplace
	return &preGenesisStanding{f: f, reg: reg, depl: depl, genesis: genesis, later: later, record: filepath.Join(t.TempDir(), "standing-genesis.json")}
}

// start is one authority lifetime in the fixture's directory: a fresh key, the same standing record.
func (p *preGenesisStanding) start(t *testing.T, authorized ...StandingAuthorization) (*Authority, []byte) {
	t.Helper()
	a, err := New(p.f.enroll, trustStub{tb: p.f.tb}, WithFencePending(), WithLineage(p.f.tb, false), WithStandingRecord(p.record),
		WithRegistrationPolicy(RegistrationPolicy{Deployment: p.reg, Standing: &p.depl, StandingAuthorized: authorized}))
	require.NoError(t, err)
	t.Cleanup(a.Close)
	pub, err := a.SigningPublicKey()
	require.NoError(t, err)
	return a, pub
}

func (p *preGenesisStanding) request(e StandingAuthorization, evmKey []byte) StandingRequest {
	return StandingRequest{
		Offer:        vrregistration.StandingOffer{Owner: e.Owner, ID: e.ID, CustodyGeneration: e.CustodyGeneration, Version: e.Version, Nonce: e.Nonce, Action: e.Action},
		Registration: vrregistration.Registration{RootNodeID: e.RootNodeID, RootKey: e.RootKey, EVMNodeID: testNodeID, EVMKey: evmKey, Payee: e.Payee},
	}
}

// Before its fence a pre-genesis authority signs the genesis offer (the execution genesis it would fence on commits to that signature) and
// nothing else: a later offer, even an authorized one, waits for the fence.
func TestPreGenesisAuthoritySignsOnlyTheGenesisStandingOffer(t *testing.T) {
	p := newPreGenesisStanding(t)
	a, pub := p.start(t, p.genesis, p.later)
	req := p.request(p.genesis, pub)
	sig, err := a.SignStanding(req)
	require.NoError(t, err)
	require.Equal(t, pub, recoverStanding(t, vrregistration.StandingDigest(p.depl, req.Offer, req.Registration), sig))
	again, err := a.SignStanding(req)
	require.NoError(t, err, "an identical retry is signed again")
	require.Equal(t, pub, recoverStanding(t, vrregistration.StandingDigest(p.depl, req.Offer, req.Registration), again))
	_, err = a.SignStanding(p.request(p.later, pub))
	require.ErrorIs(t, err, ErrFencePending)
	_, err = a.SignHandoffPoP(HandoffPoPRequest{})
	require.ErrorIs(t, err, ErrFencePending, "and the rest of the authority still waits")
}

// #1554 review: the pre-fence exception signs one genesis statement per authority directory, recorded before it is signed; a different one
// is refused also after a policy reload or a restart, and the exception closes for good once the fence exists.
func TestPreFenceStandingIsOneRecordedStatement(t *testing.T) {
	p := newPreGenesisStanding(t)
	other := p.genesis
	other.Payee = [20]byte{0xcc}
	a, pub := p.start(t, p.genesis, other)
	req := p.request(p.genesis, pub)

	// without a record nothing is signed before the fence
	noRecord, err := New(p.f.enroll, trustStub{tb: p.f.tb}, WithFencePending(), WithLineage(p.f.tb, false),
		WithRegistrationPolicy(RegistrationPolicy{Deployment: p.reg, Standing: &p.depl, StandingAuthorized: []StandingAuthorization{p.genesis}}))
	require.NoError(t, err)
	t.Cleanup(noRecord.Close)
	nrPub, err := noRecord.SigningPublicKey()
	require.NoError(t, err)
	_, err = noRecord.SignStanding(p.request(p.genesis, nrPub))
	require.ErrorIs(t, err, ErrFencePending)

	_, err = a.SignStanding(req)
	require.NoError(t, err)
	raw, err := os.ReadFile(p.record)
	require.NoError(t, err, "the statement is recorded")
	require.Contains(t, string(raw), standingGenesisRecordFormat)

	// a second, different (authorized) genesis binding for the same identity is refused
	_, err = a.SignStanding(p.request(other, pub))
	require.ErrorIs(t, err, ErrStandingGenesisRecorded)
	// a policy swap that authorizes only the other binding does not open it either
	require.NoError(t, a.ReloadStandingAuthorizations(p.depl, []StandingAuthorization{other}))
	_, err = a.SignStanding(p.request(other, pub))
	require.ErrorIs(t, err, ErrStandingGenesisRecorded, "a reloaded policy does not reopen the exception")

	// a restart (a new lifetime and key in the same directory) keeps the record: the other binding stays refused, and even the recorded
	// identity's statement is a different one now (another EVM key), so it is refused too
	a.Close()
	b, pubB := p.start(t, p.genesis, other)
	_, err = b.SignStanding(p.request(other, pubB))
	require.ErrorIs(t, err, ErrStandingGenesisRecorded)
	_, err = b.SignStanding(p.request(p.genesis, pubB))
	require.ErrorIs(t, err, ErrStandingGenesisRecorded, "the record names the statement, not the identity: another key is another statement")

	// the fence closes the exception durably; afterwards enroll v1/nonce 0 goes through the ordinary, fenced path (its authorization)
	require.NoError(t, b.ProvisionFence(fenceGate(nil, nil)))
	raw, err = os.ReadFile(p.record)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"closed":true`)
	sig, err := b.SignStanding(p.request(p.genesis, pubB))
	require.NoError(t, err, "after the fence the genesis-shaped offer is the ordinary authorized path")
	require.Equal(t, pubB, recoverStanding(t, vrregistration.StandingDigest(p.depl, p.request(p.genesis, pubB).Offer, p.request(p.genesis, pubB).Registration), sig))
	require.NoError(t, b.ReloadStandingAuthorizations(p.depl, []StandingAuthorization{p.later}))
	_, err = b.SignStanding(p.request(p.genesis, pubB))
	require.ErrorIs(t, err, ErrRegistrationUnauthorized, "and only for what the policy authorizes")

	// a later lifetime waiting for its fence again (a restore) finds the exception closed: not even the recorded statement is signed
	b.Close()
	c, pubC := p.start(t, p.genesis)
	_, err = c.SignStanding(p.request(p.genesis, pubC))
	require.ErrorIs(t, err, ErrStandingGenesisRecorded)
}

// A restart before the fence, with the same key material, is impossible (the key is per lifetime), so an identical retry is only ever one
// lifetime's: the record keeps it idempotent within the lifetime and refuses it in the next. An unreadable record stops the authority.
func TestStandingRecordThatIsNotARecordStopsTheAuthority(t *testing.T) {
	p := newPreGenesisStanding(t)
	require.NoError(t, os.WriteFile(p.record, []byte(`{"format":"something else"}`), 0o600))
	_, err := New(p.f.enroll, trustStub{tb: p.f.tb}, WithFencePending(), WithLineage(p.f.tb, false), WithStandingRecord(p.record),
		WithRegistrationPolicy(RegistrationPolicy{Deployment: p.reg, Standing: &p.depl}))
	require.Error(t, err)
}

// #1554 review round 2: the record is decided on under a lock at the moment of signing, so lifetimes that share the directory and are alive
// at the same time (a replacement started before the old one exits) cannot both sign: exactly one statement is signed.
func TestPreFenceStandingRecordIsOneDecisionAcrossLiveLifetimes(t *testing.T) {
	t.Run("racing lifetimes", func(t *testing.T) {
		for round := 0; round < 20; round++ {
			p := newPreGenesisStanding(t)
			const n = 4
			type lifetime struct {
				a   *Authority
				pub []byte
			}
			var ls []lifetime
			for range n {
				a, pub := p.start(t, p.genesis)
				ls = append(ls, lifetime{a, pub})
			}
			errs := make(chan error, n)
			var start sync.WaitGroup
			start.Add(1)
			for _, l := range ls {
				go func() {
					start.Wait()
					_, err := l.a.SignStanding(p.request(p.genesis, l.pub)) // each lifetime's own key: a different statement
					errs <- err
				}()
			}
			start.Done()
			signed := 0
			for range n {
				if err := <-errs; err == nil {
					signed++
				} else {
					require.ErrorIs(t, err, ErrStandingGenesisRecorded)
				}
			}
			require.Equal(t, 1, signed, "round %d", round)
		}
	})
	t.Run("a replacement started while the old lifetime is alive", func(t *testing.T) {
		p := newPreGenesisStanding(t)
		old, oldPub := p.start(t, p.genesis)
		replacement, newPub := p.start(t, p.genesis) // constructed before the old one records anything
		_, err := old.SignStanding(p.request(p.genesis, oldPub))
		require.NoError(t, err)
		_, err = replacement.SignStanding(p.request(p.genesis, newPub))
		require.ErrorIs(t, err, ErrStandingGenesisRecorded, "the replacement reads the record at signing, not at its start")
		_, err = old.SignStanding(p.request(p.genesis, oldPub))
		require.NoError(t, err, "the recorded statement is still the old lifetime's to retry")

		// the old lifetime's fence closes the exception for the live replacement too
		require.NoError(t, old.ProvisionFence(fenceGate(nil, nil)))
		_, err = old.SignStanding(p.request(p.genesis, oldPub))
		require.NoError(t, err, "fenced: the ordinary authorized path")
		third, thirdPub := p.start(t, p.genesis)
		_, err = third.SignStanding(p.request(p.genesis, thirdPub))
		require.ErrorIs(t, err, ErrStandingGenesisRecorded)
		raw, err := os.ReadFile(p.record)
		require.NoError(t, err)
		require.Contains(t, string(raw), `"closed":true`)
		require.Contains(t, string(raw), `"id":1`, "closing keeps the recorded statement")
	})
	t.Run("a held lock makes the decision wait, then fail closed", func(t *testing.T) {
		p := newPreGenesisStanding(t)
		a, pub := p.start(t, p.genesis)
		unlock, err := lockStandingRecord(p.record)
		require.NoError(t, err)
		defer unlock()
		was := standingRecordLockWait
		standingRecordLockWait = 100 * time.Millisecond
		t.Cleanup(func() { standingRecordLockWait = was })
		_, err = a.SignStanding(p.request(p.genesis, pub))
		require.ErrorContains(t, err, "locking the standing record")
		_, statErr := os.Stat(p.record)
		require.ErrorIs(t, statErr, os.ErrNotExist, "nothing was recorded or signed")
	})
}

// #1554 review round 3: a record whose rename is visible but whose directory sync failed is not relied on: the same-statement retry and the
// fence retry sync it first, and a sync failure refuses (no signature, no fence).
func TestStandingRecordIsDurableBeforeARetryReliesOnIt(t *testing.T) {
	was := standingSyncDir
	t.Cleanup(func() { standingSyncDir = was })
	failing := errors.New("injected directory sync failure")
	fail := func(string) error { return failing }

	p := newPreGenesisStanding(t)
	a, pub := p.start(t, p.genesis)
	req := p.request(p.genesis, pub)
	standingSyncDir = fail
	_, err := a.SignStanding(req)
	require.ErrorIs(t, err, failing, "the first signature waits for the durable record")
	_, err = os.Stat(p.record)
	require.NoError(t, err, "the renamed record is visible")
	_, err = a.SignStanding(req)
	require.ErrorIs(t, err, failing, "a retry does not rely on the visible, unsynced record")
	standingSyncDir = was
	sig, err := a.SignStanding(req)
	require.NoError(t, err, "once the sync succeeds the retry signs")
	require.Equal(t, pub, recoverStanding(t, vrregistration.StandingDigest(p.depl, req.Offer, req.Registration), sig))

	standingSyncDir = fail
	require.ErrorIs(t, a.ProvisionFence(fenceGate(nil, nil)), failing)
	raw, err := os.ReadFile(p.record)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"closed":true`, "the closure is visible")
	require.ErrorIs(t, a.ProvisionFence(fenceGate(nil, nil)), failing, "the fence retry does not rely on the unsynced closure")
	_, err = a.SignHandoffPoP(HandoffPoPRequest{})
	require.ErrorIs(t, err, ErrFencePending, "no fence while the closure is not durable")
	standingSyncDir = was
	require.NoError(t, a.ProvisionFence(fenceGate(nil, nil)))
}

// #1555 review: StandingReady answers what SignStanding enforces apart from the per-offer authorization (pin, action, a healthy and
// unretired key, the enrolled EVM node and key), signs and changes nothing, and refuses a faulted authority.
func TestStandingReadyIsWhatSignStandingEnforces(t *testing.T) {
	f := newStandingFixture(t, true)
	require.NoError(t, f.a.StandingReady(f.depl, f.req.Offer, f.req.Registration))
	unknownID := f.req.Offer
	unknownID.ID = 0
	require.NoError(t, f.a.StandingReady(f.depl, unknownID, f.req.Registration), "a fenced authority is ready before the id is known")
	require.NoError(t, f.a.ReloadStandingAuthorizations(f.depl, nil))
	require.NoError(t, f.a.StandingReady(f.depl, f.req.Offer, f.req.Registration), "the authorization is given right before signing")
	require.NoError(t, f.a.ReloadStandingAuthorizations(f.depl, []StandingAuthorization{f.entry}))
	require.NoError(t, f.a.StandingReady(f.depl, f.req.Offer, f.req.Registration))
	_, err := f.a.SignStanding(f.req)
	require.NoError(t, err, "a readiness check changes nothing: the authorization stays")

	other := f.depl
	other.RootGenesis = vrword.Keccak([]byte("another root genesis"))
	require.ErrorIs(t, f.a.StandingReady(other, f.req.Offer, f.req.Registration), ErrRegistrationDeployment)
	wrongKey := f.req.Registration
	k, err := dcrsecp.GeneratePrivateKey()
	require.NoError(t, err)
	wrongKey.EVMKey = k.PubKey().SerializeCompressed()
	require.ErrorIs(t, f.a.StandingReady(f.depl, f.req.Offer, wrongKey), ErrContextMismatch)
	// #1555 review round 3: the binding checks are SignStanding's own: a malformed binding is not ready, whatever the EVM identity
	for name, mutate := range map[string]func(*vrregistration.Registration){
		"empty root node":        func(r *vrregistration.Registration) { r.RootNodeID = "" },
		"root key off the curve": func(r *vrregistration.Registration) { r.RootKey = append([]byte{0x02}, make([]byte, 32)...) },
		"short root key":         func(r *vrregistration.Registration) { r.RootKey = r.RootKey[:20] },
	} {
		bad := f.req.Registration
		bad.RootKey = append([]byte(nil), bad.RootKey...)
		mutate(&bad)
		require.ErrorIs(t, f.a.StandingReady(f.depl, f.req.Offer, bad), ErrContextMismatch, name)
		_, err := f.a.SignStanding(StandingRequest{Offer: f.req.Offer, Registration: bad})
		require.Error(t, err, name)
	}
	pause := f.req.Offer
	pause.Action = vrregistration.StandingPause
	require.ErrorIs(t, f.a.StandingReady(f.depl, pause, f.req.Registration), ErrRegistrationDomain)
	g := newStandingFixture(t, false)
	require.ErrorIs(t, g.a.StandingReady(f.depl, g.req.Offer, g.req.Registration), ErrRegistrationUnauthorized)

	// a faulted authority keeps its key but signs nothing: not ready
	f.a.mu.Lock()
	f.a.state = healthFaulted
	f.a.mu.Unlock()
	require.ErrorIs(t, f.a.StandingReady(f.depl, f.req.Offer, f.req.Registration), ErrStateUntrusted)
	_, err = f.a.SignStanding(f.req)
	require.ErrorIs(t, err, ErrStateUntrusted)
}

// #1555 review: an authority waiting for its fence is ready only for a genesis-shaped offer while its standing record admits it: empty
// (also for an offer whose id is not known yet), or holding this very statement; never once the record is spent on another statement or
// closed, and never without a record.
func TestStandingReadyBeforeTheFenceFollowsTheRecord(t *testing.T) {
	p := newPreGenesisStanding(t)
	a, pub := p.start(t, p.genesis)
	req := p.request(p.genesis, pub)
	unknown := req.Offer
	unknown.ID = 0
	require.NoError(t, a.StandingReady(p.depl, req.Offer, req.Registration))
	require.NoError(t, a.StandingReady(p.depl, unknown, req.Registration))
	later := p.request(p.later, pub)
	require.ErrorIs(t, a.StandingReady(p.depl, later.Offer, later.Registration), ErrFencePending)
	_, err := os.Stat(p.record)
	require.True(t, os.IsNotExist(err), "a readiness check records nothing")

	_, err = a.SignStanding(req)
	require.NoError(t, err)
	require.NoError(t, a.StandingReady(p.depl, req.Offer, req.Registration), "the recorded statement's retry is ready")
	require.ErrorIs(t, a.StandingReady(p.depl, unknown, req.Registration), ErrStandingGenesisRecorded, "the exception is spent")
	another := req.Offer
	another.ID = 9
	require.ErrorIs(t, a.StandingReady(p.depl, another, req.Registration), ErrStandingGenesisRecorded)

	noRecord, err := New(p.f.enroll, trustStub{tb: p.f.tb}, WithFencePending(), WithLineage(p.f.tb, false),
		WithRegistrationPolicy(RegistrationPolicy{Deployment: p.reg, Standing: &p.depl}))
	require.NoError(t, err)
	t.Cleanup(noRecord.Close)
	nrPub, err := noRecord.SigningPublicKey()
	require.NoError(t, err)
	nr := p.request(p.genesis, nrPub)
	require.ErrorIs(t, noRecord.StandingReady(p.depl, nr.Offer, nr.Registration), ErrFencePending)

	// closed by a fence and back to waiting (a restore): nothing is ready
	require.NoError(t, a.ProvisionFence(fenceGate(nil, nil)))
	require.NoError(t, a.StandingReady(p.depl, later.Offer, later.Registration), "fenced: the ordinary path")
	a.Close()
	c, pubC := p.start(t)
	rc := p.request(p.genesis, pubC)
	require.ErrorIs(t, c.StandingReady(p.depl, rc.Offer, rc.Registration), ErrStandingGenesisRecorded)
}
