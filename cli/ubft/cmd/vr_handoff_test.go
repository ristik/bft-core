package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/pos/reject"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/root"
	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// fixtureOperator is a root's operator surface over the protocol fixture: the intent it derives, the body of an assembled candidate, and
// the certificate check SubmitVRCertificate runs (vrschedule.VerifyPlan).
type fixtureOperator struct {
	f    *vrhandofffix.Fixture
	d    vrschedule.Derived
	keys map[string][]byte
	held []vrschedule.PreparePlan
}

func (o *fixtureOperator) VRIntent() (vrroot.VRIntentView, error) {
	ids := make([]string, 0, len(o.keys))
	for id := range o.keys {
		ids = append(ids, id)
	}
	order := vrhandoff.AssemblerOrder(o.d.Digest, ids)
	return vrroot.VRIntentView{Intent: o.d.Intent, Digest: o.d.Digest, RootEpoch: o.d.RootEpoch, Incumbents: order, Assembler: order[0]}, nil
}

func (o *fixtureOperator) VRBody(candidate []byte) (q3format.BodyV3, []byte, error) {
	if _, err := vrhandoff.VerifyAssembly(o.d.Intent, vrhandoff.Assembly{IntentDigest: o.d.Digest[:], Candidate: candidate}); err != nil {
		return q3format.BodyV3{}, nil, err
	}
	b, err := vrhandoff.DeriveBody(o.d.Intent, o.d.RootEpoch, sha256.Sum256(candidate), o.d.Body)
	if err != nil {
		return b, nil, err
	}
	_, tb, err := vrhandoff.TrustBase(o.d.Intent, o.d.RootEpoch)
	return b, tb, err
}

func (o *fixtureOperator) SubmitVRCertificate(c handoffview.ViewCertificate) error {
	p, err := vrschedule.VerifyPlan(o.d, o.keys, 0, c)
	if err != nil {
		return err
	}
	o.held = append(o.held, p)
	return nil
}

func (o *fixtureOperator) OfferVRMessage(vrschedule.Message) error { return nil }

func (o *fixtureOperator) VRMemberStatus() vrroot.VRMemberStatus {
	return vrroot.VRMemberStatus{State: "ready"}
}

func (o *fixtureOperator) VRStage(uint64) (vrschedule.StageSet, [32]byte, error) {
	return vrschedule.StageSet{}, o.d.Digest, nil
}

// The operator endpoints and the development harness end to end: the harness reads the intent, signs every successor's PoP, the view's
// assembly and every readiness over the body the root derives, and every root admits the certificate it delivers.
func TestTheVRHandoffEndpointsAndTheHarness(t *testing.T) {
	f := vrhandofffix.New(t)
	in, d := f.Intent()
	keys, _ := f.Incumbents()
	op := &fixtureOperator{f: f, d: vrschedule.Derived{VRIntent: storage.VRIntent{Digest: d, AnchorRound: in.AnchorRound}, Intent: in, RootEpoch: f.RC.RootEpoch,
		Body: f.BC}, keys: keys}
	mux := http.NewServeMux()
	registerVRHandoffRoutes(mux, op)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rootKeys, evmKeys := map[string]abcrypto.Signer{}, map[string]abcrypto.Signer{}
	for _, m := range f.Members {
		rootKeys[m.Root], evmKeys[m.EVM] = m.RK.Signer, m.EK.Signer
	}
	var out bytes.Buffer
	require.NoError(t, vrDrive(vrClient{http: &http.Client{Timeout: 10 * time.Second}}, []string{srv.URL, srv.URL}, rootKeys, evmKeys, 0, &out))
	require.Len(t, op.held, 2, "both roots admitted the certificate")
	require.Contains(t, out.String(), `"view": 0`)

	// a key the harness lacks refuses before anything is sent
	delete(evmKeys, f.J[0].EVMNodeID)
	require.ErrorIs(t, vrDrive(vrClient{http: http.DefaultClient}, []string{srv.URL}, rootKeys, evmKeys, 0, &out), ErrVRHandoffCmd)
	require.Len(t, op.held, 2)

	// a malformed certificate is a bad request
	resp, err := http.Post(srv.URL+"/api/v1/vr/certificate", "application/json", bytes.NewReader([]byte(`{"certificate":"0x00"}`)))
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	_ = resp.Body.Close()
}

// serviceOperator is a root's operator surface over a real protocol service: messages are judged by it, the stage set is its own.
type serviceOperator struct {
	fixtureOperator
	svc *vrschedule.Service
}

func (o *serviceOperator) OfferVRMessage(m vrschedule.Message) error {
	_, _, err := o.svc.Offer("operator", m)
	return err
}

func (o *serviceOperator) VRStage(from uint64) (vrschedule.StageSet, [32]byte, error) {
	set, _ := o.svc.Stage(o.d.Digest, from)
	return set, o.d.Digest, nil
}

// `ubft vr-handoff drive` in its default protocol mode (review #1188): the harness plays the successor members through the staged protocol
// against two roots' services; the view's assembler root assembles from the proofs it is sent (its assembly reaches the other root as the
// peer protocol would carry it), the harness signs every readiness over that assembly, and both roots then hold a complete verified
// certificate whose Prepare they would plan.
func TestTheVRHandoffDriveProtocolMode(t *testing.T) {
	f := vrhandofffix.New(t)
	in, d := f.Intent()
	keys, ids := f.Incumbents()
	derived := vrschedule.Derived{VRIntent: storage.VRIntent{Digest: d, AnchorRound: in.AnchorRound}, Intent: in, RootEpoch: f.RC.RootEpoch, Body: f.BC}
	committed := vrschedule.Committed{Derived: derived, Derivable: true, Incumbents: keys, K: f.K}
	assembler := vrhandoff.Assembler(d, ids, 0)
	var other *vrschedule.Service
	var signer abcrypto.Signer
	for _, m := range f.Members {
		if m.Root == assembler {
			signer = m.RK.Signer
		}
	}
	require.NotNil(t, signer)
	first := vrschedule.NewService(vrschedule.ServiceConfig{Self: assembler, Signer: signer, Send: func(m vrschedule.Message) { _, _, _ = other.Offer(assembler, m) }})
	other = vrschedule.NewService(vrschedule.ServiceConfig{Self: "another root"})
	first.Update(committed)
	other.Update(committed)
	var urls []string
	for _, s := range []*vrschedule.Service{first, other} {
		op := &serviceOperator{fixtureOperator: fixtureOperator{f: f, d: derived, keys: keys}, svc: s}
		mux := http.NewServeMux()
		registerVRHandoffRoutes(mux, op)
		srv := httptest.NewServer(mux)
		defer srv.Close()
		urls = append(urls, srv.URL)
	}
	rootKeys, evmKeys := map[string]abcrypto.Signer{}, map[string]abcrypto.Signer{}
	for _, m := range f.Members {
		rootKeys[m.Root], evmKeys[m.EVM] = m.RK.Signer, m.EK.Signer
	}
	var out bytes.Buffer
	require.NoError(t, vrDriveProtocol(vrClient{http: &http.Client{Timeout: 10 * time.Second}}, urls, rootKeys, evmKeys, 5*time.Second, &out))
	require.Contains(t, out.String(), `"mode": "protocol"`)
	for i, s := range []*vrschedule.Service{first, other} {
		p, ok := s.Plan()
		require.True(t, ok, "root %d holds a complete verified certificate", i)
		require.Equal(t, d, p.Intent)
	}
}

func TestVRDriveCollectsAvailableKeysOnlyForTheQuorumProfile(t *testing.T) {
	f := vrhandofffix.New(t)
	in, digest := f.Intent()
	a := f.Assembly(in, digest, 0, f.PoPs(in))
	b, err := vrhandoff.DeriveBody(in, f.RC.RootEpoch, sha256.Sum256(a.Candidate), f.BC)
	require.NoError(t, err)
	_, signBytes, err := vrhandoff.TrustBase(in, f.RC.RootEpoch)
	require.NoError(t, err)
	keys := map[string]abcrypto.Signer{}
	for _, m := range f.J[1:] {
		keys[m.RootNodeID] = f.ByStaking(m.StakingID).RK.Signer
	}
	_, err = driveReadiness(in, a, b, f.J, signBytes, keys)
	require.ErrorIs(t, err, ErrVRHandoffCmd)
	b.Config.Revision, b.Config.VoteCodec = q3format.ConfigRevisionDerived, 4
	rs, err := driveReadiness(in, a, b, f.J, signBytes, keys)
	require.NoError(t, err)
	require.Len(t, rs, len(f.J)-1)
	require.NotContains(t, rs, f.J[0].RootNodeID)
}

type pinlessAuthority struct{ storage.VRStateAuthority }

// The VR handoff wiring of root-node run (review #1188 r2 N1, N2): a root outside VR mode is unchanged; a VR-mode root needs --pos-evm-rpc
// (it cannot execute a HandoffView or a Freeze v5 without the intent it derives through it) and gets the generation's deployment and pins;
// a root whose VR services are installed after the root side was wired (the wrong order against enableVRServices) is refused at startup.
func TestTheVRHandoffWiringInRootNodeRun(t *testing.T) {
	dep, pins, on, err := vrHandoffWiring(nil, "http://127.0.0.1:8545")
	require.NoError(t, err)
	require.False(t, on, "no VR services: not a VR-mode root, nothing is wired")
	require.Zero(t, dep)
	require.Zero(t, pins)
	require.NoError(t, checkVRHandoffWired(nil, false))

	want := vrstate.Pins{Registry: [20]byte{1}, RegistryCode: [32]byte{2}}
	reg := &storage.VRServices{Deployment: rootregistry.Deployment{RootNetwork: 3, ChainID: vrword.U64(7)}, State: vrstate.Authority{Pins: want}}
	_, _, on, err = vrHandoffWiring(reg, "")
	require.ErrorIs(t, err, ErrVRHandoffCmd, "a VR-mode root without an execution client fails at startup")
	require.False(t, on)

	dep, pins, on, err = vrHandoffWiring(reg, "http://127.0.0.1:8545")
	require.NoError(t, err)
	require.True(t, on)
	require.Equal(t, reg.Deployment, dep)
	require.Equal(t, want, pins)
	require.NoError(t, checkVRHandoffWired(reg, true))

	_, _, _, err = vrHandoffWiring(&storage.VRServices{State: pinlessAuthority{}}, "http://127.0.0.1:8545")
	require.ErrorIs(t, err, ErrVRHandoffCmd)

	// the wrong order: the root side was wired while no VR services were installed (it did nothing), then they were
	_, _, on, err = vrHandoffWiring(nil, "http://127.0.0.1:8545")
	require.NoError(t, err)
	require.ErrorIs(t, checkVRHandoffWired(reg, on), ErrVRHandoffCmd, "a VR-mode root whose root side is off does not start")
}

// A VR-mode root without its RejectResult v2 builder does not start (#1311): an abandoned output would freeze its root epochs for good.
func TestAVRModeRootNeedsItsRejectionBuilder(t *testing.T) {
	require.NoError(t, checkVRRejectionWired(nil, nil), "not a VR-mode root")
	reg := &storage.VRServices{}
	require.ErrorIs(t, checkVRRejectionWired(reg, nil), ErrVRHandoffCmd)
	b, err := posreject.New(posreject.Config{VR: &vrstate.Pins{Registry: [20]byte{1}, SealRegistry: [20]byte{2}},
		Proofs: func([32]byte) evmstate.ProofSource { return nil }})
	require.NoError(t, err)
	require.NoError(t, checkVRRejectionWired(reg, b))
	_, err = posreject.New(posreject.Config{VR: &vrstate.Pins{Registry: [20]byte{1}}, Proofs: func([32]byte) evmstate.ProofSource { return nil }})
	require.Error(t, err, "VR mode needs the pinned SealRegistry")
}

func TestVRHandoffWitnessWaitsForCertifiedProofState(t *testing.T) {
	f := vrhandofffix.New(t)
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode}
	registry, _ := vrhandofffix.OutputContracts(t, pins, f.Out.State, 1)
	members, err := vradmit.MembersOf(f.J)
	require.NoError(t, err)
	roster := vrword.Keccak([]byte("UNICITY_STANDING_ROSTER_V1"))
	for _, member := range members {
		id := vrword.U64(member.ID)
		digest := vrword.Keccak(id[:])
		registry.Storage[vrschema.OutputConsentSlot(f.R, member.ID)] = vrword.U64(1)
		registry.Storage[vrschema.StandingOfferSlot(member.ID, 1, 0)] = member.BindingRef()
		registry.Storage[vrschema.StandingOfferSlot(member.ID, 1, 1)] = digest
		roster = vrword.Keccak(roster[:], id[:], digest[:])
	}
	registry.Storage[vrschema.StandingRosterSlot(f.R)] = roster
	world := evmstatetest.NewWorld(t, registry)
	blockHash := [32]byte{0x39}

	for _, name := range []string{"ordinary", "standing"} {
		t.Run(name, func(t *testing.T) {
			client, proved := evmstatetest.ProofRPC(t, world, blockHash, func(attempt int32) bool { return attempt > 1 })
			var cfg vrroot.VRHandoffConfig
			setVRProofReaders(&cfg, vrschedule.RPC{Client: client, Pins: pins})
			require.False(t, cfg.Reader.(vrschedule.RPC).RetryMissingProofBlock)
			fetch := cfg.Witness
			if name == "standing" {
				fetch = func(ctx context.Context, hash, root [32]byte, result vrword.Word) ([]byte, error) {
					return cfg.StandingWitness(ctx, hash, root, result, f.J)
				}
			}

			raw, err := fetch(t.Context(), blockHash, world.Root(), f.R)
			require.NoError(t, err, "retry after the certified block becomes available for proofs")
			require.NotEmpty(t, raw)
			require.True(t, proved(vrschema.VRSlot(vrschema.SlotOpenOutput)))
			wrongRoot := world.Root()
			wrongRoot[0] ^= 1
			_, err = fetch(t.Context(), blockHash, wrongRoot, f.R)
			require.ErrorIs(t, err, evmstate.ErrProof)
		})
	}
}
