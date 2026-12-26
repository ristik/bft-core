package cmd

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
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
)

// fixtureOperator exposes the intent and derived body for operator RPC tests.
type fixtureOperator struct {
	d    vrschedule.Derived
	keys map[string][]byte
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

func (o *fixtureOperator) VRMemberStatus() vrroot.VRMemberStatus {
	return vrroot.VRMemberStatus{State: "ready"}
}

func (o *fixtureOperator) VRStage(uint64) (vrschedule.StageSet, [32]byte, error) {
	return vrschedule.StageSet{}, o.d.Digest, nil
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
