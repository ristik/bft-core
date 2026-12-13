package vrroot

import (
	"bytes"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

// An unstaged bound view under production standing consent: the derived intent carries no PoP request, so the duty takes the result from
// the intent's verified source. With the source the duty is reconstructed; without it the intent still turns on the source (the candidate
// derives), so the duty stays missing and no absence is claimed.
func TestCheckpointVRDutyOfABoundViewUnderStandingConsent(t *testing.T) {
	f := vrhandofffix.New(t)
	f.Dep.StandingConsent = true
	f.RC.Deployment = f.Dep
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	registry, seal := vrhandofffix.OutputContracts(t, pins, f.Out.State, 500)
	registry.Storage[vrschema.VRSlot(vrschema.SlotStandingCustody)] = vrword.AddrWord([20]byte{1})
	members, err := vradmit.MembersOf(f.J)
	require.NoError(t, err)
	roster := vrword.Keccak([]byte("UNICITY_STANDING_ROSTER_V1"))
	for _, m := range members {
		id, version := vrword.U64(m.ID), uint64(1)
		offer := vrword.Keccak(id[:])
		registry.Storage[vrschema.OutputConsentSlot(f.R, m.ID)] = vrword.U64(version)
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 0)] = m.BindingRef()
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 1)] = offer
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 2)] = vrword.U64(m.Generation)
		roster = vrword.Keccak(roster[:], id[:], offer[:])
	}
	registry.Storage[vrschema.StandingRosterSlot(f.R)] = roster
	world := evmstatetest.NewWorld(t, registry, seal)
	witness, err := vrstate.BuildStandingOutputWitness(t.Context(), world, pins, f.R, members)
	require.NoError(t, err)
	f.Out.State, err = vrstate.VerifyStandingOutput(witness, world.Root(), pins, f.R, members)
	require.NoError(t, err)
	f.Src.OutputCommit, f.Src.CertRootRound = bytes.Clone(f.Out.State.Output.OutputCommit[:]), 5

	// a HandoffView of view 1 bound an intent; nothing is staged
	seed := f.Root(world.Root(), 950, func(block *storage.ExecutedBlock, _ []byte) {
		state, err := rootregistry.DecodeRootState(block.ShardState.Control.VR)
		require.NoError(t, err)
		state.Backoff.Intent, state.Backoff.LastView, state.OpenUCTime = bytes.Repeat([]byte{0x0d}, 32), 1, 900
		block.ShardState.Control.VR, err = state.Encode()
		require.NoError(t, err)
	})
	config, err := q3format.ConfigOf(seed.Trust, q3format.Q3ConfigDerived)
	require.NoError(t, err)
	obs := testobservability.Default(t)
	trust, err := trustbase.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, trust.Store(seed.Trust))
	runtime, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: seed.Trust, Protocol: config})
	require.NoError(t, err)
	self, err := peer.Decode(f.K[0].RootNodeID)
	require.NoError(t, err)
	params := *consensus.NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	cm, err := consensus.NewConsensusManager(self, trust, seed.Orchestration, (&liveNet{}).connect(self), f.ByStaking(f.K[0].StakingID).RK.Signer,
		seed.DB, obs, seed.Pins, consensus.WithConsensusParams(params), consensus.WithQ3(runtime))
	require.NoError(t, err)

	install := func(t *testing.T, withSource bool) *vrschedule.Intents {
		t.Helper()
		sources, err := vrschedule.NewSources("")
		require.NoError(t, err)
		if withSource {
			_, err = sources.Record(vrschedule.SourceEntry{Source: f.Src, CertUCTime: 900})
			require.NoError(t, err)
		}
		outputs := vrschedule.NewOutputs()
		outputs.Put(world.Root(), &f.Out)
		intents := &vrschedule.Intents{Deployment: f.Dep, Pins: pins, Config: func() (q3format.ProtocolConfig, error) { return config, nil },
			Sources: sources, Outputs: outputs}
		services := f.Services(pins, cm.VRStore())
		services.Registry.Intents = intents
		cm.SetPosServices(services)
		return intents
	}
	vrDuty := func(t *testing.T) storage.DutyStatus {
		t.Helper()
		for _, d := range cm.CheckpointDuties().Duties {
			if d.Kind == storage.DutyVR {
				return d
			}
		}
		t.Fatal("no VR duty")
		return storage.DutyStatus{}
	}

	t.Run("with the source", func(t *testing.T) {
		intents := install(t, true)
		q, on, err := cm.VRStore().CommittedVRQuery()
		require.NoError(t, err)
		require.True(t, on)
		d, ok, err := intents.Derive(q)
		require.NoError(t, err)
		require.True(t, ok, "the bound view's intent derives under standing consent")
		require.Empty(t, d.Request.ResultID, "standing consent derives no PoP request")
		require.Equal(t, [32]byte(f.R), d.Result)
		require.False(t, intents.IntentAbsent(q))
		duty := vrDuty(t)
		require.Equal(t, storage.DutyReconstructed, duty.State, duty.Detail)
		require.EqualValues(t, 1, duty.Work["openIntent"])
	})
	t.Run("without the source", func(t *testing.T) {
		intents := install(t, false)
		q, _, err := cm.VRStore().CommittedVRQuery()
		require.NoError(t, err)
		_, _, err = intents.Derive(q)
		require.ErrorIs(t, err, vrschedule.ErrUnavailable)
		require.False(t, intents.IntentAbsent(q), "the candidate derives: the intent turns on the missing source")
		duty := vrDuty(t)
		require.Equal(t, storage.DutyMissing, duty.State)
		require.Contains(t, duty.Detail, "the open intent's first certified publication is not established")
	})
}
