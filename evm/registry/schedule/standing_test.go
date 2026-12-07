package vrschedule

import (
	"crypto"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

func TestStandingRegistryPreparesAndFreezesWithASilentSuccessor(t *testing.T) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	f.Dep.StandingConsent = true
	f.RC.Deployment = f.Dep
	f.intents.Deployment = f.Dep
	members, err := vradmit.MembersOf(f.J)
	require.NoError(t, err)
	registry, seal := vrhandofffix.OutputContracts(t, f.pins, f.Out.State, 500)
	registry.Storage[vrschema.VRSlot(vrschema.SlotStandingCustody)] = vrword.AddrWord([20]byte{1})
	roster := vrword.Keccak([]byte("UNICITY_STANDING_ROSTER_V1"))
	for _, m := range members {
		version := uint64(1)
		id := vrword.U64(m.ID)
		offer := vrword.Keccak(id[:])
		registry.Storage[vrschema.OutputConsentSlot(f.R, m.ID)] = vrword.U64(version)
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 0)] = m.BindingRef()
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 1)] = offer
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 2)] = vrword.U64(m.Generation)
		roster = vrword.Keccak(roster[:], id[:], offer[:])
	}
	registry.Storage[vrschema.StandingRosterSlot(f.R)] = roster
	f.world = evmstatetest.NewWorld(t, registry, seal)
	f.store, f.parent = f.Executor(f.world.Root(), nil)
	services := f.Services(f.pins, f.store)
	services.Registry.Intents = f.intents
	f.store.SetPosServices(services)
	raw, err := vrstate.BuildStandingOutputWitness(t.Context(), f.world, f.pins, f.R, members)
	require.NoError(t, err)
	f.Out.State, err = vrstate.VerifyStandingOutput(raw, f.world.Root(), f.pins, f.R, members)
	require.NoError(t, err)
	f.intents.Outputs.Put(f.world.Root(), &f.Out)
	d := f.derive(t, f.parent)
	f.BC = d.Body
	assembly := f.Assembly(d.Intent, d.Digest, 0, nil)
	c, err := assignment.DecodeStandingCandidate(assembly.Candidate)
	require.NoError(t, err)
	require.Len(t, c.References, len(f.J))
	body, err := vrhandoff.DeriveBody(d.Intent, d.RootEpoch, sha256.Sum256(assembly.Candidate), d.Body)
	require.NoError(t, err)
	_, ids := f.Incumbents()
	w := &world{Fixture: f.Fixture, in: d.Intent, d: d.Digest, ids: ids}
	readiness := w.readiness(assembly)
	delete(readiness, f.J[0].RootNodeID)
	cert, err := vrhandoff.CertificateSubset(assembly, f.J, readiness, body.Identity())
	require.NoError(t, err)
	incumbents, _ := f.Incumbents()
	plan, err := verifyPlan(d, incumbents, 0, cert, quorumRoster)
	require.NoError(t, err)
	witness := func(block, root [32]byte) ([]byte, error) {
		require.Equal(t, [32]byte(f.Src.EVMBlockHash), block)
		require.Equal(t, f.world.Root(), root)
		return raw, nil
	}
	step, err := LeaderRecords(plan, f.parent, 11, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "prepare", step.Kind)
	prepared := f.add(t, vrhandofffix.Child(f.parent, 1_010, step.Records))
	step, err = LeaderRecords(plan, prepared, 12, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "freeze", step.Kind)
	require.NoError(t, f.store.TrialExecute(vrhandofffix.Child(prepared, 1_020, step.Records), nil))
}
