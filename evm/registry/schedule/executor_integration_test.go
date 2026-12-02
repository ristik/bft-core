package vrschedule

import (
	"bytes"
	"context"
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

type registryExecutorFixture struct {
	*vrhandofffix.Fixture
	store   *storage.BlockStore
	intents *Intents
	parent  *storage.ExecutedBlock
	world   *evmstatetest.World
	pins    vrstate.Pins
	shard   types.PartitionShardID
}

func newRegistryExecutorFixture(t *testing.T) *registryExecutorFixture {
	return newRegistryExecutorFixtureWithLimits(t, nil)
}

func newRegistryExecutorFixtureWithLimits(t *testing.T, limits *vrschema.CommitteeLimits) *registryExecutorFixture {
	t.Helper()
	f := vrhandofffix.New(t)
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	state := f.Out.State
	if limits != nil {
		state.Limits = *limits
	}
	world := vrhandofffix.OutputWorld(t, pins, state, 500)
	store, parent := f.Executor(world.Root(), nil)
	shard := types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID, ShardID: f.RC.Installed.ShardID.Key()}

	sources, err := NewSources("")
	require.NoError(t, err)
	source := f.Src
	source.CertRootRound = 5
	_, err = sources.Record(SourceEntry{Source: source, CertUCTime: 950})
	require.NoError(t, err)
	outputs := NewOutputs()
	output := f.Output(append(append([]assignment.Identity(nil), f.J[2:]...), f.J[:2]...), f.Out.Changes)
	outputs.Put(world.Root(), &output)
	intents := &Intents{Deployment: f.Dep, Pins: pins, Config: func() (q3format.ProtocolConfig, error) { return f.BC.Config, nil }, Sources: sources, Outputs: outputs}
	store.SetPosServices(&storage.PosServices{Witnesses: store, Registry: &storage.VRServices{Deployment: f.Dep, State: vrstate.Authority{Pins: pins}, Intents: intents}})
	return &registryExecutorFixture{Fixture: f, store: store, intents: intents, parent: parent, world: world, pins: pins, shard: shard}
}

func (f *registryExecutorFixture) derive(t *testing.T, parent *storage.ExecutedBlock) Derived {
	t.Helper()
	q, on, err := f.store.VRQueryAt(parent)
	require.NoError(t, err)
	require.True(t, on)
	d, ok, err := f.intents.Derive(q)
	require.NoError(t, err)
	require.True(t, ok)
	return d
}

func (f *registryExecutorFixture) add(t *testing.T, b *rctypes.BlockData) *storage.ExecutedBlock {
	t.Helper()
	_, err := f.store.Add(b, nil)
	require.NoError(t, err)
	built, err := f.store.Block(b.Round)
	require.NoError(t, err)
	return built
}

func TestRegistryPlannerOrdersARealWitnessThroughTheRootExecutor(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	g := f.parent
	d := f.derive(t, g)
	require.EqualValues(t, 5, d.AnchorRound)
	require.EqualValues(t, 950, d.AnchorUCTime)
	require.Empty(t, bytes.Trim(g.ShardState.Control.PredecessorBodyID, "\x00"))
	require.NotEqual(t, g.ShardState.Control.PredecessorBodyID, []byte(d.Intent.PredecessorBodyID))
	f.BC = d.Body
	assembly := f.Assembly(d.Intent, d.Digest, 0, f.PoPs(d.Intent))
	cert, body, _ := f.Certificate(d.Intent, assembly)
	keys, _ := f.Incumbents()
	plan, err := VerifyPlan(d, keys, 0, cert)
	require.NoError(t, err)
	require.Equal(t, body.Identity(), plan.Body.Identity())

	witnessCalls := 0
	witness := func(block, root [32]byte) ([]byte, error) {
		witnessCalls++
		require.Equal(t, [32]byte(f.Src.EVMBlockHash), block)
		require.Equal(t, f.world.Root(), root)
		w, _, err := vrstate.BuildOutputWitness(context.Background(), f.world, f.pins, f.R)
		return w, err
	}
	other := plan
	other.Attempt++
	step, err := LeaderRecords(other, g, 11, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Contains(t, step.Reason, "another attempt")
	step, err = LeaderRecords(plan, g, 11, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "prepare", step.Kind)
	prepared := f.add(t, vrhandofffix.Child(g, 1_010, step.Records))
	require.Zero(t, witnessCalls)
	wrong := plan
	wrong.Body.EarliestActivation++
	step, err = LeaderRecords(wrong, prepared, 12, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Contains(t, step.Reason, "another attempt or body")
	require.Zero(t, witnessCalls)
	step, err = LeaderRecords(plan, prepared, 12, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "freeze", step.Kind)
	require.Equal(t, 1, witnessCalls)
	freeze := vrhandofffix.Child(prepared, 1_020, step.Records)
	endorsed := f.add(t, freeze)
	require.Equal(t, "endorsed", endorsed.ShardState.Control.Phase)
	id := plan.Body.Identity()
	retained, err := f.store.HandoffVRCandidate(id[:])
	require.NoError(t, err)
	require.Equal(t, assembly.Candidate, retained)
	companion, err := handoffview.DecodeFreezeV5(step.Records[1])
	require.NoError(t, err)
	companion.Witness[0] ^= 1
	reencoded, err := companion.Encode()
	require.NoError(t, err)
	forged := vrhandofffix.Child(prepared, 1_020, [][]byte{step.Records[0], reencoded})
	require.Error(t, f.store.TrialExecute(forged, nil))

	step, err = LeaderRecords(plan, endorsed, 13, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "commit", step.Kind)
	h := f.add(t, vrhandofffix.Child(endorsed, 1_030, step.Records))
	require.Equal(t, "committed", h.ShardState.Control.Phase)
	step, err = LeaderRecords(plan, h, 14, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Empty(t, step.Kind)
}
