package vrschedule

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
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
	return newRegistryExecutorFixtureOf(t, limits, q3format.Q3Config)
}

func newRegistryExecutorFixtureOf(t *testing.T, limits *vrschema.CommitteeLimits, tuple func(uint64, [32]byte) q3format.ProtocolConfig) *registryExecutorFixture {
	t.Helper()
	return newRegistryExecutorFixtureWith(t, limits, tuple, nil)
}

func newRegistryExecutorFixtureWithCadence(t *testing.T, limits *vrschema.CommitteeLimits, tuple func(uint64, [32]byte) q3format.ProtocolConfig, cadence time.Duration) *registryExecutorFixture {
	t.Helper()
	return newRegistryExecutorFixtureWith(t, limits, tuple, func(f *vrhandofffix.Fixture) {
		if cadence != 0 {
			f.RC.Installed.PartitionParams[certification.MinCertifiedBlockIntervalParam] = cadence.String()
			f.RC.Installed.T2Timeout = time.Minute
		}
	})
}

// newRegistryExecutorFixtureWith is newRegistryExecutorFixtureOf with setup run on the protocol fixture before the root stores are written.
func newRegistryExecutorFixtureWith(t *testing.T, limits *vrschema.CommitteeLimits, tuple func(uint64, [32]byte) q3format.ProtocolConfig,
	setup func(*vrhandofffix.Fixture)) *registryExecutorFixture {
	t.Helper()
	return newRegistryExecutorFixtureOver(t, limits, tuple, setup, nil)
}

// newRegistryExecutorFixtureOver is newRegistryExecutorFixtureWith with prepare run on the certified head before it is signed.
func newRegistryExecutorFixtureOver(t *testing.T, limits *vrschema.CommitteeLimits, tuple func(uint64, [32]byte) q3format.ProtocolConfig,
	setup func(*vrhandofffix.Fixture), prepare func(*vrhandofffix.Fixture, *storage.ExecutedBlock)) *registryExecutorFixture {
	t.Helper()
	f := vrhandofffix.New(t)
	if setup != nil {
		setup(f)
	}
	f.BC.Config = tuple(vrhandofffix.Network, f.RC.Genesis)
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	state := f.Out.State
	if limits != nil {
		state.Limits = *limits
	}
	world := vrhandofffix.OutputWorld(t, pins, state, 500)
	var head func(*storage.ExecutedBlock, []byte)
	if prepare != nil {
		head = func(b *storage.ExecutedBlock, _ []byte) { prepare(f, b) }
	}
	store, parent := f.Executor(world.Root(), head)
	shard := types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID, ShardID: f.RC.Installed.ShardID.Key()}

	sources, err := NewSources("")
	require.NoError(t, err)
	source := f.Src
	source.CertRootRound = 5
	_, err = sources.Record(SourceEntry{Source: source, CertUCTime: 950})
	require.NoError(t, err)
	outputs := NewOutputs()
	output := f.Out
	output.Members = append(append([]assignment.Identity(nil), f.J[2:]...), f.J[:2]...)
	outputs.Put(world.Root(), &output)
	intents := &Intents{Deployment: f.Dep, Pins: pins, Config: func() (q3format.ProtocolConfig, error) { return f.BC.Config, nil }, Sources: sources, Outputs: outputs}
	services := f.Services(pins, store)
	services.Registry.Intents = intents
	store.SetPosServices(services)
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

// The same plan runs under both kinds of rules. In protocol revision 4 its Prepare carries the whole successor with the registry's proof, and every
// voter checks it before the EVM is paused.
func TestRegistryPlannerOrdersARealWitnessThroughTheRootExecutor(t *testing.T) {
	t.Run("revision 2", func(t *testing.T) { testRegistryPlanner(t, q3format.Q3Config, 0, 0) })
	t.Run("revision 4 testnet cadence", func(t *testing.T) { testRegistryPlanner(t, q3format.Q3ConfigDerived, time.Second, 24) })
	t.Run("revision 4 mainnet cadence with missed turns", func(t *testing.T) { testRegistryPlanner(t, q3format.Q3ConfigDerived, 10*time.Second, 30) })
}

func testRegistryPlanner(t *testing.T, tuple func(uint64, [32]byte) q3format.ProtocolConfig, cadence time.Duration, window uint64) {
	f := newRegistryExecutorFixtureWithCadence(t, nil, tuple, cadence)
	derived := f.BC.Config.Derived()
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
	step, err := LeaderRecords(other, g, 11, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Contains(t, step.Reason, "another attempt")
	step, err = LeaderRecords(plan, g, 11, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "prepare", step.Kind)
	bare := [][]byte{step.Records[0]}
	if derived {
		require.Len(t, step.Records, 2)
		prepare, err := storage.DecodeOrderedHandoffRecord(step.Records[0])
		require.NoError(t, err)
		require.Equal(t, uint64(11)+window+storage.HandoffActivationMarginRounds, prepare.ActivationRound)
		if window > storage.PrepareFreezeLapseRounds {
			prepare.ActivationRound = 11 + storage.PrepareActivationFloorRounds
			short := vrhandofffix.Child(g, 1_010, [][]byte{prepare.Bytes(), step.Records[1]})
			require.ErrorIs(t, f.store.TrialExecute(short, nil), storage.ErrActivationRound)
		}
		require.ErrorIs(t, f.store.TrialExecute(vrhandofffix.Child(g, 1_010, bare), nil), storage.ErrPrepareCompanion, "the successor is mandatory")
		change := func(edit func(*handoffview.FreezeV5)) [][]byte {
			c, err := handoffview.DecodeFreezeV5(step.Records[1])
			require.NoError(t, err)
			edit(&c)
			raw, err := c.Encode()
			require.NoError(t, err)
			return [][]byte{step.Records[0], raw}
		}
		for name, records := range map[string][][]byte{
			"the registry's proof is of another state": change(func(c *handoffview.FreezeV5) { c.Witness[0] ^= 1 }),
			"a member isn't ready": change(func(c *handoffview.FreezeV5) {
				c.Certificate.Readiness[0].EnvelopeSig[0] ^= 1
			}),
			"the assembly isn't signed by its assembler": change(func(c *handoffview.FreezeV5) { c.Certificate.Assembly.Sig[0] ^= 1 }),
		} {
			err := f.store.TrialExecute(vrhandofffix.Child(g, 1_010, records), nil)
			require.ErrorIs(t, err, storage.ErrVRFreeze, name)
			require.ErrorIs(t, err, storage.ErrPrepareSuccessor, name)
		}
	} else {
		require.Len(t, step.Records, 1)
		w, err := witness([32]byte(f.Src.EVMBlockHash), f.world.Root())
		require.NoError(t, err)
		raw, err := plan.companion(w)
		require.NoError(t, err)
		require.ErrorIs(t, f.store.TrialExecute(vrhandofffix.Child(g, 1_010, [][]byte{step.Records[0], raw}), nil), storage.ErrPrepareCompanion,
			"the older rules know no companion of a Prepare")
	}
	witnessCalls = 0
	prepared := f.add(t, vrhandofffix.Child(g, 1_010, step.Records))
	require.Empty(t, rootStateOf(t, prepared).StagedBody, "a Prepare stages nothing")
	wrong := plan
	wrong.Body.EarliestActivation++
	step, err = LeaderRecords(wrong, prepared, 12, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Contains(t, step.Reason, "another attempt or body")
	require.Zero(t, witnessCalls)
	freezeRound := uint64(12)
	if window > storage.PrepareFreezeLapseRounds {
		// Missed turns leave the Prepare as the certified parent. The next
		// leader can still order Freeze at the inclusive end of the window.
		freezeRound = prepared.GetRound() + window
		late, err := LeaderRecords(plan, prepared, freezeRound+1, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
		require.NoError(t, err)
		require.Empty(t, late.Records)
	}
	step, err = LeaderRecords(plan, prepared, freezeRound, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "freeze", step.Kind)
	require.Equal(t, 1, witnessCalls)
	freeze := vrhandofffix.Child(prepared, 1_020, step.Records)
	freeze.Round = freezeRound
	if window > storage.PrepareFreezeLapseRounds {
		record, err := storage.DecodeOrderedHandoffRecord(step.Records[0])
		require.NoError(t, err)
		record.OrderedRound++
		late := vrhandofffix.Child(prepared, 1_020, [][]byte{record.Bytes(), step.Records[1]})
		late.Round = record.OrderedRound
		require.ErrorIs(t, f.store.TrialExecute(late, nil), storage.ErrHandoffRecord)
	}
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
	forged.Round = freezeRound
	require.Error(t, f.store.TrialExecute(forged, nil))

	step, err = LeaderRecords(plan, endorsed, freezeRound+1, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "commit", step.Kind)
	h := f.add(t, vrhandofffix.Child(endorsed, 1_030, step.Records))
	require.Equal(t, "committed", h.ShardState.Control.Phase)
	if window > storage.PrepareFreezeLapseRounds {
		commit, err := storage.DecodeOrderedHandoffRecord(h.ShardState.Control.RecordBytes)
		require.NoError(t, err)
		require.Equal(t, commit.OrderedRound+storage.HandoffActivationMarginRounds, commit.ActivationRound)
	}
	step, err = LeaderRecords(plan, h, freezeRound+2, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Empty(t, step.Kind)
}

func rootStateOf(t *testing.T, b *storage.ExecutedBlock) rootregistry.RootState {
	t.Helper()
	s, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	return s
}

// #1511, ruling 5: the final check refuses a block that orders H when the successor it names cannot start, although the Prepare and the
// Freeze passed. Here the EVM shard got its next configuration after the Freeze (nothing on an honest chain installs one before the
// handoff), so the configuration the candidate derives no longer installs at A*. Nothing can be aborted after H, so the block is
// refused before any root votes for it, and the old epoch goes on.
func TestTheFinalCheckRefusesAnHWhoseSuccessorCannotStart(t *testing.T) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	g := f.parent
	d := f.derive(t, g)
	f.BC = d.Body
	assembly := f.Assembly(d.Intent, d.Digest, 0, f.PoPs(d.Intent))
	cert, _, _ := f.Certificate(d.Intent, assembly)
	keys, _ := f.Incumbents()
	plan, err := VerifyPlan(d, keys, 0, cert)
	require.NoError(t, err)
	witness := func(block, root [32]byte) ([]byte, error) {
		w, _, err := vrstate.BuildOutputWitness(context.Background(), f.world, f.pins, f.R)
		return w, err
	}
	step, err := LeaderRecords(plan, g, 11, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	prepared := f.add(t, vrhandofffix.Child(g, 1_010, step.Records))
	step, err = LeaderRecords(plan, prepared, 12, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "freeze", step.Kind)
	endorsed := f.add(t, vrhandofffix.Child(prepared, 1_020, step.Records))
	require.Equal(t, "endorsed", endorsed.ShardState.Control.Phase)
	step, err = LeaderRecords(plan, endorsed, 13, f.shard, witness, f.store.PrepareFreezeWindow, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "commit", step.Kind)
	h := vrhandofffix.Child(endorsed, 1_030, step.Records)

	// the control: this H is valid
	require.NoError(t, f.store.TrialExecute(h, nil))
	// a root that cannot derive the successor's request authority does not vote for H (#1511 final review B2)
	requests := f.store.SuccessorRequestHistory()
	f.store.SetSuccessorRequestHistory(nil)
	err = f.store.TrialExecute(h, nil)
	require.ErrorIs(t, err, storage.ErrSuccessorBoundary)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	f.store.SetSuccessorRequestHistory(requests)

	installed, err := f.Orchestration.ShardConfig(f.RC.Installed.PartitionID, f.RC.Installed.ShardID, 13)
	require.NoError(t, err)
	next := *installed
	next.Epoch, next.EpochStart = installed.Epoch+1, 14
	id := plan.Body.Identity()
	preimage, err := f.store.HandoffCandidate(id[:])
	require.NoError(t, err)
	c, err := assignment.DecodeCandidate(preimage)
	require.NoError(t, err)
	digest := sha256.Sum256(preimage)
	provenance, err := assignment.Provenance{RecordID: bytes.Repeat([]byte{1}, 32), CandidateDigest: digest[:], RootEpoch: 2, Kind: c.Kind,
		Preimage: preimage}.Bytes()
	require.NoError(t, err)
	require.NoError(t, f.Orchestration.InstallDerivedShardConfig(&next, provenance))

	err = f.store.TrialExecute(h, nil)
	require.ErrorIs(t, err, storage.ErrSuccessorBoundary)
	require.ErrorIs(t, err, storage.ErrHandoffRecord)
	_, err = f.store.Add(h, nil)
	require.ErrorIs(t, err, storage.ErrSuccessorBoundary)
	_, err = f.store.Block(13)
	require.Error(t, err, "the refused H is not in the tree")
}

// A derivation needs the root half of the intent's context: the real service refuses a query without it before it reads anything else. A
// checkpoint-started root once built its query without those facts, so every derivation was "no context" and its VR duty could only be
// missing; the query has to come from the store's committed head.
func TestACommittedQueryCarriesTheRootFactsTheServiceNeeds(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	q, on, err := f.store.CommittedVRQuery()
	require.NoError(t, err)
	require.True(t, on)
	require.NotNil(t, q.Root, "the store's committed query carries the root facts")

	broken := q
	broken.Root = nil
	_, ok, err := f.intents.Derive(broken)
	require.ErrorIs(t, err, ErrUnavailable)
	require.False(t, ok)

	_, _, err = f.intents.Derive(q)
	require.NoError(t, err, "the committed query is a derivation the service accepts")
}
