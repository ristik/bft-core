package vrschedule

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	vrhandoff "github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

type registryExecutorFixture struct {
	*vrhandofffix.Fixture
	root    vrhandofffix.Root
	store   *storage.BlockStore
	intents *Intents
	parent  *storage.ExecutedBlock
	world   *evmstatetest.World
	pins    vrstate.Pins
	shard   types.PartitionShardID
	head    func(*storage.ExecutedBlock, []byte)
}

func newRegistryExecutorFixture(t *testing.T) *registryExecutorFixture {
	return newRegistryExecutorFixtureWithLimits(t, nil)
}

func newRegistryExecutorFixtureWithLimits(t *testing.T, limits *vrschema.CommitteeLimits) *registryExecutorFixture {
	t.Helper()
	return newRegistryExecutorFixtureOf(t, limits, q3format.Q3ConfigDerived)
}

func newRegistryExecutorFixtureOf(t *testing.T, limits *vrschema.CommitteeLimits, tuple func(uint64, [32]byte) q3format.ProtocolConfig) *registryExecutorFixture {
	t.Helper()
	return newRegistryExecutorFixtureWith(t, limits, tuple, nil)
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
	return newRegistryRoot(t, f, world, pins, head)
}

// newRegistryRoot is a root with stores of its own that hold the certified head.
func newRegistryRoot(t *testing.T, f *vrhandofffix.Fixture, world *evmstatetest.World, pins vrstate.Pins, head func(*storage.ExecutedBlock, []byte)) *registryExecutorFixture {
	t.Helper()
	r := &registryExecutorFixture{Fixture: f, root: f.Root(world.Root(), 950, head), world: world, pins: pins, head: head,
		shard: types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID, ShardID: f.RC.Installed.ShardID.Key()}}
	f.Orchestration = r.root.Orchestration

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
	r.intents = &Intents{Deployment: f.Dep, Pins: pins, Config: func() (q3format.ProtocolConfig, error) { return f.BC.Config, nil }, Sources: sources, Outputs: outputs}
	r.open()
	r.parent, err = r.store.Block(10)
	require.NoError(t, err)
	return r
}

// open opens the block store of the root, also after a restart.
func (f *registryExecutorFixture) open() {
	f.serve(f.Open(f.root))
}

// serve gives store the control services of the root and makes it the one in use.
func (f *registryExecutorFixture) serve(store *storage.BlockStore) {
	services := f.Services(f.pins, store)
	services.Registry.Intents = f.intents
	store.SetPosServices(services)
	f.store = store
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

// planned is the plan of the parent's intent with a complete certificate of view 0, and the proof of the result at the certified EVM state.
func (f *registryExecutorFixture) planned(t *testing.T) (PreparePlan, func(block, root [32]byte) ([]byte, error)) {
	t.Helper()
	d := f.derive(t, f.parent)
	f.BC = d.Body
	var pops []vrhandoff.PoPOffer
	if !d.Intent.IsStanding() {
		pops = f.PoPs(d.Intent)
	}
	cert, body, _ := f.Certificate(d.Intent, f.Assembly(d.Intent, d.Digest, 0, pops))
	keys, _ := f.Incumbents()
	plan, err := VerifyPlan(d, keys, 0, cert)
	require.NoError(t, err)
	require.Equal(t, body.Identity(), plan.Body.Identity())
	return plan, func(block, root [32]byte) ([]byte, error) {
		require.Equal(t, [32]byte(f.Src.EVMBlockHash), block)
		require.Equal(t, f.world.Root(), root)
		if d.Intent.IsStanding() {
			members, err := vradmit.MembersOf(f.J)
			if err != nil {
				return nil, err
			}
			return vrstate.BuildStandingOutputWitness(t.Context(), f.world, f.pins, f.R, members)
		}
		w, _, err := vrstate.BuildOutputWitness(context.Background(), f.world, f.pins, f.R)
		return w, err
	}
}

// step is what a leader orders for the plan over parent in the given round.
func (f *registryExecutorFixture) step(t *testing.T, plan PreparePlan, parent *storage.ExecutedBlock, round uint64, witness func(block, root [32]byte) ([]byte, error)) LeaderStep {
	t.Helper()
	step, err := LeaderRecords(plan, parent, vrhandofffix.Child(parent, 0, nil).Qc, round, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	return step
}

// A real plan with the registry's proof is ordered in one block, which every voter judges.
func TestRegistryPlannerOrdersARealWitnessThroughTheRootExecutor(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	g := f.parent
	d := f.derive(t, g)
	require.EqualValues(t, 5, d.AnchorRound)
	require.EqualValues(t, 950, d.AnchorUCTime)
	require.Empty(t, bytes.Trim(g.ShardState.Control.PredecessorBodyID, "\x00"))
	require.NotEqual(t, g.ShardState.Control.PredecessorBodyID, []byte(d.Intent.PredecessorBodyID))
	plan, witness := f.planned(t)

	other := plan
	other.Attempt++
	require.Contains(t, f.step(t, other, g, 11, witness).Reason, "another attempt")
	evm := g.ShardState.States[f.shard]
	evm.Reference.Own = true
	require.Contains(t, f.step(t, plan, g, 11, witness).Reason, "not committed yet")
	evm.Reference.Own, evm.Reference.Inherited = false, true
	require.Contains(t, f.step(t, plan, g, 11, witness).Reason, "not committed yet")
	qc := vrhandofffix.Child(g, 0, nil).Qc
	qc.LedgerCommitInfo = &types.UnicitySeal{RootChainRoundNumber: 9, Timestamp: 950, Epoch: 1}
	early, err := LeaderRecords(plan, g, qc, 11, f.shard, witness, crypto.SHA256)
	require.NoError(t, err)
	require.Len(t, early.Records, 2, "the certificate for the parent commits the EVM's certification")
	evm.Reference.Inherited = false

	step := f.step(t, plan, g, 11, witness)
	require.Len(t, step.Records, 2)
	record, err := storage.DecodeOrderedHandoffRecord(step.Records[0])
	require.NoError(t, err)
	require.Equal(t, "commit", record.Kind)
	require.EqualValues(t, max(11+storage.HandoffActivationMarginRounds, d.AnchorRound+16), record.ActivationRound)

	h := f.add(t, vrhandofffix.Child(g, 1_010, step.Records))
	require.Equal(t, "committed", h.ShardState.Control.Phase)
	require.Equal(t, f.Src.EVMBlockHash, []byte(h.ShardState.Control.FrozenParent))
	digest := sha256.Sum256(step.Records[1])
	require.Equal(t, digest[:], []byte(h.ShardState.Control.FreezeCompanionHash))
	id := plan.Body.Identity()
	retained, err := f.store.HandoffVRCandidate(id[:])
	require.NoError(t, err)
	require.Equal(t, plan.Certificate.Assembly.Candidate, retained, "retained before the vote")
	require.Contains(t, f.step(t, plan, h, 12, witness).Reason, "in flight")
	f.add(t, vrhandofffix.Child(h, 1_010, nil))
}

// The seven checks of the block that orders a handoff. Every case breaks one thing in a block that is valid without it.
func TestEveryCheckOfARegistryHandoffRefusesOnItsOwn(t *testing.T) {
	type block struct {
		*registryExecutorFixture
		plan      PreparePlan
		record    handoffstate.OrderedHandoffRecord
		companion handoffview.FreezeV5
		controls  []rctypes.PosControl
		requests  []*rctypes.IRChangeReq
	}
	control := func(b *block) *handoffstate.ControlState { return b.parent.ShardState.Control }
	evm := func(b *block) *storage.ShardInfo { return b.parent.ShardState.States[b.shard] }
	frozenID := func(b *block, parent []byte) []byte {
		digest := sha256.Sum256(b.companion.Candidate)
		return handoffstate.D4FrozenID(b.record.NextBodyID, b.plan.Body.StateSummary, parent, digest[:], b.record.Attempt, b.record.PredecessorBodyID)
	}
	for _, c := range []struct {
		check, name string
		change      func(*testing.T, *block)
		want        error
		text        string
	}{
		{"1", "another handoff is committed", func(_ *testing.T, b *block) { control(b).Phase = "committed" }, storage.ErrHandoffSuffix, ""},
		{"1", "a Prepare is open", func(_ *testing.T, b *block) { control(b).Phase, control(b).OrderedRound = "prepared", 9 }, storage.ErrHandoffRecord, "not of the open attempt"},
		{"1", "blocks are reserved for the EVM after an Abort", func(_ *testing.T, b *block) { control(b).ProtectedBlocks = 1 }, storage.ErrHandoffProtected, ""},
		{"1", "the previous handoff is not acknowledged", func(_ *testing.T, b *block) { control(b).UnackedParent = bytes.Clone(b.Src.EVMBlockHash) },
			storage.ErrAssignmentAckPending, ""},
		{"2", "the EVM was certified in the parent block", func(_ *testing.T, b *block) { evm(b).Reference.Own = true }, storage.ErrEVMNotCommitted, ""},
		{"2", "the parent's certificate does not commit the certification of the EVM", func(_ *testing.T, b *block) { evm(b).Reference.Inherited = true },
			storage.ErrEVMNotCommitted, ""},
		{"2", "the last certification is not known", func(_ *testing.T, b *block) { evm(b).Reference = rctypes.ShardReference{} }, storage.ErrEVMNotCommitted, ""},
		{"2", "no EVM block is certified", func(_ *testing.T, b *block) { evm(b).IR.BlockHash = nil }, storage.ErrPrepareNoEVMParent, ""},
		{"3", "another network", func(_ *testing.T, b *block) { b.record.Network++ }, storage.ErrHandoffRecord, "network, epoch or ordered round"},
		{"3", "another epoch", func(_ *testing.T, b *block) { b.record.Epoch++ }, storage.ErrHandoffRecord, "network, epoch or ordered round"},
		{"3", "another round", func(_ *testing.T, b *block) { b.record.OrderedRound-- }, storage.ErrHandoffRecord, "network, epoch or ordered round"},
		{"3", "another predecessor", func(_ *testing.T, b *block) { b.record.PredecessorBodyID = bytes.Repeat([]byte{7}, 32) }, storage.ErrHandoffRecord, "predecessor body"},
		{"3", "another attempt", func(_ *testing.T, b *block) { b.record.Attempt++ }, storage.ErrHandoffRecord, "does not follow the previous attempt"},
		{"4", "another body", func(_ *testing.T, b *block) {
			b.record.NextBodyID = bytes.Repeat([]byte{7}, 32)
			b.record.FrozenID = frozenID(b, b.Src.EVMBlockHash)
		}, storage.ErrVRFreeze, "another successor body than the derived one"},
		{"4", "another EVM block", func(_ *testing.T, b *block) { b.record.FrozenID = frozenID(b, bytes.Repeat([]byte{7}, 32)) }, storage.ErrVRFreeze, "the frozen commitment"},
		{"4", "a later activation", func(_ *testing.T, b *block) { b.record.ActivationRound++ }, storage.ErrActivationRound, ""},
		{"4", "an earlier activation", func(_ *testing.T, b *block) { b.record.ActivationRound-- }, storage.ErrActivationRound, ""},
		{"5", "the registry's proof is of another state", func(_ *testing.T, b *block) { b.companion.Witness[0] ^= 1 }, storage.ErrVRFreeze, "no intent is derivable"},
		{"5", "a member is not ready", func(_ *testing.T, b *block) { b.companion.Certificate.Readiness[0].EnvelopeSig[0] ^= 1 }, storage.ErrVRFreeze, "readiness 0 envelope"},
		{"5", "the assembly is not signed by its assembler", func(_ *testing.T, b *block) { b.companion.Certificate.Assembly.Sig[0] ^= 1 }, storage.ErrVRFreeze, "is not signed by view 0's assembler"},
		{"5", "the attempt is not open yet", func(t *testing.T, b *block) {
			s := rootStateOf(t, b.parent)
			s.Backoff.Settled = true
			raw, err := s.Encode()
			require.NoError(t, err)
			control(b).VR = raw
		}, storage.ErrVRMode, "does not match the backoff state: Prepare"},
		{"6", "another technical record", func(_ *testing.T, b *block) { b.record.SuccessorTRHash = bytes.Repeat([]byte{7}, 32) }, storage.ErrAssignmentHistory, "another technical record of the successor"},
		{"6", "the new epoch cannot start", func(_ *testing.T, b *block) { b.store.SetSuccessorRequestHistory(nil) }, storage.ErrSuccessorBoundary, "has no request history"},
		{"7", "a request of the EVM shard", func(_ *testing.T, b *block) {
			b.requests = []*rctypes.IRChangeReq{{Partition: b.RC.Installed.PartitionID, Shard: b.RC.Installed.ShardID, CertReason: rctypes.Quorum}}
		}, storage.ErrHandoffFrozen, ""},
		{"7", "a timeout of the EVM shard", func(_ *testing.T, b *block) {
			b.requests = []*rctypes.IRChangeReq{{Partition: b.RC.Installed.PartitionID, Shard: b.RC.Installed.ShardID, CertReason: rctypes.T2Timeout}}
		}, storage.ErrHandoffFrozen, ""},
		{"7", "a handoff view", func(t *testing.T, b *block) {
			d := b.derive(t, b.parent)
			b.controls = []rctypes.PosControl{{Registry: true, Network: b.Dep.RootNetwork, ChainID: b.Dep.ChainID, Custody: b.Dep.Registry,
				OrderingEpoch: 1, OrderingRound: 11, Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: d.Digest, View: 1}}}
		}, storage.ErrHandoffWithView, ""},
	} {
		t.Run(c.check+" "+c.name, func(t *testing.T) {
			f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
			plan, witness := f.planned(t)
			step := f.step(t, plan, f.parent, 11, witness)
			record, err := storage.DecodeOrderedHandoffRecord(step.Records[0])
			require.NoError(t, err)
			companion, err := handoffview.DecodeFreezeV5(step.Records[1])
			require.NoError(t, err)
			b := &block{registryExecutorFixture: f, plan: plan, record: record, companion: companion}
			build := func() *rctypes.BlockData {
				raw, err := b.companion.Encode()
				require.NoError(t, err)
				data := vrhandofffix.Child(f.parent, 1_010, [][]byte{b.record.Bytes(), raw}, b.controls...)
				data.Payload.Requests = b.requests
				return data
			}
			require.NoError(t, f.store.TrialExecute(build(), nil), "valid without the change")
			c.change(t, b)
			err = f.store.TrialExecute(build(), nil)
			require.ErrorIs(t, err, c.want)
			require.ErrorContains(t, err, c.text)
		})
	}
}

// A companion that belongs to a Prepare or a Freeze is refused, so a registry result has one way to be ordered.
func TestARegistryResultIsOrderedOnlyInOneBlock(t *testing.T) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	plan, witness := f.planned(t)
	step := f.step(t, plan, f.parent, 11, witness)
	record, err := storage.DecodeOrderedHandoffRecord(step.Records[0])
	require.NoError(t, err)
	record.Kind, record.FrozenID, record.SuccessorTRHash = "prepare", make([]byte, 32), make([]byte, 32)
	require.ErrorIs(t, f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, [][]byte{record.Bytes(), step.Records[1]}), nil), storage.ErrHandoffRecord)
	record.Kind = "freeze"
	require.ErrorIs(t, f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, [][]byte{record.Bytes(), step.Records[1]}), nil), storage.ErrFreezeBeforePrepare)
	require.ErrorIs(t, f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, step.Records[:1]), nil), storage.ErrHandoffRecord, "no companion")
	require.NoError(t, f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, step.Records), nil))
}

func rootStateOf(t *testing.T, b *storage.ExecutedBlock) rootregistry.RootState {
	t.Helper()
	s, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	return s
}

// #1511, ruling 5: the final check refuses a block that orders the handoff when the successor it names cannot start, although every other check
// passes. Nothing can be aborted after it, so the block is refused before any root votes for it, and the old epoch goes on.
func TestTheFinalCheckRefusesAnHWhoseSuccessorCannotStart(t *testing.T) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	plan, witness := f.planned(t)
	h := vrhandofffix.Child(f.parent, 1_030, f.step(t, plan, f.parent, 11, witness).Records)

	// the control: this H is valid
	require.NoError(t, f.store.TrialExecute(h, nil))
	// a root that cannot derive the successor's request authority does not vote for H (#1511 final review B2)
	requests := f.store.SuccessorRequestHistory()
	f.store.SetSuccessorRequestHistory(nil)
	err := f.store.TrialExecute(h, nil)
	require.ErrorIs(t, err, storage.ErrSuccessorBoundary)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	_, err = f.store.Add(h, nil)
	require.ErrorIs(t, err, storage.ErrSuccessorBoundary)
	_, err = f.store.Block(11)
	require.Error(t, err, "the refused block is not in the tree")
	f.store.SetSuccessorRequestHistory(requests)
	f.add(t, h)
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
