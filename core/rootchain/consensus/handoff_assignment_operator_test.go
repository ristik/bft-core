package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type evmSigner struct {
	id     string
	signer abcrypto.Signer
	info   *types.NodeInfo
}

func newEVMSigner(t *testing.T, id string) evmSigner {
	t.Helper()
	s, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)
	pub, err := v.MarshalPublicKey()
	require.NoError(t, err)
	return evmSigner{id: id, signer: s, info: &types.NodeInfo{NodeID: id, SigKey: pub, Stake: 1}}
}

type operatorAssignmentFixture struct {
	cm          *ConsensusManager
	old, next   *types.RootTrustBaseV1
	sameRoot    *types.RootTrustBaseV1 // root epoch 2 with the committee unchanged (a configuration-only boundary)
	state       *abdrc.StateMsg
	parent      []byte
	current     *types.PartitionDescriptionRecord
	oldKeys     []evmSigner
	nextKeys    []evmSigner
	predecessor []byte
	others      []*testutils.TestNode
	node        *testutils.TestNode
}

// newOperatorAssignmentFixture builds the fixture; extra genesis shard configurations are written together with the EVM one,
// before the consensus manager enables the handoff profile (after which no configuration can be added).
func newOperatorAssignmentFixture(t *testing.T, extra ...*types.PartitionDescriptionRecord) *operatorAssignmentFixture {
	t.Helper()
	ctx := context.Background()
	f := &operatorAssignmentFixture{node: testutils.NewTestNode(t), parent: bytes.Repeat([]byte{7}, 32)}
	f.others = []*testutils.TestNode{testutils.NewTestNode(t), testutils.NewTestNode(t), testutils.NewTestNode(t)}
	obs := testobservability.Default(t)
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	orchestration, err := partitions.NewOrchestration(5, filepath.Join(t.TempDir(), "orchestration.db"), obs.Logger(), partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orchestration.Close()) })

	f.oldKeys = []evmSigner{newEVMSigner(t, nodeid.Named("ev-a")), newEVMSigner(t, nodeid.Named("ev-b")), newEVMSigner(t, nodeid.Named("ev-c")), newEVMSigner(t, nodeid.Named("ev-d"))}
	infos := make([]*types.NodeInfo, 0, 4)
	for _, k := range f.oldKeys {
		infos = append(infos, k.info)
	}
	f.current = &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 5 * time.Second, Epoch: 0, EpochStart: 1,
		PartitionParams: map[string]string{"seal_registry_genesis": "g", trust.CouplingParam: "true",
			// replacing one of four equal members moves D to 1/2: the fixture states the wider (committed) policy it rotates under
			storage.ParamContinuityMaxDist: "1/2"}, Validators: infos}
	require.NoError(t, orchestration.AddShardConfig(f.current))
	for _, conf := range extra {
		require.NoError(t, orchestration.AddShardConfig(conf))
	}

	signers := map[string]abcrypto.Signer{f.node.PeerConf.ID.String(): f.node.Signer}
	for _, other := range f.others {
		signers[other.PeerConf.ID.String()] = other.Signer
	}
	f.old = testtrustbase.NewTrustBaseFromSigners(t, signers).(*types.RootTrustBaseV1)
	store, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, store.Store(f.old))
	identity := sha256.Sum256([]byte("assignment-plan-test"))
	history, err := trusthistorystore.Open(ctx, memorydb.New(), f.old, identity, trustactivation.Verifier{})
	require.NoError(t, err)
	params := *NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	f.cm, err = NewConsensusManager(f.node.PeerConf.ID, store, orchestration, testnetwork.NewRootMockNetwork(), f.node.Signer, db, obs, storage.GenesisPins{},
		WithConsensusParams(params), WithRecoveryProfile2(history))
	require.NoError(t, err)
	same := *f.old
	same.Epoch = 2 // identical root members, root epoch still advances
	f.sameRoot = &same
	// The coupled change: one root entity is replaced together with the EVM assignment.
	next := same
	next.RootNodes = append([]*types.NodeInfo(nil), f.old.RootNodes...)
	replacement := testutils.NewTestNode(t)
	rv, err := replacement.Signer.Verifier()
	require.NoError(t, err)
	rkey, err := rv.MarshalPublicKey()
	require.NoError(t, err)
	next.RootNodes[3] = &types.NodeInfo{NodeID: replacement.PeerConf.ID.String(), SigKey: rkey, Stake: 1}
	f.next = &next
	f.state, err = f.cm.blockStore().GetState()
	require.NoError(t, err)
	f.state.CommittedHead.ShardInfo = []abdrc.ShardInfo{{Partition: 8, IR: &types.InputRecord{BlockHash: f.parent}}}
	f.predecessor, err = f.cm.handoffPredecessor()
	require.NoError(t, err)

	f.nextKeys = []evmSigner{f.oldKeys[0], f.oldKeys[1], f.oldKeys[2], newEVMSigner(t, nodeid.Named("ev-e"))}
	// The incumbent baseline (K): the old root committee, in sorted order, bound to the installed validators ev-a..ev-d.
	incumbent, _ := f.incumbent()
	require.NoError(t, orchestration.SetGenesisIdentities(f.current.PartitionID, f.current.ShardID, incumbent))
	return f
}

func rootIDs(tb *types.RootTrustBaseV1) []string {
	ids := make([]string, 0, len(tb.RootNodes))
	for _, n := range tb.RootNodes {
		ids = append(ids, n.NodeID)
	}
	sort.Strings(ids)
	return ids
}

func rootMembersOf(tb *types.RootTrustBaseV1) []trust.RootMember {
	var out []trust.RootMember
	for _, n := range tb.RootNodes {
		out = append(out, trust.RootMember{NodeID: n.NodeID, Key: n.SigKey, Weight: n.Stake})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// incumbent is the last acknowledged committee: the old root committee bound to ev-a..ev-d in sorted order.
func (f *operatorAssignmentFixture) incumbent() ([]assignment.Identity, [32]byte) {
	root := rootMembersOf(f.old)
	bindings := make([]trust.Binding, len(root))
	for i, m := range root {
		bindings[i] = trust.Binding{RootNodeID: m.NodeID, EVMNodeID: f.oldKeys[i].id}
	}
	ids := identityfix.Identities(root, f.current, bindings)
	d, err := assignment.IdentitiesDigest(ids)
	if err != nil {
		panic(err)
	}
	h, err := assignment.AssignmentHash(f.current, d)
	if err != nil {
		panic(err)
	}
	return ids, h
}

// bindings pairs the sorted committee of next with the successor validators in order.
func (f *operatorAssignmentFixture) bindings(succ *types.PartitionDescriptionRecord, next *types.RootTrustBaseV1) []trust.Binding {
	oldIDs := rootIDs(f.old)
	evmOf := map[string]string{}
	for i, id := range oldIDs {
		evmOf[id] = f.oldKeys[i].id // every continuing entity keeps its delegated validator
	}
	ids := rootIDs(next)
	out := make([]trust.Binding, len(ids))
	for i, id := range ids {
		evm, ok := evmOf[id]
		if !ok {
			evm = nodeid.Named("ev-e") // the replacing entity
		}
		out[i] = trust.Binding{RootNodeID: id, EVMNodeID: evm}
	}
	return out
}

func (f *operatorAssignmentFixture) succForBindings(t *testing.T) *types.PartitionDescriptionRecord {
	t.Helper()
	infos := make([]*types.NodeInfo, 0, len(f.nextKeys))
	for _, k := range f.nextKeys {
		infos = append(infos, k.info)
	}
	succ, err := trust.NewSuccessor(f.current, infos)
	require.NoError(t, err)
	return succ
}

func (f *operatorAssignmentFixture) proposal(t *testing.T, mutate ...func(*assignment.PoPContext)) *assignment.Proposal {
	t.Helper()
	return f.proposalFor(t, f.next, nil, mutate...)
}

// proposalFor is proposal for the successor committee next; rebind, when set, edits the bindings before the identity records and
// proofs are derived from them, so the proposal stays internally consistent.
func (f *operatorAssignmentFixture) proposalFor(t *testing.T, next *types.RootTrustBaseV1, rebind func([]trust.Binding), mutate ...func(*assignment.PoPContext)) *assignment.Proposal {
	t.Helper()
	infos := make([]*types.NodeInfo, 0, len(f.nextKeys))
	for _, k := range f.nextKeys {
		infos = append(infos, k.info)
	}
	succ, err := trust.NewSuccessor(f.current, infos)
	require.NoError(t, err)
	ctx := assignment.PoPContext{Network: 5, Attempt: 0}
	copy(ctx.Predecessor[:], f.predecessor)
	bindings := f.bindings(succ, next)
	if rebind != nil {
		rebind(bindings)
	}
	ids := identityfix.Identities(rootMembersOf(next), succ, bindings)
	var err2 error
	ctx.Identities, err2 = assignment.IdentitiesDigest(ids)
	require.NoError(t, err2)
	for _, m := range mutate {
		m(&ctx)
	}
	incumbent, base := f.incumbent()
	p := &assignment.Proposal{Validators: infos, Bindings: bindings, Kind: assignment.KindPrimary, Identities: ids,
		Authorization: identityfix.Authorization(5, f.predecessor, base, incumbent)}
	for _, v := range succ.Validators {
		for _, k := range f.nextKeys {
			if k.id == v.NodeID {
				pop, err := assignment.SignPoP(k.signer, ctx, succ, k.id)
				require.NoError(t, err)
				p.PoPs = append(p.PoPs, pop)
			}
		}
	}
	return p
}

// preparedState is the committed state after the root ordered the Prepare of plan: control "prepared", with the frozen parent the
// root bound (the certified EVM IR) and the Prepare's activation round.
func (f *operatorAssignmentFixture) preparedState(t *testing.T, plan abdrc.HandoffApprovalMsg) *abdrc.StateMsg {
	t.Helper()
	body, err := storage.DecodeHandoffBody(plan.Body)
	require.NoError(t, err)
	id := body.Identity()
	round := f.state.CommittedHead.Block.Round
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: plan.Attempt, OrderedRound: round + 1, ActivationRound: plan.ActivationRound,
		PredecessorBodyID: bytes.Clone(f.predecessor), NextBodyID: id[:], FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32), Kind: "prepare"}
	control := *f.state.CommittedHead.Control
	control.Phase, control.Attempt, control.OrderedRound, control.RecordBytes = "prepared", plan.Attempt, record.OrderedRound, record.Bytes()
	control.PreviousDigest, control.FrozenParent = bytes.Repeat([]byte{9}, 32), bytes.Clone(f.parent)
	cp := *f.state
	head := *f.state.CommittedHead
	head.Control = &control
	cp.CommittedHead = &head
	return &cp
}

func TestOperatorBuildsAssignmentCandidateAndEndorsersVerifyIt(t *testing.T) {
	f := newOperatorAssignmentFixture(t)
	plan, err := f.cm.buildHandoffPlanFromState(f.next, f.state, f.proposal(t))
	require.NoError(t, err)
	require.NotEmpty(t, plan.CandidatePreimage)
	digest := sha256.Sum256(plan.CandidatePreimage)
	require.Equal(t, digest[:], plan.Candidate, "the approval's candidate hash is the preimage digest")
	// The body's change-record context binds that digest.
	body, err := storage.DecodeHandoffBody(plan.Body)
	require.NoError(t, err)
	require.Equal(t, handoffstate.D4CandidateContextHash(5, f.predecessor, plan.Attempt, plan.Candidate, body.EarliestActivation), body.ChangeRecordHash)

	require.NoError(t, f.cm.endorseHandoffAtState(context.Background(), plan, f.preparedState(t, plan)))
	require.Len(t, f.cm.handoffPlans, 1)

	// A peer's endorsement with the preimage altered is refused before it is cached.
	tampered := plan
	tampered.Signer = f.node.PeerConf.ID.String()
	tampered.CandidatePreimage = append(bytes.Clone(plan.CandidatePreimage[:len(plan.CandidatePreimage)-1]), plan.CandidatePreimage[len(plan.CandidatePreimage)-1]^1)
	_, _, err = f.cm.validateHandoffApproval(&tampered)
	require.ErrorIs(t, err, ErrHandoffApproval)

	// A root-only plan (same committee) carries no preimage and keeps the legacy candidate hash.
	root, err := f.cm.buildHandoffPlanFromState(f.sameRoot, f.state, nil)
	require.NoError(t, err)
	require.Empty(t, root.CandidatePreimage)
	require.NotEqual(t, plan.Candidate, root.Candidate)
}

func TestOperatorRefusesBadAssignmentProposalsBeforeAnyEndorsement(t *testing.T) {
	cases := []struct {
		name  string
		build func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal)
		want  error
	}{
		{"missing PoP", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			p := f.proposal(t)
			p.PoPs = p.PoPs[:len(p.PoPs)-1]
			return f.next, f.state, p
		}, assignment.ErrPoP},
		{"PoP for another attempt", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			return f.next, f.state, f.proposal(t, func(c *assignment.PoPContext) { c.Attempt = 4 })
		}, assignment.ErrPoP},
		{"PoP for another predecessor", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			return f.next, f.state, f.proposal(t, func(c *assignment.PoPContext) { c.Predecessor = [32]byte{1} })
		}, assignment.ErrPoP},
		{"EVM-only change that is not a binding replacement (committee unchanged)", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			// the committee is unchanged, its last entity delegates the new validator ev-e, and two entities swap their kept delegates
			// (ev-a, ev-b): only ev-e alone would be a binding replacement (#1286), the swap is not
			p := f.proposalFor(t, f.sameRoot, func(b []trust.Binding) {
				for i := range b {
					switch b[i].EVMNodeID {
					case nodeid.Named("ev-d"):
						b[i].EVMNodeID = nodeid.Named("ev-e")
					case nodeid.Named("ev-a"):
						b[i].EVMNodeID = nodeid.Named("ev-b")
					case nodeid.Named("ev-b"):
						b[i].EVMNodeID = nodeid.Named("ev-a")
					}
				}
			})
			return f.sameRoot, f.state, p
		}, assignment.ErrEVMOnly},
		{"root entity without its EVM binding", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			p := f.proposal(t)
			p.Bindings = p.Bindings[:len(p.Bindings)-1]
			return f.next, f.state, p
		}, trust.ErrCoupling},
		{"binding to an EVM key that is not in the set", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			p := f.proposal(t)
			p.Bindings[0].EVMNodeID = "nobody"
			return f.next, f.state, p
		}, trust.ErrCoupling},
		{"acknowledgement still pending", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			f.state.CommittedHead.ShardInfo[0].IRTR.Epoch = 1
			return f.next, f.state, f.proposal(t)
		}, storage.ErrAssignmentAckPending},
		{"supersession without an unacknowledged assignment", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			p := f.proposal(t)
			p.Supersede = true
			return f.next, f.state, p
		}, ErrHandoffApproval},
		{"successor repeats an installed key", func(t *testing.T, f *operatorAssignmentFixture) (*types.RootTrustBaseV1, *abdrc.StateMsg, *assignment.Proposal) {
			p := f.proposal(t)
			p.Validators = append(p.Validators, &types.NodeInfo{NodeID: nodeid.Named("ev-z"), SigKey: f.nextKeys[1].info.SigKey, Stake: 1})
			return f.next, f.state, p
		}, trust.ErrValidators},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newOperatorAssignmentFixture(t)
			next, state, proposal := tc.build(t, f)
			_, err := f.cm.buildHandoffPlanFromState(next, state, proposal)
			require.ErrorIs(t, err, ErrHandoffApproval)
			require.ErrorIs(t, err, tc.want)
			require.Empty(t, f.cm.handoffPlans, "a refused proposal leaves no endorsement state")
		})
	}
	t.Run("a root-only committee change on a coupled chain is refused by the planner", func(t *testing.T) {
		f := newOperatorAssignmentFixture(t)
		_, err := f.cm.buildHandoffPlanFromState(f.next, f.state, nil)
		require.ErrorIs(t, err, ErrHandoffApproval)
		require.ErrorIs(t, err, trust.ErrCoupling)
	})
	t.Run("a pending acknowledgement also refuses a root-only handoff", func(t *testing.T) {
		f := newOperatorAssignmentFixture(t)
		f.state.CommittedHead.ShardInfo[0].IRTR.Epoch = 1
		_, err := f.cm.buildHandoffPlanFromState(f.sameRoot, f.state, nil)
		require.ErrorIs(t, err, storage.ErrAssignmentAckPending)
	})
}

// The abort path names which condition tripped, so a moving frozen parent can be told apart from an uncommitted one.
func TestFrozenParentLossNamesTheCondition(t *testing.T) {
	f := newOperatorAssignmentFixture(t)
	frozen, newer := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	parentWith := func(hash []byte) *storage.ExecutedBlock {
		return &storage.ExecutedBlock{ShardState: storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{
			{PartitionID: 8}: {PartitionID: 8, IR: &types.InputRecord{BlockHash: hash}}}}}
	}
	require.Contains(t, f.cm.frozenParentLoss(parentWith(frozen), newer, frozen), "differs from the plan")
	require.Contains(t, f.cm.frozenParentLoss(parentWith(newer), frozen, frozen), "no longer the frozen parent")
	require.Contains(t, f.cm.frozenParentLoss(parentWith(frozen), frozen, frozen), "not in the committed state",
		"the fixture's committed state does not hold this parent")
}

// An aggregator key replacement rides in the same handoff: the planner builds it, every endorser re-verifies it against its own
// committed checkpoint, and each refusal is isolated.
func TestOperatorBuildsAndVerifiesAnAggregatorKeyReplacement(t *testing.T) {
	type shardFixture struct {
		conf    *types.PartitionDescriptionRecord
		oldKey  evmSigner
		nextKey evmSigner
	}
	setup := func(t *testing.T) (*operatorAssignmentFixture, shardFixture) {
		sf := shardFixture{oldKey: newEVMSigner(t, "agg-old"), nextKey: newEVMSigner(t, "agg-new")}
		sf.conf = &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 9, PartitionTypeID: 9, TypeIDLen: 8, UnitIDLen: 256,
			T2Timeout: 2500 * time.Millisecond, Epoch: 0, EpochStart: 1,
			PartitionParams: map[string]string{"proof_type": "aggregator_rsmt_v1"}, Validators: []*types.NodeInfo{sf.oldKey.info}}
		f := newOperatorAssignmentFixture(t, sf.conf)
		f.state.CommittedHead.ShardInfo = append(f.state.CommittedHead.ShardInfo, abdrc.ShardInfo{Partition: 9, IR: &types.InputRecord{BlockHash: bytes.Repeat([]byte{3}, 32)}})
		return f, sf
	}
	change := func(t *testing.T, f *operatorAssignmentFixture, sf shardFixture, installed *types.PartitionDescriptionRecord, mutate func(*types.PartitionDescriptionRecord)) assignment.Change {
		succ, err := trust.NewSuccessor(installed, []*types.NodeInfo{sf.nextKey.info})
		require.NoError(t, err)
		if mutate != nil {
			mutate(succ)
		}
		ctx := assignment.PoPContext{Network: 5, Attempt: 0}
		copy(ctx.Predecessor[:], f.predecessor)
		pop, err := assignment.SignPoP(sf.nextKey.signer, ctx, succ, sf.nextKey.id)
		require.NoError(t, err)
		ch, err := assignment.EncodeReplaceShardValidators(installed.PartitionID, installed.ShardID, installed, succ, []assignment.PoP{pop})
		require.NoError(t, err)
		return ch
	}

	t.Run("built, endorsed and re-verified by a voter", func(t *testing.T) {
		f, sf := setup(t)
		p := f.proposal(t)
		p.Changes = []assignment.Change{change(t, f, sf, sf.conf, nil)}
		plan, err := f.cm.buildHandoffPlanFromState(f.next, f.state, p)
		require.NoError(t, err)
		c, err := assignment.DecodeCandidate(plan.CandidatePreimage)
		require.NoError(t, err)
		require.Len(t, c.Changes, 1)
		require.NoError(t, f.cm.endorseHandoffAtState(context.Background(), plan, f.preparedState(t, plan)))
		// A tampered change in the preimage no longer matches the digest the body binds.
		tampered := plan
		tampered.Signer = f.node.PeerConf.ID.String()
		tampered.CandidatePreimage = append(bytes.Clone(plan.CandidatePreimage[:len(plan.CandidatePreimage)-1]), plan.CandidatePreimage[len(plan.CandidatePreimage)-1]^1)
		_, _, err = f.cm.validateHandoffApproval(&tampered)
		require.ErrorIs(t, err, ErrHandoffApproval)
	})

	refusals := []struct {
		name  string
		build func(t *testing.T, f *operatorAssignmentFixture, sf shardFixture) []assignment.Change
		want  error
	}{
		{"a proof_type change", func(t *testing.T, f *operatorAssignmentFixture, sf shardFixture) []assignment.Change {
			return []assignment.Change{change(t, f, sf, sf.conf, func(s *types.PartitionDescriptionRecord) { s.PartitionParams["proof_type"] = "sp1" })}
		}, assignment.ErrConfig},
		{"a configuration that is not the installed one", func(t *testing.T, f *operatorAssignmentFixture, sf shardFixture) []assignment.Change {
			stale := *sf.conf
			stale.T2Timeout += time.Second
			return []assignment.Change{change(t, f, sf, &stale, nil)}
		}, handoffstate.ErrCandidateContext},
		{"a shard that does not exist", func(t *testing.T, f *operatorAssignmentFixture, sf shardFixture) []assignment.Change {
			ghost := *sf.conf
			ghost.PartitionID = 77
			return []assignment.Change{change(t, f, sf, &ghost, nil)}
		}, assignment.ErrChange},
		{"a reserved kind", func(t *testing.T, f *operatorAssignmentFixture, sf shardFixture) []assignment.Change {
			ch := change(t, f, sf, sf.conf, nil)
			ch.Kind = assignment.ChangeAddPartition
			return []assignment.Change{ch}
		}, assignment.ErrUnsupportedChange},
		{"a possession proof for another attempt", func(t *testing.T, f *operatorAssignmentFixture, sf shardFixture) []assignment.Change {
			succ, err := trust.NewSuccessor(sf.conf, []*types.NodeInfo{sf.nextKey.info})
			require.NoError(t, err)
			ctx := assignment.PoPContext{Network: 5, Attempt: 3}
			copy(ctx.Predecessor[:], f.predecessor)
			pop, err := assignment.SignPoP(sf.nextKey.signer, ctx, succ, sf.nextKey.id)
			require.NoError(t, err)
			ch, err := assignment.EncodeReplaceShardValidators(9, sf.conf.ShardID, sf.conf, succ, []assignment.PoP{pop})
			require.NoError(t, err)
			return []assignment.Change{ch}
		}, assignment.ErrPoP},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			f, sf := setup(t)
			p := f.proposal(t)
			p.Changes = tc.build(t, f, sf)
			_, err := f.cm.buildHandoffPlanFromState(f.next, f.state, p)
			require.ErrorIs(t, err, ErrHandoffApproval)
			require.ErrorIs(t, err, tc.want)
			require.Empty(t, f.cm.handoffPlans, "a refused proposal leaves no endorsement state")
		})
	}
	t.Run("an unacknowledged aggregator configuration", func(t *testing.T) {
		f, sf := setup(t)
		f.state.CommittedHead.ShardInfo[1].IRTR.Epoch = 1
		p := f.proposal(t)
		p.Changes = []assignment.Change{change(t, f, sf, sf.conf, nil)}
		_, err := f.cm.buildHandoffPlanFromState(f.next, f.state, p)
		require.ErrorIs(t, err, storage.ErrAssignmentAckPending)
	})
}

// chainOrchestration is the consensus manager's orchestration with a derived history of n committed, unacknowledged assignment steps.
type chainOrchestration struct {
	Orchestration
	steps []assignment.ChainStep
	base  *types.PartitionDescriptionRecord
}

func (o chainOrchestration) DerivedChain(types.PartitionID, types.ShardID, uint64) ([]assignment.ChainStep, error) {
	return o.steps, nil
}

func (o chainOrchestration) ShardConfigByEpoch(types.PartitionID, types.ShardID, uint64) (*types.PartitionDescriptionRecord, error) {
	return o.base, nil
}

// The operator's planner refuses, before any endorsement is signed or any Prepare is ordered, the supersession that root block
// validation would refuse (the unacknowledged chain may not grow past handoff.MaxSupersessionSpan): a refused proposal leaves no plan
// and no intent, and the leader orders a record only for a plan the planner built, so it can never propose such a record.
func TestPlannerRefusesASupersessionThatWouldOverflowTheChain(t *testing.T) {
	span := int(handoff.MaxSupersessionSpan)
	plan := func(t *testing.T, committed int) (*operatorAssignmentFixture, error) {
		f := newOperatorAssignmentFixture(t)
		o := chainOrchestration{Orchestration: f.cm.orchestration, base: f.current}
		for i := 1; i <= committed; i++ {
			o.steps = append(o.steps, assignment.ChainStep{ShardEpoch: uint64(i), RootEpoch: uint64(10 + i),
				ConfHash: bytes.Repeat([]byte{byte(i)}, 32), RecordID: bytes.Repeat([]byte{byte(0x80 + i)}, 32), CandidateDigest: bytes.Repeat([]byte{byte(0x40 + i)}, 32)})
		}
		f.cm.orchestration = o
		f.state.CommittedHead.ShardInfo[0].IRTR.Epoch = uint64(committed) // pending: the technical record is ahead of the certified IR
		p := f.proposal(t)
		p.Supersede = true
		_, err := f.cm.buildHandoffPlanFromState(f.next, f.state, p)
		return f, err
	}
	t.Run("the limit is not what stops a chain that stays within it", func(t *testing.T) {
		_, err := plan(t, span-1)
		require.NotErrorIs(t, err, storage.ErrSupersessionChainTooLong, "%d committed steps plus this supersession is exactly the span", span-1)
	})
	t.Run("a supersession past the limit is refused with the sentinel and leaves no plan or intent", func(t *testing.T) {
		for _, committed := range []int{span, span + 1} {
			f, err := plan(t, committed)
			require.ErrorIs(t, err, ErrHandoffApproval)
			require.ErrorIs(t, err, storage.ErrSupersessionChainTooLong, "%d committed steps", committed)
			require.ErrorIs(t, err, storage.ErrSupersessionInvalid)
			require.ErrorContains(t, err, storage.ChainTooLongAdvice, "the operator who proposed it is told what to do")
			require.Empty(t, f.cm.handoffPlans, "no endorsement state")
			for attempt := uint64(0); attempt < 3; attempt++ {
				require.Nil(t, f.cm.pendingIntent(attempt), "no intent, so the leader has nothing to order a Prepare for")
			}
		}
	})
}

// The context the operator tooling derives a recovery authorization from carries the configuration of the last ACKNOWLEDGED assignment: the shard's
// configuration at the epoch of its certified input record, which is not the latest stored one while an activated assignment waits for its
// acknowledgement.
func TestTheAcknowledgedConfigurationIsTheOneAtTheCertifiedEpoch(t *testing.T) {
	later := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 3 * time.Second, Epoch: 1, EpochStart: 100,
		PartitionParams: map[string]string{"seal_registry_genesis": "g", trust.CouplingParam: "true", storage.ParamContinuityMaxDist: "1/2"}}
	f := newOperatorAssignmentFixture(t)
	shard := func(epoch uint64) abdrc.ShardInfo {
		return abdrc.ShardInfo{Partition: 8, IR: &types.InputRecord{BlockHash: f.parent, Epoch: epoch}}
	}
	got, err := acknowledgedShardConfig(f.cm.orchestration, shard(0))
	require.NoError(t, err)
	require.Equal(t, f.current.Epoch, got.Epoch)
	require.Equal(t, f.current.T2Timeout, got.T2Timeout)

	// an epoch the orchestration does not hold is no acknowledged configuration
	_, err = acknowledgedShardConfig(f.cm.orchestration, shard(7))
	require.ErrorIs(t, err, ErrHandoffApproval)
	// a shard without a certified input record has acknowledged nothing
	_, err = acknowledgedShardConfig(f.cm.orchestration, abdrc.ShardInfo{Partition: 8})
	require.ErrorIs(t, err, ErrHandoffApproval)
	// an orchestration that keeps no per-epoch history cannot say
	_, err = acknowledgedShardConfig(noEpochHistory{f.cm.orchestration}, shard(0))
	require.ErrorIs(t, err, ErrHandoffApproval)

	// with a later configuration stored, the acknowledged epoch still selects its own
	pendingFixture := newOperatorAssignmentFixture(t, later)
	got, err = acknowledgedShardConfig(pendingFixture.cm.orchestration, abdrc.ShardInfo{Partition: 8, IR: &types.InputRecord{Epoch: 0}})
	require.NoError(t, err)
	require.EqualValues(t, 0, got.Epoch, "epoch 0 is acknowledged although epoch 1 is stored")
	got, err = acknowledgedShardConfig(pendingFixture.cm.orchestration, abdrc.ShardInfo{Partition: 8, IR: &types.InputRecord{Epoch: 1}})
	require.NoError(t, err)
	require.EqualValues(t, 1, got.Epoch)
}

// noEpochHistory hides everything but the consensus Orchestration interface.
type noEpochHistory struct{ Orchestration }
