package consensus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// v3Signers maps a node id to its signer, for the receipts the successor members sign.
func (f *planFixture) v3Signers() map[string]*testutils.TestNode {
	out := map[string]*testutils.TestNode{f.node.PeerConf.ID.String(): f.node}
	for _, o := range f.others {
		out[o.PeerConf.ID.String()] = o
	}
	return out
}

// weightedNext is the next epoch's committee: the same four keys with the exact weights 6,1,1,1 (W=9, Q=7).
func (f *planFixture) weightedNext() types.RootTrustBaseV1 {
	next := *f.old
	next.Epoch = 2
	next.RootNodes = make([]*types.NodeInfo, len(f.old.RootNodes))
	for i, n := range f.old.RootNodes {
		next.RootNodes[i] = &types.NodeInfo{NodeID: n.NodeID, SigKey: n.SigKey, Stake: 1}
	}
	next.RootNodes[0].Stake = 6
	return next
}

func (f *planFixture) receiptsFor(t *testing.T, c V3Candidate, skip ...string) []byte {
	t.Helper()
	ctx := q3format.ContextFor(c.Body, c.Attempt, c.Candidate)
	var rs []q3format.Receipt
signing:
	for _, m := range c.Body.Members {
		for _, s := range skip {
			if s == m.NodeID {
				continue signing
			}
		}
		r, err := q3format.SignReceipt(ctx, m.NodeID, f.v3Signers()[m.NodeID].Signer)
		require.NoError(t, err)
		rs = append(rs, r)
	}
	raw, err := q3format.EncodeReceipts(rs)
	require.NoError(t, err)
	return raw
}

func certifiedParentState(t *testing.T, f *planFixture) *abdrc.StateMsg {
	t.Helper()
	state, err := f.cm.blockStore().GetState()
	require.NoError(t, err)
	state.CommittedHead.ShardInfo = []abdrc.ShardInfo{{Partition: 8, IR: &types.InputRecord{BlockHash: f.parentHash}}}
	return state
}

func TestConcurrentV3IntentAndEndorseDuringFirstPrepare(t *testing.T) {
	f := newPlanFixtureOpts(t, true)
	cm := f.cm
	next := f.weightedNext()
	state := certifiedParentState(t, f)
	candidate, err := cm.v3CandidateFromState(&next, state, nil)
	require.NoError(t, err)
	plan, err := cm.buildHandoffPlanV3FromState(&next, state, nil, f.receiptsFor(t, candidate))
	require.NoError(t, err)
	require.NoError(t, cm.AcceptHandoffIntent(plan))

	cm.leaderSelector = constLeader{leader: cm.id}
	cm.pacemaker.Reset(t.Context(), cm.blockStore().GetHighQc().GetRound(), nil, nil)
	t.Cleanup(cm.pacemaker.Stop)
	// Give the idle fixture an EVM tip for the real proposal trial to bind.
	parent, err := cm.blockStore().Block(cm.blockStore().GetHighQc().GetRound())
	require.NoError(t, err)
	conf, err := cm.orchestration.ShardConfig(8, types.ShardID{}, parent.GetRound())
	require.NoError(t, err)
	shard, err := storage.NewShardInfo(conf, crypto.SHA256)
	require.NoError(t, err)
	shard.IR.BlockHash = bytes.Clone(f.parentHash)
	parent.ShardState.States[types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}] = shard

	start := make(chan struct{})
	var group sync.WaitGroup
	intents, endorsements := make(chan error, 16), make(chan error, 16)
	group.Add(2*cap(intents) + 1)
	for range cap(intents) {
		go func() {
			defer group.Done()
			<-start
			intents <- cm.AcceptHandoffIntent(plan)
		}()
		go func() {
			defer group.Done()
			<-start
			endorsements <- cm.EndorseHandoff(t.Context(), plan)
		}()
	}
	go func() {
		defer group.Done()
		<-start
		cm.processNewRoundEvent(t.Context())
	}()
	close(start)
	group.Wait()
	for range cap(intents) {
		require.NoError(t, <-intents)
		require.ErrorIs(t, <-endorsements, ErrEndorseBeforePrepare)
	}
	proposal := f.mockNet.WaitRootProposal(t)
	require.Len(t, proposal.Block.Payload.HandoffRecords, 1)
	record, err := storage.DecodeOrderedHandoffRecord(proposal.Block.Payload.HandoffRecords[0])
	require.NoError(t, err)
	require.Equal(t, "prepare", record.Kind)
}

// candidateGate answers the successor check with err and records the last question.
type candidateGate struct {
	Q3Authority
	err   error
	asked candidateQuestion
}

type candidateQuestion struct {
	body, preimage, digest string
	attempt                uint64
}

type gatedRules struct {
	storage.V3FreezeRules
	gate *candidateGate
}

func (g *candidateGate) FreezeRules() storage.V3FreezeRules {
	return gatedRules{V3FreezeRules: g.Q3Authority.FreezeRules(), gate: g}
}

func (r gatedRules) VerifyCandidate(body, preimage []byte, attempt uint64, digest []byte) error {
	r.gate.asked = candidateQuestion{body: string(body), preimage: string(preimage), attempt: attempt, digest: string(digest)}
	return r.gate.err
}

// A V3 plan is the next committee with its exact weights and the readiness receipts of every member: each refusal below differs from the
// control in one thing.
func TestV3PlanCarriesExactWeightsAndRequiresEveryMembersReadiness(t *testing.T) {
	f := newPlanFixtureOpts(t, true)
	next := f.weightedNext()
	state := certifiedParentState(t, f)

	cand, err := f.cm.v3CandidateFromState(&next, state, nil)
	require.NoError(t, err)
	require.EqualValues(t, 7, cand.Body.RootThreshold, "W=9: the weighted threshold")
	weights := map[string]uint64{}
	for _, m := range cand.Body.Members {
		weights[m.NodeID] = m.Weight
	}
	require.EqualValues(t, 6, weights[next.RootNodes[0].NodeID], "the first member is the heavy one")
	require.EqualValues(t, 1, weights[next.RootNodes[1].NodeID])
	genesisID, err := f.old.Hash(crypto.SHA256)
	require.NoError(t, err)
	prior, err := q3format.Prior{Network: 5, Epoch: 1, BodyVersion: 1, Identity: genesisID}.Hash()
	require.NoError(t, err)
	require.Equal(t, prior, cand.Body.PredecessorHash, "the first V3 body's predecessor is the version-1 genesis body")

	receipts := f.receiptsFor(t, cand)
	plan, err := f.cm.buildHandoffPlanV3FromState(&next, state, nil, receipts)
	require.NoError(t, err)
	require.Equal(t, receipts, []byte(plan.Receipts))
	body, predecessor, err := f.cm.checkPlanBody(&plan)
	require.NoError(t, err, "the plan passes the same check an endorser and an accepting validator run")
	require.EqualValues(t, 3, body.version)
	require.Equal(t, genesisID, predecessor)

	refusedAs := func(name string, err error, cause error) {
		t.Helper()
		require.ErrorIs(t, err, ErrHandoffApproval, name)
		require.ErrorIs(t, err, cause, name)
	}
	_, err = f.cm.buildHandoffPlanV3FromState(&next, state, nil, f.receiptsFor(t, cand, f.others[2].PeerConf.ID.String()))
	refusedAs("a member's receipt is missing", err, q3format.ErrReceiptMissing)
	other := cand
	other.Attempt = 1
	_, err = f.cm.buildHandoffPlanV3FromState(&next, state, nil, f.receiptsFor(t, other))
	refusedAs("receipts of another attempt", err, q3format.ErrReceiptSignature)
	other = cand
	other.Candidate[0] ^= 1
	_, err = f.cm.buildHandoffPlanV3FromState(&next, state, nil, f.receiptsFor(t, other))
	refusedAs("receipts of another candidate", err, q3format.ErrReceiptSignature)
	_, err = f.cm.buildHandoffPlanV3FromState(&next, state, nil, nil)
	require.ErrorIs(t, err, ErrHandoffApproval, "no receipts at all")

	stripped := plan
	stripped.Receipts = nil
	_, _, err = f.cm.checkPlanBody(&stripped)
	require.ErrorIs(t, err, ErrHandoffApproval, "an approval without receipts is not checked as a plan")
	skewed := plan
	skewed.Attempt = 1
	_, _, err = f.cm.checkPlanBody(&skewed)
	require.ErrorIs(t, err, ErrHandoffApproval, "a plan whose attempt is not the body's")

	// the successor check of protocol revision 4 is asked about exactly this plan, and its refusal is the plan's
	gate := &candidateGate{Q3Authority: f.cm.q3, err: q3format.ErrDirectShardChange}
	f.cm.q3 = gate
	_, _, err = f.cm.checkPlanBody(&plan)
	refusedAs("the successor check refuses the candidate", err, q3format.ErrDirectShardChange)
	_, err = f.cm.buildHandoffPlanV3FromState(&next, state, nil, receipts)
	refusedAs("and no plan is built with it", err, q3format.ErrDirectShardChange)
	require.ErrorIs(t, f.cm.AcceptHandoffIntent(plan), q3format.ErrDirectShardChange, "a peer's plan is not accepted, so no Prepare can follow from it")
	require.Equal(t, candidateQuestion{body: string(plan.Body), preimage: string(plan.CandidatePreimage), attempt: plan.Attempt, digest: string(plan.Candidate)}, gate.asked)
	f.cm.q3 = gate.Q3Authority

	// a manager that is not wired to a verified Q3 history has no V3 plans at all
	plain := newPlanFixture(t)
	_, _, err = plain.cm.checkPlanBody(&plan)
	require.ErrorIs(t, err, ErrHandoffApproval)
	_, err = plain.cm.PlanHandoffV3(&next, nil, receipts)
	require.ErrorIs(t, err, ErrHandoffApproval)
}

// The leader orders the Freeze of a V3 plan with a version-3 companion that carries the plan's receipts, and the old committee's own
// authority accepts it.
func TestV3FreezeBuiltByTheLeaderIsAcceptedByTheCommitteesAuthority(t *testing.T) {
	ctx := context.Background()
	f := newPlanFixtureOpts(t, true)
	next := f.weightedNext()
	state := certifiedParentState(t, f)
	cand, err := f.cm.v3CandidateFromState(&next, state, nil)
	require.NoError(t, err)
	receipts := f.receiptsFor(t, cand)
	plan, err := f.cm.buildHandoffPlanV3FromState(&next, state, nil, receipts)
	require.NoError(t, err)
	id := cand.Body.Identity()
	genesisID, err := f.old.Hash(crypto.SHA256)
	require.NoError(t, err)

	prepareRecord := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: state.CommittedHead.Block.Round + 1,
		ActivationRound:   state.CommittedHead.Block.Round + 1 + storage.PrepareFreezeLapseRounds + storage.HandoffActivationMarginRounds,
		PredecessorBodyID: genesisID, NextBodyID: id[:], FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32), Kind: "prepare"}
	control := *state.CommittedHead.Control
	control.Phase, control.OrderedRound, control.RecordBytes = "prepared", prepareRecord.OrderedRound, prepareRecord.Bytes()
	control.PreviousDigest, control.FrozenParent = bytes.Repeat([]byte{9}, 32), bytes.Clone(f.parentHash)
	prepared := *state
	head := *state.CommittedHead
	head.Control = &control
	prepared.CommittedHead = &head

	require.NoError(t, f.cm.endorseHandoffAtState(ctx, plan, &prepared), "this validator endorses the prepared V3 plan")
	stored := f.cm.handoffPlans[id]
	require.NotNil(t, stored)
	require.EqualValues(t, 3, stored.body.version)
	domain, err := storage.EndorsementBytes(stored.record)
	require.NoError(t, err)
	abortDomain, err := storage.AbortEndorsementBytes(stored.record)
	require.NoError(t, err)
	for _, other := range f.others[:2] {
		signed := stored.plan
		signed.Signer = other.PeerConf.ID.String()
		signed.Signature, err = other.Signer.SignBytes(domain)
		require.NoError(t, err)
		signed.AbortSignature, err = other.Signer.SignBytes(abortDomain)
		require.NoError(t, err)
		require.NoError(t, f.cm.onHandoffApprovalMsg(ctx, &signed))
	}
	parentQC := f.cm.blockStore().GetHighQc()
	parentBlock, err := f.cm.blockStore().Block(parentQC.GetRound())
	require.NoError(t, err)
	parentBlock.ShardState.Control = prepared.CommittedHead.Control
	parentBlock.ShardState.States[types.PartitionShardID{PartitionID: 8, ShardID: (types.ShardID{}).Key()}] = &storage.ShardInfo{IR: &types.InputRecord{BlockHash: bytes.Clone(f.parentHash)}}
	records, err := f.cm.handoffRecordsForRound(prepared.CommittedHead.Control.OrderedRound+1, parentQC)
	require.NoError(t, err)
	require.Len(t, records, 2)
	freeze, err := storage.DecodeOrderedHandoffRecord(records[0])
	require.NoError(t, err)
	companion, err := storage.ParseFreezeCompanion(records[1])
	require.NoError(t, err)
	require.EqualValues(t, 3, companion.Version, "a V3 plan is ordered with a version-3 companion")
	require.Equal(t, receipts, companion.Receipts)
	require.Equal(t, plan.Body, companion.Body)

	// the real genesis authority of this manager accepts exactly what the leader built, and refuses it with one thing changed
	parent, err := f.cm.blockStore().VerifyFreezeCompanion(freeze, records[1])
	require.NoError(t, err)
	require.Equal(t, f.parentHash, parent)
	tampered := freeze
	tampered.Attempt++
	_, err = f.cm.blockStore().VerifyFreezeCompanion(tampered, records[1])
	require.ErrorIs(t, err, storage.ErrHandoffRecord)
	noReceipts, err := (storage.FreezeV3Authorization{Version: 3, Body: companion.Body, Parent: companion.Parent, Candidate: companion.Candidate,
		Receipts: []byte{0x80}, Signatures: companion.Signatures}).Bytes()
	require.NoError(t, err)
	_, err = f.cm.blockStore().VerifyFreezeCompanion(freeze, noReceipts)
	require.ErrorIs(t, err, storage.ErrFreezeV3Receipts, "receipts that are not a member set")
}

var _ = abdrc.HandoffApprovalMsg{}

// The receipts are signed over the exact body the members were shown. Its earliest activation and change record depend on the committed round it
// was derived at, so planning after the ordinary round moved must reuse that body, not rebuild one the receipts do not verify for.
func TestV3PlanKeepsTheBodyTheMembersSignedAfterTheCommittedRoundMoves(t *testing.T) {
	f := newPlanFixtureOpts(t, true)
	next := f.weightedNext()
	state := certifiedParentState(t, f)
	cand, err := f.cm.v3CandidateFromState(&next, state, nil)
	require.NoError(t, err)
	receipts := f.receiptsFor(t, cand)
	f.cm.v3Planned.Store(&cand)

	later := *state
	head := *state.CommittedHead
	block := *head.Block
	block.Round += 3
	head.Block = &block
	later.CommittedHead = &head
	moved, err := f.cm.v3CandidateFromState(&next, &later, nil)
	require.NoError(t, err)
	require.Equal(t, cand.Candidate, moved.Candidate, "the digest does not see the round")
	require.NotEqual(t, cand.Body.Identity(), moved.Body.Identity(), "the rebuilt body does: this is what the receipts must not be checked against")

	plan, err := f.cm.buildHandoffPlanV3FromState(&next, &later, nil, receipts)
	require.NoError(t, err)
	require.Equal(t, cand.Body.Encode(), []byte(plan.Body), "the plan carries the body the members signed")
	require.Equal(t, cand.ActivationRound, plan.ActivationRound)
	_, _, err = f.cm.checkPlanBody(&plan)
	require.NoError(t, err)

	// without the derived candidate the rebuild is refused, with the receipt sentinel
	f.cm.v3Planned.Store(nil)
	_, err = f.cm.buildHandoffPlanV3FromState(&next, &later, nil, receipts)
	require.ErrorIs(t, err, q3format.ErrReceiptSignature)

	// a candidate derived for another attempt is superseded, with its own sentinel
	stale := cand
	stale.Attempt = cand.Attempt + 1
	f.cm.v3Planned.Store(&stale)
	_, err = f.cm.buildHandoffPlanV3FromState(&next, &later, nil, receipts)
	require.ErrorIs(t, err, ErrV3CandidateSuperseded)
}

// A validator stages the candidate another validator derived; it refuses a body that is not the next epoch of its own chain.
func TestAValidatorStagesAnotherValidatorsCandidateOnlyForItsOwnChain(t *testing.T) {
	f := newPlanFixtureOpts(t, true)
	next := f.weightedNext()
	cand, err := f.cm.v3CandidateFromState(&next, certifiedParentState(t, f), nil)
	require.NoError(t, err)

	st, err := f.cm.Q3Status()
	require.NoError(t, err)
	require.Nil(t, st.Staged, "nothing staged before")
	require.NoError(t, f.cm.StageV3Candidate(cand.Body.Encode(), cand.Candidate, cand.Attempt, cand.CandidatePreimage))
	st, err = f.cm.Q3Status()
	require.NoError(t, err)
	require.Equal(t, cand.Candidate, st.Staged.CandidateDigest)
	require.Equal(t, cand.Body.Identity(), st.Staged.BodyID)
	require.EqualValues(t, cand.Attempt, st.Staged.Attempt)

	other := cand.Body
	other.Config.Genesis[0] ^= 1
	require.ErrorIs(t, f.cm.StageV3Candidate(other.Encode(), cand.Candidate, 0, cand.CandidatePreimage), ErrHandoffApproval, "another root genesis")
	later := cand.Body
	later.Epoch = 3
	require.ErrorIs(t, f.cm.StageV3Candidate(later.Encode(), cand.Candidate, 0, cand.CandidatePreimage), ErrHandoffApproval, "not the next epoch")
	require.ErrorIs(t, f.cm.StageV3Candidate([]byte("not a body"), cand.Candidate, 0, nil), ErrHandoffApproval)
	require.ErrorIs(t, newPlanFixture(t).cm.StageV3Candidate(cand.Body.Encode(), cand.Candidate, 0, cand.CandidatePreimage), ErrHandoffApproval, "a validator with no Q3 history")
	st, err = f.cm.Q3Status()
	require.NoError(t, err)
	require.Equal(t, cand.Candidate, st.Staged.CandidateDigest, "a refused candidate does not replace the staged one")
}

// activeV3Epoch is a Q3 history whose installed epoch is a V3 (weighted) epoch: the only thing the planner asks of it.
type activeV3Epoch struct{ Q3Authority }

func (activeV3Epoch) Activated(uint64) (q3format.Entry, bool) { return q3format.Entry{}, true }

// A plan request that is neither Q3 nor carries receipts is a V2 plan. In a V3 epoch it is refused by name, decided from the root's
// authenticated epoch; the same request in a unit-stake, non-V3 epoch still plans. Only the epoch kind differs between the two.
func TestAV2PlanInAV3EpochIsRefusedByName(t *testing.T) {
	f := newPlanFixture(t)
	state := certifiedParentState(t, f)
	next := f.next

	t.Run("a unit-stake non-V3 epoch plans V2", func(t *testing.T) {
		plan, err := f.cm.buildHandoffPlanFromState(&next, state, nil)
		require.NoError(t, err)
		require.NotEmpty(t, plan.Body)
	})

	t.Run("a V3 epoch refuses the same request by name", func(t *testing.T) {
		current := *f.cm.trustBase.Load()
		defer f.cm.trustBase.Store(&current)
		later := current
		later.Epoch = 2 // epoch 1 is the genesis epoch, never V3
		f.cm.trustBase.Store(&later)
		f.cm.q3 = activeV3Epoch{}
		defer func() { f.cm.q3 = nil }()
		require.EqualValues(t, q3format.BodyVersion, f.cm.currentBodyVersion())
		_, err := f.cm.buildHandoffPlanFromState(&next, state, nil)
		require.ErrorIs(t, err, ErrHandoffNeedsV3Plan)
		require.ErrorIs(t, err, ErrHandoffApproval, "the named refusal is still an approval refusal")
		_, err = f.cm.PlanHandoff(&next, nil)
		require.ErrorIs(t, err, ErrHandoffNeedsV3Plan, "the operator entry point refuses before it registers any intent")
		require.Nil(t, f.cm.pendingIntent(0))
	})

	t.Run("so does the genesis epoch of a chain of protocol revision 4, and only of one", func(t *testing.T) {
		f.cm.q3 = activeV3Epoch{}
		defer func() { f.cm.q3 = nil }()
		require.EqualValues(t, 1, f.cm.trustBase.Load().Epoch)
		_, err := f.cm.PlanHandoff(&next, nil)
		require.NotErrorIs(t, err, ErrHandoffNeedsV3Plan, "an older chain plans out of its genesis epoch as its binaries did (#1511 final review B1)")
		require.NoError(t, f.cm.blockStore().EnableV3Freeze(q3active.FreezeRules{Config: q3format.Q3ConfigDerived(5, [32]byte{1})}))
		_, err = f.cm.PlanHandoff(&next, nil)
		require.ErrorIs(t, err, ErrHandoffNeedsV3Plan)
	})
}

// A root serves its records to the EVM validators of the candidate staged on it while that candidate is the next epoch (a joiner that is
// behind catches up before its assignment is installed): exactly the candidate's verified members, none for a refused stage, replaced by
// the next stage, and none once the epoch the candidate would install is no longer the next one.
func TestAStagedCandidatesEVMMembersAreServedUntilTheEpochIsNotTheNextOne(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	root := newQ3Replica(t, f, f.NewNodes[0]) // a root of the successor committee
	root.mustOpen(true)
	t.Cleanup(root.close)
	require.NoError(t, root.rt.Recover(context.Background()))
	c, err := assignment.DecodeCandidate(f.Candidate)
	require.NoError(t, err)
	require.NotEmpty(t, c.Identities)
	digest := sha256.Sum256(f.Candidate)

	for _, id := range c.Identities {
		require.False(t, root.manager.IsStagedValidator(id.EVMNodeID), "nothing is staged yet")
	}
	wrong := sha256.Sum256([]byte("not the candidate"))
	require.Error(t, root.manager.StageV3Candidate(f.Body.Encode(), wrong, 0, f.Candidate))
	require.False(t, root.manager.IsStagedValidator(c.Identities[0].EVMNodeID), "a refused stage serves nobody")

	require.NoError(t, root.manager.StageV3Candidate(f.Body.Encode(), digest, 0, f.Candidate))
	for _, id := range c.Identities {
		require.True(t, root.manager.IsStagedValidator(id.EVMNodeID), "a member of the staged successor assignment: %s", id.EVMNodeID)
	}
	require.False(t, root.manager.IsStagedValidator("a-stranger"))
	for _, m := range f.Body.Members {
		require.True(t, root.manager.IsStagedRoot(m.NodeID), "a root of the staged successor committee: %s", m.NodeID)
	}
	require.False(t, root.manager.IsStagedRoot("a-stranger"))
	require.Error(t, root.manager.StageV3Candidate(f.Body.Encode(), wrong, 0, f.Candidate))
	require.True(t, root.manager.IsStagedValidator(c.Identities[0].EVMNodeID), "a refused stage leaves the earlier one")

	// a root-only candidate replaces the grant with nothing
	root.manager.storeStagedEVM(f.Body.Epoch, assignment.Candidate{}, nil)
	require.False(t, root.manager.IsStagedValidator(c.Identities[0].EVMNodeID))
	require.False(t, root.manager.IsStagedRoot(f.Body.Members[0].NodeID))

	// the grant is for the next epoch only
	granted := assignment.Candidate{Identities: []assignment.Identity{{EVMNodeID: c.Identities[0].EVMNodeID}}}
	root.manager.storeStagedEVM(f.Body.Epoch+1, granted, nil)
	require.False(t, root.manager.IsStagedValidator(c.Identities[0].EVMNodeID), "not the next epoch")
	root.manager.storeStagedEVM(f.Body.Epoch, granted, nil)
	require.True(t, root.manager.IsStagedValidator(c.Identities[0].EVMNodeID))
}
