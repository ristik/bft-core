package consensus

import (
	"bytes"
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

// viewOpts vary what a resolved view builds on. The zero value is the shard of newViewTarget at shard round 0.
type viewOpts struct {
	shardRound uint64        // advances the last certified shard round (and with it the anchor)
	t2         time.Duration // a different configuration is a different assignment
	refRound   uint64        // root round of the reference
	round      uint64        // target root round
	purpose    storage.RequestPurpose
	pending    bool              // the shard's last change is not certified yet
	partition  types.PartitionID // another shard's view; zero is the shard 1 of the other tests
}

// viewOf resolves the view of the shard of nodes/infos under opts, through the exported snapshot API only.
func viewOf(t *testing.T, infos []*types.NodeInfo, o viewOpts) *storage.RequestRoundView {
	t.Helper()
	if o.t2 == 0 {
		o.t2 = 2500 * time.Millisecond
	}
	if o.refRound == 0 {
		o.refRound = 10
	}
	if o.round == 0 {
		o.round = 12
	}
	if o.purpose == 0 {
		o.purpose = storage.PurposeCertify
	}
	partition := types.PartitionID(1)
	if o.partition != 0 {
		partition = o.partition
	}
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: partition, PartitionTypeID: 1, ShardID: types.ShardID{},
		UnitIDLen: 256, TypeIDLen: 32, T2Timeout: o.t2, Validators: infos}
	si, err := storage.NewShardInfo(pdr, crypto.SHA256)
	require.NoError(t, err)
	si.RootHash = bytes.Repeat([]byte{0x5C + byte(o.shardRound)}, 32)
	si.TR.Round += o.shardRound
	ir := &types.InputRecord{Version: 1, RoundNumber: si.TR.Round, PreviousHash: []byte{1}, Hash: si.RootHash, BlockHash: []byte{2}, SummaryValue: []byte{3}, Timestamp: 1000}
	si.TR.Round++ // the record is certified
	si.IR = ir
	si.Reference = drctypes.ShardReference{Round: o.refRound, Time: 1000, Epoch: 3, Inherited: o.pending}
	body, parent := bytes.Repeat([]byte{0xA0}, 32), bytes.Repeat([]byte{0x9D, byte(o.shardRound)}, 16)
	anchor, err := storage.NewRequestAnchor(pdr, crypto.SHA256, 3, body, 7)
	require.NoError(t, err)
	view, err := storage.ResolveParentView(anchorHistory{anchor: anchor, body: body}, si, parent, o.round, crypto.SHA256, o.purpose, nil)
	require.NoError(t, err)
	return view
}

type fixture struct {
	nodes []*testutils.TestNode
	infos []*types.NodeInfo
}

func newFixture(t *testing.T) *fixture {
	nodes, infos := testutils.CreateTestNodes(t, 3)
	return &fixture{nodes: nodes, infos: infos}
}

// proof is a quorum proof of the first two nodes for the given state hash, built on the view's expected record.
func (f *fixture) proof(t *testing.T, v *storage.RequestRoundView, hash byte) *drctypes.IRChangeReq {
	t.Helper()
	tr := v.ExpectedTR()
	var reqs []*certification.BlockCertificationRequest
	for i := 0; i < 2; i++ {
		req := &certification.BlockCertificationRequest{PartitionID: 1, ShardID: types.ShardID{}, NodeID: f.infos[i].NodeID, InputRecord: &types.InputRecord{
			Version: 1, RoundNumber: tr.Round, PreviousHash: v.PreviousStateHash(), Hash: []byte{hash}, BlockHash: []byte{8}, SummaryValue: []byte{3}, Timestamp: 1000}}
		require.NoError(t, req.Sign(f.nodes[i].Signer))
		reqs = append(reqs, req)
	}
	return &drctypes.IRChangeReq{Partition: 1, Shard: types.ShardID{}, CertReason: drctypes.Quorum, Requests: reqs}
}

// notPossible is a proof that no quorum is possible: all three nodes report different results.
func (f *fixture) notPossible(t *testing.T, v *storage.RequestRoundView) *drctypes.IRChangeReq {
	t.Helper()
	tr := v.ExpectedTR()
	var reqs []*certification.BlockCertificationRequest
	for i := 0; i < 3; i++ {
		req := &certification.BlockCertificationRequest{PartitionID: 1, ShardID: types.ShardID{}, NodeID: f.infos[i].NodeID, InputRecord: &types.InputRecord{
			Version: 1, RoundNumber: tr.Round, PreviousHash: v.PreviousStateHash(), Hash: []byte{byte(20 + i)}, BlockHash: []byte{8}, SummaryValue: []byte{3}, Timestamp: 1000}}
		require.NoError(t, req.Sign(f.nodes[i].Signer))
		reqs = append(reqs, req)
	}
	return &drctypes.IRChangeReq{Partition: 1, Shard: types.ShardID{}, CertReason: drctypes.QuorumNotPossible, Requests: reqs}
}

func newViewVerifier(t *testing.T) *IRChangeReqVerifier {
	ver, err := NewIRChangeReqVerifier(&Parameters{BlockRate: 900 * time.Millisecond}, &MockState{})
	require.NoError(t, err)
	return ver
}

// fixedResolver answers every query with one view or one error, and counts the queries.
type fixedResolver struct {
	view    *storage.RequestRoundView
	err     error
	queries []storage.RequestPurpose
	rounds  []uint64
}

func (r *fixedResolver) ForParent(ParentSource) ViewResolver { return r }

func (r *fixedResolver) ResolveView(_ types.PartitionID, _ types.ShardID, round uint64, p storage.RequestPurpose) (*storage.RequestRoundView, error) {
	r.queries, r.rounds = append(r.queries, p), append(r.rounds, round)
	return r.view, r.err
}

var shard1 = types.ShardID{}

func inBuffer(b *IrReqBuffer) bool { return b.IsChangeInBuffer(1, shard1) }

func TestAddViewRefusalsLeaveTheBufferUnchanged(t *testing.T) {
	f := newFixture(t)
	v := viewOf(t, f.infos, viewOpts{})
	ver := newViewVerifier(t)
	b := NewIrReqBuffer(logger.New(t))

	require.ErrorIs(t, b.AddView(nil, f.proof(t, v, 9), ver), drctypes.ErrInvalidRequest)
	require.ErrorIs(t, b.AddView(v, nil, ver), drctypes.ErrInvalidRequest)
	timeout := &drctypes.IRChangeReq{Partition: 1, CertReason: drctypes.T2Timeout}
	err := b.AddView(v, timeout, ver)
	require.ErrorIs(t, err, ErrTimeoutRequest)
	require.ErrorContains(t, err, "timeout can only be proposed by leader")
	one := f.proof(t, v, 9)
	one.Requests = one.Requests[:1]
	require.ErrorIs(t, b.AddView(v, one, ver), quorumweight.ErrQuorumNotReached, "a proof short of the quorum is refused by the verifier")
	require.False(t, inBuffer(b))

	p2 := NewIrReqBuffer(logger.New(t), storage.ProfileHandoff)
	require.ErrorIs(t, p2.AddView(v, &drctypes.IRChangeReq{Partition: drctypes.ControlPartition, CertReason: drctypes.Quorum}, ver), drctypes.ErrControlPartition)

	// a collection view of the assignment in force (no successor committed) is not collection-only
	coll := viewOf(t, f.infos, viewOpts{purpose: storage.PurposeCollect})
	require.False(t, coll.CollectionOnly())
	require.NoError(t, b.AddView(coll, f.proof(t, coll, 9), ver))
}

func TestAddViewBuffersOwnedTaggedCopyAndComparesWithinOneView(t *testing.T) {
	f := newFixture(t)
	v := viewOf(t, f.infos, viewOpts{})
	ver := newViewVerifier(t)
	b := NewIrReqBuffer(logger.New(t))

	p := f.proof(t, v, 9)
	require.NoError(t, b.AddView(v, p, ver))
	require.True(t, inBuffer(b))
	entry := b.irChgReqBuffer[types.PartitionShardID{PartitionID: 1, ShardID: shard1.Key()}]
	require.Equal(t, v.AssignmentKey(), entry.assignKey)
	require.Equal(t, v.RoundTag(), entry.roundTag)
	require.Equal(t, v.ViewKey(), entry.viewKey)
	require.Len(t, entry.proofDigest, 32)
	require.NotSame(t, p, entry.Req, "the buffer owns a copy of the proof")
	p.Requests[0].InputRecord.Hash[0] ^= 0xFF
	require.EqualValues(t, 9, entry.Req.Requests[0].InputRecord.Hash[0], "mutating the caller's proof does not change the buffered one")

	require.NoError(t, b.AddView(v, f.proof(t, v, 9), ver), "the same result under the same view is a duplicate")
	err := b.AddView(v, f.proof(t, v, 7), ver)
	require.ErrorIs(t, err, ErrEquivocation, "another result under the same view is equivocation")
	require.ErrorContains(t, err, "equivocating request for partition")
	require.NotContains(t, err.Error(), "reason has changed")
	// only the reason differs and nothing else is true of it: a quorum proof does not prove that no quorum is possible
	timeoutReason := f.proof(t, v, 9)
	timeoutReason.CertReason = drctypes.QuorumNotPossible
	err = b.AddView(v, timeoutReason, ver)
	require.ErrorIs(t, err, drctypes.ErrInvalidRequest)
	require.NotErrorIs(t, err, ErrEquivocation)
	// a genuine proof that no quorum is possible, against the buffered quorum result, is a changed reason
	err = b.AddView(v, f.notPossible(t, v), ver)
	require.ErrorIs(t, err, ErrEquivocation)
	require.ErrorContains(t, err, "reason has changed")
}

// A proof buffered under an earlier shard round, anchor or assignment is retired before the comparison: it neither makes fresh
// work look equivocating nor survives it. A failed fresh add retires nothing.
func TestAddViewRetiresStaleEntriesBeforeTheEquivocationCheck(t *testing.T) {
	f := newFixture(t)
	ver := newViewVerifier(t)
	old := viewOf(t, f.infos, viewOpts{})
	for name, fresh := range map[string]*storage.RequestRoundView{
		"advanced shard round/anchor": viewOf(t, f.infos, viewOpts{shardRound: 1}),
		"another assignment":          viewOf(t, f.infos, viewOpts{t2: 4 * time.Second}),
	} {
		t.Run(name, func(t *testing.T) {
			b := NewIrReqBuffer(logger.New(t))
			require.NoError(t, b.AddView(old, f.proof(t, old, 9), ver))
			key := types.PartitionShardID{PartitionID: 1, ShardID: shard1.Key()}
			oldDigest := b.irChgReqBuffer[key].proofDigest

			bad := f.proof(t, fresh, 7)
			bad.Requests = bad.Requests[:1]
			require.ErrorIs(t, b.AddView(fresh, bad, ver), quorumweight.ErrQuorumNotReached)
			require.Equal(t, oldDigest, b.irChgReqBuffer[key].proofDigest, "a refused add retires nothing")

			require.NoError(t, b.AddView(fresh, f.proof(t, fresh, 7), ver), "different result under the fresh view is not equivocation")
			require.Equal(t, fresh.ViewKey(), b.irChgReqBuffer[key].viewKey)
			require.Equal(t, fresh.RoundTag(), b.irChgReqBuffer[key].roundTag)
			require.NotEqual(t, oldDigest, b.irChgReqBuffer[key].proofDigest)
		})
	}
	require.NotEqual(t, old.AssignmentKey(), viewOf(t, f.infos, viewOpts{t2: 4 * time.Second}).AssignmentKey())
	require.Equal(t, old.AssignmentKey(), viewOf(t, f.infos, viewOpts{shardRound: 1}).AssignmentKey())
	require.NotEqual(t, old.RoundTag(), viewOf(t, f.infos, viewOpts{shardRound: 1}).RoundTag())
}

func TestGeneratePayloadViewKeepsOnlyFreshlyVerifiedEntries(t *testing.T) {
	f := newFixture(t)
	ver := newViewVerifier(t)
	old := viewOf(t, f.infos, viewOpts{})
	fresh := viewOf(t, f.infos, viewOpts{shardRound: 1})
	timeouts := []*storage.ShardInfo{shardOf(1)}

	// a proof buffered under the old view survives to the proposal of the fresh round: it is discarded, enters no payload and
	// does not suppress the eligible timeout
	b := NewIrReqBuffer(logger.New(t))
	require.NoError(t, b.AddView(old, f.proof(t, old, 9), ver))
	res := &fixedResolver{view: fresh}
	payload, err := b.GeneratePayloadView(12, timeouts, res, ver)
	require.NoError(t, err)
	require.Len(t, payload.Requests, 1)
	require.Equal(t, drctypes.T2Timeout, payload.Requests[0].CertReason, "the stale proof suppressed nothing")
	require.Empty(t, payload.Requests[0].Requests, "a timeout proof stays empty")
	require.Equal(t, []storage.RequestPurpose{storage.PurposeCertify}, res.queries)
	require.False(t, inBuffer(b), "the buffer is cleared once the payload is done")

	// a proof verified under the fresh view enters the payload and suppresses the timeout
	b = NewIrReqBuffer(logger.New(t))
	require.NoError(t, b.AddView(fresh, f.proof(t, fresh, 9), ver))
	payload, err = b.GeneratePayloadView(12, timeouts, res, ver)
	require.NoError(t, err)
	require.Len(t, payload.Requests, 1)
	require.Equal(t, drctypes.Quorum, payload.Requests[0].CertReason)

	// eligibility is rechecked even when the assignment is unchanged: a change in the pipeline now blocks the entry
	b = NewIrReqBuffer(logger.New(t))
	require.NoError(t, b.AddView(old, f.proof(t, old, 9), ver))
	pending := viewOf(t, f.infos, viewOpts{pending: true})
	payload, err = b.GeneratePayloadView(12, nil, &fixedResolver{view: pending}, ver)
	require.NoError(t, err)
	require.Empty(t, payload.Requests, "the pending change makes the buffered proof ineligible")

	// control partition timeouts and nil shards are skipped in the handoff profile
	b = NewIrReqBuffer(logger.New(t), storage.ProfileHandoff)
	control := []*storage.ShardInfo{nil, shardOf(drctypes.ControlPartition)}
	payload, err = b.GeneratePayloadView(12, control, res, ver)
	require.NoError(t, err)
	require.Empty(t, payload.Requests)
}

// An unresolvable view aborts the proposal with the history error: the buffer stays as it was, no timeout is dropped and
// nothing is answered from other state.
func TestGeneratePayloadViewAbortsWhenAViewCannotBeResolved(t *testing.T) {
	f := newFixture(t)
	ver := newViewVerifier(t)
	v := viewOf(t, f.infos, viewOpts{})
	b := NewIrReqBuffer(logger.New(t))
	require.NoError(t, b.AddView(v, f.proof(t, v, 9), ver))

	payload, err := b.GeneratePayloadView(12, nil, &fixedResolver{err: storage.ErrAssignmentHistory}, ver)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	require.Nil(t, payload)
	require.True(t, inBuffer(b), "the buffer is not cleared by an aborted proposal")
	payload, err = b.GeneratePayloadView(12, nil, &fixedResolver{view: v}, ver)
	require.NoError(t, err)
	require.Len(t, payload.Requests, 1, "the same entry is proposed once the history is back")
}

func TestT2TimeoutsUnderViewsUseBothClocksOfTheViewsReference(t *testing.T) {
	f := newFixture(t)
	const t2 = 6 // uint64(2500ms / 450ms) + 1
	gen := func(profile uint64) *PartitionTimeoutGenerator {
		g, err := NewT2TimeoutGenerator(&Parameters{BlockRate: 900 * time.Millisecond, NetworkProfileVersion: profile})
		require.NoError(t, err)
		return g
	}
	// the snapshot's own reference does not count when a view is resolved
	parents := func(id types.PartitionID, ref drctypes.ShardReference) *storage.RequestParents {
		si := shardOf(id)
		si.Reference = ref
		return storage.NewRequestParents([]byte{1}, 1003, si)
	}
	certified := parents(1, drctypes.ShardReference{Round: 999, Time: 1})

	early := viewOf(t, f.infos, viewOpts{round: 10 + t2 - 1, purpose: storage.PurposeTimeout})
	due := viewOf(t, f.infos, viewOpts{round: 10 + t2, purpose: storage.PurposeTimeout})
	short := storage.NewRequestParents([]byte{1}, 1002, certified.Shards()...)
	gotEarly, err := gen(0).GetT2TimeoutsView(10+t2, short, &fixedResolver{view: due})
	require.NoError(t, err)
	require.Empty(t, gotEarly, "rounds suffice but the resolved reference is only two seconds old")
	got, err := gen(0).GetT2TimeoutsView(10+t2-1, certified, &fixedResolver{view: early})
	require.NoError(t, err)
	require.Empty(t, got, "one round short")
	res := &fixedResolver{view: due}
	got, err = gen(0).GetT2TimeoutsView(10+t2, certified, res)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.EqualValues(t, 1, got[0].PartitionID)
	require.Equal(t, []storage.RequestPurpose{storage.PurposeTimeout}, res.queries)

	// a longer configured T2 under another assignment is later; weights and keys never enter
	slow := viewOf(t, f.infos, viewOpts{round: 10 + t2, purpose: storage.PurposeTimeout, t2: 10 * time.Second})
	got, err = gen(0).GetT2TimeoutsView(10+t2, certified, &fixedResolver{view: slow})
	require.NoError(t, err)
	require.Empty(t, got)

	// a shard with a pending change, or one never certified, is not asked for; a view that says pending excludes it as well
	for _, ref := range []drctypes.ShardReference{{Round: 1, Time: 1, Inherited: true}, {}} {
		got, err = gen(0).GetT2TimeoutsView(10+t2, parents(1, ref), &fixedResolver{err: errors.New("must not be asked")})
		require.NoError(t, err)
		require.Empty(t, got)
	}
	pend := viewOf(t, f.infos, viewOpts{round: 10 + t2, purpose: storage.PurposeTimeout, pending: true})
	got, err = gen(0).GetT2TimeoutsView(10+t2, certified, &fixedResolver{view: pend})
	require.NoError(t, err)
	require.Empty(t, got)

	// the reference round itself is not before it: no error, and nothing is due yet
	same := viewOf(t, f.infos, viewOpts{round: 10, purpose: storage.PurposeTimeout})
	got, err = gen(0).GetT2TimeoutsView(10, certified, &fixedResolver{view: same})
	require.NoError(t, err)
	require.Empty(t, got)

	// a target round before the reference is refused before any subtraction
	got, err = gen(0).GetT2TimeoutsView(9, certified, &fixedResolver{view: due})
	require.ErrorIs(t, err, storage.ErrStaleRequestContext)
	require.ErrorIs(t, err, quorumweight.ErrRequestContext)
	require.Empty(t, got)

	// no history: reported, never a timeout from other state
	got, err = gen(0).GetT2TimeoutsView(10+t2, certified, &fixedResolver{err: storage.ErrAssignmentHistory})
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	require.Empty(t, got)
	require.False(t, errors.Is(err, storage.ErrStaleRequestContext))

	// the control partition is never timed out
	got, err = gen(storage.ProfileHandoff).GetT2TimeoutsView(10+t2, parents(drctypes.ControlPartition, drctypes.ShardReference{Round: 1, Time: 1}),
		&fixedResolver{err: errors.New("must not be asked")})
	require.NoError(t, err)
	require.Empty(t, got)
}

// The manager buffers under the view resolved for the next proposal; a resolution failure buffers nothing.
func TestManagerBuffersUnderTheViewOfTheNextProposal(t *testing.T) {
	f := newFixture(t)
	v := viewOf(t, f.infos, viewOpts{})
	pm := &Pacemaker{}
	pm.currentRound.Store(11)
	res := &fixedResolver{view: v}
	x := &ConsensusManager{irReqBuffer: NewIrReqBuffer(logger.New(t)), pacemaker: pm, irReqVerifier: newViewVerifier(t)}
	x.SetViewResolver(res)
	require.NoError(t, x.bufferIRChange(f.proof(t, v, 9)))
	require.True(t, inBuffer(x.irReqBuffer))
	require.Equal(t, []uint64{12}, res.rounds)
	require.Equal(t, []storage.RequestPurpose{storage.PurposeCertify}, res.queries)

	x.irReqBuffer = NewIrReqBuffer(logger.New(t))
	res.err = storage.ErrAssignmentHistory
	require.ErrorIs(t, x.bufferIRChange(f.proof(t, v, 9)), storage.ErrAssignmentHistory)
	require.False(t, inBuffer(x.irReqBuffer))
}

// The collector's view is the view of the next proposal for collection, and only when the view-aware branch is selected: with no
// resolver the manager reports it disabled (the collector keeps the committed ShardInfo), a resolution failure is a refusal that
// is never answered from other state, and a node in recovery refuses like ShardInfo.
func TestManagerOffersTheCollectorTheViewOfTheNextProposal(t *testing.T) {
	f := newFixture(t)
	v := viewOf(t, f.infos, viewOpts{purpose: storage.PurposeCollect})
	pm := &Pacemaker{}
	pm.currentRound.Store(11)
	x := &ConsensusManager{pacemaker: pm, recovery: &recoveryState{}}

	got, enabled, err := x.RequestView(1, shard1)
	require.NoError(t, err)
	require.False(t, enabled, "no resolver: the legacy dispatch")
	require.Nil(t, got)

	res := &fixedResolver{view: v}
	x.SetViewResolver(res)
	got, enabled, err = x.RequestView(1, shard1)
	require.NoError(t, err)
	require.True(t, enabled)
	require.Same(t, v, got)
	require.Equal(t, []uint64{12}, res.rounds, "resolved for the next proposal round")
	require.Equal(t, []storage.RequestPurpose{storage.PurposeCollect}, res.queries, "for collection")

	res.err = storage.ErrAssignmentHistory
	got, enabled, err = x.RequestView(1, shard1)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	require.True(t, enabled, "a failure is a refusal, not a fallback to the legacy dispatch")
	_ = got

	res.err = nil
	x.recovery.setTarget(recoveryTarget{qc: &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: 42}}})
	n := len(res.rounds)
	_, enabled, err = x.RequestView(1, shard1)
	require.ErrorIs(t, err, ErrViewRecovery)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	require.ErrorContains(t, err, "node is in recovery")
	require.True(t, enabled)
	require.Len(t, res.rounds, n, "a node in recovery resolves nothing")
}

func TestRequestViewResolverResolvesFromTheSuppliedParentOnly(t *testing.T) {
	_, err := NewRequestViewResolver(nil, crypto.SHA256, func(types.PartitionID, types.ShardID) (*storage.ShardInfo, []byte, error) {
		return nil, nil, nil
	}, nil)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	_, err = NewRequestViewResolver(&fakeHistory{}, crypto.SHA256, nil, nil)
	require.ErrorIs(t, err, ErrNoParentSource)
	r, err := NewRequestViewResolver(&fakeHistory{}, crypto.SHA256, func(types.PartitionID, types.ShardID) (*storage.ShardInfo, []byte, error) {
		return nil, nil, errors.New("no parent")
	}, nil)
	require.NoError(t, err)
	_, err = r.ResolveView(1, shard1, 12, storage.PurposeCertify)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory, "a missing parent is missing history, never a fallback")
	r, err = NewRequestViewResolver(&fakeHistory{}, crypto.SHA256, func(types.PartitionID, types.ShardID) (*storage.ShardInfo, []byte, error) {
		return nil, nil, nil
	}, nil)
	require.NoError(t, err)
	_, err = r.ResolveView(1, shard1, 12, storage.PurposeCertify)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
}

func TestRecoveryKeepsTheRequestHistoryOfTheViewBranch(t *testing.T) {
	old, fresh := newViewVerifier(t), newViewVerifier(t)
	carryRequestHistory(nil, fresh)
	require.Nil(t, fresh.RequestHistory(), "production has none and keeps the legacy dispatch")
	carryRequestHistory(old, fresh)
	require.Nil(t, fresh.RequestHistory())
	h := &fakeHistory{}
	old.SetRequestHistory(h)
	carryRequestHistory(old, fresh)
	require.Same(t, h, fresh.RequestHistory(), "recovery does not drop the committed history")
	carryRequestHistory(old, nil)
}

// acceptAll is a verifier that admits anything: the buffer's own guards must hold without relying on the real verifier.
type acceptAll struct{}

func (acceptAll) VerifyIRChangeReqView(v *storage.RequestRoundView, req *drctypes.IRChangeReq) (*storage.VerifiedRequest, error) {
	return &storage.VerifiedRequest{IR: &types.InputRecord{Version: 1}, ViewKey: []byte{1}, ProofDigest: []byte{2}}, nil
}

func TestAddViewGuardsHoldWithoutTheVerifier(t *testing.T) {
	f := newFixture(t)
	v := viewOf(t, f.infos, viewOpts{})
	b := NewIrReqBuffer(logger.New(t))
	require.ErrorIs(t, b.AddView(nil, f.proof(t, v, 9), acceptAll{}), drctypes.ErrInvalidRequest)
	require.ErrorIs(t, b.AddView(v, nil, acceptAll{}), drctypes.ErrInvalidRequest)
	require.False(t, inBuffer(b))
}

// partitionResolver resolves the view of the partitions it was given a view for; any other partition is refused, and every partition it was
// asked about is recorded (a switching shard must never be asked: no view of it is resolved).
type partitionResolver struct {
	views map[types.PartitionID]*storage.RequestRoundView
	asked []types.PartitionID
}

func (r *partitionResolver) ForParent(ParentSource) ViewResolver { return r }

func (r *partitionResolver) ResolveView(p types.PartitionID, _ types.ShardID, _ uint64, _ storage.RequestPurpose) (*storage.RequestRoundView, error) {
	r.asked = append(r.asked, p)
	if v, ok := r.views[p]; ok {
		return v, nil
	}
	return nil, storage.ErrAssignmentHistory
}
