package storage

import (
	"bytes"
	"crypto"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// countingVerifier is the legacy verifier at its most permissive: it certifies whatever it is handed (the committed-state checks of
// VerifyIRChangeReq pass for a request built on the closed epoch's certificate after a root-only activation, which changes nothing they
// compare). The block executor's activation freshness rule must refuse without it.
func countingVerifier(calls *int) mockIRVerifier {
	return mockIRVerifier{verify: func(round uint64, irChReq *rctypes.IRChangeReq) (*types.InputRecord, error) {
		*calls++
		ir := irChReq.Requests[0].InputRecord
		return &types.InputRecord{Version: 1, RoundNumber: ir.RoundNumber, Hash: bytes.Clone(ir.Hash), PreviousHash: bytes.Clone(ir.PreviousHash),
			BlockHash: bytes.Clone(ir.BlockHash), Timestamp: ir.Timestamp}, nil
	}}
}

// A real root-only activation (epoch 1 -> 2) on the legacy, view-less branch (#1036): a request built on the closed epoch's certificate,
// delivered fresh after the activation, with its quorum proof in the first ordinary successor block, is refused, and the block with it.
// The block without it is accepted; once that block, which recertifies the shard, is committed, the shard's certificate is of epoch 2 and a
// request built on it is certified.
func TestARequestOfTheClosedEpochIsNotCertifiedAfterARootOnlyActivation(t *testing.T) {
	s := profileStore(t)
	frozenParent := bytes.Repeat([]byte{0x42}, 32)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	ver, err := signer.Verifier()
	require.NoError(t, err)
	key, err := ver.MarshalPublicKey()
	require.NoError(t, err)
	installTestFrozenShardKeyed(t, s, frozenParent, key)
	evm := types.PartitionShardID{PartitionID: 8, ShardID: (types.ShardID{}).Key()}
	// the shard's committed certificate is of the closing root epoch, as every certificate certified in it is
	require.EqualValues(t, 1, s.tree().Root().ShardState.States[evm].Reference.Epoch)
	predecessor := make([]byte, 32)
	s.handoffAuth = testRecordAuthority{predecessor: predecessor}
	body := bytes.Repeat([]byte{1}, 32)

	block := func(epoch, round uint64, payload *rctypes.Payload, anchor *rctypes.EpochAnchor) *rctypes.BlockData {
		b := &rctypes.BlockData{Version: 3, Epoch: epoch, Round: round, Timestamp: 1_000 + round, Payload: payload, Anchor: anchor}
		if anchor == nil {
			prior, err := s.Block(round - 1)
			require.NoError(t, err)
			b.Qc = certOfBlock(prior)
		}
		return b
	}
	verified := 0
	add := func(epoch, round uint64, rec handoffstate.OrderedHandoffRecord) {
		payload := &rctypes.Payload{Version: 3}
		if len(rec.Kind) != 0 {
			payload.HandoffRecords = [][]byte{rec.Bytes()}
		}
		_, err := s.Add(block(epoch, round, payload, nil), countingVerifier(&verified))
		require.NoError(t, err)
	}
	zero := make([]byte, 32)
	tr, err := s.tree().Root().ShardState.States[evm].TR.Hash()
	require.NoError(t, err)
	record := func(kind string, round uint64) handoffstate.OrderedHandoffRecord {
		r := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: round, PredecessorBodyID: predecessor, NextBodyID: body,
			FrozenID: bytes.Repeat([]byte{3}, 32), ActivationRound: profileActivationRound, SuccessorTRHash: tr, Kind: kind}
		switch kind {
		case "prepare":
			r.FrozenID, r.SuccessorTRHash = zero, zero
		case "freeze":
			r.SuccessorTRHash = zero
		}
		return r
	}

	// the root-only handoff of epoch 1: Prepare (2), Freeze (3), Commit (4)
	add(1, 2, record("prepare", 2))
	add(1, 3, record("freeze", 3))
	commit := record("commit", 4)
	add(1, 4, commit)
	h := mustBlock(t, s, 4)
	add(1, 5, handoffstate.OrderedHandoffRecord{})
	suffix := mustBlock(t, s, 5)
	_, err = s.tree().Commit(&rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 5, ParentRoundNumber: 4, Epoch: 1},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, RootChainRoundNumber: 4, Epoch: 1, Hash: h.RootHash}})
	require.NoError(t, err)
	checkpoint := &abdrc.CommittedBlock{Block: suffix.BlockData, Control: suffix.ShardState.Control,
		CommitQc: &rctypes.QuorumCert{LedgerCommitInfo: &types.UnicitySeal{Hash: suffix.RootHash}}}
	checkpoint.ShardInfo, err = toRecoveryShardInfo(suffix)
	require.NoError(t, err)
	handoff := handoffmodel.VerifiedHandoff{RecordID: commit.ID(), Record: commit, Root: suffix.RootHash,
		ControlDigest: suffix.ShardState.Control.Digest(), OrderRound: 4, CommitSealRound: 5, Epoch: 1}
	genesis := handoffstate.EpochGenesis{Network: 5, Epoch: 2, Start: commit.ActivationRound, OrderedRound: 4, NextBodyID: body, RecordID: commit.ID(), Root: suffix.RootHash,
		ControlDigest: handoff.ControlDigest, FrozenID: commit.FrozenID, SuccessorTRHash: tr}
	anchor, err := s.InstallEpochAnchor(checkpoint, handoff, genesis)
	require.NoError(t, err)
	s.handoffAuth = testRecordAuthority{predecessor: body}

	// the request the shard built on its certificate of the closed epoch, delivered fresh after the activation: it matches the shard's
	// committed context in everything a root-only activation leaves unchanged
	si := s.tree().Root().ShardState.States[evm]
	require.EqualValues(t, 1, si.Reference.Epoch)
	request := func(on *ShardInfo) *rctypes.IRChangeReq {
		ir := &types.InputRecord{Version: 1, RoundNumber: on.TR.Round, Epoch: on.TR.Epoch, PreviousHash: bytes.Clone(on.RootHash),
			Hash: bytes.Repeat([]byte{0x55}, 32), BlockHash: bytes.Repeat([]byte{0x66}, 32), SummaryValue: []byte{1}, Timestamp: on.Reference.Time}
		req := &certification.BlockCertificationRequest{PartitionID: 8, NodeID: "n", InputRecord: ir}
		require.NoError(t, req.Sign(signer))
		return &rctypes.IRChangeReq{Partition: 8, CertReason: rctypes.Quorum, Requests: []*certification.BlockCertificationRequest{req}}
	}
	old := request(si)

	_, err = s.Add(block(2, genesis.Start, &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{old}}, anchor), countingVerifier(&verified))
	require.ErrorIs(t, err, ErrRequestBeforeActivation, "the first ordinary successor block may not certify it")
	require.ErrorIs(t, err, ErrStaleRequestContext)
	require.Zero(t, verified, "refused before any verifier judges it")

	// nor may it time the shard out: the wait would count the rounds of the closed epoch. The leader selects nothing for an imported shard.
	timeout := &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{{Partition: 8, CertReason: rctypes.T2Timeout}}}
	_, err = mustBlock(t, s, anchor.Slot).Extend(block(2, genesis.Start, timeout, anchor), chainVerifierT2{s, 1}, s.orchestration, crypto.SHA256, s.log)
	require.ErrorIs(t, err, ErrRequestBeforeActivation, "a timeout on a certificate of the closed epoch")
	excluded, err := s.SwitchingShardsForBlock(anchor.Slot, genesis.Start)
	require.NoError(t, err)
	require.Equal(t, ShardSet{evm: {}}, excluded, "the first block certifies the unchanged shard again")

	// the first ordinary block without it recertifies the shard, which is pending in its child: that takes no request at all
	_, err = s.Add(block(2, genesis.Start, &rctypes.Payload{Version: 3}, anchor), countingVerifier(&verified))
	require.NoError(t, err)
	first := mustBlock(t, s, genesis.Start)
	target, _ := consistentHeadQCs(t, first)
	withOldRequest := block(2, genesis.Start+1, &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{old}}, nil)
	withOldRequest.Qc = target
	_, err = s.Add(withOldRequest, countingVerifier(&verified))
	require.ErrorIs(t, err, ErrPendingChange)

	t.Run("anchored recovery agrees before the first successor commits", func(t *testing.T) {
		state, err := s.GetState()
		require.NoError(t, err)
		require.Len(t, state.CommittedHead.ShardInfo, 1)
		state.CommittedHead.ShardInfo[0].UC, state.CommittedHead.ShardInfo[0].TR = nil, nil
		var checks int
		verifier := countingVerifier(&checks)
		configure := func(*BlockStore) (IRChangeReqVerifier, error) { return verifier, nil }

		// A reply containing the valid first successor can stage. A child with
		// the old request must fail staging for the same reason as on s.
		require.NoError(t, s.StageReplay(&RecoveryReplay{State: state}, target, StagedEvidence{}, configure))
		withChild := *state
		withChild.Pending = append(slices.Clone(state.Pending), withOldRequest)
		require.ErrorIs(t, s.StageReplay(&RecoveryReplay{State: &withChild}, target, StagedEvidence{}, configure), ErrPendingChange)

		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "recovered.db"), WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		recovered, err := s.newFromAnchorState(state.CommittedHead, db, 0)
		require.NoError(t, err)
		root, err := recovered.Add(first.BlockData, verifier)
		require.NoError(t, err)
		require.Equal(t, []byte(first.RootHash), root)
		require.Equal(t, anchor.Slot, recovered.CommittedRound())
		_, err = recovered.Add(withOldRequest, verifier)
		require.ErrorIs(t, err, ErrPendingChange)
		require.Zero(t, checks, "both recovery paths refuse before invoking the verifier")
	})

	add(2, genesis.Start+1, handoffstate.OrderedHandoffRecord{})
	_, err = s.tree().Commit(&rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: genesis.Start + 1, ParentRoundNumber: genesis.Start, Epoch: 2},
		LedgerCommitInfo: certOf(t, s, genesis.Start+1).LedgerCommitInfo})
	require.NoError(t, err)
	parents, err := s.RequestParents(genesis.Start+1, certOf(t, s, genesis.Start+1))
	require.NoError(t, err)
	recertified, _ := parents.Shard(evm.PartitionID, types.ShardID{})
	require.EqualValues(t, 2, recertified.Reference.Epoch, "the first ordinary block recertified the shard in epoch 2")
	excluded, err = s.SwitchingShardsForBlock(genesis.Start+1, genesis.Start+2)
	require.NoError(t, err)
	require.Empty(t, excluded)
	timedOut, err := mustBlock(t, s, genesis.Start+1).Extend(block(2, genesis.Start+2, timeout, nil), chainVerifierT2{s, 1}, s.orchestration, crypto.SHA256, s.log)
	require.NoError(t, err, "from the third block on a timeout counts from the certificate of this epoch")
	require.Equal(t, recertified.TR.Round+1, timedOut.ShardState.States[evm].TR.Round)

	// The closed epoch's request is refused only by its time: a root-only activation certifies the shard again without a new shard round.
	// When both seals fall in the same second nothing the root sees tells the two certificates apart, and the older one's request passes.
	const oldSeal = 77
	held := request(si.withReference(rctypes.ShardReference{Round: 1, Time: oldSeal, Epoch: 1}))
	onto := func(seconds uint64) error {
		b := block(2, genesis.Start+2, &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{held}}, nil)
		seal := *b.Qc.LedgerCommitInfo
		seal.Timestamp = seconds
		qc := *b.Qc
		qc.LedgerCommitInfo, b.Qc = &seal, &qc
		_, err := mustBlock(t, s, genesis.Start+1).Extend(b, chainVerifier{s}, s.orchestration, crypto.SHA256, s.log)
		return err
	}
	require.ErrorIs(t, onto(oldSeal+1), rctypes.ErrInvalidRequest)
	require.NoError(t, onto(oldSeal))

	// a request built on the recertification is certified
	_, err = s.Add(block(2, genesis.Start+2, &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{request(recertified)}}, nil), countingVerifier(&verified))
	require.NoError(t, err)
	require.Equal(t, 1, verified)
}

// The rule is void in the genesis root epoch: nothing precedes it, and a shard certified there (or carrying no seal epoch) is not stale.
func TestTheActivationFreshnessRuleIsVoidInTheGenesisRootEpoch(t *testing.T) {
	si := &ShardInfo{Reference: rctypes.ShardReference{Round: 1}}
	require.NoError(t, si.FreshInRootEpoch(rctypes.GenesisRootEpoch))
	require.NoError(t, si.FreshInRootEpoch(0), "a manager that names no root epoch")
	require.ErrorIs(t, si.FreshInRootEpoch(2), ErrRequestBeforeActivation)
	si.Reference.Epoch = 2
	require.NoError(t, si.FreshInRootEpoch(2))
	require.NoError(t, (*ShardInfo)(nil).FreshInRootEpoch(2))
}

// Two certificates of one record whose seals fall in the same second: a member signs for the block it built on the one it holds, and the two
// blocks differ (engineapi: TestAValidatorBindsOnlyTheBlockOfTheCertificateItHolds). A mixture is no quorum for either; it certifies a repeat,
// which starts a new shard round for everybody, and the members of one certificate reach the quorum by themselves. Across an epoch change the chain
// has no such pair (EarliestChildTime); inside an epoch it takes a certificate that only one root saw.
func TestRequestsOnTwoCertificatesOfOneSecondDoNotAddUp(t *testing.T) {
	nodes, infos := testutils.CreateTestNodes(t, 4)
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256,
		T2Timeout: 2500 * time.Millisecond, Validators: infos, EpochStart: 1}
	require.NoError(t, AssignIndependentEVMIDs(conf))
	si, err := NewShardInfo(conf, crypto.SHA256)
	require.NoError(t, err)
	si.IR = &types.InputRecord{Version: 1, RoundNumber: 1, Hash: []byte{1}, SummaryValue: []byte{1}}
	si.RootHash, si.TR.Round, si.Reference = si.IR.Hash, 2, rctypes.ShardReference{Round: 41, Time: 77, Epoch: 2}
	verify := func(reason rctypes.IRChangeReason, blocks ...byte) (*types.InputRecord, error) {
		req := &rctypes.IRChangeReq{Partition: 8, CertReason: reason}
		for i, b := range blocks {
			ir := &types.InputRecord{Version: 1, RoundNumber: 2, PreviousHash: si.RootHash, Hash: []byte{b, 1}, BlockHash: []byte{b, 2}, SummaryValue: []byte{1}, Timestamp: 77}
			r := &certification.BlockCertificationRequest{PartitionID: 8, NodeID: infos[i].NodeID, InputRecord: ir}
			require.NoError(t, r.Sign(nodes[i].Signer))
			req.Requests = append(req.Requests, r)
		}
		return req.VerifyAgainst(si, si.IR, si.Reference.Round, 45, 10)
	}
	const older, newer = 0xA, 0xB
	for _, mixture := range [][]byte{{older, newer, newer}, {older, older, newer}, {older, older, newer, newer}} {
		_, err := verify(rctypes.Quorum, mixture...)
		require.ErrorIs(t, err, rctypes.ErrInvalidRequest, "%v", mixture)
	}
	repeat, err := verify(rctypes.QuorumNotPossible, older, older, newer, newer)
	require.NoError(t, err)
	require.Equal(t, si.IR.NewRepeatIR(), repeat)
	ir, err := verify(rctypes.Quorum, newer, newer, newer)
	require.NoError(t, err)
	require.Equal(t, []byte{newer, 2}, []byte(ir.BlockHash))
}
