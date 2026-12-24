package storage

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-go-base/types"
)

// activeHistory is the committed history of a shard whose second assignment is authorised by root epoch 2.
type activeHistory struct {
	chain []*RequestActivation
	body  []byte
}

func (h activeHistory) Chain(types.PartitionID, types.ShardID) ([]*RequestActivation, error) {
	return h.chain, nil
}
func (h activeHistory) Network() uint64 { return 5 }
func (h activeHistory) Version() uint64 { return fxVersion }
func (h activeHistory) RootIdentity(uint64) (uint64, []byte, error) {
	return 2, h.body, nil
}

// The production path of the pending acknowledgement: the successor assignment is installed by block execution (InstallEpochAnchor and
// the first block, including the Control-path recomputation of the fee/stat commitments), several T2 timeout proofs then execute through
// Extend under the view-aware verifier while the acknowledgement is withheld, and a valid acknowledgement from the installed members
// executes afterwards. Follower verification is a second store that reopens the same state and executes the same
// blocks to the same roots.
func TestPendingAcknowledgementExecutesUnderTheViewThroughRepeatUCs(t *testing.T) {
	t.Run("committee change", func(t *testing.T) { checkPendingAcknowledgement(t, false) })
	t.Run("EVM key rebinding with unchanged root committee", func(t *testing.T) { checkPendingAcknowledgement(t, true) })
}

func checkPendingAcknowledgement(t *testing.T, rebind bool) {
	t.Helper()
	f := newAssignmentFixture(t)
	f.rebind = rebind
	if rebind {
		require.Equal(t, f.rootMembers(), f.successorRoot())
	}
	f.useRealOrchestration(t)
	f.installShard(t, f.current, func(si *ShardInfo) {
		si.IR.BlockHash = bytes.Clone(f.parent)
		si.Fees[nodeid.Named("ev-a")] = 7
		var err error
		si.TR.FeeHash, err = si.feeHash(crypto.SHA256)
		require.NoError(t, err)
		// the predecessor epoch's last certified record, at root round 1
		ir := &types.InputRecord{Version: 1, RoundNumber: si.TR.Round, Epoch: si.TR.Epoch, PreviousHash: []byte{1}, Hash: si.RootHash,
			BlockHash: bytes.Clone(f.parent), SummaryValue: []byte{3}, Timestamp: fxTimestamp}
		trHash, err := si.TR.Hash()
		require.NoError(t, err)
		si.LastCR = &certification.CertificationResponse{Partition: si.PartitionID, Shard: si.ShardID, Technical: si.TR,
			UC: types.UnicityCertificate{Version: 1, InputRecord: ir, TRHash: trHash,
				UnicityTreeCertificate: &types.UnicityTreeCertificate{Version: 1, Partition: si.PartitionID}, UnicitySeal: &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: 1,
					Timestamp: fxTimestamp, Hash: []byte{4}}}}
		si.Reference = rctypes.ShardReference{Round: 1, Time: fxTimestamp}
	})
	h := f.commitAssignment(t)
	anchorBlock, err := f.store.InstallEpochAnchor(h.head, h.verified, h.genesis)
	require.NoError(t, err)
	s, err := New(crypto.SHA256, f.store.storage, f.orch, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	f.addSuccessorBlock(t, s, h.genesis.Start, anchorBlock)

	genesisAnchor, err := NewRequestAnchor(f.current, crypto.SHA256, 1, f.predecessor, fxVersion)
	require.NoError(t, err)
	body := bytes.Clone(h.commit.NextBodyID)
	activation, err := newRequestActivation(h.activated, crypto.SHA256, quorumweight.PolicyUnit, nil, h.genesis.Epoch, body, h.genesis.Start, h.successorT, fxVersion)
	require.NoError(t, err)
	hist := activeHistory{chain: []*RequestActivation{genesisAnchor, activation}, body: body}
	verifier := func() *viewVerifier { return &viewVerifier{t: t, history: hist} }

	// blocks are added to the store on their parent (the follower's path: execution, then the store's own verification)
	onParent := func(parent *ExecutedBlock, round uint64, reqs ...*rctypes.IRChangeReq) *rctypes.BlockData {
		return &rctypes.BlockData{Version: 3, Round: round, Epoch: 2, Timestamp: pipelineTime(round), Payload: &rctypes.Payload{Version: 3, Requests: reqs},
			Qc: pipelineCert(t, s, parent.GetRound())}
	}
	timeout := func(parent *ExecutedBlock, round uint64) *rctypes.BlockData {
		return onParent(parent, round, &rctypes.IRChangeReq{Partition: f.current.PartitionID, CertReason: rctypes.T2Timeout})
	}
	add := func(parent *ExecutedBlock, b *rctypes.BlockData) (*ExecutedBlock, error) {
		if _, err := s.Add(b, verifier()); err != nil {
			return nil, err
		}
		return mustBlock(t, s, b.Round), nil
	}
	// settle adds the two blocks after which the change of b is certified on the branch
	settle := func(b *ExecutedBlock) *ExecutedBlock {
		t.Helper()
		for range 2 {
			next := onParent(b, b.GetRound()+1)
			next.Timestamp = b.BlockData.Timestamp + 1
			child, err := add(b, next)
			require.NoError(t, err)
			b = child
		}
		return b
	}

	e := mustBlock(t, s, h.genesis.Start)
	pending := e.ShardState.States[f.shard]
	require.NotEqual(t, pending.TR.Epoch, pending.IR.Epoch, "installed by block execution, acknowledgement withheld")
	require.EqualValues(t, 0, pending.LastCR.Technical.Epoch, "the parent's last certified record is the predecessor epoch's")

	// 1. timeouts while the predecessor's record is the last certified one: each is another round of the same installed assignment
	var seen [][]byte
	e = settle(e) // the installation itself is certified first
	for range 3 {
		round := e.ShardState.States[f.shard].Reference.Round + t2Rounds
		// Enough rounds, but the parent is only two seconds past the seal.
		_, err = add(e, timeout(e, round))
		require.ErrorIs(t, err, rctypes.ErrInvalidRequest)
		require.ErrorContains(t, err, "has not elapsed")
		// A parent at the time threshold still cannot waive the round test.
		wait := onParent(e, round-2)
		wait.Timestamp = e.ShardState.States[f.shard].Reference.Time + 5
		e, err = add(e, wait)
		require.NoError(t, err)
		_, err = add(e, timeout(e, round-1))
		require.ErrorIs(t, err, rctypes.ErrInvalidRequest, "idle rounds below T2")
		child, err := add(e, timeout(e, round))
		require.NoError(t, err, "round %d", round)
		si := child.ShardState.States[f.shard]
		require.Contains(t, child.ShardState.Changed, f.shard, "the timeout is a repeat UC")
		require.EqualValues(t, pending.TR.Epoch, si.TR.Epoch)
		require.Equal(t, pending.ShardConfHash, si.ShardConfHash, "no second installation")
		require.NotContains(t, seen, []byte(child.RootHash), "every timeout is another state")
		seen = append(seen, []byte(child.RootHash))
		_, err = add(child, timeout(child, round+t2Rounds))
		require.ErrorIs(t, err, ErrPendingChange, "the timeout itself is not certified on the branch yet")
		e = settle(child)
	}
	// 2. the acknowledgement from the installed members executes, a request signed by a retired key does not count
	cur := e.ShardState.States[f.shard]
	ack := func(keys ...evmKey) *rctypes.BlockData {
		var reqs []*certification.BlockCertificationRequest
		for _, k := range keys {
			r := &certification.BlockCertificationRequest{PartitionID: f.current.PartitionID, ShardID: types.ShardID{}, NodeID: k.id,
				InputRecord: &types.InputRecord{Version: 1, RoundNumber: cur.TR.Round, Epoch: cur.TR.Epoch, PreviousHash: bytes.Clone(cur.IR.Hash),
					Hash: bytes.Repeat([]byte{0x78}, 32), BlockHash: bytes.Repeat([]byte{0x77}, 32), SummaryValue: []byte{3}, Timestamp: cur.Reference.Time}}
			require.NoError(t, r.Sign(k.signer))
			reqs = append(reqs, r)
		}
		return onParent(e, e.GetRound()+1, &rctypes.IRChangeReq{Partition: f.current.PartitionID, CertReason: rctypes.Quorum, Requests: reqs})
	}
	retired := ack(f.nextKeys[0], f.nextKeys[1], f.oldKeys[3])
	ignored, err := add(e, retired)
	require.NoError(t, err)
	require.NotContains(t, ignored.ShardState.Changed, f.shard, "a proof with a retired signer changes nothing")
	require.NotEqual(t, ignored.ShardState.States[f.shard].TR.Epoch, ignored.ShardState.States[f.shard].IR.Epoch)
	spoof := f.oldKeys[3]
	spoof.id = f.nextKeys[3].id
	claimed := ack(f.nextKeys[0], f.nextKeys[1], spoof)
	claimed.Round++
	_, err = add(e, claimed)
	require.ErrorContains(t, err, "signature verification", "the retired key cannot sign as the installed node")
	good := ack(f.nextKeys[0], f.nextKeys[1], f.nextKeys[3])
	good.Round++
	accepted, err := add(e, good)
	require.NoError(t, err)
	got := accepted.ShardState.States[f.shard]
	require.Equal(t, got.TR.Epoch, got.IR.Epoch, "the acknowledgement ends the pending state")
	require.Equal(t, pending.ShardConfHash, got.ShardConfHash)

	// 3. follower: a reopened store executes the same blocks to the same roots
	reopened, err := New(crypto.SHA256, f.store.storage, f.orch, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	r7 := mustBlock(t, reopened, h.genesis.Start+t2Rounds-2)
	again, err := r7.Extend(timeout(r7, h.genesis.Start+t2Rounds), verifier(), f.orch, crypto.SHA256, logger.New(t))
	require.NoError(t, err)
	require.Equal(t, seen[0], []byte(again.RootHash))
}
