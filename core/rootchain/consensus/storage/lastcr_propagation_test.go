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
	"github.com/unicitynetwork/bft-go-base/types"
)

// Allow five seconds per round on branches where the first child of a
// certified change can itself be the parent of a timeout.
func pipelineTime(round uint64) uint64 { return 1_000 + 5*round }

func pipelineCert(t *testing.T, s *BlockStore, round uint64) *rctypes.QuorumCert {
	t.Helper()
	b := mustBlock(t, s, round)
	qc := certOfBlock(b)
	qc.VoteInfo.Timestamp = b.BlockData.Timestamp
	if seal := qc.LedgerCommitInfo; seal.RootChainRoundNumber != 0 {
		// The parent may have been pruned. Its certificate is still in b.
		seal.Timestamp = b.BlockData.Qc.VoteInfo.Timestamp
	}
	return qc
}

// certOf is certOfBlock for the block of the round in the store.
func certOf(t *testing.T, s *BlockStore, round uint64) *rctypes.QuorumCert {
	t.Helper()
	return certOfBlock(mustBlock(t, s, round))
}

// certOfBlock is the certificate for a block of a fixture as its child carries it: it commits the block's parent when the rounds are
// consecutive, with the seal time 1000 + round. The first block of an epoch commits nothing, the genesis block commits itself.
func certOfBlock(b *ExecutedBlock) *rctypes.QuorumCert {
	round, parent, epoch := b.GetRound(), b.GetParentRound(), b.BlockData.Epoch
	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: round, ParentRoundNumber: parent, Epoch: epoch, CurrentRootHash: b.RootHash},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1}}
	seal := func(round uint64, root []byte) *types.UnicitySeal {
		return &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: round, Epoch: epoch, Timestamp: 1_000 + round, Hash: root}
	}
	switch {
	case round == rctypes.GenesisRootRound:
		qc.LedgerCommitInfo = seal(round, b.RootHash)
	case b.BlockData.Anchor == nil && b.BlockData.Qc != nil && parent+1 == round:
		qc.LedgerCommitInfo = seal(parent, b.BlockData.Qc.VoteInfo.CurrentRootHash)
	}
	return qc
}

func lastCRFixture(f *assignmentFixture, si *ShardInfo) {
	si.IR.BlockHash = bytes.Clone(f.parent)
	ir := &types.InputRecord{Version: 1, RoundNumber: si.TR.Round, Epoch: si.TR.Epoch, PreviousHash: []byte{1}, Hash: si.RootHash,
		BlockHash: bytes.Clone(f.parent), SummaryValue: []byte{3}, Timestamp: fxTimestamp}
	trHash, _ := si.TR.Hash()
	si.LastCR = &certification.CertificationResponse{Partition: si.PartitionID, Shard: si.ShardID, Technical: si.TR,
		UC: types.UnicityCertificate{Version: 1, InputRecord: ir, TRHash: trHash,
			UnicityTreeCertificate: &types.UnicityTreeCertificate{Version: 1, Partition: si.PartitionID},
			UnicitySeal:            &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: 1, Timestamp: fxTimestamp, Hash: []byte{4}}}}
	si.Reference = rctypes.ShardReference{Round: 1, Time: fxTimestamp}
}

// A pipeline executed BEFORE a T2 commit: the committed repeat UC replaces the LastCR of every surviving descendant, so that a descendant
// committed later delivers it, with the state roots and block identities of the descendants untouched. The view of a tip does not move
// with the commit: the tip's reference named the repeat's seal already. A sibling of the committed block is not rewritten.
func TestCommittedRepeatUCReachesTheExecutedDescendants(t *testing.T) {
	// the store keeps the persisted blocks of a pruned fork above the new root; the reopen drops them (#474)
	t.Run("with a sibling fork and a reopen", func(t *testing.T) { committedRepeatUCScenario(t, true) })
	t.Run("and a reopen", func(t *testing.T) { committedRepeatUCScenario(t, false) })
}

func committedRepeatUCScenario(t *testing.T, withSibling bool) {
	f := newAssignmentFixture(t)
	f.useRealOrchestration(t)
	f.installShard(t, f.current, func(si *ShardInfo) { lastCRFixture(f, si) })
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
	verifier := &viewVerifier{t: t, history: hist}
	add := func(round, parent uint64, reqs ...*rctypes.IRChangeReq) *ExecutedBlock {
		t.Helper()
		_, err := s.Add(&rctypes.BlockData{Version: 3, Round: round, Epoch: 2, Timestamp: pipelineTime(round), Payload: &rctypes.Payload{Version: 3, Requests: reqs},
			Qc: pipelineCert(t, s, parent)}, verifier)
		require.NoError(t, err)
		return mustBlock(t, s, round)
	}
	timeout := &rctypes.IRChangeReq{Partition: f.current.PartitionID, CertReason: rctypes.T2Timeout}

	// the activation of the first block is certified by the certificate the third one carries, the timeout counts from there
	add(h.genesis.Start+1, h.genesis.Start)
	add(h.genesis.Start+2, h.genesis.Start+1)
	fork := h.genesis.Start + 2
	start := fork + t2Rounds - 1
	b8 := add(start+1, fork, timeout)
	b9 := add(start+2, start+1)
	b10 := add(start+3, start+2)
	var sibling *ExecutedBlock
	if withSibling {
		sibling = add(start+4, fork)
	}
	old := b10.ShardState.States[f.shard].LastCR
	require.EqualValues(t, 1, old.UC.UnicitySeal.RootChainRoundNumber, "premise: the tip executed on the predecessor's record")

	rootsBefore := map[uint64][]byte{start + 1: bytes.Clone(b8.RootHash), start + 2: bytes.Clone(b9.RootHash), start + 3: bytes.Clone(b10.RootHash)}
	idsBefore := map[uint64][]byte{}
	for round, b := range map[uint64]*ExecutedBlock{start + 2: b9, start + 3: b10} {
		id, err := b.BlockData.Hash(crypto.SHA256)
		require.NoError(t, err)
		idsBefore[round] = id
	}
	resolve := func(tip *ExecutedBlock) *RequestRoundView {
		t.Helper()
		id, err := tip.BlockData.Hash(crypto.SHA256)
		require.NoError(t, err)
		parents, err := s.RequestParents(tip.GetRound(), pipelineCert(t, s, tip.GetRound()))
		require.NoError(t, err)
		si, _ := parents.Shard(f.shard.PartitionID, types.ShardID{})
		v, err := ResolveParentView(hist, si, id, tip.GetRound()+1, crypto.SHA256, PurposeExecute, nil)
		require.NoError(t, err)
		return v
	}
	viewBefore := resolve(b10)

	_, err = s.tree().Commit(pipelineCert(t, s, start+2))
	require.NoError(t, err)

	fresh := b8.ShardState.States[f.shard].LastCR
	require.NotSame(t, old, fresh)
	require.EqualValues(t, start+1, fresh.UC.UnicitySeal.RootChainRoundNumber, "the committed block generated the repeat UC")
	for _, b := range []*ExecutedBlock{b9, b10} {
		require.Same(t, fresh, b.ShardState.States[f.shard].LastCR, "round %d", b.GetRound())
	}
	require.EqualValues(t, 1, old.UC.UnicitySeal.RootChainRoundNumber, "the old response is never edited")
	if withSibling {
		require.EqualValues(t, 1, sibling.ShardState.States[f.shard].LastCR.UC.UnicitySeal.RootChainRoundNumber, "the sibling subtree is not a descendant of the committed block")
	}

	// nothing else about a descendant moves
	require.Equal(t, rootsBefore[start+2], []byte(b9.RootHash))
	require.Equal(t, rootsBefore[start+3], []byte(b10.RootHash))
	for round, b := range map[uint64]*ExecutedBlock{start + 2: b9, start + 3: b10} {
		id, err := b.BlockData.Hash(crypto.SHA256)
		require.NoError(t, err)
		require.Equal(t, idsBefore[round], id)
		_, _, err = b.ShardState.UnicityTree(crypto.SHA256)
		require.NoError(t, err)
	}

	// the view of the pre-existing tip named the certificate before this root generated it, and does not move with the commit
	require.Equal(t, viewBefore.ViewKey(), resolve(b10).ViewKey())
	seal := fresh.UC.UnicitySeal
	require.Equal(t, rctypes.ShardReference{Round: seal.RootChainRoundNumber, Time: seal.Timestamp, Epoch: seal.Epoch}, viewBefore.Reference())

	// a store reopened after the commit, whose persisted pending blocks still hold the old pair, normalises them from the persisted root
	reopened, err := New(crypto.SHA256, f.store.storage, f.orch, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	for _, round := range []uint64{start + 2, start + 3} {
		require.EqualValues(t, start+1, mustBlock(t, reopened, round).ShardState.States[f.shard].LastCR.UC.UnicitySeal.RootChainRoundNumber, "round %d", round)
	}
	if withSibling {
		// the sibling is persisted but belongs to a pruned fork: the reopen starts without it
		_, err := reopened.tree().FindBlock(start + 4)
		require.Error(t, err, "the abandoned fork is not part of the reopened tree")
	}
}

// Only descendants of the root receive its pairs; a shard the root does not have gets nothing, a root pair that is nil replaces nothing.
func TestPropagateLastCRIsolation(t *testing.T) {
	shard, other := types.PartitionShardID{PartitionID: 1}, types.PartitionShardID{PartitionID: 2}
	cr := func(seal uint64) *certification.CertificationResponse {
		return &certification.CertificationResponse{Partition: 1, UC: types.UnicityCertificate{UnicitySeal: &types.UnicitySeal{RootChainRoundNumber: seal}}}
	}
	mk := func(round uint64, c *certification.CertificationResponse) *node {
		b := mockExecutedBlock(round, round-1)
		b.ShardState.States[shard] = &ShardInfo{LastCR: c}
		return newNode(&b)
	}
	root, child, grand, sibling := mk(5, cr(5)), mk(6, cr(1)), mk(7, cr(1)), mk(8, cr(1))
	root.data.ShardState.States[other] = &ShardInfo{} // a root shard without a response replaces nothing
	child.data.ShardState.States[other] = &ShardInfo{LastCR: cr(3)}
	grand.data.ShardState.States[types.PartitionShardID{PartitionID: 3}] = &ShardInfo{} // a shard the root does not have
	root.addChild(child)
	child.addChild(grand)
	propagateLastCR(root)
	require.Same(t, root.data.ShardState.States[shard].LastCR, child.data.ShardState.States[shard].LastCR)
	require.Same(t, root.data.ShardState.States[shard].LastCR, grand.data.ShardState.States[shard].LastCR)
	require.EqualValues(t, 3, child.data.ShardState.States[other].LastCR.UC.UnicitySeal.RootChainRoundNumber, "a nil root pair is not copied")
	require.Nil(t, grand.data.ShardState.States[types.PartitionShardID{PartitionID: 3}].LastCR)
	require.EqualValues(t, 1, sibling.data.ShardState.States[shard].LastCR.UC.UnicitySeal.RootChainRoundNumber, "not a descendant")
}
