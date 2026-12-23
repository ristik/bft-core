package consensus

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestProfile2LeaderEmitsEmptySuffixDespiteBufferedRequest(t *testing.T) {
	net := testnetwork.NewRootMockNetwork()
	params := *NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	rootNode := testutils.NewTestNode(t)
	obs := testobservability.Default(t)
	dir := t.TempDir()
	db, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	orchestration, err := partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), obs.Logger(), partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orchestration.Close()) })
	tb := testtrustbase.NewTrustBaseFromSigners(t, map[string]abcrypto.Signer{rootNode.PeerConf.ID.String(): rootNode.Signer})
	tbStore, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, tbStore.Store(tb))
	cm, err := NewConsensusManager(rootNode.PeerConf.ID, tbStore, orchestration, net, rootNode.Signer, db, obs, storage.GenesisPins{}, WithConsensusParams(params))
	require.NoError(t, err)
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4,
		ActivationRound: 7, PredecessorBodyID: make([]byte, 32), FrozenID: bytes.Repeat([]byte{2}, 32),
		NextBodyID: bytes.Repeat([]byte{3}, 32), SuccessorTRHash: bytes.Repeat([]byte{4}, 32), Kind: "commit"}
	control := &handoffstate.ControlState{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4,
		PredecessorBodyID: record.PredecessorBodyID, Phase: "committed", RecordBytes: record.Bytes(), PreviousDigest: make([]byte, 32), FrozenParent: bytes.Repeat([]byte{5}, 32)}
	state := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{}, Control: control}
	tree, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	checkpoint := &abdrc.CommittedBlock{Block: &rctypes.BlockData{Version: 3, Round: 4, Epoch: 1,
		Payload: &rctypes.Payload{Version: 3}, Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 3, Epoch: 1}}},
		Control: control, CommitQc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 4, ParentRoundNumber: 3, Epoch: 1, Timestamp: types.NewTimestamp()},
			LedgerCommitInfo: &types.UnicitySeal{Hash: tree.RootHash(), PreviousHash: bytes.Repeat([]byte{1}, 32)}}}
	var newStore *storage.BlockStore
	newStore, err = storage.NewFromCheckpoint(crypto.SHA256, checkpoint, cm.blockStore().GetDB(), cm.orchestration, logger.New(t), storage.GenesisPins{}, storage.ProfileHandoff)
	require.NoError(t, err)
	cm.storeRef.Store(newStore)
	cm.leaderSelector = constLeader{leader: cm.id}
	// The anchor stays installed after the first successor block. A later
	// handoff must still suppress buffered shard requests in its old suffix.
	cm.epochAnchor = &rctypes.EpochAnchor{}
	cm.pacemaker.Reset(context.Background(), 4, nil, nil)
	request := &rctypes.IRChangeReq{Partition: partitionID, CertReason: rctypes.Quorum}
	key := types.PartitionShardID{PartitionID: partitionID, ShardID: shardID.Key()}
	cm.irReqBuffer.irChgReqBuffer[key] = &irChange{Req: request, InputRecord: &types.InputRecord{Version: 1}}
	cm.processNewRoundEvent(context.Background())
	proposal := testutils.MockAwaitMessage[*abdrc.ProposalMsg](t, net, network.ProtocolRootProposal)
	require.True(t, proposal.Block.Payload.IsEmpty())
	require.True(t, cm.irReqBuffer.IsChangeInBuffer(partitionID, shardID), "suffix must defer the request")
}

func TestLeaderExpiryTrialNeverSignsAnOrdinaryFallback(t *testing.T) {
	f := newPlanFixture(t)
	cm := f.cm
	cm.leaderSelector = constLeader{leader: cm.id}
	// Use the fixture's real configured shard, so a missing or invalid handoff would otherwise leave a valid ordinary proposal.
	g := cm.blockStore().GetHighQc()
	seed := &rctypes.BlockData{Version: 3, Round: 2, Epoch: 1, Timestamp: types.NewTimestamp(),
		Qc: g, Payload: &rctypes.Payload{Version: 3}}
	_, err := cm.blockStore().Add(seed, nil)
	require.NoError(t, err)
	b, err := cm.blockStore().Block(2)
	require.NoError(t, err)
	shard := b.ShardState.States[types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}]
	require.NotNil(t, shard)
	head := &abdrc.CommittedBlock{CommitQc: &rctypes.QuorumCert{LedgerCommitInfo: &types.UnicitySeal{}},
		ShardInfo: []abdrc.ShardInfo{{Partition: 8, T2Timeout: shard.T2Timeout, RootHash: shard.RootHash,
			PrevEpochStat: shard.PrevEpochStat, Stat: shard.Stat, PrevEpochFees: shard.PrevEpochFees, Fees: shard.Fees,
			IR: shard.IR, IRTR: shard.TR, ShardConfHash: shard.ShardConfHash, Reference: &shard.Reference, AssignmentStart: shard.AssignmentStart}}}
	pred, err := cm.handoffPredecessor()
	require.NoError(t, err)
	freeze := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "freeze", OrderedRound: 3,
		ActivationRound: 40, PredecessorBodyID: pred, FrozenID: bytes.Repeat([]byte{2}, 32),
		NextBodyID: bytes.Repeat([]byte{3}, 32), SuccessorTRHash: make([]byte, 32)}
	expiry := freeze.OrderedRound + vrrules.FreezeCommitExpiryRounds + 1
	control := &handoffstate.ControlState{Network: 5, Epoch: 1, Phase: "endorsed", OrderedRound: freeze.OrderedRound,
		PredecessorBodyID: pred, RecordBytes: freeze.Bytes(), PreviousDigest: bytes.Repeat([]byte{1}, 32),
		FrozenParent: bytes.Repeat([]byte{5}, 32), CandidateDigest: bytes.Repeat([]byte{4}, 32),
		CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: expiry}
	head.Block = &rctypes.BlockData{Version: 3, Round: expiry - 1, Epoch: 1, Timestamp: seed.Timestamp,
		Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: expiry - 2, Epoch: 1, Timestamp: seed.Timestamp}},
		Payload: &rctypes.Payload{Version: 3}}
	head.Control = control
	state := b.ShardState
	state.Control = control
	tree, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	head.Qc = &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: expiry - 1, ParentRoundNumber: expiry - 2, Epoch: 1,
		Timestamp: seed.Timestamp, CurrentRootHash: tree.RootHash()}, LedgerCommitInfo: &types.UnicitySeal{}}
	head.CommitQc.LedgerCommitInfo.Hash = tree.RootHash()
	head.CommitQc.VoteInfo = head.Qc.VoteInfo
	head.CommitQc.LedgerCommitInfo.PreviousHash, err = head.CommitQc.VoteInfo.Hash(crypto.SHA256)
	require.NoError(t, err)
	store, err := storage.NewFromCheckpoint(crypto.SHA256, head, cm.blockStore().GetDB(), cm.orchestration, logger.New(t), storage.GenesisPins{}, storage.ProfileHandoff)
	require.NoError(t, err)
	require.NoError(t, store.ConfigureHandoffAuthority(f.old))
	cm.storeRef.Store(store)
	cm.pacemaker.Reset(context.Background(), expiry-1, nil, nil)
	t.Cleanup(cm.pacemaker.Stop)
	cm.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) {
		t.Fatal("expiry must precede any candidate fetch")
		return nil, nil
	}
	refusal := errors.New("forced expiry trial refusal")
	cm.handoffTrial = func(b *rctypes.BlockData) error {
		require.Len(t, b.Payload.HandoffRecords, 2)
		return refusal
	}
	cm.processNewRoundEvent(context.Background())
	record, err := cm.safety.proposalRecord()
	require.NoError(t, err)
	require.False(t, record.Covers(1, expiry), "the leader did not reserve or sign")
	parentQC := store.GetHighQc()
	require.Equal(t, expiry-1, parentQC.GetRound())
	ordinary := &rctypes.BlockData{Version: 3, Round: expiry, Epoch: 1, Timestamp: seed.Timestamp,
		Qc: parentQC, Payload: &rctypes.Payload{Version: 3}}
	_, err = store.Add(ordinary, nil)
	require.ErrorIs(t, err, storage.ErrHandoffExpiryRequired, "the voter independently rejects the ordinary branch")
	require.EqualValues(t, 1, refusedCount(t, cm, "abort", handoffRefusedLocal))

	cm.handoffTrial = nil
	cm.processNewRoundEvent(context.Background())
	proposal := f.mockNet.WaitRootProposal(t)
	require.Equal(t, expiry, proposal.Block.Round)
	require.Len(t, proposal.Block.Payload.HandoffRecords, 2)
	_, err = store.Block(expiry)
	require.Error(t, err, "the successful trial did not write the block")
	hash, err := store.Add(proposal.Block, nil)
	require.NoError(t, err)
	aborted, err := store.Block(expiry)
	require.NoError(t, err)
	require.Equal(t, hash, []byte(aborted.RootHash))
	require.Equal(t, "expiry_abort", storage.HandoffTerminalOutcome(aborted.ShardState.Control))
	target := abdrc.HandoffAbortTarget{Network: freeze.Network, OldEpoch: freeze.Epoch, PredecessorBodyID: pred,
		Attempt: freeze.Attempt, NextBodyID: freeze.NextBodyID}
	status, err := cm.HandoffAbortStatus(target)
	require.NoError(t, err)
	require.Equal(t, "pending", status.State, "execution alone is not a committed outcome")
	require.Equal(t, expiry, status.CommitExpiryRound)

	aQC, err := newQuorumCertificate(t, &rctypes.RoundInfo{RoundNumber: expiry, ParentRoundNumber: expiry - 1, Epoch: 1,
		Timestamp: aborted.BlockData.Timestamp, CurrentRootHash: hash}, nil)
	require.NoError(t, err)
	child := &rctypes.BlockData{Version: 3, Round: expiry + 1, Epoch: 1, Timestamp: aborted.BlockData.Timestamp,
		Qc: aQC, Payload: &rctypes.Payload{Version: 3}}
	childHash, err := store.Add(child, nil)
	require.NoError(t, err)
	finalQC, err := newQuorumCertificate(t, &rctypes.RoundInfo{RoundNumber: child.Round, ParentRoundNumber: expiry, Epoch: 1,
		Timestamp: child.Timestamp, CurrentRootHash: childHash}, hash)
	require.NoError(t, err)
	finalQC.LedgerCommitInfo.RootChainRoundNumber = expiry
	finalQC.LedgerCommitInfo.Epoch, finalQC.LedgerCommitInfo.Timestamp = 1, aborted.BlockData.Timestamp
	store.SetUTBBinding(storage.NewUTBBinding(func(uint64) (votesig.Config, error) { return votesig.Config{UTB: true}, nil },
		UTBSuccessor{State: store}.Entry))
	_, err = store.ProcessQc(aQC)
	require.NoError(t, err)
	// An Abort cannot carry the UTB endorsement of an outgoing H.
	forged := *finalQC
	forged.UTB = &rctypes.UTBCertificate{Unsigned: []byte("unexpected successor")}
	_, err = store.ProcessQc(&forged)
	require.ErrorIs(t, err, storage.ErrUTBBinding)
	_, err = store.ProcessQc(finalQC)
	require.NoError(t, err)
	require.Equal(t, expiry, store.CommittedRound())
	status, err = cm.HandoffAbortStatus(target)
	require.NoError(t, err)
	require.Equal(t, "committed", status.State)
	require.Equal(t, "expiry_abort", status.Outcome)
	require.EqualValues(t, 2, status.ProtectedBlocks)
}

// #1381 review (sol, P3): the leader's evidence fetch for an endorsed parent waits on the proposal's context. Cancelling the consensus worker
// mid-fetch ends the construction: the fetch returns at once, no proposal is reserved, signed or sent.
func TestLeaderEvidenceFetchStopsWithTheProposalContext(t *testing.T) {
	net := testnetwork.NewRootMockNetwork()
	params := *NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	rootNode := testutils.NewTestNode(t)
	obs := testobservability.Default(t)
	dir := t.TempDir()
	db, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	orchestration, err := partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), obs.Logger(), partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orchestration.Close()) })
	tb := testtrustbase.NewTrustBaseFromSigners(t, map[string]abcrypto.Signer{rootNode.PeerConf.ID.String(): rootNode.Signer})
	tbStore, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, tbStore.Store(tb))
	cm, err := NewConsensusManager(rootNode.PeerConf.ID, tbStore, orchestration, net, rootNode.Signer, db, obs, storage.GenesisPins{}, WithConsensusParams(params))
	require.NoError(t, err)
	// the committed head is an endorsed assignment-bearing Freeze whose candidate this root does not hold
	freeze := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4, ActivationRound: 40, PredecessorBodyID: make([]byte, 32),
		FrozenID: bytes.Repeat([]byte{2}, 32), NextBodyID: bytes.Repeat([]byte{3}, 32), SuccessorTRHash: make([]byte, 32), Kind: "freeze"}
	control := &handoffstate.ControlState{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4, PredecessorBodyID: freeze.PredecessorBodyID, Phase: "endorsed",
		RecordBytes: freeze.Bytes(), PreviousDigest: make([]byte, 32), FrozenParent: bytes.Repeat([]byte{5}, 32), CandidateDigest: bytes.Repeat([]byte{6}, 32)}
	state := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{}, Control: control}
	tree, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	checkpoint := &abdrc.CommittedBlock{Block: &rctypes.BlockData{Version: 3, Round: 4, Epoch: 1,
		Payload: &rctypes.Payload{Version: 3}, Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 3, Epoch: 1}}},
		Control: control, CommitQc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 4, ParentRoundNumber: 3, Epoch: 1, Timestamp: types.NewTimestamp()},
			LedgerCommitInfo: &types.UnicitySeal{Hash: tree.RootHash(), PreviousHash: bytes.Repeat([]byte{1}, 32)}}}
	newStore, err := storage.NewFromCheckpoint(crypto.SHA256, checkpoint, cm.blockStore().GetDB(), cm.orchestration, logger.New(t), storage.GenesisPins{}, storage.ProfileHandoff)
	require.NoError(t, err)
	cm.storeRef.Store(newStore)
	cm.leaderSelector = constLeader{leader: cm.id}
	cm.epochAnchor = &rctypes.EpochAnchor{}
	cm.pacemaker.Reset(context.Background(), 5, nil, nil)
	holder := testutils.NewTestNode(t).PeerConf.ID
	cm.evidencePeers = func(*rctypes.BlockData) []peer.ID { return []peer.ID{holder} }

	ctx, cancel := context.WithCancel(context.Background())
	fetching := make(chan struct{})
	cm.witnesses = func(fetchCtx context.Context, _ [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		close(fetching)
		<-fetchCtx.Done() // a holder that does not answer before the worker stops
		return nil, fetchCtx.Err()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		cm.processNewRoundEvent(ctx)
	}()
	<-fetching
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the proposal construction kept waiting for the fetch budget after the worker stopped")
	}
	require.Empty(t, net.SentMessages(network.ProtocolRootProposal), "no proposal was sent")
	record, err := cm.safety.proposalRecord()
	require.NoError(t, err)
	require.False(t, record.Covers(1, 5), "no proposal was reserved or signed")
}
