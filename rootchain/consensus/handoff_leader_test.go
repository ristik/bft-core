package consensus

import (
	"bytes"
	"context"
	"crypto"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	"github.com/unicitynetwork/bft-core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/network"
	"github.com/unicitynetwork/bft-core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/rootchain/testutils"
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
	cm, err := NewConsensusManager(rootNode.PeerConf.ID, tbStore, orchestration, net, rootNode.Signer, db, obs, WithConsensusParams(params))
	require.NoError(t, err)
	record := evmroot.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4,
		ActivationRound: 7, PredecessorBodyID: make([]byte, 32), FrozenID: bytes.Repeat([]byte{2}, 32),
		NextBodyID: bytes.Repeat([]byte{3}, 32), SuccessorTRHash: bytes.Repeat([]byte{4}, 32), Kind: "commit"}
	control := &evmroot.ControlState{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4,
		PredecessorBodyID: record.PredecessorBodyID, Phase: "committed", RecordBytes: record.Bytes(), PreviousDigest: make([]byte, 32), FrozenParent: bytes.Repeat([]byte{5}, 32)}
	state := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{}, Control: control}
	tree, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	checkpoint := &abdrc.CommittedBlock{Block: &rctypes.BlockData{Version: 3, Round: 4, Epoch: 1,
		Payload: &rctypes.Payload{Version: 3}, Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 3, Epoch: 1}}},
		Control: control, CommitQc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 4, ParentRoundNumber: 3, Epoch: 1, Timestamp: types.NewTimestamp()},
			LedgerCommitInfo: &types.UnicitySeal{Hash: tree.RootHash(), PreviousHash: bytes.Repeat([]byte{1}, 32)}}}
	var newStore *storage.BlockStore
	newStore, err = storage.NewFromCheckpoint(crypto.SHA256, checkpoint, cm.blockStore().GetDB(), cm.orchestration, logger.New(t), storage.ProfileHandoff)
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
	cm, err := NewConsensusManager(rootNode.PeerConf.ID, tbStore, orchestration, net, rootNode.Signer, db, obs, WithConsensusParams(params))
	require.NoError(t, err)
	// the committed head is an endorsed assignment-bearing Freeze whose candidate this root does not hold
	freeze := evmroot.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4, ActivationRound: 40, PredecessorBodyID: make([]byte, 32),
		FrozenID: bytes.Repeat([]byte{2}, 32), NextBodyID: bytes.Repeat([]byte{3}, 32), SuccessorTRHash: make([]byte, 32), Kind: "freeze"}
	control := &evmroot.ControlState{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4, PredecessorBodyID: freeze.PredecessorBodyID, Phase: "endorsed",
		RecordBytes: freeze.Bytes(), PreviousDigest: make([]byte, 32), FrozenParent: bytes.Repeat([]byte{5}, 32), CandidateDigest: bytes.Repeat([]byte{6}, 32)}
	state := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{}, Control: control}
	tree, _, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	checkpoint := &abdrc.CommittedBlock{Block: &rctypes.BlockData{Version: 3, Round: 4, Epoch: 1,
		Payload: &rctypes.Payload{Version: 3}, Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 3, Epoch: 1}}},
		Control: control, CommitQc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 4, ParentRoundNumber: 3, Epoch: 1, Timestamp: types.NewTimestamp()},
			LedgerCommitInfo: &types.UnicitySeal{Hash: tree.RootHash(), PreviousHash: bytes.Repeat([]byte{1}, 32)}}}
	newStore, err := storage.NewFromCheckpoint(crypto.SHA256, checkpoint, cm.blockStore().GetDB(), cm.orchestration, logger.New(t), storage.ProfileHandoff)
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
