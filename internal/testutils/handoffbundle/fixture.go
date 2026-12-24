package handoffbundle

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	testutils "github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/trustbase"

	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

type Fixture struct {
	Proof     handoff.OldCommitProof
	Body      epochtrust.TrustBaseBodyV2
	Snapshot  *abdrc.CommittedBlock
	Old       *types.RootTrustBaseV1
	ConfHash  []byte
	Partition types.PartitionID
	Shard     types.ShardID
	State     *storage.ShardInfo
	Nodes     []*testutils.TestNode
	OldNodes  []*testutils.TestNode // the committee that signed the old commit proof
}

func New(t *testing.T) Fixture { return NewBound(t, nil) }

// NewBound builds the fixture with the successor body binding the digest of the given candidate preimage; nil binds the
// root-members-only operator candidate. The preimage itself is not delivered: the caller attaches it to the Bundle.
func NewBound(t *testing.T, preimage []byte) Fixture { return NewBoundAtShardEpoch(t, preimage, 0) }

// NewBoundAtShardEpoch is NewBound with the shard at the given shard epoch: epoch 0 is the genesis configuration, a higher epoch a
// successor assignment's, so the snapshot carries that epoch's configuration hash (ConfHash).
func NewBoundAtShardEpoch(t *testing.T, preimage []byte, shardEpoch uint64) Fixture {
	t.Helper()
	return newFixture(t, preimage, shardEpoch, nil, nil)
}

// NewWithVR is New with the given VR root state (vradmit.RootState.Encode) in the committed control state the checkpoint certifies: its
// authenticated activation schedule is that state's.
func NewWithVR(t *testing.T, vr []byte) Fixture {
	t.Helper()
	return newFixture(t, nil, 0, nil, vr)
}

// NewWithLeaderState is New with a leader-state leaf in the certified state, as the checkpoint of an epoch with committed reputation history carries: the
// commit QC signs the root it is a leaf of. The ring is of epoch 1 and its last record is the closing block, round 4.
func NewWithLeaderState(t *testing.T) Fixture {
	t.Helper()
	ring, err := rctypes.NewLeaderState(bytes.Repeat([]byte{7}, 32), 1, 1, 4, 1)
	require.NoError(t, err)
	ring, err = ring.Next(4, []byte{0b0111}, 1)
	require.NoError(t, err)
	return newFixture(t, nil, 0, ring, nil)
}

func newFixture(t *testing.T, preimage []byte, shardEpoch uint64, ring *rctypes.LeaderState, vr []byte) Fixture {
	t.Helper()
	oldNodes := make([]*testutils.TestNode, 4)
	oldSigners := make(map[string]abcrypto.Signer, 4)
	for i := range oldNodes {
		oldNodes[i] = testutils.NewTestNode(t)
		oldSigners[oldNodes[i].PeerConf.ID.String()] = oldNodes[i].Signer
	}
	old := testtrustbase.NewTrustBaseFromSigners(t, oldSigners).(*types.RootTrustBaseV1)
	oldID, err := old.Hash(crypto.SHA256)
	require.NoError(t, err)
	link, err := epochtrust.FirstV2PredecessorHash(epochtrust.V1Anchor{Version: 1, NetworkID: uint64(old.NetworkID),
		Epoch: old.Epoch, HashIncludingSigs: oldID})
	require.NoError(t, err)
	members := make(epochtrust.WeightSet, len(oldNodes))
	nextNodes := append([]*testutils.TestNode(nil), oldNodes...)
	nextNodes[0] = testutils.NewTestNode(t)
	for i, node := range nextNodes {
		verifier, err := node.Signer.Verifier()
		require.NoError(t, err)
		key, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		members[i] = epochtrust.Member{StakingID: fmt.Sprintf("stake-%d", i), NodeID: node.PeerConf.ID.String(),
			ConsensusKey: key, Weight: 1}
	}
	body := epochtrust.TrustBaseBodyV2{Version: 2, NetworkID: uint64(old.NetworkID), Epoch: 2,
		EarliestActivation: 7, Members: members, RootThreshold: 3, PredecessorHash: link}
	// A root-members-only handoff: the body binds the candidate digest every holder of the body can recompute.
	operatorDigest, err := handoffstate.D4OperatorCandidateDigest(body.Members)
	require.NoError(t, err)
	if preimage != nil {
		operatorDigest = sha256.Sum256(preimage)
	}
	body.ChangeRecordHash = handoffstate.D4CandidateContextHash(uint64(old.NetworkID), oldID, 0, operatorDigest[:], body.EarliestActivation)
	require.NoError(t, body.Validate())
	bodyID := body.Identity()
	_, shardValidators := testutils.CreateTestNodes(t, 3)
	partition := types.PartitionID(8)
	shard := types.ShardID{}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: old.NetworkID,
		PartitionID: partition, ShardID: shard, PartitionTypeID: 999, TypeIDLen: 8, UnitIDLen: 256,
		T2Timeout: 2500 * time.Millisecond, Validators: shardValidators, Epoch: shardEpoch, EpochStart: 1 + 2*shardEpoch}
	state, err := storage.NewShardInfo(conf, crypto.SHA256)
	require.NoError(t, err)
	state.IR.BlockHash = bytes.Repeat([]byte{5}, 32)
	state.IR.Hash = bytes.Repeat([]byte{0x35}, 32)
	state.RootHash = bytes.Clone(state.IR.Hash) // the last certified root hash is the state hash of the input record
	trHash, err := state.TR.Hash()
	require.NoError(t, err)
	record := handoffstate.OrderedHandoffRecord{Network: uint64(old.NetworkID), Epoch: 1, OrderedRound: 4,
		ActivationRound: 7, PredecessorBodyID: oldID, NextBodyID: bodyID[:],
		FrozenID: bytes.Repeat([]byte{2}, 32), SuccessorTRHash: trHash, Kind: "commit"}
	control := handoffstate.ControlState{Network: record.Network, Epoch: 1, OrderedRound: 4,
		PredecessorBodyID: oldID, Phase: "committed", RecordBytes: record.Bytes(),
		PreviousDigest: bytes.Repeat([]byte{4}, 32), FrozenParent: bytes.Repeat([]byte{5}, 32), VR: bytes.Clone(vr)}
	stamp := types.NewTimestamp()
	state.Reference = rctypes.ShardReference{Round: 3, Time: stamp, Epoch: 1, Own: true}
	key := types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}
	states := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{key: state}, Control: &control, Leader: ring}
	tree, _, err := states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	vote := &rctypes.RoundInfo{Version: 1, RoundNumber: 5, ParentRoundNumber: 4, Epoch: 1,
		Timestamp: stamp, CurrentRootHash: tree.RootHash()}
	voteHash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, NetworkID: old.NetworkID, RootChainRoundNumber: 4,
		Epoch: 1, Timestamp: stamp, Hash: tree.RootHash(), PreviousHash: voteHash}
	message, err := seal.SigBytes()
	require.NoError(t, err)
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	for _, node := range oldNodes[:3] {
		sig, err := node.Signer.SignBytes(message)
		require.NoError(t, err)
		qc.Signatures[node.PeerConf.ID.String()] = sig
	}
	proof := handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: record, Control: control,
		ControlPath: path, CommitQC: qc}
	_, err = handoff.VerifyOldCommitProof(proof, old)
	require.NoError(t, err)
	snapshot := &abdrc.CommittedBlock{Block: &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: 1, Round: 4, Timestamp: stamp,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}, Control: &control, Leader: ring, CommitQc: qc,
		ShardInfo: []abdrc.ShardInfo{{Partition: partition, Shard: shard, T2Timeout: state.T2Timeout,
			RootHash: state.RootHash, PrevEpochStat: state.PrevEpochStat, Stat: state.Stat,
			PrevEpochFees: state.PrevEpochFees, Fees: state.Fees, IR: state.IR, IRTR: state.TR,
			ShardConfHash: state.ShardConfHash, Reference: &state.Reference}}}
	return Fixture{Proof: proof, Body: body, Snapshot: snapshot, Old: old, ConfHash: bytes.Clone(state.ShardConfHash), Partition: partition, Shard: shard, State: state, Nodes: nextNodes, OldNodes: oldNodes}
}

// Next creates another committed handoff signed by the projected v2 trust.
func Next(t *testing.T, first Fixture, old *types.RootTrustBaseV1) Fixture {
	t.Helper()
	priorID := first.Body.Identity()
	body := first.Body
	body.Epoch = 3
	body.EarliestActivation = 11
	body.PredecessorHash = bytes.Clone(priorID[:])
	nextNodes := append([]*testutils.TestNode(nil), first.Nodes...)
	nextNodes[1] = testutils.NewTestNode(t)
	verifier, err := nextNodes[1].Signer.Verifier()
	require.NoError(t, err)
	body.Members = append(epochtrust.WeightSet(nil), body.Members...)
	body.Members[1].NodeID = nextNodes[1].PeerConf.ID.String()
	body.Members[1].ConsensusKey, err = verifier.MarshalPublicKey()
	require.NoError(t, err)
	operatorDigest, err := handoffstate.D4OperatorCandidateDigest(body.Members)
	require.NoError(t, err)
	body.ChangeRecordHash = handoffstate.D4CandidateContextHash(first.Body.NetworkID, priorID[:], 0, operatorDigest[:], body.EarliestActivation)
	require.NoError(t, body.Validate())
	bodyID := body.Identity()
	state := *first.State
	inputRecord := *first.State.IR
	state.IR = &inputRecord
	state.IR.BlockHash = bytes.Repeat([]byte{8}, 32)
	state.IR.Hash = bytes.Repeat([]byte{0x38}, 32)
	state.RootHash = bytes.Clone(state.IR.Hash) // the last certified root hash is the state hash of the input record
	trHash, err := state.TR.Hash()
	require.NoError(t, err)
	record := handoffstate.OrderedHandoffRecord{Network: uint64(old.NetworkID), Epoch: 2, OrderedRound: 8,
		ActivationRound: 11, PredecessorBodyID: priorID[:], NextBodyID: bodyID[:],
		FrozenID: bytes.Repeat([]byte{6}, 32), SuccessorTRHash: trHash, Kind: "commit"}
	control := handoffstate.ControlState{Network: record.Network, Epoch: 2, OrderedRound: 8,
		PredecessorBodyID: priorID[:], Phase: "committed", RecordBytes: record.Bytes(),
		PreviousDigest: bytes.Repeat([]byte{7}, 32), FrozenParent: bytes.Repeat([]byte{8}, 32)}
	stamp := types.NewTimestamp()
	state.Reference = rctypes.ShardReference{Round: 7, Time: stamp, Epoch: 2, Own: true}
	key := types.PartitionShardID{PartitionID: first.Partition, ShardID: first.Shard.Key()}
	states := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{key: &state}, Control: &control}
	tree, _, err := states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	vote := &rctypes.RoundInfo{Version: 1, RoundNumber: 9, ParentRoundNumber: 8, Epoch: 2,
		Timestamp: stamp, CurrentRootHash: tree.RootHash()}
	voteHash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, NetworkID: old.NetworkID, RootChainRoundNumber: 8,
		Epoch: 2, Timestamp: stamp, Hash: tree.RootHash(), PreviousHash: voteHash}
	message, err := seal.SigBytes()
	require.NoError(t, err)
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	for _, node := range first.Nodes[:3] {
		sig, err := node.Signer.SignBytes(message)
		require.NoError(t, err)
		qc.Signatures[node.PeerConf.ID.String()] = sig
	}
	proof := handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: record, Control: control,
		ControlPath: path, CommitQC: qc}
	_, err = handoff.VerifyOldCommitProof(proof, old)
	require.NoError(t, err)
	snapshot := &abdrc.CommittedBlock{Block: &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: 2, Round: 8, Timestamp: stamp,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}, Control: &control, CommitQc: qc,
		ShardInfo: []abdrc.ShardInfo{{Partition: first.Partition, Shard: first.Shard, T2Timeout: state.T2Timeout,
			RootHash: state.RootHash, PrevEpochStat: state.PrevEpochStat, Stat: state.Stat,
			PrevEpochFees: state.PrevEpochFees, Fees: state.Fees, IR: state.IR, IRTR: state.TR,
			ShardConfHash: state.ShardConfHash, Reference: &state.Reference}}}
	return Fixture{Proof: proof, Body: body, Snapshot: snapshot, Old: old, ConfHash: first.ConfHash,
		Partition: first.Partition, Shard: first.Shard, State: &state, Nodes: nextNodes}
}

// WithUTB endorses the fixture's handoff the way a UTB epoch's committing certificate does: the old committee's endorsement of the successor entry the
// body implies, over the V2 genesis entry the old trust base projects to. It changes the fixture's commit certificate in place (the proof and the
// snapshot share it) and returns the genesis entry and the unsigned successor entry. The old epoch's configuration is scheme 1 with UTB.
func WithUTB(t *testing.T, f Fixture) (genesis, successor *types.RootTrustBaseV2) {
	t.Helper()
	genesis, err := utb.BuildUnsigned(nil, utb.FromProjection(f.Old))
	require.NoError(t, err)
	successor, err = utb.BuildUnsigned(genesis, utb.FromBodyV2(f.Body, f.Proof.Record.ActivationRound))
	require.NoError(t, err)
	unsigned, err := successor.SigBytes()
	require.NoError(t, err)
	qc := f.Proof.CommitQC
	qc.Envelope, qc.UTB = votesig.EnvelopeUTB, &rctypes.UTBCertificate{Unsigned: unsigned, Signatures: map[string]hex.Bytes{}}
	for _, n := range f.OldNodes[:3] {
		qc.UTB.Signatures[n.PeerConf.ID.String()], err = n.Signer.SignBytes(unsigned)
		require.NoError(t, err)
	}
	return genesis, successor
}

// WithUTBFinal is WithUTB for an old epoch that endorses final handoffs (votesig.Config.UTBFinal): the commit certificate carries no endorsement, and the
// proof gets the certificate of the next empty block, which does. It returns the fixture with that proof.
func WithUTBFinal(t *testing.T, f Fixture) (final Fixture, genesis, successor *types.RootTrustBaseV2) {
	t.Helper()
	genesis, successor = WithUTB(t, f)
	commit := f.Proof.CommitQC
	vote, seal := *commit.VoteInfo, *commit.LedgerCommitInfo
	vote.RoundNumber, vote.ParentRoundNumber = vote.RoundNumber+1, vote.ParentRoundNumber+1
	voteHash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal.RootChainRoundNumber, seal.PreviousHash, seal.Signatures = seal.RootChainRoundNumber+1, voteHash, nil
	message, err := seal.SigBytes()
	require.NoError(t, err)
	later := &rctypes.QuorumCert{VoteInfo: &vote, LedgerCommitInfo: &seal, Signatures: map[string]hex.Bytes{}, Envelope: votesig.EnvelopeUTBFinal, UTB: commit.UTB}
	for _, n := range f.OldNodes[:3] {
		later.Signatures[n.PeerConf.ID.String()], err = n.Signer.SignBytes(message)
		require.NoError(t, err)
	}
	commit.Envelope, commit.UTB = votesig.EnvelopeUTBFinal, nil
	f.Proof.Endorsement = later
	return f, genesis, successor
}
