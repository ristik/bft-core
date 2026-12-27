package storage

import (
	"bytes"
	"crypto"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-go-base/types"
)

// proofFixture is one shard's certified record and the committee that certified it, with everything a per-round observation proof needs.
type proofFixture struct {
	tb        *types.RootTrustBaseV1
	nodes     []*testutils.TestNode
	conf      *types.PartitionDescriptionRecord
	shard     *ShardInfo
	partition types.PartitionID
	shardID   types.ShardID
}

func newProofFixture(t *testing.T) *proofFixture {
	t.Helper()
	nodes, infos := testutils.CreateTestNodes(t, 2)
	tb, err := types.NewTrustBase(5, infos)
	require.NoError(t, err)
	for _, node := range nodes {
		require.NoError(t, tb.Sign(node.PeerConf.ID.String(), node.Signer))
	}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 0x00FF0001, PartitionTypeID: EVMPartitionTypeID,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: time.Second, Validators: infos, Epoch: 1, EpochStart: 1}
	shard, err := NewShardInfo(conf, crypto.SHA256, identityfix.Seats(conf))
	require.NoError(t, err)
	shard.IR.BlockHash, shard.IR.Hash = bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	shard.IR.RoundNumber, shard.TR.Round = shard.TR.Round+1, shard.TR.Round+1
	shard.TR.Leader, err = shard.selectLeader(shard.TR.Round)
	require.NoError(t, err)
	shard.IR.Timestamp = uint64(time.Now().Unix()) - 10
	shard.IR.SummaryValue = []byte{}
	shard.IR.ETHash = bytes.Repeat([]byte{0x33}, 32)
	shard.RootHash = bytes.Clone(shard.IR.Hash)
	return &proofFixture{tb: tb, nodes: nodes, conf: conf, shard: shard, partition: conf.PartitionID, shardID: conf.ShardID}
}

// block is a root block whose shard state is this record alone, at round: what a committing root holds when it queues the observation.
func (f *proofFixture) block(round uint64) *ExecutedBlock {
	key := types.PartitionShardID{PartitionID: f.partition, ShardID: f.shardID.Key()}
	states := ShardStates{States: map[types.PartitionShardID]*ShardInfo{key: f.shard}, Changed: ShardSet{key: {}}}
	b := &ExecutedBlock{BlockData: &rctypes.BlockData{Round: round, Epoch: f.tb.Epoch}, ShardState: states, HashAlgo: crypto.SHA256}
	tree, _, err := states.UnicityTree(crypto.SHA256)
	if err == nil {
		b.RootHash = tree.RootHash()
	}
	return b
}

// observation is the observation of the record at (epoch, round), with the certificate of its block signing root (the vote info only: the
// signatures are VerifyObservationPosition's, which the judge runs first).
func (f *proofFixture) observation(round, stamp uint64, proof *ObservationProof, root []byte) ObservationInput {
	o := ObservationInput{RootEpoch: f.tb.Epoch, RootRound: round, ParentRound: round - 1, RootUCTime: stamp,
		ShardRound: f.shard.IR.RoundNumber, Proof: proof}
	copy(o.BlockHash[:], f.shard.IR.BlockHash)
	copy(o.StateRoot[:], f.shard.IR.Hash)
	o.QC = &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: round, Epoch: f.tb.Epoch, ParentRoundNumber: round - 1, Timestamp: stamp,
		CurrentRootHash: root}}
	return o
}

// target is the shard the proof belongs to, with the configuration hashes the import accepts.
func (f *proofFixture) target() ObservationProofTarget {
	var hash [32]byte
	copy(hash[:], f.shard.ShardConfHash)
	return ObservationProofTarget{Partition: f.partition, Shard: f.shardID, Network: 5, ConfHashes: map[[32]byte]struct{}{hash: {}}}
}

// A committed block's observation carries its shard's leaf of that block's own unicity tree, and the path leads to the root the block's
// certificate signs. A quiet shard's repeat is proved by its own round's tree, whatever seal last certified the record.
func TestObservationInclusionProvesTheBlocksShardState(t *testing.T) {
	f := newProofFixture(t)
	stamp := uint64(time.Now().Unix()) - 10
	for _, round := range []uint64{4, 9} {
		b := f.block(round)
		proof := observationProofOf(b, types.PartitionShardID{PartitionID: f.partition, ShardID: f.shardID.Key()}, f.shard)
		require.NotNil(t, proof)
		require.Nil(t, proof.UC.UnicitySeal, "the block's certificate takes the seal's place")
		require.NoError(t, verifyObservationInclusion(f.observation(round, stamp+round, proof, b.RootHash), f.target()))
	}
}

func TestObservationInclusionRefusesWhatItCannotProve(t *testing.T) {
	f := newProofFixture(t)
	stamp := uint64(time.Now().Unix()) - 10
	key := types.PartitionShardID{PartitionID: f.partition, ShardID: f.shardID.Key()}
	b := f.block(5)
	proof := observationProofOf(b, key, f.shard)
	require.NotNil(t, proof)

	err := verifyObservationInclusion(f.observation(5, stamp, nil, b.RootHash), f.target())
	require.ErrorIs(t, err, ErrObservationUnproven)
	require.Contains(t, err.Error(), "(1,5)", "the refusal names the observation")

	t.Run("another state root", func(t *testing.T) {
		o := f.observation(5, stamp, proof, b.RootHash)
		o.StateRoot = [32]byte{0x33}
		require.ErrorIs(t, verifyObservationInclusion(o, f.target()), ErrObservationProof)
	})
	t.Run("another block's root", func(t *testing.T) {
		require.ErrorIs(t, verifyObservationInclusion(f.observation(5, stamp, proof, bytes.Repeat([]byte{0x77}, 32)), f.target()), ErrObservationProof)
	})
	t.Run("no certificate of the block", func(t *testing.T) {
		o := f.observation(5, stamp, proof, b.RootHash)
		o.QC = nil
		require.ErrorIs(t, verifyObservationInclusion(o, f.target()), ErrObservationProof)
	})
	t.Run("another partition", func(t *testing.T) {
		target := f.target()
		target.Partition++
		require.ErrorIs(t, verifyObservationInclusion(f.observation(5, stamp, proof, b.RootHash), target), ErrObservationProof)
	})
	t.Run("a configuration the import does not authenticate", func(t *testing.T) {
		target := f.target()
		target.ConfHashes = map[[32]byte]struct{}{{0x77}: {}}
		require.ErrorIs(t, verifyObservationInclusion(f.observation(5, stamp, proof, b.RootHash), target), ErrObservationProof)
	})
	t.Run("a leaf under another configuration", func(t *testing.T) {
		forged := *proof
		uc := *forged.UC
		uc.ShardConfHash = bytes.Repeat([]byte{0x99}, 32)
		forged.UC = &uc
		target := f.target()
		target.ConfHashes = nil
		require.ErrorIs(t, verifyObservationInclusion(f.observation(5, stamp, &forged, b.RootHash), target), ErrObservationProof,
			"the leaf no longer hashes to the root")
	})
}

// The proof travels with a record, so the record has to be the observation's: a proof of another record is a transport fault and is refused
// before any path is evaluated.
func TestObservationProofMustCertifyItsOwnObservation(t *testing.T) {
	f := newProofFixture(t)
	b := f.block(4)
	proof := observationProofOf(b, types.PartitionShardID{PartitionID: f.partition, ShardID: f.shardID.Key()}, f.shard)
	o := f.observation(4, uint64(time.Now().Unix())-10, proof, b.RootHash)
	o.BlockHash = [32]byte{0x44}
	require.ErrorIs(t, verifyObservationInclusion(o, f.target()), ErrObservationProof)
	require.ErrorIs(t, ReplayInputs{Inputs: []ObservationInput{o}, Epoch: 1, Round: 4}.Validate(), ErrObservationProof,
		"the set's own validation refuses it too")
}

// A block whose tree cannot be rebuilt to its own root hash contributes no proof: an observation is never presented with a path to a root its
// block does not have.
func TestACommittedObservationCarriesNoProofOfAnotherTree(t *testing.T) {
	f := newProofFixture(t)
	b := f.block(4)
	b.RootHash = bytes.Repeat([]byte{0x01}, 32)
	require.Nil(t, observationProofOf(b, types.PartitionShardID{PartitionID: f.partition, ShardID: f.shardID.Key()}, f.shard))
}

// The unproved range is a durable fact about the follower's history, and the VR duty stays backfilling on it: an observation the observer never
// saw cannot be accounted for by any committed state.
func TestAnUnprovedReplayRangeKeepsTheVRDutyBackfilling(t *testing.T) {
	db, _ := openQueue(t)
	defer db.Close()
	gap := ReplayProofGap{FromEpoch: 1, FromRound: 7, ToEpoch: 1, ToRound: 9}
	require.NoError(t, db.RecordReplayProofGap(gap))
	read, err := db.ReadReplayProofGap()
	require.NoError(t, err)
	require.Equal(t, &gap, read)

	// A later, larger range does not replace the earliest unproved one: a second import is not a proof of the first.
	require.NoError(t, db.RecordReplayProofGap(ReplayProofGap{FromEpoch: 1, FromRound: 8, ToEpoch: 1, ToRound: 12}))
	read, err = db.ReadReplayProofGap()
	require.NoError(t, err)
	require.Equal(t, &gap, read)

	vr, err := rootregistry.RootState{Backoff: testBackoff(), Acknowledged: wordOf(0x11)}.Encode()
	require.NoError(t, err)
	status := VRDuty(vr, &VRObservation{ProofGap: read})
	require.Equal(t, DutyBackfilling, status.State)
	require.Equal(t, &DutyRange{FromEpoch: 1, From: 7, ToEpoch: 1, To: 9}, status.Missing)
	require.Contains(t, status.Detail, "not proved")
	require.Nil(t, (&BlockStore{}).ReplayProofGap())
}
