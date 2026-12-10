package storage

import (
	"bytes"
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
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
	shard, err := NewShardInfo(conf, crypto.SHA256)
	require.NoError(t, err)
	shard.IR.BlockHash, shard.IR.Hash = bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	shard.IR.RoundNumber, shard.TR.Round = shard.TR.Round+1, shard.TR.Round+1
	shard.IR.Timestamp = uint64(time.Now().Unix()) - 10
	shard.IR.SummaryValue = []byte{}
	shard.IR.ETHash = bytes.Repeat([]byte{0x33}, 32)
	shard.RootHash = bytes.Clone(shard.IR.Hash)
	return &proofFixture{tb: tb, nodes: nodes, conf: conf, shard: shard, partition: conf.PartitionID, shardID: conf.ShardID}
}

// certificate is a shard UC of this record as the committee issued it at root round, treating the record's shard state as the whole state.
func (f *proofFixture) certificate(t *testing.T, round, stamp uint64) *ObservationProof {
	t.Helper()
	key := types.PartitionShardID{PartitionID: f.partition, ShardID: f.shardID.Key()}
	states := ShardStates{States: map[types.PartitionShardID]*ShardInfo{key: f.shard}, Changed: ShardSet{key: {}}}
	tree, shardTrees, err := states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: round, Epoch: f.tb.Epoch, Timestamp: stamp,
		Hash: tree.RootHash(), PreviousHash: bytes.Repeat([]byte{0x09}, 32), Signatures: types.SignatureMap{}}
	message, err := seal.SigBytes()
	require.NoError(t, err)
	for _, node := range f.nodes {
		signature, err := node.Signer.SignBytes(message)
		require.NoError(t, err)
		seal.Signatures[node.PeerConf.ID.String()] = signature
	}
	uc := &types.UnicityCertificate{Version: 1, InputRecord: f.shard.IR, ShardConfHash: f.shard.ShardConfHash, UnicitySeal: seal}
	uc.TRHash, err = f.shard.TR.Hash()
	require.NoError(t, err)
	uc.ShardTreeCertificate, err = shardTrees[f.partition].Certificate(f.shardID)
	require.NoError(t, err)
	uc.UnicityTreeCertificate, err = tree.Certificate(f.partition)
	require.NoError(t, err)
	return &ObservationProof{IR: f.shard.IR, UC: uc, TR: &f.shard.TR}
}

// observation is the observation a certificate proves at (epoch, round).
func (f *proofFixture) observation(round, stamp uint64, proof *ObservationProof) ObservationInput {
	o := ObservationInput{RootEpoch: f.tb.Epoch, RootRound: round, ParentRound: round - 1, RootUCTime: stamp,
		ShardRound: f.shard.IR.RoundNumber, Proof: proof}
	copy(o.BlockHash[:], f.shard.IR.BlockHash)
	copy(o.StateRoot[:], f.shard.IR.Hash)
	return o
}

// target is the shard the certificate belongs to, with the configuration hashes the import accepts.
func (f *proofFixture) target() ObservationProofTarget {
	var hash [32]byte
	copy(hash[:], f.shard.ShardConfHash)
	return ObservationProofTarget{Partition: f.partition, Shard: f.shardID, Network: 5, ConfHashes: map[[32]byte]struct{}{hash: {}}}
}

// A certificate proves the observation it was issued for, and repeats of the same record at later rounds keep proving it: the certificate's
// position and the repeat's time describe different rounds, so they are not compared.
func TestObservationProofProvesTheRecordItCertifies(t *testing.T) {
	f := newProofFixture(t)
	stamp := uint64(time.Now().Unix()) - 10
	proof := f.certificate(t, 4, stamp)
	require.NoError(t, VerifyObservationProof(f.observation(4, stamp, proof), f.tb, f.target()),
		"a certificate issued by the observation's own round proves it")
	require.NoError(t, VerifyObservationProof(f.observation(9, stamp+50, proof), f.tb, f.target()),
		"a quiet shard repeats the record at a later round with a later time, and the certificate of the quiet round proves it")
}

func TestObservationProofRefusesWhatItCannotProve(t *testing.T) {
	f := newProofFixture(t)
	stamp := uint64(time.Now().Unix()) - 10
	proof := f.certificate(t, 4, stamp)

	err := VerifyObservationProof(f.observation(5, stamp, nil), f.tb, f.target())
	require.ErrorIs(t, err, ErrObservationUnproven)
	require.Contains(t, err.Error(), "(1,5)", "the refusal names the observation")

	t.Run("another state root", func(t *testing.T) {
		o := f.observation(5, stamp, proof)
		o.StateRoot = [32]byte{0x33}
		require.ErrorIs(t, VerifyObservationProof(o, f.tb, f.target()), ErrObservationProof)
	})
	t.Run("another epoch's trust base", func(t *testing.T) {
		next, err := types.NewTrustBase(5, f.tb.RootNodes)
		require.NoError(t, err)
		next.Epoch = f.tb.Epoch + 1
		require.ErrorIs(t, VerifyObservationProof(f.observation(5, stamp, proof), next, f.target()), ErrObservationProof)
	})
	t.Run("another network", func(t *testing.T) {
		target := f.target()
		target.Network = 6
		require.ErrorIs(t, VerifyObservationProof(f.observation(5, stamp, proof), f.tb, target), ErrObservationProof)
	})
	t.Run("a certificate issued after the observation", func(t *testing.T) {
		require.ErrorIs(t, VerifyObservationProof(f.observation(3, stamp, proof), f.tb, f.target()), ErrObservationProof)
	})
	t.Run("a re-dated certificate of the observation's own round", func(t *testing.T) {
		require.ErrorIs(t, VerifyObservationProof(f.observation(4, stamp+1, proof), f.tb, f.target()), ErrObservationProof)
	})
	t.Run("a configuration the import does not authenticate", func(t *testing.T) {
		target := f.target()
		target.ConfHashes = map[[32]byte]struct{}{[32]byte{0x77}: {}}
		require.ErrorIs(t, VerifyObservationProof(f.observation(5, stamp, proof), f.tb, target), ErrObservationProof)
	})
	t.Run("a broken signature", func(t *testing.T) {
		tampered := f.certificate(t, 4, stamp)
		for id := range tampered.UC.UnicitySeal.Signatures {
			tampered.UC.UnicitySeal.Signatures[id] = hex.Bytes(bytes.Repeat([]byte{0x01}, 65))
			break
		}
		require.ErrorIs(t, VerifyObservationProof(f.observation(5, stamp, tampered), f.tb, f.target()), ErrObservationProof)
	})
}

// The proof travels with a record, so the record has to be the observation's: a certificate of another record is a transport fault and is
// refused before any signature is checked.
func TestObservationProofMustCertifyItsOwnObservation(t *testing.T) {
	f := newProofFixture(t)
	stamp := uint64(time.Now().Unix()) - 10
	proof := f.certificate(t, 4, stamp)
	o := f.observation(4, stamp, proof)
	o.BlockHash = [32]byte{0x44}
	require.ErrorIs(t, VerifyObservationProof(o, f.tb, f.target()), ErrObservationProof)
	require.ErrorIs(t, ReplayInputs{Inputs: []ObservationInput{o}, Epoch: 1, Round: 4}.Validate(), ErrObservationProof,
		"the set's own validation refuses it too")
}

// A root's own observation carries the shard's certificate of the record its state holds, and carries none when the latest response certifies
// another record: an observation is never presented with a certificate of a block it does not carry.
func TestACommittedObservationCarriesTheCertificateOfItsRecord(t *testing.T) {
	f := newProofFixture(t)
	proof := f.certificate(t, 4, uint64(time.Now().Unix())-10)
	f.shard.LastCR = &certification.CertificationResponse{Partition: f.partition, Shard: f.shardID, Technical: f.shard.TR, UC: *proof.UC}
	got := observationProofOf(f.shard)
	require.NotNil(t, got)
	require.NoError(t, got.check(f.observation(4, proof.UC.UnicitySeal.Timestamp, got)))

	// A state whose latest response certifies an older record: no certificate is attached, and the observation stays unverified.
	other := *f.shard.IR
	other.RoundNumber++
	other.Hash = bytes.Repeat([]byte{0x55}, 32)
	f.shard.LastCR.UC.InputRecord = &other
	require.Nil(t, observationProofOf(f.shard))

	// No response at all: nothing to prove it with.
	f.shard.LastCR = nil
	require.Nil(t, observationProofOf(f.shard))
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
	require.Equal(t, &DutyRange{From: 7, To: 9}, status.Missing)
	require.Contains(t, status.Detail, "not proved")
	require.Nil(t, (&BlockStore{}).ReplayProofGap())
}
