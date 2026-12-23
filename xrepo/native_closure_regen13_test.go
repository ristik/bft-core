package xrepo

import (
	"bytes"
	"crypto"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffdelivery "github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/xreponative"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The native closure vector of the generation regen13 and the three signed witnesses it was made from, exported from integration
// 59f75f546f6406dfed1cb63c36746b236abd222c. That generation's checkpoints have no time reference and no start of the shard's leader order,
// neither in their encoding nor under their state root, so the witness reader and the closure verifier of this version refuse them. The
// types below are that generation's checkpoint and its state root. They live in this test only.
const (
	regen13ClosurePath = "testdata/regen13/go-native-closure.json"
	regen13InputsPath  = "testdata/regen13/go-native-closure-witness-inputs.cbor"
)

type regen13Inputs struct {
	_         struct{} `cbor:",toarray"`
	Genesis   *types.RootTrustBaseV1
	Config    *types.PartitionDescriptionRecord
	Envelope  []byte
	Witnesses [][]byte
}

type regen13Witness struct {
	_         struct{} `cbor:",toarray"`
	Tag       string
	Proof     handoff.OldCommitProof
	Body      []byte
	Snapshot  regen13Checkpoint
	Candidate []byte
}

// regen13Checkpoint is the committed block of an epoch without a leader state, the only kind the three witnesses hold.
type regen13Checkpoint struct {
	_         struct{} `cbor:",toarray"`
	Version   uint64
	Block     *rctypes.BlockData
	ShardInfo []regen13Shard
	Qc        *rctypes.QuorumCert
	CommitQc  *rctypes.QuorumCert
	Control   *handoffstate.ControlState
}

type regen13Shard struct {
	_             struct{} `cbor:",toarray"`
	Partition     types.PartitionID
	Shard         types.ShardID
	T2Timeout     time.Duration
	RootHash      []byte
	PrevEpochStat []byte
	Stat          certification.StatisticalRecord
	PrevEpochFees []byte
	Fees          map[string]uint64
	UC            *types.UnicityCertificate
	TR            *certification.TechnicalRecord
	IR            *types.InputRecord
	IRTR          certification.TechnicalRecord
	ShardConfHash []byte
}

// root is the state root of that generation: the control leaf and one shard tree per partition. Every partition of the witnesses
// has one shard.
func (c regen13Checkpoint) root(t *testing.T) []byte {
	t.Helper()
	leaves := []*types.UnicityTreeData{{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: c.Control.Digest()}}
	for _, s := range c.ShardInfo {
		require.Zero(t, s.Shard.Length(), "the partition has one shard")
		trHash, err := s.IRTR.Hash()
		require.NoError(t, err)
		tree, err := types.CreateShardTree(nil, []types.ShardTreeInput{{Shard: s.Shard, IR: s.IR, TRHash: trHash, ShardConfHash: s.ShardConfHash}}, crypto.SHA256)
		require.NoError(t, err)
		leaves = append(leaves, &types.UnicityTreeData{Partition: s.Partition, ShardTreeRoot: tree.RootHash()})
	}
	tree, err := types.NewUnicityTree(crypto.SHA256, leaves)
	require.NoError(t, err)
	return tree.RootHash()
}

// TestRegen13NativeClosureIsWhatItsCommitteesSigned keeps the recording of the old format checkable: the lineage and the commit
// certificates carry the signatures of the closed epochs' committees, each certified state root is the one the recorded checkpoint
// gives by that generation's rule, and the three closures of its vector name exactly these handoffs.
func TestRegen13NativeClosureIsWhatItsCommitteesSigned(t *testing.T) {
	raw, err := os.ReadFile(regen13InputsPath)
	require.NoError(t, err)
	var in regen13Inputs
	require.NoError(t, types.Cbor.Unmarshal(raw, &in))
	history, err := q3format.NewHistory(in.Genesis)
	require.NoError(t, err)
	envelope, err := q3format.DecodeEnvelope(in.Envelope)
	require.NoError(t, err)
	history, err = history.VerifyEnvelope(envelope)
	require.NoError(t, err)

	raw, err = os.ReadFile(regen13ClosurePath)
	require.NoError(t, err)
	var doc xreponative.Vector
	require.NoError(t, json.Unmarshal(raw, &doc))
	var closures []storage.ClosureData
	for _, r := range doc.Records {
		if r.KindName == "Closure" {
			data, err := storage.DecodeClosureData(unhex(t, r.Data))
			require.NoError(t, err)
			closures = append(closures, data)
		}
	}
	require.Len(t, closures, 3)
	require.Len(t, in.Witnesses, 3)

	for i, raw := range in.Witnesses {
		closed := uint64(i + 1)
		_, ok := handoffdelivery.DecodeWitnessV3(raw)
		require.False(t, ok, "this version does not take a checkpoint of the old format")
		var w regen13Witness
		require.NoError(t, types.Cbor.Unmarshal(raw, &w))
		again, err := types.Cbor.Marshal(w)
		require.NoError(t, err)
		require.True(t, bytes.Equal(raw, again), "the types above are the recorded format")

		entry, err := history.ForEpoch(closed)
		require.NoError(t, err)
		signing, err := history.Signing(closed)
		require.NoError(t, err)
		verified, err := handoff.VerifyOldCommitProofSigning(w.Proof, entry.Projection(), signing)
		require.NoError(t, err, "the committee of epoch %d signed the commit", closed)
		require.Equal(t, closed, verified.SignerEpoch)
		body, err := q3format.DecodeBody(w.Body)
		require.NoError(t, err)
		id := body.Identity()
		require.Equal(t, w.Proof.Record.NextBodyID, id[:], "the commit names the recorded successor")

		proofQC, err := types.Cbor.Marshal(w.Proof.CommitQC)
		require.NoError(t, err)
		snapshotQC, err := types.Cbor.Marshal(w.Snapshot.CommitQc)
		require.NoError(t, err)
		require.Equal(t, proofQC, snapshotQC)
		require.Equal(t, verified.ControlDigest[:], w.Snapshot.Control.Digest())
		require.Equal(t, verified.StateRoot[:], w.Snapshot.root(t), "the signed root is the recorded checkpoint's")
		w.Snapshot.ShardInfo[0].IR.RoundNumber++
		require.NotEqual(t, verified.StateRoot[:], w.Snapshot.root(t), "and of no other one")

		require.Equal(t, verified.RecordID, closures[i].HRecordID)
		require.Equal(t, verified.OrderRound, closures[i].HRound)
		require.Equal(t, verified.StateRoot, closures[i].TerminalRoot)
	}
}
