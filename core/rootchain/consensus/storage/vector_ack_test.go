package storage_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-core/internal/testutils/xreponative"
	"github.com/unicitynetwork/bft-go-base/types"
)

// nativeClosureVectorPath is the committed cross-repository vector (the file unicity-pos-contracts replays in Solidity).
const nativeClosureVectorPath = "../../../../xrepo/testdata/go-native-closure.json"

// vectorCandidates is the retained-candidate source of one handoff, keyed by the body id its commit named.
type vectorCandidates map[string][]byte

func (c vectorCandidates) HandoffCandidate(bodyID []byte) ([]byte, error) {
	return c[string(bodyID)], nil
}

// The vector's acknowledgements through the production path. The xrepo test mirrors ackVR to produce the committed file (it cannot import
// the storage package's test-only entry points), so this is the other side of that mirror: for both pending handoffs of the file, the real
// AckVRForTest over the real root state and the real record projection must produce the committed Ack and Boundary byte for byte,
// installed shard epoch included. A change to the epoch ackVR passes to AckBoundary, to the Boundary's word layout, or to the Ack's
// offsets, turns this red.
func TestTheCommittedVectorsAcknowledgementsAreTheProductionOnes(t *testing.T) {
	raw, err := os.ReadFile(nativeClosureVectorPath)
	require.NoError(t, err)
	var vec xreponative.Vector
	require.NoError(t, json.Unmarshal(raw, &vec))
	require.Equal(t, "UNICITY_XREPO_GO_NATIVE_CLOSURE/v1", vec.Format)

	// The two acknowledgement pairs of the file, each an Ack immediately followed by its Boundary: the primary assignment handoff at p5 and
	// the native repair output's at p11. The body ids are the ones the test producer commits; only they key the retained candidates.
	cases := []struct {
		name      string
		handoff   xreponative.HandoffJSON
		body      [32]byte
		ackIndex  int
		preceding int
	}{
		{"the primary assignment handoff", vec.Primary, [32]byte{0x51}, 1, 0},
		{"the native repair output", vec.Native, [32]byte{0x4a}, 4, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ack, bnd, prev := vectorRecords(t, vec, c.ackIndex, c.preceding)
			require.Equal(t, rootrecords.KindAck, ack.Kind)
			require.Equal(t, rootrecords.KindBoundary, bnd.Kind)
			resultID := vectorWord(t, c.handoff.ResultID)

			// The pending handoff: the H round, the successor's offset and its activation round are the ones the H committed, and the
			// record carries them as they were fixed then, so the source of truth for this test is the committed Ack itself.
			hRound, offset, first := vectorU64(t, ack.Data[32:64]), vectorU64(t, ack.Data[64:96]), vectorU64(t, ack.Data[96:128])
			// The state is the log right after the record before the Ack: its tip and its last anchor are that record's, so the Ack is
			// appended at exactly the index, predecessor and progress the file carries. The block's own round is no part of a record, so
			// the round passed below is the first of the epoch: progressAt(ack.Progress, first, first) is the committed progress.
			// H was ordered in the epoch before the one it installs (a Boundary's installedRootEpoch is changesEpoch + 1).
			orderedIn := c.handoff.RootEpoch - 1
			st := rootrecords.State{
				Epoch:        orderedIn,
				Offset:       ack.Progress,
				First:        1,
				Count:        prev.Index + 1,
				Tip:          prev.ID,
				LastProgress: prev.Progress,
				LastTime:     prev.UCTime,
				Pending: []rootrecords.PendingH{{
					Epoch: orderedIn, HRound: hRound, Offset: offset, First: first, RootEpoch: c.handoff.RootEpoch, BodyID: c.body,
				}},
			}
			vr := rootregistry.RootState{StagedBody: c.body, StagedResult: vrword.Word(resultID)}

			recs, after, vrAfter, err := storage.AckVRForTest(st, vr, vectorCandidates{string(c.body[:]): vectorCandidate(t, c.handoff)},
				1, ack.UCTime, c.handoff.EVMEpoch)
			require.NoError(t, err)
			require.Len(t, recs, 2)
			require.Equal(t, ack, recs[0], "the Ack is the one the production projection writes")
			require.Equal(t, bnd, recs[1], "the Boundary is the one the production projection writes")
			// Spelled out because it is the word the mirror could drift on: the Boundary's installed shard epoch is the EVM epoch the
			// acknowledgement was certified at (the handoff's), written by AckBoundary from the value ackVR passed it.
			epoch := vrword.U64(c.handoff.EVMEpoch)
			require.Equal(t, epoch[:], recs[1].Data[96:128], "word 3 of the Boundary is the acknowledged EVM epoch")
			require.Equal(t, bnd.Data[96:128], recs[1].Data[96:128], "installed shard epoch")
			require.Empty(t, after.Pending)
			require.Equal(t, vrword.Word(resultID), vrAfter.Acknowledged)
		})
	}
}

// vectorRecords decodes the committed Ack, its Boundary and the record before them.
func vectorRecords(t *testing.T, vec xreponative.Vector, ackIndex, preceding int) (ack, bnd, prev rootrecords.Record) {
	t.Helper()
	return vectorRecord(t, vec.Records[ackIndex]), vectorRecord(t, vec.Records[ackIndex+1]), vectorRecord(t, vec.Records[preceding])
}

// vectorRecord is one committed record as the root's own type, so the comparison covers every field the file carries, the id included.
func vectorRecord(t *testing.T, r xreponative.RecordJSON) rootrecords.Record {
	t.Helper()
	rec := rootrecords.Record{Index: r.Index, Kind: rootrecords.Kind(r.Kind), Progress: r.Progress, UCTime: r.UCTime, Data: mustBytes(t, r.Data)}
	copy(rec.ID[:], mustBytes(t, r.RecordID))
	copy(rec.Predecessor[:], mustBytes(t, r.Predecessor))
	return rec
}

// vectorCandidate is a stand-in for the handoff's retained candidate: the file commits the handoff's ids and its identities, not the
// candidate bytes, so the candidate is rebuilt here with the shape a primary has and the authorization naming the handoff's result. Only
// its result id reaches the records; the assignment id (which a single-pending Ack does not carry) only has to be derivable.
func vectorCandidate(t *testing.T, h xreponative.HandoffJSON) []byte {
	t.Helper()
	result, assignmentBytes := vectorWord(t, h.ResultID), vectorAssignment(t)
	sigKey := make([]byte, 33)
	sigKey[0] = 0x02
	cand := assignment.Candidate{
		Version:    assignment.CandidateVersion,
		Kind:       assignment.KindPrimary,
		Network:    5,
		Attempt:    h.Attempt,
		Assignment: assignmentBytes,
		PoPs:       []assignment.PoP{{NodeID: nodeid.Named("vector"), Key: sigKey}},
		Authorization: &assignment.Authorization{
			Network:  5,
			Chain:    1,
			ResultID: result[:],
		},
	}
	raw, err := cand.Encode()
	require.NoError(t, err)
	return raw
}

// vectorAssignment is a minimal successor assignment for the stand-in candidate: one validator, the same in every epoch, so that the
// candidate's assignment hash is derivable (it is never a record word here).
func vectorAssignment(t *testing.T) []byte {
	t.Helper()
	sigKey := make([]byte, 33)
	sigKey[0] = 0x02
	succ := &types.PartitionDescriptionRecord{
		Version:         1,
		NetworkID:       5,
		PartitionID:     1,
		PartitionTypeID: epochtrust.EVMPartitionTypeID,
		TypeIDLen:       8,
		UnitIDLen:       256,
		T2Timeout:       5 * time.Second,
		Epoch:           2,
		EpochStart:      1,
		Validators:      []*types.NodeInfo{{NodeID: nodeid.Named("vector"), SigKey: sigKey, Stake: 1}},
	}
	raw, err := types.Cbor.Marshal(succ)
	require.NoError(t, err)
	return raw
}

// vectorWord decodes the file's 0x string into 32 bytes.
func vectorWord(t *testing.T, s string) (out [32]byte) {
	t.Helper()
	copy(out[:], mustBytes(t, s))
	return out
}

// vectorU64 reads one 32-byte big-endian record word.
func vectorU64(t *testing.T, b []byte) uint64 {
	t.Helper()
	require.Len(t, b, 32)
	var out uint64
	for _, v := range b[24:] {
		out = out<<8 | uint64(v)
	}
	return out
}

// mustBytes decodes the file's 0x string.
func mustBytes(t *testing.T, s string) []byte {
	t.Helper()
	require.True(t, len(s) >= 2 && s[:2] == "0x", "not a 0x string: %q", s)
	b, err := hex.DecodeString(s[2:])
	require.NoError(t, err)
	return b
}
