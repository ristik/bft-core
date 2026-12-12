package storage

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// The four cases the PR 2 brief names beyond a plain handoff, at the level of the derivation the differential compares: what the observer
// stream looks like when a shard is quiet, when two boundaries freeze one EVM block, when an election is open, and when a staged primary is
// followed by an exact-K recovery. The cluster-level differential that replays each of them through four roots is the remaining piece; these
// hold the content the two sides of it must agree on.

// A quiet shard certifies no new block, but the root still commits rounds: every committed round is one observation, repeating the block and
// its state root with the shard round it was last certified at. A replay that kept only the changes would leave the observer's queue with a
// gap, and one that named a shard round it never certified would claim a block that does not exist.
func TestAQuietShardRepeatsItsBlockWithAnOlderShardRound(t *testing.T) {
	block, state := [32]byte{0x41}, [32]byte{0x42}
	var inputs []ObservationInput
	for round := uint64(400); round <= 403; round++ {
		inputs = append(inputs, ObservationInput{RootEpoch: 2, RootRound: round, ParentRound: round - 1, RootUCTime: 1_000 + round,
			BlockHash: block, StateRoot: state, ShardRound: 97})
	}
	set := ReplayInputs{Epoch: 2, Round: 403, Inputs: inputs}
	require.NoError(t, set.Validate(), "four quiet rounds are four observations of one block, not a gap")

	db, _ := openQueue(t)
	defer db.Close()
	added, err := db.StageObservations(inputs)
	require.NoError(t, err)
	require.Equal(t, 4, added, "the observer sees every committed round, including the ones that changed nothing")
	queued, _, err := db.PendingObservations(8)
	require.NoError(t, err)
	require.Equal(t, inputs, queued)
	require.EqualValues(t, 97, queued[3].ShardRound, "the shard round stays the round the block was certified at")
}

// Two boundaries can freeze the same EVM block: the same block and state root at two root positions, one per epoch. Both positions are
// observations — the observer's history is indexed by root position, and the second boundary did observe the block again — while a second
// state root for one block is a substitution and refused.
func TestOneEVMBlockAcrossTwoBoundariesIsObservedAtBothPositions(t *testing.T) {
	block, state := [32]byte{0x51}, [32]byte{0x52}
	inputs := []ObservationInput{
		{RootEpoch: 1, RootRound: 449, ParentRound: 448, RootUCTime: 1_500, BlockHash: block, StateRoot: state, ShardRound: 89},
		{RootEpoch: 2, RootRound: 450, ParentRound: 449, RootUCTime: 1_501, BlockHash: block, StateRoot: state, ShardRound: 89},
	}
	require.NoError(t, ReplayInputs{Epoch: 2, Round: 450, Inputs: inputs}.Validate())

	substituted := append([]ObservationInput(nil), inputs...)
	substituted[1].StateRoot = [32]byte{0x53}
	err := ReplayInputs{Epoch: 2, Round: 450, Inputs: substituted}.Validate()
	require.ErrorIs(t, err, ErrReplayBounds)
	require.Contains(t, err.Error(), "carries state root")
}

// An election that is open at the boundary is outstanding work, not a resolved one: the records duty names the pending acknowledgement, no
// resolved election is claimed, and custody is missing until a proof covers the obligation — at which point the duty completes without ever
// having called the election resolved.
func TestAnOpenElectionIsOutstandingNotResolved(t *testing.T) {
	state, recs := newSourceLog(t, 1)
	src, err := rootrecords.DecodeState(state.Bytes())
	require.NoError(t, err)
	committed, err := src.Commit(12, 2, 20, true, [32]byte{7})
	require.NoError(t, err)

	records := RecordsDuty(committed.Bytes(), recs)
	require.Equal(t, DutyReconstructed, records.State, records.Detail)
	require.Equal(t, uint64(1), records.Work["pendingAcks"], "the election handoff waits for its acknowledgement")
	require.Zero(t, records.Work["resolvedElections"], "an open election is not a resolved one")

	got := CustodyDuty(committed.Bytes(), records, nil)
	require.Equal(t, DutyMissing, got.State, "an open election is custody-bound work the boundary cannot prove by itself")
	require.Contains(t, got.Detail, "obligations")

	// A proof that consumed exactly the committed prefix completes the duty, and the election is still not reported as resolved: the state
	// names no result for it, and the proof only says what the contract holds.
	keys, err := CustodyObligationsOf(committed.Bytes())
	require.NoError(t, err)
	srcState := mustState(t, committed.Bytes())
	facts := &CustodyFacts{Present: true, RecordCursor: srcState.Count, RecordTip: srcState.Tip, StateRoot: [32]byte{1}}
	for _, k := range keys.Retired {
		facts.Retired = append(facts.Retired, CustodyRetirement{CustodyKey: k, Retired: true, RefDigest: [32]byte{byte(k.ID)}})
	}
	for _, body := range keys.Pending {
		facts.Pending = append(facts.Pending, CustodyPending{BodyID: body, Reserved: true, SessionOpen: true})
	}
	got = CustodyDutyAt(committed.Bytes(), records, facts, [32]byte{1}, true)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Zero(t, got.Work["resolvedElections"])
}

func mustState(t *testing.T, raw []byte) rootrecords.State {
	t.Helper()
	src, err := rootrecords.DecodeState(raw)
	require.NoError(t, err)
	return src
}

// A staged primary that is followed by an exact-K recovery: the first position reports the staged primary it admitted, the second reports K's
// acknowledged result with nothing staged. The duty reads the committed state, so a recovery is one acknowledged result moving forward, not a
// second primary.
func TestAPrimaryFollowedByExactKIsOneAcknowledgedResultForward(t *testing.T) {
	primaryBody, kBody := [32]byte{0x61}, [32]byte{0x62}
	staged, err := rootregistry.RootState{Backoff: testBackoff(), Acknowledged: wordOf(0x11), StagedBody: primaryBody, StagedResult: wordOf(0x12)}.Encode()
	require.NoError(t, err)
	got := VRDuty(staged, &VRObservation{Source: &VRSource{Result: wordOf(0x12)}})
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Equal(t, uint64(1), got.Work["stagedPrimary"])
	require.Contains(t, got.Detail, "staged primary")

	// The recovery's Boundary acknowledges K's result (J's authorization reproduced) and clears the staged primary.
	recovered, err := rootregistry.RootState{Backoff: testBackoff(), Acknowledged: wordOf(0x13)}.Encode()
	require.NoError(t, err)
	got = VRDuty(recovered, &VRObservation{})
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Zero(t, got.Work["stagedPrimary"], "a recovered boundary leaves nothing staged")
	k := wordOf(0x13)
	require.Contains(t, got.Detail, hex.EncodeToString(k[:]), "the acknowledged result moved to K's")
	_ = kBody
}

func testBackoff() backoff.HandoffBackoff {
	return backoff.HandoffBackoff{Epoch: 1, N: 4, Intent: make([]byte, 32)}
}

func wordOf(b byte) vrword.Word {
	var w vrword.Word
	w[31] = b
	return w
}
