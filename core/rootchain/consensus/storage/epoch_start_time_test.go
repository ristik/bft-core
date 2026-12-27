package storage

import (
	"bytes"
	"crypto"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

const testEpochEnd = 12_345 // the time of the last block of the old epoch

// rootOnlyEpochStart commits a root-only handoff of epoch 1 and installs epoch 2: the store at its anchor.
func rootOnlyEpochStart(t *testing.T) (*BlockStore, *rctypes.EpochAnchor) {
	t.Helper()
	s := profileStore(t)
	installTestFrozenShard(t, s, bytes.Repeat([]byte{0x42}, 32))
	zero := make([]byte, 32)
	body, frozen := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tr := testFrozenTR(t)
	addProfileBlock(t, s, 2, [][]byte{record("prepare", 2, profileActivationRound, zero, body, zero)})
	addProfileBlock(t, s, 3, [][]byte{record("freeze", 3, profileActivationRound, frozen, body, zero)})
	h := addProfileBlock(t, s, 4, [][]byte{record("commit", 4, profileActivationRound, frozen, body, tr)})
	suffix := addProfileBlock(t, s, 5, nil)
	_, err := s.tree().Commit(&rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 5, ParentRoundNumber: 4, Epoch: 1},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, RootChainRoundNumber: 4, Epoch: 1, Hash: h.RootHash}})
	require.NoError(t, err)
	rec := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: 4, PredecessorBodyID: zero,
		FrozenID: frozen, NextBodyID: body, ActivationRound: profileActivationRound, SuccessorTRHash: tr, Kind: "commit"}
	suffix.BlockData.Timestamp = testEpochEnd
	head := &abdrc.CommittedBlock{Block: suffix.BlockData, Control: suffix.ShardState.Control,
		CommitQc: &rctypes.QuorumCert{LedgerCommitInfo: &types.UnicitySeal{Hash: suffix.RootHash}}}
	head.ShardInfo, err = toRecoveryShardInfo(suffix)
	require.NoError(t, err)
	v := handoffmodel.VerifiedHandoff{RecordID: rec.ID(), Record: rec, Root: suffix.RootHash,
		ControlDigest: suffix.ShardState.Control.Digest(), OrderRound: 4, CommitSealRound: 5, Epoch: 1}
	anchor, err := s.InstallEpochAnchor(head, v, handoffstate.EpochGenesis{Network: 5, Epoch: 2, Start: profileActivationRound, OrderedRound: 4,
		NextBodyID: body, RecordID: rec.ID(), Root: suffix.RootHash, ControlDigest: v.ControlDigest, FrozenID: frozen, SuccessorTRHash: tr})
	require.NoError(t, err)
	return s, anchor
}

// changedAssignmentEpochStart is rootOnlyEpochStart for a handoff that changes the root committee and the shard's assignment.
func changedAssignmentEpochStart(t *testing.T) (*BlockStore, *rctypes.EpochAnchor) {
	t.Helper()
	f := newAssignmentFixture(t)
	f.useRealOrchestration(t)
	f.seedFees(t)
	h := f.commitAssignment(t)
	h.head.Block.Timestamp = testEpochEnd
	anchor, err := f.store.InstallEpochAnchor(h.head, h.verified, h.genesis)
	require.NoError(t, err)
	return f.store, anchor
}

// In protocol revision 4 the first block of a root epoch is strictly later than the last block of the epoch before it, whichever round it
// takes and however a root executes it: live, from its own database after a restart, and from the anchor of a checkpoint or of a peer. The
// blocks after it may share a second again. Older revisions keep their rule.
func TestTheFirstBlockOfAnEpochIsLaterThanTheEpochBefore(t *testing.T) {
	for handoff, start := range map[string]func(*testing.T) (*BlockStore, *rctypes.EpochAnchor){
		"root-only": rootOnlyEpochStart, "changed committee and assignment": changedAssignmentEpochStart} {
		for revision, derived := range map[string]bool{"revision 4": true, "older revisions": false} {
			t.Run(handoff+", "+revision, func(t *testing.T) {
				live, anchor := start(t)
				restarted, err := New(crypto.SHA256, live.storage, live.orchestration, logger.New(t), GenesisPins{}, ProfileHandoff)
				require.NoError(t, err)
				state, err := live.GetState()
				require.NoError(t, err)
				db, err := NewBoltStorage(filepath.Join(t.TempDir(), "checkpoint.db"), WithNoSync())
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, db.Close()) })
				fromCheckpoint, err := live.newFromAnchorState(state.CommittedHead, db, 0)
				require.NoError(t, err)

				for name, s := range map[string]*BlockStore{"live": live, "restarted": restarted, "from a checkpoint": fromCheckpoint} {
					s.handoffAuth = &v1HandoffAuthority{v3: &fakeV3{derived: derived}}
					root := s.tree().Root()
					require.EqualValues(t, testEpochEnd, root.BlockData.Timestamp, name)
					require.EqualValues(t, testEpochEnd+1, root.EarliestChildTime(), name)
					first := func(delay, time uint64) *rctypes.BlockData {
						return &rctypes.BlockData{Version: 3, Epoch: 2, Round: anchor.Slot + 1 + delay, Timestamp: time, Anchor: anchor, Payload: &rctypes.Payload{Version: 3}}
					}
					for _, delay := range []uint64{0, 2} { // after two timed-out rounds the parent is still the anchor
						for _, time := range []uint64{0, testEpochEnd - 1, testEpochEnd} {
							err := s.TrialExecute(first(delay, time), nil)
							if !derived {
								require.NoError(t, err, name)
								continue
							}
							require.ErrorIs(t, err, ErrEpochStartTime, name)
							_, err = s.Add(first(delay, time), nil)
							require.ErrorIs(t, err, ErrEpochStartTime, name)
						}
					}
					block := first(0, testEpochEnd+1)
					_, err := s.Add(block, nil)
					require.NoError(t, err, name)
					stored := mustBlock(t, s, block.Round)
					require.EqualValues(t, testEpochEnd+1, stored.EarliestChildTime(), "only the first block has to be later")
					next := &rctypes.BlockData{Version: 3, Epoch: 2, Round: block.Round + 1, Timestamp: block.Timestamp, Payload: &rctypes.Payload{Version: 3},
						Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: block.Round, Epoch: 2, CurrentRootHash: stored.RootHash}}}
					_, err = s.Add(next, nil)
					require.NoError(t, err, name)
				}
			})
		}
	}
}

// Nothing precedes the genesis: the first block on it may have its time.
func TestTheFirstBlockOnTheGenesisMayKeepItsTime(t *testing.T) {
	s := profileStore(t)
	s.handoffAuth = &v1HandoffAuthority{v3: &fakeV3{derived: true}}
	root := s.tree().Root()
	require.Equal(t, root.BlockData.Timestamp, root.EarliestChildTime())
	require.NoError(t, s.TrialExecute(&rctypes.BlockData{Version: 3, Epoch: root.BlockData.Epoch, Round: root.GetRound() + 1, Timestamp: root.BlockData.Timestamp,
		Payload: &rctypes.Payload{Version: 3}, Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: root.GetRound(), Epoch: root.BlockData.Epoch, CurrentRootHash: root.RootHash}}}, nil))
}
