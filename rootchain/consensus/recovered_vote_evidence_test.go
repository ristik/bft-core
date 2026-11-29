package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/evmroot"
	rctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
)

// the handoff artifacts of the spied database, forwarded (the followup fixture's store is a plain Bolt database)
func (s *spyDB) StoreHandoffBody(id, b []byte) error {
	return s.PersistentStore.(interface{ StoreHandoffBody([]byte, []byte) error }).StoreHandoffBody(id, b)
}
func (s *spyDB) HandoffBody(id []byte) ([]byte, error) {
	return s.PersistentStore.(interface{ HandoffBody([]byte) ([]byte, error) }).HandoffBody(id)
}
func (s *spyDB) StoreHandoffCandidate(id, c []byte) error {
	return s.PersistentStore.(interface{ StoreHandoffCandidate([]byte, []byte) error }).StoreHandoffCandidate(id, c)
}
func (s *spyDB) HandoffCandidate(id []byte) ([]byte, error) {
	return s.PersistentStore.(interface{ HandoffCandidate([]byte) ([]byte, error) }).HandoffCandidate(id)
}

// recoveredTip is the followup fixture recovered to its stored tip of round 4 (the trigger is a bare QC, so nothing is voted yet), with the
// handoff control c set on the tip's parent (round 2): what voteAfterRecovery reads for the proposal of round 4.
func recoveredTip(t *testing.T, c *evmroot.ControlState) *followup {
	t.Helper()
	f := newFollowup(t, 3, nil)
	_, err := f.cm.recovery.Set(&rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 4, ParentRoundNumber: 3, Epoch: f.block4.Epoch}})
	require.NoError(t, err)
	_ = f.cm.onStateResponse(f.ctx, f.state) // the bare trigger QC is not accepted; the state is installed
	f.cm.recovery.Clear()
	_, err = f.cm.blockStore().Block(4)
	require.NoError(t, err, "premise: the tip is stored")
	parent, err := f.cm.blockStore().Block(2)
	require.NoError(t, err)
	parent.ShardState.Control = c
	holder := testPeer(t) // the fixture is a single root: a peer to ask
	f.cm.evidencePeers = func(*rctypes.BlockData) []peer.ID { return []peer.ID{holder} }
	return f
}

func evidenceBody(t *testing.T) (evmroot.TrustBaseBodyV2, [32]byte) {
	members := evmroot.WeightSet{{StakingID: "s", NodeID: "n", ConsensusKey: bytes.Repeat([]byte{2}, 33), Weight: 1}}
	body := evmroot.TrustBaseBodyV2{Version: evmroot.TrustBaseVersion, NetworkID: 5, Epoch: 2, EarliestActivation: 50, Members: members, RootThreshold: 1,
		StateSummary: bytes.Repeat([]byte{0x22}, 32), ChangeRecordHash: bytes.Repeat([]byte{0x33}, 32), PredecessorHash: bytes.Repeat([]byte{5}, 32)}
	return body, body.Identity()
}

// #1381 review: the vote on a recovered, already stored tip still completes the evidence its parent's handoff needs (the successor body a
// committing vote derives its entry from): the holder is asked even though the block is not executed again, and once it is reachable the body
// is retained.
func TestRecoveredVoteOnAStoredTipCompletesItsEvidence(t *testing.T) {
	body, id := evidenceBody(t)
	record := evmroot.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: 1, ActivationRound: 50, PredecessorBodyID: bytes.Repeat([]byte{1}, 32),
		NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32), SuccessorTRHash: bytes.Repeat([]byte{3}, 32), Kind: "commit"}
	f := recoveredTip(t, &evmroot.ControlState{Network: 5, Epoch: 1, Phase: "committed", RecordBytes: record.Bytes()})
	var asked [][32]byte
	f.cm.witnesses = func(_ context.Context, h [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		asked = append(asked, h)
		return body.Encode(), nil // the holder returned after the staging
	}
	err := f.cm.voteAfterRecovery(f.ctx, f.proposal4())
	require.NoError(t, err)
	require.Equal(t, [][32]byte{id}, asked, "the stored tip's evidence is fetched")
	raw, err := f.cm.blockStore().HandoffBody(id[:])
	require.NoError(t, err)
	require.Equal(t, body.Encode(), raw)
	require.Len(t, f.votes(), 1)
}

// #1381 review: a recovery's trigger proposal whose evidence is unavailable (here a Commit whose endorsed parent binds a candidate nobody can
// serve yet) is refused at admission, before anything is written: no vote, no write, and the refusal is not an admitted failure, so a
// frontier-enabled root latches nothing. When the holder is reachable the candidate is retained.
func TestRecoveredVoteWithUnavailableEvidenceIsRefusedBeforeAnyWrite(t *testing.T) {
	_, id := evidenceBody(t)
	candidate := []byte("the bound candidate")
	digest := sha256.Sum256(candidate)
	freeze := evmroot.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: 1, ActivationRound: 50, PredecessorBodyID: bytes.Repeat([]byte{1}, 32),
		NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32), SuccessorTRHash: make([]byte, 32), Kind: "freeze"}
	f := recoveredTip(t, &evmroot.ControlState{Network: 5, Epoch: 1, Phase: "endorsed", RecordBytes: freeze.Bytes(), CandidateDigest: digest[:]})
	f.cm.frontier = &frontierSampler{}
	commit := freeze
	commit.Kind, commit.OrderedRound, commit.SuccessorTRHash = "commit", 4, bytes.Repeat([]byte{3}, 32)
	block := clone(t, f.block4)
	block.Version, block.Payload.Version = rctypes.VersionHandoff, rctypes.VersionHandoff // a Commit is a handoff-profile payload
	block.Payload.HandoffRecords = [][]byte{commit.Bytes()}
	prop := f.signed(block, f.tc)

	f.cm.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { return nil, errors.New("unreachable") }
	admitted, err := f.cm.completeRecovery(f.ctx, prop)
	require.ErrorContains(t, err, "recovery proposal evidence")
	require.False(t, admitted, "refused at admission: nothing to latch")
	var refused recoveryAdmissionRefused
	require.True(t, errors.As(err, &refused))
	require.Empty(t, f.votes())
	require.Empty(t, f.db.written())
	require.False(t, f.cm.frontier.faulted.Load())

	f.cm.witnesses = func(_ context.Context, h [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		if h == digest {
			return candidate, nil
		}
		return nil, errors.New("not held")
	}
	_, _ = f.cm.completeRecovery(f.ctx, prop) // the block itself is not this test's: only that the holder's candidate is now retained
	held, err := f.cm.blockStore().HandoffCandidate(id[:])
	require.NoError(t, err)
	require.Equal(t, candidate, held)
}
