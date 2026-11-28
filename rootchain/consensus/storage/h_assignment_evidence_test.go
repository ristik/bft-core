package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// h1381 is the #1381 fixture: an assignment-bearing Freeze at round 3 on the warm root (f.store), a cold root recovered from the committed
// head of round 4 (it never executed the Freeze, so it holds the endorsed control but no candidate) with the endorsed block of round 5
// replayed, and the H both are asked to execute at round 6.
type h1381 struct {
	f         *assignmentFixture
	first     builtFreeze
	head      *abdrc.CommittedBlock
	parent    *ExecutedBlock
	recovered *BlockStore
	db        PersistentStore
	block     *rctypes.BlockData // H at round 6
	commit    evmroot.OrderedHandoffRecord
}

func newH1381(t *testing.T) *h1381 {
	t.Helper()
	f := newAssignmentFixture(t)
	f.useRealOrchestration(t)
	f.seedFees(t)
	first := f.build(t, f.candidate(t))
	require.NoError(t, f.admit(t, first)) // Prepare 2, an authorized primary Freeze 3
	committed := f.addAt(t, 4)
	parent := f.addAt(t, 5) // the empty successor certifies the endorsed head
	makeHead := func(b *ExecutedBlock) *abdrc.CommittedBlock {
		h := &abdrc.CommittedBlock{Block: b.BlockData, Control: b.ShardState.Control,
			CommitQc: &rctypes.QuorumCert{LedgerCommitInfo: &types.UnicitySeal{Hash: b.RootHash}}}
		var err error
		h.ShardInfo, err = toRecoveryShardInfo(b)
		require.NoError(t, err)
		return consistentHead(t, h, f.orch, ProfileHandoff)
	}
	head := makeHead(committed)
	parent.BlockData.Qc = head.Qc
	head.CommitQc.VoteInfo.Timestamp = parent.BlockData.Timestamp
	head.CommitQc.VoteInfo.CurrentRootHash = parent.RootHash
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "recovered.db"), WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	recovered, err := NewFromState(crypto.SHA256, head, db, f.orch, logger.New(t), ProfileHandoff)
	require.NoError(t, err)
	require.NoError(t, recovered.ConfigureHandoffAuthority(f.tb))
	_, err = recovered.ProcessQc(parent.BlockData.Qc)
	require.NoError(t, err)
	_, err = recovered.Add(parent.BlockData, nil)
	require.NoError(t, err)
	require.Equal(t, parent.RootHash, mustBlock(t, recovered, 5).RootHash, "the same endorsed state")
	raw, err := recovered.HandoffCandidate(first.freeze.NextBodyID)
	require.NoError(t, err)
	require.Empty(t, raw, "the recovered root never retained the Freeze's candidate")

	activation, ok := CommitActivationRound(first.freeze.ActivationRound, 6)
	require.True(t, ok)
	tr, err := AssignmentSuccessorTRHash(parent.ShardState.States[f.shard], first.preimage, activation, crypto.SHA256)
	require.NoError(t, err)
	commit := first.freeze
	commit.Kind, commit.OrderedRound, commit.ActivationRound, commit.SuccessorTRHash = "commit", 6, activation, tr
	block := &rctypes.BlockData{Version: 3, Round: 6, Epoch: 1, Timestamp: 4_000,
		Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{commit.Bytes()}}, Qc: head.CommitQc}
	return &h1381{f: f, first: first, head: head, parent: parent, recovered: recovered, db: db, block: block, commit: commit}
}

// #1381: whether H installs an assignment is a fact of the authenticated endorsed state, not of what a root retained. A root recovered
// past an assignment-bearing Freeze defers H (refuses it, writing nothing) until it holds the bound candidate, and then executes it to the
// same state as the root that saw the Freeze. At the unfixed revision the cold root executed H as root-only (no successor-record check,
// no pending acknowledgement, UnackedParent set) and reached another state root.
func TestHAfterRecoveryNeedsTheBoundCandidate(t *testing.T) {
	h := newH1381(t)
	digest := sha256.Sum256(h.first.preimage)
	require.Equal(t, digest[:], h.parent.ShardState.Control.CandidateDigest, "the endorsed state binds the Freeze's candidate")
	require.Equal(t, digest[:], mustBlock(t, h.recovered, 5).ShardState.Control.CandidateDigest, "and the checkpoint carries it")

	warm, err := h.f.store.Add(h.block, nil)
	require.NoError(t, err)
	wb := mustBlock(t, h.f.store, 6)
	require.Len(t, posOfBlock(t, wb).Pending, 1, "the warm root records the pending assignment")
	require.Empty(t, wb.ShardState.Control.UnackedParent)
	require.Empty(t, wb.ShardState.Control.CandidateDigest, "the committed state carries no digest")

	// the cold root defers H: no vote, no block
	_, err = h.recovered.Add(h.block, nil)
	require.ErrorIs(t, err, ErrAssignmentEvidence)
	_, err = h.recovered.Block(6)
	require.Error(t, err, "nothing was stored")
	bodyID, got, missing, err := h.recovered.MissingCommitEvidence(mustBlock(t, h.recovered, 5).ShardState.Control)
	require.NoError(t, err)
	require.True(t, missing)
	require.Equal(t, h.first.freeze.NextBodyID, bodyID)
	require.Equal(t, digest[:], got)

	// the warm root serves the candidate by its digest, the cold one has nothing to serve
	served, err := h.f.store.CommitCandidate(digest)
	require.NoError(t, err)
	require.Equal(t, h.first.preimage, served)
	_, err = h.recovered.CommitCandidate(digest)
	require.ErrorIs(t, err, ErrWitnessUnavailable)

	// bytes of another digest are refused
	other := h.f.candidate(t)
	other.Attempt = 7
	wrong, err := other.Encode()
	require.NoError(t, err)
	require.ErrorIs(t, h.recovered.RetainCommitEvidence(bodyID, digest[:], wrong), ErrAssignmentEvidence)
	_, _, missing, err = h.recovered.MissingCommitEvidence(mustBlock(t, h.recovered, 5).ShardState.Control)
	require.NoError(t, err)
	require.True(t, missing, "nothing was retained")

	// the fetched candidate: the same H, the same state
	require.NoError(t, h.recovered.RetainCommitEvidence(bodyID, digest[:], served))
	_, _, missing, err = h.recovered.MissingCommitEvidence(mustBlock(t, h.recovered, 5).ShardState.Control)
	require.NoError(t, err)
	require.False(t, missing)
	cold, err := h.recovered.Add(h.block, nil)
	require.NoError(t, err)
	require.Equal(t, warm, cold, "the same endorsed parent and the same H give the same state root")
	cb := mustBlock(t, h.recovered, 6)
	require.Len(t, posOfBlock(t, cb).Pending, 1)
	require.Empty(t, cb.ShardState.Control.UnackedParent)
}

// A cold root with the candidate also checks the successor record H binds, as the warm one does.
func TestHAfterRecoveryChecksTheSuccessorRecord(t *testing.T) {
	h := newH1381(t)
	digest := sha256.Sum256(h.first.preimage)
	require.NoError(t, h.recovered.RetainCommitEvidence(h.first.freeze.NextBodyID, digest[:], h.first.preimage))
	wrong := h.commit
	own, err := h.parent.ShardState.States[h.f.shard].TR.Hash()
	require.NoError(t, err)
	wrong.SuccessorTRHash = own // the root-only record
	block := *h.block
	block.Payload = &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{wrong.Bytes()}}
	_, err = h.recovered.Add(&block, nil)
	require.ErrorIs(t, err, ErrHandoffRecord)
	require.ErrorIs(t, err, ErrAssignmentHistory)
}

// The recovery staging executes a pending H the way the replay will: from the candidate the node's database holds. Without it the staging
// refuses the state (the node defers); at the unfixed revision the staging store held no candidate and executed H as root-only.
func TestRecoveryStagingOfHReadsTheLocalCandidate(t *testing.T) {
	h := newH1381(t)
	warm, err := h.f.store.Add(h.block, nil)
	require.NoError(t, err)
	next := &rctypes.BlockData{Version: 3, Round: 7, Epoch: 1, Timestamp: 4_001, Payload: &rctypes.Payload{Version: 3},
		Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 6, ParentRoundNumber: 5, Epoch: 1, Timestamp: h.block.Timestamp, CurrentRootHash: warm},
			LedgerCommitInfo: &types.UnicitySeal{Version: 1}}} // certifies H, commits nothing
	state := &abdrc.StateMsg{CommittedHead: h.head, Pending: []*rctypes.BlockData{h.parent.BlockData, h.block, next}}
	configure := func(s *BlockStore) (IRChangeReqVerifier, error) { return nil, s.ConfigureHandoffAuthority(h.f.tb) }
	stage := func(local PersistentStore) error {
		return ValidateRecoveryState(crypto.SHA256, state, 7, h.f.orch, local, configure, logger.New(t), ProfileHandoff)
	}
	require.ErrorIs(t, stage(nil), ErrAssignmentEvidence, "no candidate anywhere: the staging defers H")
	digest := sha256.Sum256(h.first.preimage)
	require.NoError(t, h.recovered.RetainCommitEvidence(h.first.freeze.NextBodyID, digest[:], h.first.preimage))
	require.NoError(t, stage(candidateOnly{h.db}), "the staging reads the node's retained candidate")
}

// candidateOnly is the node database as the staging's read-only local source of handoff artifacts (ValidateRecoveryState's trusted
// genesis read is not exercised: the fixture's store holds none).
type candidateOnly struct{ PersistentStore }

func (c candidateOnly) LoadBlocks() ([]*ExecutedBlock, error) { return nil, nil }

func (c candidateOnly) HandoffCandidate(id []byte) ([]byte, error) {
	return c.PersistentStore.(candidateSource).HandoffCandidate(id)
}

// The candidate digest exists in the endorsed state only and is a 32-byte digest.
func TestControlCandidateDigestOnlyInEndorsed(t *testing.T) {
	h := newH1381(t)
	endorsed := *h.parent.ShardState.Control
	require.NoError(t, validateControl(&endorsed))
	short := endorsed
	short.CandidateDigest = []byte{1}
	require.ErrorIs(t, validateControl(&short), ErrControlCheckpoint)
	committed := *mustBlock(t, h.f.store, 2).ShardState.Control // prepared
	committed.CandidateDigest = bytes.Repeat([]byte{1}, 32)
	require.ErrorIs(t, validateControl(&committed), ErrControlCheckpoint)
}

// A root-only Freeze binds no candidate: its H stays root-only, and a candidate retained for its body contradicts the state.
func TestRootOnlyFreezeBindsNoCandidate(t *testing.T) {
	f := newAssignmentFixture(t)
	b := f.rootOnly(t, f.rootMembers())
	require.NoError(t, f.admit(t, b))
	ctl := mustBlock(t, f.store, 3).ShardState.Control
	require.Equal(t, "endorsed", ctl.Phase)
	require.Empty(t, ctl.CandidateDigest)
	si := mustBlock(t, f.store, 3).ShardState.States[f.shard]
	want, err := expectedCommitSuccessorTR(f.store, ctl, b.freeze, si, crypto.SHA256)
	require.NoError(t, err)
	require.Nil(t, want)
	// a candidate retained for the root-only body (it cannot come from the Freeze) is not taken as evidence of an assignment
	other := f.build(t, f.candidate(t))
	require.NoError(t, f.store.RetainHandoffArtifacts(b.freeze.NextBodyID, nil, other.preimage))
	_, err = expectedCommitSuccessorTR(f.store, ctl, b.freeze, si, crypto.SHA256)
	require.ErrorIs(t, err, ErrAssignmentEvidence)
}
