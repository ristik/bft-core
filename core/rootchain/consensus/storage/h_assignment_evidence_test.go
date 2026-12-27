package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"

	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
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
	commit    handoffstate.OrderedHandoffRecord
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
	recovered, err := NewFromState(crypto.SHA256, head, db, f.orch, logger.New(t), GenesisPins{}, ProfileHandoff)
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

// endorsed is the cold root's endorsed control of round 5.
func (h *h1381) endorsed(t *testing.T) *handoffstate.ControlState {
	return mustBlock(t, h.recovered, 5).ShardState.Control
}

// serve is what the warm root serves by hash (ConsensusManager.Witness's fallback).
func (h *h1381) serve(t *testing.T, hash []byte) []byte {
	t.Helper()
	data, err := h.f.store.HandoffEvidence([32]byte(hash))
	require.NoError(t, err)
	return data
}

// refill is the cold root's fetch: what it lacks, from the warm root, checked and retained.
func (h *h1381) refill(t *testing.T) {
	t.Helper()
	need, err := h.recovered.HandoffEvidenceNeed(h.endorsed(t))
	require.NoError(t, err)
	var body, candidate []byte
	if need.NeedBody {
		body = h.serve(t, need.BodyID)
	}
	if len(need.Digest) != 0 {
		candidate = h.serve(t, need.Digest)
	}
	staged, err := CheckStagedEvidence(need, body, candidate)
	require.NoError(t, err)
	require.NoError(t, h.recovered.RetainStagedEvidence(staged))
}

// #1381: whether H installs an assignment is a fact of the authenticated endorsed state, not of what a root retained. A root recovered
// past an assignment-bearing Freeze defers H (refuses it, writing nothing) until it holds the bound candidate, and then executes it to the
// same state as the root that saw the Freeze. At the unfixed revision the cold root executed H as root-only (no successor-record check,
// no pending acknowledgement, UnackedParent set) and reached another state root.
func TestHAfterRecoveryNeedsTheBoundCandidate(t *testing.T) {
	h := newH1381(t)
	digest := sha256.Sum256(h.first.preimage)
	require.Equal(t, digest[:], h.parent.ShardState.Control.CandidateDigest, "the endorsed state binds the Freeze's candidate")
	require.Equal(t, digest[:], h.endorsed(t).CandidateDigest, "and the checkpoint carries it")

	warm, err := h.f.store.Add(h.block, nil)
	require.NoError(t, err)
	wb := mustBlock(t, h.f.store, 6)
	require.Len(t, posOfBlock(t, wb).Pending, 1, "the warm root records the pending assignment")
	require.Empty(t, wb.ShardState.Control.UnackedParent)
	require.Empty(t, wb.ShardState.Control.CandidateDigest, "the committed state carries no digest")
	// the seam test fixtures build committed checkpoints with is this executor's Commit transition, up to the fields every block writes
	seam, err := CommittedHandoffControl(h.parent.ShardState.Control, h.block.Payload.HandoffRecords[0], h.f.store.DerivedRules())
	require.NoError(t, err)
	require.Empty(t, seam.CandidateDigest)
	seam.Pos, seam.VR, seam.UnackedParent = wb.ShardState.Control.Pos, wb.ShardState.Control.VR, wb.ShardState.Control.UnackedParent
	require.Equal(t, wb.ShardState.Control, seam)

	// the cold root defers H: no vote, no block
	_, err = h.recovered.Add(h.block, nil)
	require.ErrorIs(t, err, ErrAssignmentEvidence)
	_, err = h.recovered.Block(6)
	require.Error(t, err, "nothing was stored")
	need, err := h.recovered.HandoffEvidenceNeed(h.endorsed(t))
	require.NoError(t, err)
	require.True(t, need.NeedBody, "nor does it hold the successor body")
	require.Equal(t, h.first.freeze.NextBodyID, need.BodyID)
	require.Equal(t, digest[:], need.Digest)
	held, err := h.f.store.HandoffEvidenceNeed(h.parent.ShardState.Control)
	require.NoError(t, err)
	require.False(t, held.Missing(), "the warm root holds both")

	// the warm root serves both by hash, the cold one has nothing to serve
	require.Equal(t, h.first.preimage, h.serve(t, digest[:]))
	require.Equal(t, h.first.body.Encode(), h.serve(t, need.BodyID))
	_, err = h.recovered.HandoffEvidence(digest)
	require.ErrorIs(t, err, ErrWitnessUnavailable)

	// bytes of another digest or body are refused
	other := h.f.candidate(t)
	other.Attempt = 7
	wrong, err := other.Encode()
	require.NoError(t, err)
	_, err = CheckStagedEvidence(need, nil, wrong)
	require.ErrorIs(t, err, ErrAssignmentEvidence)
	_, err = CheckStagedEvidence(need, []byte("another body"), nil)
	require.ErrorIs(t, err, ErrAssignmentEvidence)

	// the fetched evidence: the same H, the same state
	h.refill(t)
	need, err = h.recovered.HandoffEvidenceNeed(h.endorsed(t))
	require.NoError(t, err)
	require.False(t, need.Missing())
	cold, err := h.recovered.Add(h.block, nil)
	require.NoError(t, err)
	require.Equal(t, warm, cold, "the same endorsed parent and the same H give the same state root")
	cb := mustBlock(t, h.recovered, 6)
	require.Len(t, posOfBlock(t, cb).Pending, 1)
	require.Empty(t, cb.ShardState.Control.UnackedParent)
	// the committed state still names the body: a cold root that lost it would fetch it for the committing vote
	committedNeed, err := h.recovered.HandoffEvidenceNeed(cb.ShardState.Control)
	require.NoError(t, err)
	require.False(t, committedNeed.Missing())
}

// A cold root with the candidate also checks the successor record H binds, as the warm one does.
func TestHAfterRecoveryChecksTheSuccessorRecord(t *testing.T) {
	h := newH1381(t)
	h.refill(t)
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

// The recovery staging executes a pending H the way the replay will: from the evidence the node holds, or fetched evidence overlaid on its
// database. Without it the staging refuses the state (the node defers); at the unfixed revision the staging store held no candidate and
// executed H as root-only.
func TestRecoveryStagingOfHReadsTheLocalCandidate(t *testing.T) {
	h := newH1381(t)
	warm, err := h.f.store.Add(h.block, nil)
	require.NoError(t, err)
	state := h.stateThroughH(t, warm)
	require.ErrorIs(t, h.stage(t, state, nil), ErrAssignmentEvidence, "no candidate anywhere: the staging defers H")
	need, err := h.recovered.HandoffEvidenceNeed(h.endorsed(t))
	require.NoError(t, err)
	staged, err := CheckStagedEvidence(need, h.serve(t, need.BodyID), h.serve(t, need.Digest))
	require.NoError(t, err)
	require.NoError(t, h.stage(t, state, staged.Overlay(stagingLocal{h.db})), "fetched evidence overlaid, not yet durable")
	raw, err := h.recovered.HandoffCandidate(need.BodyID)
	require.NoError(t, err)
	require.Empty(t, raw, "the overlay wrote nothing")
	require.NoError(t, h.recovered.RetainStagedEvidence(staged))
	require.NoError(t, h.stage(t, state, stagingLocal{h.db}), "the retained candidate")
}

func TestRecoveryStagingRetainsPendingFreezeForH(t *testing.T) {
	h := newH1381(t)
	root, err := h.f.store.Add(h.block, nil)
	require.NoError(t, err)
	prepared := mustBlock(t, h.f.store, 2)
	head := &abdrc.CommittedBlock{Block: prepared.BlockData, Control: prepared.ShardState.Control,
		CommitQc: &rctypes.QuorumCert{LedgerCommitInfo: &types.UnicitySeal{Hash: prepared.RootHash}}}
	head.ShardInfo, err = toRecoveryShardInfo(prepared)
	require.NoError(t, err)
	head = consistentHead(t, head, h.f.orch, ProfileHandoff)

	frozen := mustBlock(t, h.f.store, 3)
	head.CommitQc.VoteInfo.Timestamp = frozen.BlockData.Timestamp
	head.CommitQc.VoteInfo.CurrentRootHash = frozen.RootHash
	freeze := *frozen.BlockData
	freeze.Qc = head.Qc
	next := *mustBlock(t, h.f.store, 4).BlockData
	next.Qc = head.CommitQc
	qc4, _ := consistentHeadQCs(t, mustBlock(t, h.f.store, 4))
	suffix := *h.parent.BlockData
	suffix.Qc = qc4
	state := &abdrc.StateMsg{CommittedHead: head, Pending: []*rctypes.BlockData{&freeze, &next, &suffix, h.block}}
	target, _ := consistentHeadQCs(t, mustBlock(t, h.f.store, 6))
	require.Equal(t, root, []byte(target.VoteInfo.CurrentRootHash))

	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "before-freeze.db"), WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	local, err := NewFromState(crypto.SHA256, head, db, h.f.orch, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	configure := func(s *BlockStore) (IRChangeReqVerifier, error) {
		return nil, s.ConfigureHandoffAuthority(h.f.tb)
	}
	wrongTarget, wrongInfo := *target, *target.VoteInfo
	wrongInfo.CurrentRootHash = bytes.Repeat([]byte{1}, len(root))
	wrongTarget.VoteInfo = &wrongInfo
	require.ErrorContains(t, local.StageReplay(&RecoveryReplay{State: state}, &wrongTarget, StagedEvidence{}, configure), "recovery target does not match its QC")
	require.NoError(t, local.StageReplay(&RecoveryReplay{State: state}, target, StagedEvidence{}, configure))
	id := h.first.freeze.NextBodyID
	raw, err := db.HandoffCandidate(id)
	require.NoError(t, err)
	require.Empty(t, raw, "a staged Freeze retains its candidate only in memory")
	raw, err = db.HandoffBody(id)
	require.NoError(t, err)
	require.Empty(t, raw, "a staged Freeze retains its body only in memory")

	durable, err := local.RecoverFromState(head)
	require.NoError(t, err)
	require.NoError(t, durable.ConfigureHandoffAuthority(h.f.tb))
	for _, block := range state.Pending {
		_, err := durable.ProcessQc(block.Qc)
		require.NoError(t, err)
		_, err = durable.Add(block, nil)
		require.NoError(t, err)
	}
	require.Equal(t, root, []byte(mustBlock(t, durable, target.GetRound()).RootHash))
	raw, err = db.HandoffCandidate(id)
	require.NoError(t, err)
	require.Equal(t, h.first.preimage, raw, "validated replay retains the Freeze evidence")
}

// stateThroughH is the recovery state of the cold root's head with the endorsed block, H and a block certifying H.
func (h *h1381) stateThroughH(t *testing.T, root []byte) *abdrc.StateMsg {
	next := &rctypes.BlockData{Version: 3, Round: 7, Epoch: 1, Timestamp: 4_001, Payload: &rctypes.Payload{Version: 3},
		Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 6, ParentRoundNumber: 5, Epoch: 1, Timestamp: h.block.Timestamp, CurrentRootHash: root},
			LedgerCommitInfo: &types.UnicitySeal{Version: 1}}} // certifies H, commits nothing
	return &abdrc.StateMsg{CommittedHead: h.head, Pending: []*rctypes.BlockData{h.parent.BlockData, h.block, next}}
}

func (h *h1381) stage(t *testing.T, state *abdrc.StateMsg, local PersistentStore) error {
	configure := func(s *BlockStore) (IRChangeReqVerifier, error) { return nil, s.ConfigureHandoffAuthority(h.f.tb) }
	return ValidateRecoveryState(crypto.SHA256, state, 7, h.f.orch, local, configure, logger.New(t), GenesisPins{}, ProfileHandoff)
}

// A recovery response whose head is refused binds nothing durably (#1381 review): a forged head naming the honest body id with another
// candidate digest gets its bytes fetched and overlaid, the staging refuses the head (its control is not the one the commit QC certifies),
// and nothing is retained, so the later honest recovery retains the honest candidate under that body id and succeeds. At the first revision
// of the fix the fetched bytes were bound to the body id before the staging, and the durable store then refused the honest candidate.
func TestRejectedRecoveryHeadBindsNothing(t *testing.T) {
	h := newH1381(t)
	warm, err := h.f.store.Add(h.block, nil)
	require.NoError(t, err)
	honest := h.stateThroughH(t, warm)

	// the forger's candidate, under the honest body id
	other := h.f.candidate(t)
	other.Attempt = 9
	forgedPreimage, err := other.Encode()
	require.NoError(t, err)
	forgedDigest := sha256.Sum256(forgedPreimage)
	forgedControl := *h.head.Control
	forgedControl.CandidateDigest = forgedDigest[:]
	forgedHead := *h.head
	forgedHead.Control = &forgedControl
	forged := &abdrc.StateMsg{CommittedHead: &forgedHead, Pending: honest.Pending}

	need, err := h.recovered.HandoffEvidenceNeed(&forgedControl)
	require.NoError(t, err)
	require.Equal(t, forgedDigest[:], need.Digest)
	staged, err := CheckStagedEvidence(need, nil, forgedPreimage) // the forger serves its own bytes: they match its digest
	require.NoError(t, err)
	require.Error(t, h.stage(t, forged, staged.Overlay(stagingLocal{h.db})), "the forged head is refused")
	raw, err := h.recovered.HandoffCandidate(h.first.freeze.NextBodyID)
	require.NoError(t, err)
	require.Empty(t, raw, "and nothing was bound to the body id")

	// the honest recovery: fetched, staged, retained once authenticated, replayed
	need, err = h.recovered.HandoffEvidenceNeed(h.endorsed(t))
	require.NoError(t, err)
	staged, err = CheckStagedEvidence(need, h.serve(t, need.BodyID), h.serve(t, need.Digest))
	require.NoError(t, err)
	require.NoError(t, h.stage(t, honest, staged.Overlay(stagingLocal{h.db})))
	require.NoError(t, h.recovered.RetainStagedEvidence(staged))
	cold, err := h.recovered.Add(h.block, nil)
	require.NoError(t, err)
	require.Equal(t, warm, cold)
}

// stagingLocal is the node database as the staging's read-only local source of handoff artifacts (ValidateRecoveryState's trusted
// genesis read is not exercised: the fixture's store holds none).
type stagingLocal struct{ PersistentStore }

func (c stagingLocal) LoadBlocks() ([]*ExecutedBlock, error) { return nil, nil }

func (c stagingLocal) HandoffCandidate(id []byte) ([]byte, error) {
	return c.PersistentStore.(candidateSource).HandoffCandidate(id)
}

func (c stagingLocal) HandoffVRCandidate(id []byte) ([]byte, error) {
	return c.PersistentStore.(vrCandidateSource).HandoffVRCandidate(id)
}

func (c stagingLocal) HandoffBody(id []byte) ([]byte, error) {
	return c.PersistentStore.(interface{ HandoffBody([]byte) ([]byte, error) }).HandoffBody(id)
}

// The staging applies the durable conflict rule: bytes that differ from what the node's database holds under a body id are refused before
// they shadow it, as the replay's durable write would refuse them (#1381 review).
func TestStagingRefusesArtifactsConflictingWithTheLocalStore(t *testing.T) {
	h := newH1381(t)
	h.refill(t)
	mem := newMemoryStore()
	mem.local = stagingLocal{h.db}
	id := h.first.freeze.NextBodyID
	require.ErrorIs(t, mem.StoreHandoffCandidate(id, []byte("other")), ErrHandoffRecord)
	require.ErrorIs(t, mem.StoreHandoffBody(id, []byte("other")), ErrHandoffRecord)
	require.NoError(t, mem.StoreHandoffCandidate(id, h.first.preimage), "the same bytes are fine")
	require.NoError(t, mem.StoreHandoffCandidate(bytes.Repeat([]byte{8}, 32), []byte("new")), "and so is a new body id")
}

// The candidate digest exists in the endorsed state only and is a 32-byte digest; the legacy phase frozen carries none.
func TestControlCandidateDigestOnlyInEndorsed(t *testing.T) {
	h := newH1381(t)
	endorsed := *h.parent.ShardState.Control
	require.NoError(t, validateControl(&endorsed))
	short := endorsed
	short.CandidateDigest = []byte{1}
	require.ErrorIs(t, validateControl(&short), ErrControlCheckpoint)
	frozen := endorsed
	frozen.Phase = "frozen"
	require.ErrorIs(t, validateControl(&frozen), ErrControlCheckpoint)
	frozen.CandidateDigest = nil
	require.NoError(t, validateControl(&frozen), "frozen itself is still a valid shape")
	prepared := *mustBlock(t, h.f.store, 2).ShardState.Control
	prepared.CandidateDigest = bytes.Repeat([]byte{1}, 32)
	require.ErrorIs(t, validateControl(&prepared), ErrControlCheckpoint)
}

// A root-only Freeze binds no candidate, and its body must say so: it commits the operator candidate of its own members (#1381 review). A
// genuine operator commitment is admitted; a companion without a preimage whose body commits any other candidate (an assignment's digest, an
// arbitrary one) is refused. Its H commits the frozen shard's unchanged technical record, and only that (pre-existing gap, #1381 review).
func TestRootOnlyFreezeBindsNoCandidate(t *testing.T) {
	f := newAssignmentFixture(t)
	b := f.rootOnly(t, f.rootMembers())
	require.NoError(t, f.admit(t, b))
	ctl := mustBlock(t, f.store, 3).ShardState.Control
	require.Equal(t, "endorsed", ctl.Phase)
	require.Empty(t, ctl.CandidateDigest)
	si := mustBlock(t, f.store, 3).ShardState.States[f.shard]
	own, err := si.TR.Hash()
	require.NoError(t, err)
	want, assignment, err := expectedCommitSuccessorTR(f.store, ctl, b.freeze, si, crypto.SHA256)
	require.NoError(t, err)
	require.False(t, assignment)
	require.Equal(t, own, want, "a root-only H commits the unchanged record")

	// H with another record is refused; with the unchanged one it commits root-only
	commit := b.freeze
	commit.Kind, commit.OrderedRound, commit.SuccessorTRHash = "commit", 4, bytes.Repeat([]byte{6}, 32)
	require.ErrorIs(t, f.tryAt(t, 4, commit.Bytes()), ErrHandoffRecord)
	commit.SuccessorTRHash = own
	h := f.addAt(t, 4, commit.Bytes())
	require.Equal(t, "committed", h.ShardState.Control.Phase)
	require.Equal(t, f.parent, []byte(h.ShardState.Control.UnackedParent), "root-only: pending until the EVM certifies")
	require.Empty(t, posOfBlock(t, h).Pending)

	// a candidate retained for the root-only body (it cannot come from the Freeze) is not taken as evidence of an assignment
	other := f.build(t, f.candidate(t))
	require.NoError(t, f.store.RetainHandoffArtifacts(b.freeze.NextBodyID, nil, other.preimage))
	_, _, err = expectedCommitSuccessorTR(f.store, ctl, b.freeze, si, crypto.SHA256)
	require.ErrorIs(t, err, ErrAssignmentEvidence)
}

func TestRootOnlyFreezeMustCommitTheOperatorCandidate(t *testing.T) {
	for name, candidate := range map[string]func(f *assignmentFixture, b builtFreeze) []byte{
		"an arbitrary digest": func(*assignmentFixture, builtFreeze) []byte { return bytes.Repeat([]byte{4}, 32) },
		"an assignment candidate's digest": func(f *assignmentFixture, _ builtFreeze) []byte {
			raw, err := f.candidate(t).Encode()
			require.NoError(t, err)
			d := sha256.Sum256(raw)
			return d[:]
		},
		"the operator candidate of another committee": func(f *assignmentFixture, _ builtFreeze) []byte {
			var ws trust.WeightSet
			for _, m := range f.rootMembers()[:3] {
				ws = append(ws, trust.Member{StakingID: m.NodeID, NodeID: m.NodeID, ConsensusKey: m.Key, Weight: 1})
			}
			d, err := handoffstate.D4OperatorCandidateDigest(ws)
			require.NoError(t, err)
			return d[:]
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAssignmentFixture(t)
			b := f.rootOnlyCommitting(t, f.rootMembers(), candidate(f, builtFreeze{}))
			err := f.admit(t, b)
			require.ErrorIs(t, err, ErrHandoffRecord)
			require.ErrorIs(t, err, ErrRootOnlyCommitment, "the body and the companion agree, the body commits no operator candidate")
		})
	}
}

// A root-only companion naming another candidate than the operator one its body commits disagrees with the body: refused.
func TestRootOnlyCompanionDisagreeingWithItsBodyIsRefused(t *testing.T) {
	f := newAssignmentFixture(t)
	b := f.rootOnly(t, f.rootMembers())
	var auth FreezeAuthorization
	require.NoError(t, types.Cbor.Unmarshal(b.companion, &auth))
	auth.Candidate = bytes.Repeat([]byte{4}, 32)
	var err error
	b.companion, err = auth.Bytes()
	require.NoError(t, err)
	require.ErrorIs(t, f.admit(t, b), ErrHandoffRecord)
}
