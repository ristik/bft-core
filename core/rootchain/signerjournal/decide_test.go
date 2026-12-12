package signerjournal

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

var decideConfig = votesig.Config{Scheme: votesig.SchemeDomainBound, Network: 3, Genesis: sha256.Sum256([]byte("decide-test-genesis"))}

var execHash = bytes.Repeat([]byte{7}, 32)

func testQC(t *testing.T, epoch, round uint64, signers ...string) *drctypes.QuorumCert {
	t.Helper()
	info := &drctypes.RoundInfo{Version: 1, RoundNumber: round, Epoch: epoch, ParentRoundNumber: round - 1, Timestamp: 99, CurrentRootHash: execHash}
	sigs := map[string]hex.Bytes{}
	for _, s := range signers {
		sigs[s] = hex.Bytes{1, 2, 3}
	}
	return &drctypes.QuorumCert{VoteInfo: info, LedgerCommitInfo: &types.UnicitySeal{Version: 1, PreviousHash: execHash}, Signatures: sigs}
}

// voteInput is a scheme 2 vote for (epoch, round) that extends the QC of round-1 (and so commits round-1 when committing is set).
func voteInput(t *testing.T, epoch, round uint64, committing bool, highQC *drctypes.QuorumCert) VoteInput {
	t.Helper()
	parent := round - 1
	info := &drctypes.RoundInfo{Version: 1, RoundNumber: round, Epoch: epoch, ParentRoundNumber: parent, Timestamp: 99, CurrentRootHash: execHash}
	vi := votesig.VoteInfo{Epoch: epoch, Round: round, Parent: parent, Timestamp: 99}
	copy(vi.Exec[:], execHash)
	vh, err := decideConfig.VoteInfoHash(vi)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, PreviousHash: vh[:]}
	if committing {
		seal.NetworkID, seal.RootChainRoundNumber, seal.Epoch, seal.Timestamp, seal.Hash = types.NetworkID(decideConfig.Network), parent, epoch, 4242, execHash
	}
	lock := testQC(t, epoch, parent)
	if highQC == nil {
		highQC = lock
	}
	return VoteInput{Config: decideConfig, Vote: &abdrc.VoteMsg{VoteInfo: info, LedgerCommitInfo: seal, HighQc: highQC, Author: "node-1"}, Lock: lock}
}

// timeoutInput is a scheme 2 timeout of (epoch, round) whose high QC is of round-1.
func timeoutInput(t *testing.T, epoch, round uint64, signers ...string) TimeoutInput {
	t.Helper()
	return TimeoutInput{Config: decideConfig, Timeout: abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: epoch, Round: round, HighQc: testQC(t, epoch, round-1, signers...)}, "node-1", nil)}
}

func seq(t *testing.T, j *Journal) uint64 {
	t.Helper()
	h, err := j.Header()
	require.NoError(t, err)
	return h.Seq
}

func rawRecords(t *testing.T, j *Journal) int {
	t.Helper()
	n := 0
	require.NoError(t, j.db.View(func(tx *bbolt.Tx) error { n = tx.Bucket(bucketRaw).Stats().KeyN; return nil }))
	return n
}

func decision(t *testing.T, j *Journal, kind DecisionKind, epoch, round uint64) (statement, message []byte) {
	t.Helper()
	statement, message, err := j.SignedDecision(kind, epoch, round)
	require.NoError(t, err)
	return statement, message
}

// A committing vote (two signatures) and a timeout are each one journal transaction, which records the decision with every signature in its
// message and no raw-signature record. The returned message is the recorded one, and its signatures verify over the statement's bytes.
func TestADecisionIsOneJournalTransaction(t *testing.T) {
	j, _, _ := newCustody(t)
	ver, err := j.Verifier()
	require.NoError(t, err)

	before := seq(t, j)
	statement, message, err := j.DecideVote(allow(1), voteInput(t, 1, 5, true, nil))
	require.NoError(t, err)
	require.Equal(t, before+1, seq(t, j), "one transaction for a committing vote")
	recordedStatement, recorded := decision(t, j, DecisionVote, 1, 5)
	require.Equal(t, statement, recordedStatement)
	require.Equal(t, recorded, message)
	var v abdrc.VoteMsg
	require.NoError(t, types.Cbor.Unmarshal(message, &v))
	pv, sealBytes, committing, err := drctypes.DomainBoundStatement(decideConfig, v.VoteInfo, v.LedgerCommitInfo, true)
	require.NoError(t, err)
	require.True(t, committing)
	require.NoError(t, ver.VerifyBytes(v.Signature, pv))
	require.NoError(t, ver.VerifyBytes(v.SealSignature, sealBytes))

	before = seq(t, j)
	_, message, err = j.DecideTimeout(allow(1), timeoutInput(t, 1, 6))
	require.NoError(t, err)
	require.Equal(t, before+1, seq(t, j), "one transaction for a timeout")
	var tmo abdrc.TimeoutMsg
	require.NoError(t, types.Cbor.Unmarshal(message, &tmo))
	pt, err := tmo.Preimage(decideConfig)
	require.NoError(t, err)
	require.NoError(t, ver.VerifyBytes(tmo.Signature, pt))
	require.Zero(t, rawRecords(t, j), "no raw-signature record: a decision's signatures are only in its message")

	h, err := j.Header()
	require.NoError(t, err)
	require.EqualValues(t, 1, h.MaxEpoch)
	marks, err := j.Marks(1)
	require.NoError(t, err)
	require.EqualValues(t, 6, marks.Voted)
}

// The input is snapshotted before admission: an admit that changes the caller's vote (its round, seal and high QC) changes nothing of the
// slot, the statement or the message.
func TestADecisionSignsAnOwnedSnapshotOfItsInput(t *testing.T) {
	j, _, _ := newCustody(t)
	in := voteInput(t, 1, 5, true, nil)
	want, err := abdrc.VoteDecisionStatement(decideConfig, in.Vote.VoteInfo, in.Vote.LedgerCommitInfo, nil)
	require.NoError(t, err)
	wantHQC := in.Vote.HighQc.GetRound()
	admit := func() (uint64, error) {
		in.Vote.VoteInfo.RoundNumber = 9
		in.Vote.LedgerCommitInfo.Hash = bytes.Repeat([]byte{8}, 32)
		in.Vote.HighQc = testQC(t, 1, 8)
		in.Lock.VoteInfo.RoundNumber = 8
		return 1, nil
	}
	statement, message, err := j.DecideVote(admit, in)
	require.NoError(t, err)
	require.Equal(t, want, statement)
	var v abdrc.VoteMsg
	require.NoError(t, types.Cbor.Unmarshal(message, &v))
	require.EqualValues(t, 5, v.VoteInfo.RoundNumber)
	require.Equal(t, execHash, []byte(v.LedgerCommitInfo.Hash))
	require.Equal(t, wantHQC, v.HighQc.GetRound())
	s, _ := decision(t, j, DecisionVote, 1, 5)
	require.Equal(t, want, s)
	s, _ = decision(t, j, DecisionVote, 1, 9)
	require.Nil(t, s, "nothing at the round admit wrote into the caller's input")
	marks, err := j.Marks(1)
	require.NoError(t, err)
	require.EqualValues(t, 5, marks.Voted)
	require.EqualValues(t, 4, marks.QCRound, "the lock is the snapshot's")
}

// Everything this path does not take is refused before anything is signed or written: a message that carries a signature or an endorsement,
// an admitted epoch that is not the slot's, and a closed gate.
func TestADecisionIsRefusedBeforeAnythingIsSigned(t *testing.T) {
	for name, c := range map[string]struct {
		in    func(t *testing.T) VoteInput
		admit Admit
		gate  bool
		want  error
	}{
		"a signed vote": {in: func(t *testing.T) VoteInput {
			in := voteInput(t, 1, 5, false, nil)
			in.Vote.Signature = hex.Bytes{1}
			return in
		}, admit: allow(1), want: ErrDecisionInput},
		"an endorsing vote": {in: func(t *testing.T) VoteInput {
			in := voteInput(t, 1, 5, true, nil)
			in.Vote.UTB = &drctypes.UTBVote{}
			return in
		}, admit: allow(1), want: ErrDecisionInput},
		"another admitted epoch": {in: func(t *testing.T) VoteInput { return voteInput(t, 2, 5, false, nil) }, admit: allow(1), want: ErrSlotEpoch},
		"a closed gate":          {in: func(t *testing.T) VoteInput { return voteInput(t, 1, 5, false, nil) }, admit: allow(1), gate: true, want: ErrGateClosed},
	} {
		t.Run(name, func(t *testing.T) {
			j, _, b := newCustody(t)
			if c.gate {
				require.NoError(t, j.SetGate(false, b.Generation))
			}
			before := seq(t, j)
			_, _, err := j.DecideVote(c.admit, c.in(t))
			require.ErrorIs(t, err, c.want)
			require.Equal(t, before, seq(t, j), "nothing written")
			require.Zero(t, rawRecords(t, j))
			for _, e := range []uint64{1, 2} {
				s, _ := decision(t, j, DecisionVote, e, 5)
				require.Nil(t, s)
			}
		})
	}
	t.Run("a signed timeout", func(t *testing.T) {
		j, _, _ := newCustody(t)
		in := timeoutInput(t, 1, 6)
		in.Timeout.Signature = hex.Bytes{1}
		before := seq(t, j)
		_, _, err := j.DecideTimeout(allow(1), in)
		require.ErrorIs(t, err, ErrDecisionInput)
		require.Equal(t, before, seq(t, j))
	})
}

// A vote raises exactly what the ordinary vote records: the voted round to its round and the QC round to its parent with the block's QC as
// the lock. A high QC attached above the parent raises nothing.
func TestAVoteDecisionRaisesTheParentAndItsLockNotTheHighQC(t *testing.T) {
	j, _, _ := newCustody(t)
	in := voteInput(t, 1, 5, false, testQC(t, 1, 7))
	lock, err := types.Cbor.Marshal(in.Lock)
	require.NoError(t, err)
	_, _, err = j.DecideVote(allow(1), in)
	require.NoError(t, err)
	marks, err := j.Marks(1)
	require.NoError(t, err)
	require.EqualValues(t, 5, marks.Voted)
	require.EqualValues(t, 4, marks.QCRound, "the parent round, not the high QC's 7")
	require.Equal(t, lock, marks.QC, "with the block's QC as the lock")
}

// The first decision of a slot is the decision: a second with the same statement and other attachments gets the first message back and
// writes nothing, a vote and a timeout alike; a different statement is a conflict.
func TestASecondDecisionOfTheSameStatementReturnsTheFirst(t *testing.T) {
	j, _, _ := newCustody(t)
	_, first, err := j.DecideVote(allow(1), voteInput(t, 1, 5, false, testQC(t, 1, 4)))
	require.NoError(t, err)
	before := seq(t, j)
	_, second, err := j.DecideVote(allow(1), voteInput(t, 1, 5, false, testQC(t, 1, 4, "other")))
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.Equal(t, before, seq(t, j), "nothing written for the second")
	other := voteInput(t, 1, 5, false, nil)
	other.Vote.VoteInfo.Timestamp = 100
	vi := votesig.VoteInfo{Epoch: 1, Round: 5, Parent: 4, Timestamp: 100}
	copy(vi.Exec[:], execHash)
	vh, err := decideConfig.VoteInfoHash(vi)
	require.NoError(t, err)
	other.Vote.LedgerCommitInfo.PreviousHash = vh[:]
	_, _, err = j.DecideVote(allow(1), other)
	require.ErrorIs(t, err, ErrDecisionConflict)

	_, first, err = j.DecideTimeout(allow(1), timeoutInput(t, 1, 6))
	require.NoError(t, err)
	differs := timeoutInput(t, 1, 6, "other")
	differs.Timeout.LastTC = &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{Epoch: 1, Round: 5, HighQc: testQC(t, 1, 4)}}
	_, second, err = j.DecideTimeout(allow(1), differs)
	require.NoError(t, err)
	require.Equal(t, first, second, "the recorded timeout, whole")
}

// The journal's transaction re-checks a decision against the epoch's marks: a timeout whose high QC is below a QC round raised after the
// caller's check, and a vote at or below the voted round, are refused, record nothing and leave the history floor where it was.
func TestADecisionIsRecheckedAgainstTheMarksInItsTransaction(t *testing.T) {
	j, _, _ := newCustody(t)
	require.NoError(t, j.Raise(2, 0, 6, nil))
	_, _, err := j.DecideTimeout(allow(2), timeoutInput(t, 2, 6)) // its high QC is of round 5
	require.ErrorIs(t, err, ErrBelowLock)
	s, _ := decision(t, j, DecisionTimeout, 2, 6)
	require.Nil(t, s)

	require.NoError(t, j.Raise(2, 7, 0, nil))
	_, _, err = j.DecideVote(allow(2), voteInput(t, 2, 7, false, nil))
	require.ErrorIs(t, err, ErrBelowMark)
	s, _ = decision(t, j, DecisionVote, 2, 7)
	require.Nil(t, s)
	h, err := j.Header()
	require.NoError(t, err)
	require.Zero(t, h.MaxEpoch, "a refused decision does not raise the history floor")
}

// The history floor counts committed decisions only: an aborted decision at E+1 leaves it at E, and a restart then still admits E; a decision
// committed at E+1 raises it, and E is refused after that.
func TestTheHistoryFloorCountsCommittedDecisions(t *testing.T) {
	j, dir, b := newCustody(t)
	_, _, err := j.DecideVote(allow(1), voteInput(t, 1, 5, false, nil))
	require.NoError(t, err)
	require.NoError(t, j.Raise(2, 9, 0, nil))
	_, _, err = j.DecideVote(allow(2), voteInput(t, 2, 9, false, nil))
	require.ErrorIs(t, err, ErrBelowMark)
	require.NoError(t, j.Close())
	j, err = Open(dir, b)
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	require.NoError(t, j.SetGate(true, b.Generation))
	h, err := j.Header()
	require.NoError(t, err)
	require.EqualValues(t, 1, h.MaxEpoch)
	_, _, err = j.DecideTimeout(allow(1), timeoutInput(t, 1, 6))
	require.NoError(t, err, "epoch 1 is still admitted")

	_, _, err = j.DecideVote(allow(2), voteInput(t, 2, 10, false, nil))
	require.NoError(t, err)
	_, _, err = j.DecideTimeout(allow(1), timeoutInput(t, 1, 7))
	require.ErrorIs(t, err, ErrBelowHistory)
}

// A read whose result may be released waits for a write in progress to finish its fence update. When that update fails, the reader gets the
// broken instance's error and no message, the decision is not returned either, and every later operation of the instance refuses. A reopened
// journal is one write ahead of its fence, catches the fence up, and has the decision: the same statement gets the recorded message, a
// different one is refused.
func TestAReleasableReadWaitsForTheFenceAndAFailedFenceIsTerminal(t *testing.T) {
	j, dir, b := newCustody(t)
	entered, release := make(chan struct{}), make(chan error)
	beforeFenceUpdate = func() error { close(entered); return <-release }
	t.Cleanup(func() { beforeFenceUpdate = nil })

	type outcome struct {
		statement, message []byte
		err                error
	}
	decided := make(chan outcome, 1)
	go func() {
		statement, message, err := j.DecideTimeout(allow(1), timeoutInput(t, 1, 6))
		decided <- outcome{statement, message, err}
	}()
	<-entered // the decision is committed in bolt, its fence update paused
	type read struct {
		message []byte
		err     error
	}
	reads := make(chan read, 1)
	go func() {
		_, m, err := j.SignedDecision(DecisionTimeout, 1, 6)
		reads <- read{m, err}
	}()
	select {
	case r := <-reads:
		t.Fatalf("the read returned before the fence update finished: %v", r)
	case <-time.After(200 * time.Millisecond):
	}
	fenceDown := errors.New("fence disk gone")
	release <- fenceDown
	beforeFenceUpdate = nil
	r := <-reads
	require.ErrorIs(t, r.err, fenceDown, "the reader gets the broken instance's error")
	require.Nil(t, r.message)
	d := <-decided
	require.ErrorIs(t, d.err, fenceDown, "and the decision is not returned")
	require.Nil(t, d.message, "no message leaves with the writer's error")
	require.Nil(t, d.statement)
	_, _, err := j.DecideTimeout(allow(1), timeoutInput(t, 1, 6))
	require.ErrorIs(t, err, fenceDown, "a decision refuses")
	_, err = j.SignConsensus(allow(1), []byte("bytes"), false)
	require.ErrorIs(t, err, fenceDown, "a signature refuses")
	require.ErrorIs(t, j.Raise(1, 9, 0, nil), fenceDown)
	require.Error(t, j.SetGate(true, b.Generation))
	require.NoError(t, j.Close())

	j, err = Open(dir, b)
	require.NoError(t, err, "one write ahead of the fence: the fence catches up")
	t.Cleanup(func() { _ = j.Close() })
	require.NoError(t, j.SetGate(true, b.Generation))
	s, recorded := decision(t, j, DecisionTimeout, 1, 6)
	require.NotNil(t, s, "the decision committed before the fence failed is there")
	_, again, err := j.DecideTimeout(allow(1), timeoutInput(t, 1, 6, "other"))
	require.NoError(t, err)
	require.Equal(t, recorded, again, "the same statement gets the recorded message")
	different := timeoutInput(t, 1, 6)
	different.Timeout.Timeout.HighQc = testQC(t, 1, 4)
	different.Timeout.LastTC = &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{Epoch: 1, Round: 5, HighQc: testQC(t, 1, 4)}}
	_, _, err = j.DecideTimeout(allow(1), different)
	require.ErrorIs(t, err, ErrDecisionConflict, "a different statement is refused")
}
