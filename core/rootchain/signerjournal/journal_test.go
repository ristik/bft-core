package signerjournal

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func testBinding() Binding {
	return Binding{Network: 3, Generation: [32]byte{1, 2, 3}, NodeID: "node-1"}
}

func allow(epoch uint64) Admit { return func() (uint64, error) { return epoch, nil } }

// newCustody creates a home with first-use custody and the gate on.
func newCustody(t *testing.T) (*Journal, string, Binding) {
	t.Helper()
	dir := t.TempDir()
	_, err := InitHome(dir)
	require.NoError(t, err)
	b := testBinding()
	j, err := CreateFirstUse(dir, b, FirstUse{Statement: []byte("fresh key, held exclusively"), Epoch: 1})
	require.NoError(t, err)
	b.Key = j.PublicKey()
	require.NoError(t, j.SetGate(true, b.Generation))
	return j, dir, b
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	require.NoError(t, err)
	defer in.Close()
	out, err := os.Create(to)
	require.NoError(t, err)
	_, err = io.Copy(out, in)
	require.NoError(t, err)
	require.NoError(t, out.Close())
}

func vote(t *testing.T, j *Journal, epoch, round uint64, statement string) error {
	t.Helper()
	_, err := j.RecordSignedDecision(DecisionVote, epoch, round, []byte(statement), []byte("msg-"+statement))
	return err
}

func TestFirstUseKeyIsGeneratedInTheFence(t *testing.T) {
	j, dir, b := newCustody(t)
	require.Len(t, b.Key, 33)
	h, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, ModeFirstUse, h.Mode)
	require.NotZero(t, h.Evidence)
	require.NoError(t, j.Close())
	// the home holds custody: a second first-use key is refused, and so is an import
	_, err = CreateFirstUse(dir, testBinding(), FirstUse{Statement: []byte("again"), Epoch: 1})
	require.ErrorIs(t, err, ErrExists)
	st, err := ReadFence(dir)
	require.NoError(t, err)
	require.Equal(t, "holding", st.State)
}

// A journal restored from a copy does not match the fence's write position: it is refused, whatever its own state says (review P1: a restored
// copy can become a second signer).
func TestRestoredJournalIsRefused(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, vote(t, j, 2, 5, "a"))
	require.NoError(t, j.Close())
	backup := filepath.Join(t.TempDir(), "journal.bak")
	copyFile(t, filepath.Join(dir, FileName), backup)

	j, err := Open(dir, b)
	require.NoError(t, err)
	require.NoError(t, vote(t, j, 2, 6, "b"))
	require.NoError(t, j.Close())

	copyFile(t, backup, filepath.Join(dir, FileName))
	_, err = Open(dir, b)
	require.ErrorIs(t, err, ErrRolledBack)
}

// A fence restored from a copy is refused the same way.
func TestRestoredFenceIsRefused(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, j.Close())
	backup := filepath.Join(t.TempDir(), "fence.bak")
	copyFile(t, filepath.Join(dir, FenceFile), backup)
	j, err := Open(dir, b)
	require.NoError(t, err)
	require.NoError(t, vote(t, j, 2, 5, "a"))
	require.NoError(t, j.Close())
	copyFile(t, backup, filepath.Join(dir, FenceFile))
	_, err = Open(dir, b)
	require.ErrorIs(t, err, ErrRolledBack)
}

// After a transfer out, the home has no key: neither the transferred journal nor a copy of the journal from before the transfer can sign.
func TestTransferredOutHomeCannotSign(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, vote(t, j, 2, 5, "a"))
	require.NoError(t, j.Close())
	backup := filepath.Join(t.TempDir(), "journal.bak")
	copyFile(t, filepath.Join(dir, FileName), backup)

	dest := t.TempDir()
	destID, err := prepareDest(dest)
	require.NoError(t, err)
	pkg, err := ExportTransfer(dir, b, destID)
	require.NoError(t, err)
	// the fence no longer holds the key, not even in its file
	raw, err := os.ReadFile(filepath.Join(dir, FenceFile))
	require.NoError(t, err)
	_, err = Open(dir, b)
	require.ErrorIs(t, err, ErrTransferred)
	copyFile(t, backup, filepath.Join(dir, FileName))
	_, err = Open(dir, b)
	require.ErrorIs(t, err, ErrTransferred)
	// an interrupted export resumes with the same package; another destination is refused
	again, err := ExportTransfer(dir, b, destID)
	require.NoError(t, err)
	require.Equal(t, pkg, again)
	_, err = ExportTransfer(dir, b, [32]byte{9})
	require.ErrorIs(t, err, ErrTransferDestination)

	j2, err := Import(dest, pkg, b)
	require.NoError(t, err)
	defer j2.Close()
	// the destination continues with every record, past the source's session
	st, _, err := j2.SignedDecision(DecisionVote, 2, 5)
	require.NoError(t, err)
	require.Equal(t, []byte("a"), st)
	require.NoError(t, j2.SetGate(true, b.Generation))
	require.ErrorIs(t, vote(t, j2, 2, 5, "other"), ErrDecisionConflict)
	require.ErrorIs(t, vote(t, j2, 1, 9, "older"), ErrBelowHistory)
	_ = raw
}

func TestTransferredOutFenceHoldsNoKeyBytes(t *testing.T) {
	j, dir, b := newCustody(t)
	f := j.fence
	r, err := f.read()
	require.NoError(t, err)
	priv := bytes.Clone(r.Key)
	require.NoError(t, j.Close())
	dest := t.TempDir()
	destID, err := prepareDest(dest)
	require.NoError(t, err)
	_, err = ExportTransfer(dir, b, destID)
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(dir, FenceFile))
	require.NoError(t, err)
	require.False(t, bytes.Contains(raw, priv), "the erased key is still in the fence file")
}

// Review round 2, P3-2: an export interrupted between the erasure and the compaction leaves the key in freed pages; the resumed export
// compacts again.
func TestResumedExportCompactsTheFence(t *testing.T) {
	j, dir, b := newCustody(t)
	r, err := j.fence.read()
	require.NoError(t, err)
	priv := bytes.Clone(r.Key)
	require.NoError(t, j.Close())
	f, err := openFence(dir)
	require.NoError(t, err)
	dest := [32]byte{9}
	require.NoError(t, f.update(func(r *fenceRecord) error { // the erasure, and a crash before the compaction
		r.State, r.Outgoing, r.OutgoingTo = FenceTransferredOut, []byte("package"), dest
		clear(r.Key)
		r.Key = nil
		return nil
	}))
	require.NoError(t, f.close())
	raw, err := os.ReadFile(filepath.Join(dir, FenceFile))
	require.NoError(t, err)
	if !bytes.Contains(raw, priv) {
		t.Log("the freed page was reused: the crash left no key bytes this time")
	}
	pkg, err := ExportTransfer(dir, b, dest)
	require.NoError(t, err)
	require.Equal(t, []byte("package"), pkg)
	raw, err = os.ReadFile(filepath.Join(dir, FenceFile))
	require.NoError(t, err)
	require.False(t, bytes.Contains(raw, priv), "the resumed export left the erased key in the fence file")
}

// A package is imported once by a home, and only by the home it names.
func TestImportIsConsumedOnceAndOnlyByItsDestination(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, j.Close())
	dest, other := t.TempDir(), t.TempDir()
	destID, err := prepareDest(dest)
	require.NoError(t, err)
	_, err = prepareDest(other)
	require.NoError(t, err)
	pkg, err := ExportTransfer(dir, b, destID)
	require.NoError(t, err)

	_, err = Import(other, pkg, b)
	require.ErrorIs(t, err, ErrTransferDestination)

	j2, err := Import(dest, pkg, b)
	require.NoError(t, err)
	require.NoError(t, j2.Close())
	_, err = Import(dest, pkg, b)
	require.ErrorIs(t, err, ErrConsumed)

	// the key moves on and comes back: the old package is still consumed here
	pkg2, err := ExportTransfer(dest, b, mustPrepare(t, dir))
	require.NoError(t, err)
	j3, err := Import(dir, pkg2, b)
	require.NoError(t, err)
	require.NoError(t, j3.Close())
	back, err := ExportTransfer(dir, b, mustPrepare(t, dest))
	require.NoError(t, err)
	_, err = Import(dest, pkg, b)
	require.ErrorIs(t, err, ErrConsumed)
	j4, err := Import(dest, back, b)
	require.NoError(t, err)
	require.NoError(t, j4.Close())
}

func mustHome(t *testing.T, dir string) [32]byte {
	id, err := HomeID(dir)
	require.NoError(t, err)
	return id
}

// prepareDest makes a home ready to receive: its fence and the one-time receiving key of its next import.
func prepareDest(dir string) ([32]byte, error) {
	if _, err := InitHome(dir); err != nil {
		return [32]byte{}, err
	}
	return PrepareImport(dir)
}

func mustPrepare(t *testing.T, dir string) [32]byte {
	id, err := prepareDest(dir)
	require.NoError(t, err)
	return id
}

// A package with a record removed, a set missing or its bytes changed is refused before anything is written (review P1: import accepts
// incomplete signing history).
func TestImportRefusesAnIncompleteOrAlteredPackage(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, vote(t, j, 2, 5, "a"))
	require.NoError(t, vote(t, j, 2, 6, "b"))
	require.NoError(t, j.Close())
	dest := t.TempDir()
	destID, err := prepareDest(dest)
	require.NoError(t, err)
	pkg, err := ExportTransfer(dir, b, destID)
	require.NoError(t, err)

	var s signedPackage
	require.NoError(t, types.Cbor.Unmarshal(pkg, &s))
	var p Package
	require.NoError(t, types.Cbor.Unmarshal(s.Package, &p))
	require.Len(t, p.Decisions, 2)

	reencode := func(p Package) []byte {
		raw, err := types.Cbor.Marshal(p)
		require.NoError(t, err)
		out, err := types.Cbor.Marshal(signedPackage{Package: raw, Signature: s.Signature})
		require.NoError(t, err)
		return out
	}
	dropped := p
	dropped.Decisions = p.Decisions[:1]
	_, err = Import(dest, reencode(dropped), b)
	require.ErrorIs(t, err, ErrNotATransfer)

	// a package without its record sets (a shorter array) does not decode
	var fields []any
	require.NoError(t, types.Cbor.Unmarshal(s.Package, &fields))
	short, err := types.Cbor.Marshal(fields[:len(fields)-3])
	require.NoError(t, err)
	shortPkg, err := types.Cbor.Marshal(signedPackage{Package: short, Signature: s.Signature})
	require.NoError(t, err)
	_, err = Import(dest, shortPkg, b)
	require.ErrorIs(t, err, ErrNotATransfer)

	flipped := bytes.Clone(pkg)
	flipped[len(flipped)/2] ^= 1
	_, err = Import(dest, flipped, b)
	require.Error(t, err)

	_, err = os.Stat(filepath.Join(dest, FileName))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = Import(dest, pkg, b)
	require.NoError(t, err)
}

// One candidate per (intent, view): a second candidate is a conflict, the same one gets the recorded readiness back, and the decision travels
// with a transfer (review P1: custody transfer drops the one-candidate-per-view readiness decision).
func TestReadinessOneCandidatePerViewSurvivesTransfer(t *testing.T) {
	j, dir, b := newCustody(t)
	intent := [32]byte{7}
	build := func(tag string) func(sign func([]byte) ([]byte, error)) ([]byte, error) {
		return func(sign func([]byte) ([]byte, error)) ([]byte, error) {
			sig, err := sign([]byte(tag))
			return append([]byte(tag), sig...), err
		}
	}
	first, err := j.IssueView(allow(2), ViewIssue{Intent: intent, View: 3, CandidateDigest: [32]byte{1}}, build("A"))
	require.NoError(t, err)
	again, err := j.IssueView(allow(2), ViewIssue{Intent: intent, View: 3, CandidateDigest: [32]byte{1}}, build("A2"))
	require.NoError(t, err)
	require.Equal(t, first, again)
	_, err = j.IssueView(allow(2), ViewIssue{Intent: intent, View: 3, CandidateDigest: [32]byte{2}}, build("B"))
	require.ErrorIs(t, err, ErrDecisionConflict)
	require.NoError(t, j.Close())

	dest := t.TempDir()
	destID, err := prepareDest(dest)
	require.NoError(t, err)
	pkg, err := ExportTransfer(dir, b, destID)
	require.NoError(t, err)
	j2, err := Import(dest, pkg, b)
	require.NoError(t, err)
	defer j2.Close()
	require.NoError(t, j2.SetGate(true, b.Generation))
	_, err = j2.IssueView(allow(2), ViewIssue{Intent: intent, View: 3, CandidateDigest: [32]byte{2}}, build("B"))
	require.ErrorIs(t, err, ErrDecisionConflict)
}

// Every signature advances the common history floor, whatever its kind (review P2: a proposal or endorsement can advance the signer beyond its
// history floor).
func TestEverySignatureAdvancesTheHistoryFloor(t *testing.T) {
	j, _, _ := newCustody(t)
	defer j.Close()
	require.NoError(t, j.ReserveProposal(Proposal{Epoch: 4, Round: 1}))
	h, err := j.Header()
	require.NoError(t, err)
	require.EqualValues(t, 4, h.MaxEpoch)
	_, err = j.SignConsensus(allow(3), []byte("endorsement"), false)
	require.ErrorIs(t, err, ErrBelowHistory)
	_, err = j.SignConsensus(allow(5), []byte("endorsement"), false)
	require.NoError(t, err)
	require.ErrorIs(t, vote(t, j, 4, 9, "v"), ErrBelowHistory)
	_, err = j.IssueView(allow(4), ViewIssue{Intent: [32]byte{1}, View: 1, CandidateDigest: [32]byte{1}},
		func(sign func([]byte) ([]byte, error)) ([]byte, error) { return sign([]byte("r")) })
	require.ErrorIs(t, err, ErrBelowHistory)
}

// Turning the gate off waits for the signing operation in flight and refuses every later one (review P2: live gate disable can return before
// a new signature is made).
func TestGateOffDrainsSigning(t *testing.T) {
	j, _, b := newCustody(t)
	defer j.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var signed []byte
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		out, err := j.IssueView(allow(2), ViewIssue{Intent: [32]byte{1}, View: 1, CandidateDigest: [32]byte{1}},
			func(sign func([]byte) ([]byte, error)) ([]byte, error) {
				close(entered)
				<-release
				return sign([]byte("r"))
			})
		require.NoError(t, err)
		signed = out
	}()
	<-entered
	off := make(chan error, 1)
	go func() { off <- j.SetGate(false, b.Generation) }()
	select {
	case <-off:
		t.Fatal("the gate turned off while a signature was being made")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-off)
	wg.Wait()
	require.NotEmpty(t, signed)
	_, err := j.SignConsensus(allow(2), []byte("x"), false)
	require.ErrorIs(t, err, ErrGateClosed)
	require.ErrorIs(t, vote(t, j, 2, 9, "v"), ErrGateClosed)
}

func TestFaultIsLatched(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, j.Fault("twin"))
	require.NoError(t, j.Fault("second"))
	_, err := j.SignConsensus(allow(2), []byte("x"), false)
	require.ErrorIs(t, err, ErrFaulted)
	require.ErrorIs(t, j.SetGate(true, b.Generation), ErrFaulted)
	require.NoError(t, j.Close())
	_, err = Open(dir, b)
	require.ErrorIs(t, err, ErrFaulted)
	_, err = ExportTransfer(dir, b, [32]byte{5})
	require.ErrorIs(t, err, ErrFaulted)
}

// failFaultWrites fails every later fault write of j with fail's result until it is called with nil.
func failFaultWrites(j *Journal, fail func() error) {
	if fail == nil {
		j.faultWriteFailure.Store(nil)
		return
	}
	j.faultWriteFailure.Store(&fail)
}

func pendingFault(j *Journal) string {
	j.wmu.Lock()
	defer j.wmu.Unlock()
	return j.pending
}

// A fault whose journal transaction fails before it commits (not the fence failing after it) still closes this instance at once: nothing is
// signed or recorded afterwards and Usable reports the fault. It is not recorded, so a restart would not know of it: Fault returns the error
// and keeps the cause pending, and RetryFault writes it once the journal can write. A durable fault makes every later Fault and RetryFault
// a no-op.
func TestAFaultThatCannotBeRecordedStillClosesThisInstance(t *testing.T) {
	j, dir, b := newCustody(t)
	_, err := j.SignConsensus(allow(2), []byte("before"), false)
	require.NoError(t, err)
	failFaultWrites(j, func() error { return errors.New("disk full") })
	err = j.Fault("twin")
	require.ErrorContains(t, err, "disk full")
	require.ErrorIs(t, j.Usable(), ErrFaulted, "the unrecorded fault closes this instance")
	_, err = j.SignConsensus(allow(2), []byte("after"), false)
	require.ErrorIs(t, err, ErrFaulted, "nothing is signed after it")
	require.ErrorIs(t, vote(t, j, 2, 9, "after"), ErrFaulted, "nothing is recorded after it")
	h, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, StateActive, h.State, "the transaction did not commit: the fault is not durable")
	require.Empty(t, h.Fault)
	require.Equal(t, "twin", pendingFault(j))

	// still failing; a later fault keeps the first cause
	pending, err := j.RetryFault()
	require.True(t, pending)
	require.ErrorContains(t, err, "disk full")
	require.ErrorContains(t, j.Fault("another"), "disk full")
	require.Equal(t, "twin", pendingFault(j))

	failFaultWrites(j, nil)
	pending, err = j.RetryFault()
	require.True(t, pending)
	require.NoError(t, err)
	require.Empty(t, pendingFault(j))
	pending, err = j.RetryFault()
	require.False(t, pending, "a retry after the fault is durable does nothing")
	require.NoError(t, err)
	require.NoError(t, j.Fault("late"), "a fault after the durable one is a no-op, not the latch's error")
	require.ErrorIs(t, j.Usable(), ErrFaulted)
	_, err = j.SignConsensus(allow(2), []byte("after"), false)
	require.ErrorIs(t, err, ErrFaulted)
	h, err = j.Header()
	require.NoError(t, err)
	require.Equal(t, StateFaulted, h.State)
	require.Equal(t, "twin", h.Fault, "the first cause is the recorded one")
	require.NoError(t, j.Close())
	_, err = Open(dir, b)
	require.ErrorIs(t, err, ErrFaulted)
}

// #1664 review round 3: the pending cause becomes visible only together with the latch, under the signing exclusion, after the signing
// operations admitted before it drained: a signing operation that arrives while the fault is being written waits, and is refused.
func TestAPendingFaultIsVisibleOnlyOnceSigningIsClosed(t *testing.T) {
	j, _, _ := newCustody(t)
	entered, release := make(chan struct{}), make(chan struct{})
	failFaultWrites(j, func() error { close(entered); <-release; return errors.New("disk full") })
	faulted := make(chan error, 1)
	go func() { faulted <- j.Fault("twin") }()
	<-entered
	failFaultWrites(j, nil)

	signed := make(chan error, 1)
	go func() {
		_, err := j.SignConsensus(allow(2), []byte("during"), false)
		signed <- err
	}()
	// whenever the cause is visible, the latch is too
	var violations atomic.Int64
	stop := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if j.hasPending.Load() && j.latched.Load() == nil {
				violations.Add(1)
			}
		}
	}()
	select {
	case err := <-signed:
		t.Fatalf("a signing operation entered while the fault was written: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	require.False(t, j.hasPending.Load(), "nothing is pending before the write failed")
	close(release)
	require.ErrorContains(t, <-faulted, "disk full")
	require.ErrorIs(t, <-signed, ErrFaulted, "the waiting operation is refused")
	close(stop)
	<-watched
	require.Zero(t, violations.Load())
	require.Equal(t, "twin", pendingFault(j))
}

// #1664 review round 3: overlapping retries write the pending fault once; neither fails, and the one that comes second finds nothing pending
// instead of putting the durable fault back.
func TestOverlappingFaultRetriesWriteItOnce(t *testing.T) {
	j, _, _ := newCustody(t)
	failFaultWrites(j, func() error { return errors.New("disk full") })
	require.Error(t, j.Fault("twin"))
	failFaultWrites(j, nil)
	var wg sync.WaitGroup
	var wrote atomic.Int64
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pending, err := j.RetryFault()
			if pending && err == nil {
				wrote.Add(1)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, wrote.Load(), "one retry wrote it")
	require.False(t, j.hasPending.Load())
	require.NoError(t, j.Fault("late"))
	h, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, "twin", h.Fault)
}

func TestCustodyIsExclusive(t *testing.T) {
	j, dir, b := newCustody(t)
	defer j.Close()
	_, err := Open(dir, b)
	require.ErrorIs(t, err, ErrLocked)
}

func TestInterruptedInstallCompletes(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, j.Close())
	// simulate an install interrupted after the fence took it: the journal is still aside
	require.NoError(t, os.Rename(filepath.Join(dir, FileName), filepath.Join(dir, FileName+".install")))
	j, err := Open(dir, b)
	require.NoError(t, err)
	require.NoError(t, j.Close())
	// an install the fence never took is discarded
	require.NoError(t, os.WriteFile(filepath.Join(dir, FileName+".install"), []byte("junk"), 0o600))
	j, err = Open(dir, b)
	require.NoError(t, err)
	require.NoError(t, j.Close())
	_, err = os.Stat(filepath.Join(dir, FileName+".install"))
	require.True(t, errors.Is(err, os.ErrNotExist))
}

// Review round 2, P2-D: a package opens only with the one-time receiving key of the import it was prepared for. A copy of an empty home taken
// before the import was prepared cannot open it, and the key is gone once used.
func TestImportNeedsTheOneTimeReceivingKey(t *testing.T) {
	j, dir, b := newCustody(t)
	require.NoError(t, j.Close())
	dest := t.TempDir()
	_, err := InitHome(dest)
	require.NoError(t, err)
	clone := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(dest, FenceFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(clone, FenceFile), raw, 0o600)) // an image of the home before the import was prepared
	once, err := PrepareImport(dest)
	require.NoError(t, err)
	again, err := PrepareImport(dest)
	require.NoError(t, err)
	require.Equal(t, once, again, "prepared once until the import")
	require.NotEqual(t, mustHome(t, dest), once)
	pkg, err := ExportTransfer(dir, b, once)
	require.NoError(t, err)

	_, err = Import(clone, pkg, b)
	require.ErrorIs(t, err, ErrTransferDestination, "the copy holds no receiving key for the package")
	_, err = PrepareImport(clone)
	require.NoError(t, err)
	_, err = Import(clone, pkg, b)
	require.ErrorIs(t, err, ErrTransferDestination, "and its own one-time key is another one")
	j2, err := Import(dest, pkg, b)
	require.NoError(t, err)
	require.NoError(t, j2.Close())
	_, err = PrepareImport(dest)
	require.ErrorIs(t, err, ErrFenceState, "a holding home prepares no import")
	f, err := ReadFence(dest)
	require.NoError(t, err)
	require.Empty(t, f.PendingImport, "the one-time key is deleted by the import")
}

// Review round 3, P3-R3-1: a first-use install ends a prepared import as well. A package sealed to the prepared key before the home took its
// first-use key does not open here after the home transferred that key out.
func TestFirstUseEndsAPreparedImport(t *testing.T) {
	src, srcDir, srcB := newCustody(t)
	require.NoError(t, src.Close())
	home := t.TempDir()
	_, err := InitHome(home)
	require.NoError(t, err)
	prepared, err := PrepareImport(home)
	require.NoError(t, err)
	pkg, err := ExportTransfer(srcDir, srcB, prepared)
	require.NoError(t, err)

	b := testBinding()
	b.NodeID = "another node"
	j, err := CreateFirstUse(home, b, FirstUse{Statement: []byte("a new key instead"), Epoch: 1})
	require.NoError(t, err)
	b.Key = j.PublicKey()
	require.NoError(t, j.Close())
	f, err := ReadFence(home)
	require.NoError(t, err)
	require.Empty(t, f.PendingImport, "the first-use install deleted the prepared receiving key")

	next, err := prepareDest(t.TempDir())
	require.NoError(t, err)
	_, err = ExportTransfer(home, b, next)
	require.NoError(t, err)
	_, err = Import(home, pkg, srcB)
	require.ErrorIs(t, err, ErrTransferDestination, "the old package does not open after the transfer out")
}

// ReadDecisions lists every recorded decision with the digest of its statement, and refuses while a root holds the journal.
func TestReadDecisionsListsEveryRecordedDecision(t *testing.T) {
	j, dir, _ := newCustody(t)
	require.NoError(t, vote(t, j, 2, 5, "a"))
	require.NoError(t, vote(t, j, 2, 6, "b"))
	_, err := ReadDecisions(dir)
	require.ErrorIs(t, err, ErrLocked)
	require.NoError(t, j.Close())
	got, err := ReadDecisions(dir)
	require.NoError(t, err)
	require.Equal(t, []DecisionDigest{
		{Kind: DecisionVote, Epoch: 2, Round: 5, Statement: fmt.Sprintf("%x", sha256.Sum256([]byte("a")))},
		{Kind: DecisionVote, Epoch: 2, Round: 6, Statement: fmt.Sprintf("%x", sha256.Sum256([]byte("b")))},
	}, got)
	_, err = ReadDecisions(t.TempDir())
	require.ErrorIs(t, err, ErrNoJournal)
}

// A decision and the raises recorded with it are one transaction: all of it is durable after a restart, and a decision the journal refuses (a
// conflict, a round below the voted mark, a closed gate) raises nothing.
func TestDecisionAndItsRaisesAreOneTransaction(t *testing.T) {
	j, dir, b := newCustody(t)
	lock := []byte("qc of round 4")
	seq := func() uint64 {
		h, err := j.Header()
		require.NoError(t, err)
		return h.Seq
	}
	before := seq()
	require.NoError(t, errOf(j.RecordSignedDecisionRaising(DecisionVote, 2, 5, []byte("a"), []byte("msg-a"),
		MarkRaise{Voted: 5, QCRound: 4}, MarkRaise{QCRound: 4, QC: lock})))
	require.Equal(t, before+1, seq(), "one write")
	require.NoError(t, j.Close())
	j, err := Open(dir, b)
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	m, err := j.Marks(2)
	require.NoError(t, err)
	require.Equal(t, Marks{Voted: 5, QCRound: 4, QC: lock}, m)

	// refused decisions raise nothing
	require.ErrorIs(t, errOf(j.RecordSignedDecisionRaising(DecisionVote, 2, 5, []byte("b"), []byte("msg-b"), MarkRaise{Voted: 9, QCRound: 8})), ErrDecisionConflict)
	require.ErrorIs(t, errOf(j.RecordSignedDecisionRaising(DecisionVote, 2, 3, []byte("c"), []byte("msg-c"), MarkRaise{Voted: 9, QCRound: 8})), ErrBelowMark)
	require.NoError(t, j.SetGate(false, b.Generation))
	require.ErrorIs(t, errOf(j.RecordSignedDecisionRaising(DecisionVote, 2, 7, []byte("d"), []byte("msg-d"), MarkRaise{Voted: 9, QCRound: 8})), ErrGateClosed)
	require.NoError(t, j.SetGate(true, b.Generation))
	m, err = j.Marks(2)
	require.NoError(t, err)
	require.Equal(t, Marks{Voted: 5, QCRound: 4, QC: lock}, m)

	// the same statement again still applies its raises, and a mark never goes down
	require.NoError(t, errOf(j.RecordSignedDecisionRaising(DecisionVote, 2, 5, []byte("a"), []byte("msg-a"), MarkRaise{QCRound: 3}, MarkRaise{Voted: 6})))
	m, err = j.Marks(2)
	require.NoError(t, err)
	require.Equal(t, Marks{Voted: 6, QCRound: 4, QC: lock}, m)
}

// errOf is the error of a record call, for an assertion about the error alone.
func errOf(_ []byte, err error) error { return err }

// The record calls return the message recorded for the statement: the given one for a new decision, the first one for a statement recorded
// before (with or without mark raises), and nothing for a conflict.
func TestTheRecordCallsReturnTheJournalsRecordedMessage(t *testing.T) {
	j, _, _ := newCustody(t)
	got, err := j.RecordSignedDecision(DecisionVote, 1, 5, []byte("s5"), []byte("first"))
	require.NoError(t, err)
	require.Equal(t, []byte("first"), got)
	got, err = j.RecordSignedDecision(DecisionVote, 1, 5, []byte("s5"), []byte("second"))
	require.NoError(t, err)
	require.Equal(t, []byte("first"), got, "the same statement again returns the first message")
	got, err = j.RecordSignedDecisionRaising(DecisionVote, 1, 5, []byte("s5"), []byte("third"), MarkRaise{QCRound: 4})
	require.NoError(t, err)
	require.Equal(t, []byte("first"), got, "with a raise too")
	got, err = j.RecordSignedDecision(DecisionVote, 1, 5, []byte("other"), []byte("fourth"))
	require.ErrorIs(t, err, ErrDecisionConflict)
	require.Nil(t, got)
	_, stored, err := j.SignedDecision(DecisionVote, 1, 5)
	require.NoError(t, err)
	require.Equal(t, []byte("first"), stored)
}
