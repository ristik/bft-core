package signerjournal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func testBinding() Binding {
	var g [32]byte
	g[0] = 7
	return Binding{Network: 3, Generation: g, NodeID: "node-1", Key: []byte("consensus-key")}
}

func homeID(n byte) [32]byte {
	var h [32]byte
	h[0] = n
	return h
}

func digestOf(n byte) [32]byte {
	var d [32]byte
	d[31] = n
	return d
}

func newJournal(t *testing.T) (*Journal, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), FileName)
	j, err := CreateFirstUse(path, testBinding(), homeID(1), FirstUse{Statement: []byte("fresh key"), Epoch: 4})
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	return j, path
}

func reopen(t *testing.T, j *Journal, path string) *Journal {
	t.Helper()
	require.NoError(t, j.Close())
	n, err := Open(path, testBinding(), homeID(1))
	require.NoError(t, err)
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// transferOut fences j for dest and writes the package to a file.
func transferOut(t *testing.T, j *Journal, dest [32]byte) (Transfer, string) {
	t.Helper()
	var buf bytes.Buffer
	tr, err := j.TransferOut(dest, &buf)
	require.NoError(t, err)
	pkg := filepath.Join(t.TempDir(), "package.db")
	require.NoError(t, os.WriteFile(pkg, buf.Bytes(), 0o600))
	return tr, pkg
}

func TestCreateFirstUseThenOpenAdvancesSession(t *testing.T) {
	j, path := newJournal(t)
	h, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, uint64(1), h.Session)
	require.Equal(t, ModeFirstUse, h.Mode)
	require.Equal(t, StateActive, h.State)
	require.Equal(t, uint64(4), h.AdmittedEpoch)
	require.Equal(t, homeID(1), h.Home)
	require.Equal(t, "first-use", h.Mode.String())
	require.NoError(t, j.Close())

	for want := uint64(2); want <= 3; want++ {
		j, err = Open(path, testBinding(), homeID(1))
		require.NoError(t, err)
		h, err = j.Header()
		require.NoError(t, err)
		require.Equal(t, want, h.Session)
		require.Equal(t, ModeFirstUse, h.Mode)
		require.Equal(t, uint64(4), h.AdmittedEpoch)
		require.NoError(t, j.Close())
	}
}

func TestCreateFirstUseRefusals(t *testing.T) {
	_, path := newJournal(t)
	_, err := CreateFirstUse(path, testBinding(), homeID(1), FirstUse{Statement: []byte("s"), Epoch: 1})
	require.ErrorIs(t, err, ErrExists)

	fresh := filepath.Join(t.TempDir(), FileName)
	_, err = CreateFirstUse(fresh, testBinding(), homeID(1), FirstUse{Epoch: 1})
	require.Error(t, err)
	_, err = CreateFirstUse(fresh, testBinding(), homeID(1), FirstUse{Statement: []byte("s")})
	require.Error(t, err)
	_, err = CreateFirstUse(fresh, testBinding(), [32]byte{}, FirstUse{Statement: []byte("s"), Epoch: 1})
	require.ErrorIs(t, err, ErrBinding)
	_, err = CreateFirstUse(fresh, Binding{NodeID: "n", Key: []byte("k")}, homeID(1), FirstUse{Statement: []byte("s"), Epoch: 1})
	require.ErrorIs(t, err, ErrBinding)
	_, statErr := os.Stat(fresh)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestOpenMissingPathReturnsErrNoJournal(t *testing.T) {
	_, err := Open(filepath.Join(t.TempDir(), FileName), testBinding(), homeID(1))
	require.ErrorIs(t, err, ErrNoJournal)
	_, err = ReadHeader(filepath.Join(t.TempDir(), FileName))
	require.ErrorIs(t, err, ErrNoJournal)
}

func TestOpenWithOtherBindingOrHomeReturnsErrBinding(t *testing.T) {
	j, path := newJournal(t)
	require.NoError(t, j.Close())

	cases := map[string]func() (Binding, [32]byte){
		"network":    func() (Binding, [32]byte) { b := testBinding(); b.Network++; return b, homeID(1) },
		"generation": func() (Binding, [32]byte) { b := testBinding(); b.Generation[1] = 9; return b, homeID(1) },
		"node":       func() (Binding, [32]byte) { b := testBinding(); b.NodeID = "node-2"; return b, homeID(1) },
		"key":        func() (Binding, [32]byte) { b := testBinding(); b.Key = []byte("other-key"); return b, homeID(1) },
		"home":       func() (Binding, [32]byte) { return testBinding(), homeID(2) },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			b, h := mk()
			_, err := Open(path, b, h)
			require.ErrorIs(t, err, ErrBinding)
		})
	}
	// a refused open does not advance the session
	hdr, err := ReadHeader(path)
	require.NoError(t, err)
	require.Equal(t, uint64(1), hdr.Session)
}

func TestSecondInstanceIsLockedUntilClose(t *testing.T) {
	j, path := newJournal(t)
	_, err := Open(path, testBinding(), homeID(1))
	require.ErrorIs(t, err, ErrLocked)
	_, err = ReadHeader(path)
	require.ErrorIs(t, err, ErrLocked)

	require.NoError(t, j.Close())
	j2, err := Open(path, testBinding(), homeID(1))
	require.NoError(t, err)
	require.NoError(t, j2.Close())
}

func TestRecordSignedDecisionRoundTripAndIdempotence(t *testing.T) {
	j, _ := newJournal(t)
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 10, []byte("stmt"), []byte("msg-1")))
	st, msg, err := j.SignedDecision(DecisionVote, 5, 10)
	require.NoError(t, err)
	require.Equal(t, []byte("stmt"), st)
	require.Equal(t, []byte("msg-1"), msg)

	// same statement again: no-op, first message kept
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 10, []byte("stmt"), []byte("msg-2")))
	_, msg, err = j.SignedDecision(DecisionVote, 5, 10)
	require.NoError(t, err)
	require.Equal(t, []byte("msg-1"), msg)

	// unknown slot
	st, msg, err = j.SignedDecision(DecisionVote, 5, 11)
	require.NoError(t, err)
	require.Nil(t, st)
	require.Nil(t, msg)

	// empty inputs refused
	require.Error(t, j.RecordSignedDecision(DecisionVote, 5, 12, nil, []byte("m")))
	require.Error(t, j.RecordSignedDecision(DecisionVote, 5, 12, []byte("s"), nil))
}

func TestRecordSignedDecisionConflict(t *testing.T) {
	j, _ := newJournal(t)
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 10, []byte("stmt-a"), []byte("m")))
	err := j.RecordSignedDecision(DecisionVote, 5, 10, []byte("stmt-b"), []byte("m"))
	require.ErrorIs(t, err, ErrDecisionConflict)
	st, _, err := j.SignedDecision(DecisionVote, 5, 10)
	require.NoError(t, err)
	require.Equal(t, []byte("stmt-a"), st)
}

func TestVoteAtOrBelowMarkRefused(t *testing.T) {
	j, _ := newJournal(t)
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 10, []byte("a"), []byte("m")))
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 10, []byte("a"), []byte("m"))) // no-op, not refused
	require.ErrorIs(t, j.RecordSignedDecision(DecisionVote, 5, 9, []byte("b"), []byte("m")), ErrBelowMark)
	require.ErrorIs(t, j.RecordSignedDecision(DecisionTimeout, 5, 9, []byte("c"), []byte("m")), ErrBelowMark)
	// a vote at the mark with a different statement is a conflict (slot already holds one)
	require.ErrorIs(t, j.RecordSignedDecision(DecisionVote, 5, 10, []byte("b"), []byte("m")), ErrDecisionConflict)
	// above the mark is fine and raises it
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 11, []byte("d"), []byte("m")))
	m, err := j.Marks(5)
	require.NoError(t, err)
	require.Equal(t, uint64(11), m.Voted)
}

func TestTimeoutMayFollowVoteOfSameRoundButNotViceVersa(t *testing.T) {
	j, _ := newJournal(t)
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 10, []byte("v"), []byte("m")))
	require.NoError(t, j.RecordSignedDecision(DecisionTimeout, 5, 10, []byte("t"), []byte("m")))

	require.NoError(t, j.RecordSignedDecision(DecisionTimeout, 5, 20, []byte("t20"), []byte("m")))
	require.ErrorIs(t, j.RecordSignedDecision(DecisionVote, 5, 20, []byte("v20"), []byte("m")), ErrBelowMark)
}

func TestDecisionMarksArePerEpoch(t *testing.T) {
	j, _ := newJournal(t)
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 50, []byte("a"), []byte("m")))
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 6, 2, []byte("b"), []byte("m")))
	m5, err := j.Marks(5)
	require.NoError(t, err)
	m6, err := j.Marks(6)
	require.NoError(t, err)
	require.Equal(t, uint64(50), m5.Voted)
	require.Equal(t, uint64(2), m6.Voted)
	m7, err := j.Marks(7)
	require.NoError(t, err)
	require.Equal(t, Marks{}, m7)
}

func TestRaiseNeverLowersMarks(t *testing.T) {
	j, path := newJournal(t)
	_, m, err := j.LatestMarks()
	require.NoError(t, err)
	require.Equal(t, Marks{}, m)

	require.NoError(t, j.Raise(5, 10, 8, []byte("qc8")))
	require.NoError(t, j.Raise(5, 3, 2, []byte("qc2")))
	m, err = j.Marks(5)
	require.NoError(t, err)
	require.Equal(t, uint64(10), m.Voted)
	require.Equal(t, uint64(8), m.QCRound)
	require.Equal(t, []byte("qc8"), m.QC)

	require.NoError(t, j.Raise(5, 12, 9, []byte("qc9")))
	m, err = j.Marks(5)
	require.NoError(t, err)
	require.Equal(t, Marks{Voted: 12, QCRound: 9, QC: []byte("qc9")}, m)

	// a decision never lowers the voted mark either
	require.NoError(t, j.RecordSignedDecision(DecisionTimeout, 5, 12, []byte("t"), []byte("m")))
	m, err = j.Marks(5)
	require.NoError(t, err)
	require.Equal(t, uint64(12), m.Voted)

	require.NoError(t, j.Raise(4, 1, 0, nil))
	e, m, err := j.LatestMarks()
	require.NoError(t, err)
	require.Equal(t, uint64(5), e)
	require.Equal(t, uint64(12), m.Voted)

	// marks are durable
	j = reopen(t, j, path)
	m, err = j.Marks(5)
	require.NoError(t, err)
	require.Equal(t, uint64(12), m.Voted)
}

func TestReserveProposalIncreasingSlots(t *testing.T) {
	j, _ := newJournal(t)
	h := [32]byte{1}
	require.Error(t, j.ReserveProposal(Proposal{Epoch: 5, Round: 0}))
	require.NoError(t, j.ReserveProposal(Proposal{Epoch: 5, Round: 10, Hash: h}))
	require.NoError(t, j.ReserveProposal(Proposal{Epoch: 5, Round: 11, Hash: h}))

	for _, p := range []Proposal{{Epoch: 5, Round: 11}, {Epoch: 5, Round: 3}, {Epoch: 4, Round: 100}} {
		require.ErrorIs(t, j.ReserveProposal(p), ErrProposalReserved, "%+v", p)
	}
	// a later epoch with a lower round is a later slot
	require.NoError(t, j.ReserveProposal(Proposal{Epoch: 6, Round: 1, Hash: h}))
	got, err := j.ProposalReservation()
	require.NoError(t, err)
	require.Equal(t, Proposal{Epoch: 6, Round: 1, Hash: h}, got)
	require.ErrorIs(t, j.ReserveProposal(Proposal{Epoch: 5, Round: 1000}), ErrProposalReserved)
}

func TestRawSignatureReserveRecordAndReplay(t *testing.T) {
	j, _ := newJournal(t)
	d := digestOf(1)
	rec, err := j.ReserveRaw(d, 5)
	require.NoError(t, err)
	require.Nil(t, rec)

	r, ok, err := j.RawRecord(d)
	require.NoError(t, err)
	require.True(t, ok)
	require.Empty(t, r.Signature)

	require.Error(t, j.RecordRaw(d, nil))
	require.ErrorIs(t, j.RecordRaw(digestOf(2), []byte("sig")), ErrCorrupt) // never reserved
	require.NoError(t, j.RecordRaw(d, []byte("sig")))
	require.NoError(t, j.RecordRaw(d, []byte("sig"))) // idempotent
	require.ErrorIs(t, j.RecordRaw(d, []byte("other")), ErrDecisionConflict)

	rec, err = j.ReserveRaw(d, 5)
	require.NoError(t, err)
	require.Equal(t, []byte("sig"), rec)
}

func TestRawReservationWithoutRecordStaysConsumedAfterRestart(t *testing.T) {
	j, path := newJournal(t)
	d := digestOf(1)
	_, err := j.ReserveRaw(d, 5)
	require.NoError(t, err)
	// crash before RecordRaw
	j = reopen(t, j, path)

	_, err = j.ReserveRaw(d, 5)
	require.ErrorIs(t, err, ErrAmbiguousReservation)
	require.ErrorIs(t, j.RecordRaw(d, []byte("sig")), ErrAmbiguousReservation)

	r, ok, err := j.RawRecord(d)
	require.NoError(t, err)
	require.True(t, ok)
	require.Empty(t, r.Signature)
	require.Equal(t, uint64(1), r.Session)
}

func TestFaultLatchRefusesEverything(t *testing.T) {
	j, path := newJournal(t)
	gen := testBinding().Generation
	require.NoError(t, j.Usable())
	require.NoError(t, j.Fault("x"))
	require.NoError(t, j.Fault("second cause ignored"))

	require.ErrorIs(t, j.Usable(), ErrFaulted)
	h, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, StateFaulted, h.State)
	require.Equal(t, "x", h.Fault)

	require.ErrorIs(t, j.RecordSignedDecision(DecisionVote, 5, 1, []byte("s"), []byte("m")), ErrFaulted)
	require.ErrorIs(t, j.ReserveProposal(Proposal{Epoch: 5, Round: 1}), ErrFaulted)
	_, err = j.ReserveRaw(digestOf(1), 5)
	require.ErrorIs(t, err, ErrFaulted)
	require.ErrorIs(t, j.Raise(5, 1, 0, nil), ErrFaulted)
	require.ErrorIs(t, j.SetGate(true, gen), ErrFaulted)
	require.NoError(t, j.SetGate(false, gen))
	require.ErrorIs(t, j.Usable(), ErrFaulted)

	require.NoError(t, j.Close())
	_, err = Open(path, testBinding(), homeID(1))
	require.ErrorIs(t, err, ErrFaulted)
	hdr, err := ReadHeader(path)
	require.NoError(t, err)
	require.Equal(t, StateFaulted, hdr.State)
}

func TestGateDefaultOffBindsToOwnGenerationAndPersists(t *testing.T) {
	j, path := newJournal(t)
	gen := testBinding().Generation
	h, err := j.Header()
	require.NoError(t, err)
	require.False(t, h.GateOpen())

	other := gen
	other[5] = 1
	require.ErrorIs(t, j.SetGate(true, other), ErrBinding)
	h, _ = j.Header()
	require.False(t, h.GateOpen())

	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 7, []byte("s"), []byte("m")))
	require.NoError(t, j.SetGate(true, gen))
	h, _ = j.Header()
	require.True(t, h.GateOpen())

	j = reopen(t, j, path)
	h, _ = j.Header()
	require.True(t, h.GateOpen())

	require.NoError(t, j.SetGate(false, gen))
	h, _ = j.Header()
	require.False(t, h.GateOpen())
	st, _, err := j.SignedDecision(DecisionVote, 5, 7)
	require.NoError(t, err)
	require.Equal(t, []byte("s"), st)
	m, err := j.Marks(5)
	require.NoError(t, err)
	require.Equal(t, uint64(7), m.Voted)
}

func TestTransferOutFencesAndImportContinuesCustody(t *testing.T) {
	j, path := newJournal(t)
	gen := testBinding().Generation
	h := [32]byte{9}
	require.NoError(t, j.RecordSignedDecision(DecisionVote, 5, 7, []byte("s"), []byte("m")))
	require.NoError(t, j.Raise(5, 7, 6, []byte("qc6")))
	require.NoError(t, j.ReserveProposal(Proposal{Epoch: 5, Round: 8, Hash: h}))
	_, err := j.ReserveRaw(digestOf(1), 5)
	require.NoError(t, err)
	require.NoError(t, j.RecordRaw(digestOf(1), []byte("sig")))
	require.NoError(t, j.SetGate(true, gen))

	dest := homeID(2)
	tr, pkg := transferOut(t, j, dest)
	require.Equal(t, dest, tr.Destination)
	require.NotEqual(t, [32]byte{}, tr.Nonce)

	hdr, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, StateTransferred, hdr.State)
	require.Equal(t, tr, *hdr.Transfer)
	require.False(t, hdr.GateOpen())
	require.ErrorIs(t, j.Usable(), ErrTransferred)
	require.ErrorIs(t, j.RecordSignedDecision(DecisionVote, 5, 9, []byte("s"), []byte("m")), ErrTransferred)
	require.ErrorIs(t, j.Raise(5, 9, 0, nil), ErrTransferred)
	require.ErrorIs(t, j.ReserveProposal(Proposal{Epoch: 5, Round: 9}), ErrTransferred)
	_, err = j.ReserveRaw(digestOf(2), 5)
	require.ErrorIs(t, err, ErrTransferred)
	require.ErrorIs(t, j.SetGate(true, gen), ErrTransferred)
	require.NoError(t, j.Close())
	_, err = Open(path, testBinding(), homeID(1))
	require.ErrorIs(t, err, ErrTransferred)

	newPath := filepath.Join(t.TempDir(), FileName)
	imp, err := Import(pkg, newPath, testBinding(), dest)
	require.NoError(t, err)
	t.Cleanup(func() { _ = imp.Close() })

	ih, err := imp.Header()
	require.NoError(t, err)
	require.Equal(t, ModeReturning, ih.Mode)
	require.Equal(t, StateActive, ih.State)
	require.Equal(t, dest, ih.Home)
	require.Nil(t, ih.Transfer)
	require.NotNil(t, ih.ImportedFrom)
	require.Equal(t, tr, *ih.ImportedFrom)
	require.False(t, ih.GateOpen())
	// Import continues past the fenced session (Import itself ends with an Open, which advances once more).
	require.Greater(t, ih.Session, tr.Session)
	require.NoError(t, imp.Usable())

	st, msg, err := imp.SignedDecision(DecisionVote, 5, 7)
	require.NoError(t, err)
	require.Equal(t, []byte("s"), st)
	require.Equal(t, []byte("m"), msg)
	m, err := imp.Marks(5)
	require.NoError(t, err)
	require.Equal(t, Marks{Voted: 7, QCRound: 6, QC: []byte("qc6")}, m)
	p, err := imp.ProposalReservation()
	require.NoError(t, err)
	require.Equal(t, Proposal{Epoch: 5, Round: 8, Hash: h}, p)
	rec, err := imp.ReserveRaw(digestOf(1), 5)
	require.NoError(t, err)
	require.Equal(t, []byte("sig"), rec)

	// the imported journal reopens under the new home
	require.NoError(t, imp.Close())
	again, err := Open(newPath, testBinding(), dest)
	require.NoError(t, err)
	require.NoError(t, again.Close())
	_, statErr := os.Stat(newPath + ".import")
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestTransferOutDestinationRefusals(t *testing.T) {
	j, _ := newJournal(t)
	var buf bytes.Buffer
	_, err := j.TransferOut(homeID(1), &buf)
	require.ErrorIs(t, err, ErrTransferDestination)
	_, err = j.TransferOut([32]byte{}, &buf)
	require.ErrorIs(t, err, ErrTransferDestination)
	require.Zero(t, buf.Len())
	require.NoError(t, j.Usable()) // refusals do not fence
}

func TestTransferOutResumedWithSameDestinationIsIdempotent(t *testing.T) {
	j, _ := newJournal(t)
	var b1, b2 bytes.Buffer
	t1, err := j.TransferOut(homeID(2), &b1)
	require.NoError(t, err)
	t2, err := j.TransferOut(homeID(2), &b2)
	require.NoError(t, err)
	require.Equal(t, t1, t2)
	require.NotZero(t, b2.Len())

	var b3 bytes.Buffer
	_, err = j.TransferOut(homeID(3), &b3)
	require.ErrorIs(t, err, ErrTransferDestination)
	require.Zero(t, b3.Len())

	// the resumed package is importable
	pkg := filepath.Join(t.TempDir(), "p.db")
	require.NoError(t, os.WriteFile(pkg, b2.Bytes(), 0o600))
	imp, err := Import(pkg, filepath.Join(t.TempDir(), FileName), testBinding(), homeID(2))
	require.NoError(t, err)
	require.NoError(t, imp.Close())
}

func TestImportRefusesCopiedActiveJournal(t *testing.T) {
	j, path := newJournal(t)
	require.NoError(t, j.Close())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	backup := filepath.Join(t.TempDir(), "backup.db")
	require.NoError(t, os.WriteFile(backup, data, 0o600))
	// the original lives on
	j, err = Open(path, testBinding(), homeID(1))
	require.NoError(t, err)
	require.NoError(t, j.Close())

	dst := filepath.Join(t.TempDir(), FileName)
	_, err = Import(backup, dst, testBinding(), homeID(2))
	require.ErrorIs(t, err, ErrNotATransfer)
	require.NoFileExists(t, dst)
	require.NoFileExists(t, dst+".import")
}

func TestImportRefusals(t *testing.T) {
	j, _ := newJournal(t)
	_, pkg := transferOut(t, j, homeID(2))

	t.Run("another home", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), FileName)
		_, err := Import(pkg, dst, testBinding(), homeID(3))
		require.ErrorIs(t, err, ErrTransferDestination)
		require.NoFileExists(t, dst)
		require.NoFileExists(t, dst+".import")
	})
	t.Run("another binding", func(t *testing.T) {
		b := testBinding()
		b.NodeID = "other"
		dst := filepath.Join(t.TempDir(), FileName)
		_, err := Import(pkg, dst, b, homeID(2))
		require.ErrorIs(t, err, ErrBinding)
		require.NoFileExists(t, dst)
		require.NoFileExists(t, dst+".import")
	})
	t.Run("path exists", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), FileName)
		require.NoError(t, os.WriteFile(dst, []byte("keep"), 0o600))
		_, err := Import(pkg, dst, testBinding(), homeID(2))
		require.ErrorIs(t, err, ErrExists)
		got, err := os.ReadFile(dst)
		require.NoError(t, err)
		require.Equal(t, []byte("keep"), got)
	})
	t.Run("garbage package", func(t *testing.T) {
		garbage := filepath.Join(t.TempDir(), "garbage.db")
		require.NoError(t, os.WriteFile(garbage, bytes.Repeat([]byte("garbage!"), 2048), 0o600))
		dst := filepath.Join(t.TempDir(), FileName)
		_, err := Import(garbage, dst, testBinding(), homeID(2))
		require.Error(t, err)
		require.NoFileExists(t, dst)
		require.NoFileExists(t, dst+".import")
	})
	t.Run("missing package", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), FileName)
		_, err := Import(filepath.Join(t.TempDir(), "nope.db"), dst, testBinding(), homeID(2))
		require.Error(t, err)
		require.NoFileExists(t, dst)
	})
}

func TestImportIntoTwoHomesOnlyDestinationSucceeds(t *testing.T) {
	j, _ := newJournal(t)
	homeA, homeB := homeID(2), homeID(3)
	_, pkg := transferOut(t, j, homeA)

	_, err := Import(pkg, filepath.Join(t.TempDir(), FileName), testBinding(), homeB)
	require.ErrorIs(t, err, ErrTransferDestination)

	imp, err := Import(pkg, filepath.Join(t.TempDir(), FileName), testBinding(), homeA)
	require.NoError(t, err)
	require.NoError(t, imp.Close())
}

func TestBuildTransferThenImport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "built.db")
	src, dest := homeID(1), homeID(2)
	h := [32]byte{4}
	st := SigningState{
		Epoch:    3,
		Marks:    Marks{Voted: 10, QCRound: 9, QC: []byte("qc9")},
		Proposal: Proposal{Epoch: 3, Round: 11, Hash: h},
		Decisions: []Decision{
			{Kind: DecisionVote, Epoch: 3, Round: 10, Statement: []byte("s10"), Message: []byte("m10")},
			{Kind: DecisionTimeout, Epoch: 3, Round: 12, Statement: []byte("t12"), Message: []byte("mt12")},
		},
	}
	tr, err := BuildTransfer(path, testBinding(), src, st, dest)
	require.NoError(t, err)
	require.Equal(t, dest, tr.Destination)

	_, err = BuildTransfer(path, testBinding(), src, st, dest)
	require.ErrorIs(t, err, ErrExists)
	require.FileExists(t, path)
	_, err = BuildTransfer(filepath.Join(dir, "x.db"), testBinding(), src, st, src)
	require.ErrorIs(t, err, ErrTransferDestination)
	_, err = BuildTransfer(filepath.Join(dir, "y.db"), testBinding(), src, st, [32]byte{})
	require.ErrorIs(t, err, ErrTransferDestination)
	require.NoFileExists(t, filepath.Join(dir, "x.db"))
	require.NoFileExists(t, filepath.Join(dir, "y.db"))

	imp, err := Import(path, filepath.Join(dir, FileName), testBinding(), dest)
	require.NoError(t, err)
	t.Cleanup(func() { _ = imp.Close() })

	hdr, err := imp.Header()
	require.NoError(t, err)
	require.Equal(t, ModeReturning, hdr.Mode)
	require.Equal(t, uint64(3), hdr.AdmittedEpoch)
	require.Equal(t, tr, *hdr.ImportedFrom)

	m, err := imp.Marks(3)
	require.NoError(t, err)
	require.Equal(t, uint64(12), m.Voted)
	require.Equal(t, uint64(9), m.QCRound)
	require.Equal(t, []byte("qc9"), m.QC)
	p, err := imp.ProposalReservation()
	require.NoError(t, err)
	require.Equal(t, st.Proposal, p)
	for _, d := range st.Decisions {
		s, msg, err := imp.SignedDecision(d.Kind, d.Epoch, d.Round)
		require.NoError(t, err)
		require.Equal(t, d.Statement, s)
		require.Equal(t, d.Message, msg)
	}
	// the imported state is enforced
	require.ErrorIs(t, imp.RecordSignedDecision(DecisionVote, 3, 12, []byte("v12"), []byte("m")), ErrBelowMark)
	require.ErrorIs(t, imp.ReserveProposal(Proposal{Epoch: 3, Round: 11}), ErrProposalReserved)
}
