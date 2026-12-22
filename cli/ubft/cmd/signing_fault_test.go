package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types/hex"
	"go.etcd.io/bbolt"

	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// memoryBinding is a signing database's side of the record binding.
type memoryBinding struct {
	mu    sync.Mutex
	id    []byte
	bound []byte
}

func newMemoryBinding() *memoryBinding {
	return &memoryBinding{id: []byte("signing-store-identity-0123456789")}
}

func (m *memoryBinding) SigningStoreID() ([]byte, error) { return m.id, nil }
func (m *memoryBinding) SigningFaultBinding() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.bound), nil
}
func (m *memoryBinding) BindSigningFaults(id []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bound != nil && !bytes.Equal(m.bound, id) {
		return errors.New("bound to another record")
	}
	m.bound = bytes.Clone(id)
	return nil
}

// faultHome is a signing database and its record path.
type faultHome struct {
	path  string
	store *memoryBinding
}

func newFaultHome(t *testing.T) *faultHome {
	return &faultHome{path: filepath.Join(t.TempDir(), "rootchain.db.signing-faults.jsonl"), store: newMemoryBinding()}
}

// open is a start's reading of the record: a new process, bound to the same signing database.
func (h *faultHome) open(t *testing.T) *signingFaultLog {
	t.Helper()
	l, err := openSigningFaultLog(h.path, h.store)
	require.NoError(t, err)
	return l
}

// recordFault records a conflict for this root's key.
func recordFault(t *testing.T, log *signingFaultLog, f rootSigningFault) rootSigningFault {
	t.Helper()
	if f.Key == "" {
		f.Key = "02aa"
	}
	if f.Evidence == "" {
		f.Evidence = fmt.Sprintf("conflict at %d/%d", f.Epoch, f.Round)
	}
	rec, err := log.Record(f)
	require.NoError(t, err)
	return rec
}

// restoreFaultPoll makes the fence look for a clear quickly and puts the interval back afterwards.
func restoreFaultPoll(t *testing.T) func() {
	t.Helper()
	previous := signingFaultWait
	signingFaultWait = 5 * time.Millisecond
	return func() { signingFaultWait = previous }
}

// A conflict is durable: it is in the record before anything acts on it, it survives a restart, it is cleared only with the reviewed id and a
// reason, and the clear is kept beside the conflict.
func TestAConfirmedConflictIsDurableAndOnlyAnOperatorClearsIt(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	f := recordFault(t, log, rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 41, Ours: "aa", Theirs: "bb"})
	require.NotEmpty(t, f.ID)

	again, err := log.Record(rootSigningFault{Key: f.Key, Kind: f.Kind, Epoch: 2, Round: 41, Ours: "aa", Theirs: "bb", Evidence: f.Evidence})
	require.NoError(t, err)
	require.Equal(t, f.ID, again.ID, "the same conflict is recorded once")

	active, err := h.open(t).Active()
	require.NoError(t, err, "a restart reads the same record")
	require.NotNil(t, active)
	require.Equal(t, f.ID, active.ID)

	require.Error(t, log.Clear("", "no id", time.Now()), "a clear names the conflict that was reviewed")
	require.Error(t, log.Clear(f.ID, "", time.Now()), "and says why")
	require.ErrorIs(t, log.Clear("another", "wrong id", time.Now()), ErrNoSigningFault)
	require.NoError(t, log.Clear(f.ID, "re-provisioned from the operator's records", time.Now()))
	require.ErrorIs(t, log.Clear(f.ID, "twice", time.Now()), ErrNoSigningFault)

	active, err = h.open(t).Active()
	require.NoError(t, err)
	require.Nil(t, active)
	raw, err := os.ReadFile(log.Path())
	require.NoError(t, err)
	require.Len(t, bytes.Split(bytes.TrimSpace(raw), []byte("\n")), 3, "the header, the conflict and its clear")
}

// A publication is a whole new file renamed over the record: no temporary file is left behind and a reader never sees a partial one.
func TestAPublicationIsAWholeFile(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
	before, err := os.Stat(log.Path())
	require.NoError(t, err)
	recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 8})
	after, err := os.Stat(log.Path())
	require.NoError(t, err)
	require.False(t, os.SameFile(before, after), "the record is replaced, never written in place")
	entries, err := os.ReadDir(filepath.Dir(log.Path()))
	require.NoError(t, err)
	for _, e := range entries {
		require.NotContains(t, e.Name(), ".tmp-", "no temporary file stays behind")
	}
}

// A reader takes the record's lock: while a writer holds it, a reader waits, and a reader that cannot get it reports an error, never "no conflict".
// A clear is therefore visible only once its publication is complete.
func TestAReaderWaitsForAPublicationInFlight(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	f := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})

	previous := signingFaultLockWait
	signingFaultLockWait = 50 * time.Millisecond
	defer func() { signingFaultLockWait = previous }()
	unlock, err := log.lock(syscall.LOCK_EX) // a publication in flight
	require.NoError(t, err)
	reader := h.open(t)
	_, err = reader.ActiveAll()
	require.ErrorIs(t, err, ErrSigningFaultRecord, "a reader that cannot get the lock does not read the record as clear")
	require.Error(t, (&signingGate{faults: reader}).Refusal(1), "and the gate refuses meanwhile")
	unlock()
	active, err := reader.ActiveAll()
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, f.ID, active[0].ID)
}

// Every line of the record is read: a malformed line anywhere -- the last one included -- is a record that cannot be used, never one to skip.
func TestAMalformedLineIsNeverSkipped(t *testing.T) {
	for name, tail := range map[string]string{
		"a truncated last line":       `{"id":"x","key":`,
		"a line that is not a record": "garbage",
	} {
		t.Run(name, func(t *testing.T) {
			h := newFaultHome(t)
			log := h.open(t)
			f := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
			require.NoError(t, log.Clear(f.ID, "fine", time.Now()))
			raw, err := os.ReadFile(log.Path())
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(log.Path(), append(raw, []byte(tail+"\n")...), 0o600))
			_, err = h.open(t).Active()
			require.ErrorIs(t, err, ErrSigningFaultRecord)
		})
	}
}

// A clear releases exactly the conflict it names, with its binding: another conflict stays active, and a clear line whose key, slot or statements
// differ from the conflict's is a corrupt record.
func TestAClearReleasesOnlyItsOwnConflict(t *testing.T) {
	defer restoreFaultPoll(t)()
	h := newFaultHome(t)
	log := h.open(t)
	a := recordFault(t, log, rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 7, Ours: "01", Theirs: "02"})
	b := recordFault(t, log, rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 8, Ours: "03", Theirs: "04"})
	require.NotEqual(t, a.ID, b.ID, "a second conflict is recorded beside the first, never hidden by it")

	gate := newSigningGate(log)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- gate.awaitNoFault(ctx, slog.New(slog.DiscardHandler), "02aa") }()
	require.NoError(t, log.Clear(a.ID, "reviewed", time.Now()))
	select {
	case err := <-done:
		t.Fatalf("the wait ended with %v while conflict %s is still active", err, b.ID)
	case <-time.After(80 * time.Millisecond):
	}
	active, err := log.ActiveAll()
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, b.ID, active[0].ID, "the whole record is evaluated again after a clear")
	require.NoError(t, log.Clear(b.ID, "reviewed", time.Now()))
	require.NoError(t, <-done)

	// a clear line that names the conflict's id with another binding is not a clear of it
	h2 := newFaultHome(t)
	log2 := h2.open(t)
	c := recordFault(t, log2, rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 9, Ours: "05", Theirs: "06"})
	forged := c
	forged.Round, forged.Cleared, forged.ClearedReason = 10, ptrTime(time.Now()), "forged"
	appendLine(t, log2.Path(), forged)
	_, err = h2.open(t).Active()
	require.ErrorIs(t, err, ErrSigningFaultRecord)
}

// The record follows the signing database: a record that is gone, replaced by another, or belongs to another signing database is not a clearance.
// A record whose binding a crash cut short is bound at the next start.
func TestTheRecordIsBoundToTheSigningDatabase(t *testing.T) {
	t.Run("gone", func(t *testing.T) {
		h := newFaultHome(t)
		recordFault(t, h.open(t), rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
		require.NotNil(t, h.store.bound, "the database names the record once it holds a conflict")
		require.NoError(t, os.Remove(h.path))
		_, err := h.open(t).Active()
		require.ErrorIs(t, err, ErrSigningFaultRecord, "deleting the record is not a clearance")
		require.Error(t, newSigningGate(h.open(t)).Refusal(1))
	})
	t.Run("replaced", func(t *testing.T) {
		h := newFaultHome(t)
		recordFault(t, h.open(t), rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
		other := &faultHome{path: filepath.Join(t.TempDir(), "other.jsonl"), store: h.store}
		other.store = newMemoryBinding()
		f := recordFault(t, other.open(t), rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
		require.NoError(t, other.open(t).Clear(f.ID, "cleared elsewhere", time.Now()))
		raw, err := os.ReadFile(other.path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(h.path, raw, 0o600)) // a cleared record of another home copied over this one
		_, err = h.open(t).Active()
		require.ErrorIs(t, err, ErrSigningFaultRecord)
	})
	t.Run("another signing database", func(t *testing.T) {
		h := newFaultHome(t)
		recordFault(t, h.open(t), rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
		restored := &faultHome{path: h.path, store: newMemoryBinding()}
		restored.store.id = []byte("another-signing-store")
		_, err := restored.open(t).Active()
		require.ErrorIs(t, err, ErrSigningFaultRecord)
	})
	t.Run("a binding cut short", func(t *testing.T) {
		h := newFaultHome(t)
		recordFault(t, h.open(t), rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
		h.store.bound = nil // the record was published, the crash came before the database named it
		active, err := h.open(t).Active()
		require.NoError(t, err)
		require.NotNil(t, active)
		require.NotNil(t, h.store.bound, "the next start completes the binding")
	})
}

// The real signing database keeps the binding, and the operator's command reads the record beside it without opening the database.
func TestTheRecordIsBesideTheSigningDatabase(t *testing.T) {
	rootPath := filepath.Join(t.TempDir(), "rootchain.db")
	db, err := storage.OpenRootBoltStorage(rootPath)
	require.NoError(t, err)
	defer db.Close()
	log, err := openSigningFaultLog(storage.SigningFaultsPath(rootPath), db)
	require.NoError(t, err)
	f := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
	bound, err := db.SigningFaultBinding()
	require.NoError(t, err)
	require.NotNil(t, bound)

	operator, err := openSigningFaultLog(storage.SigningFaultsPath(rootPath), nil)
	require.NoError(t, err)
	active, err := operator.Active()
	require.NoError(t, err)
	require.Equal(t, f.ID, active.ID)
	require.NoError(t, operator.Clear(f.ID, "reviewed", time.Now()))
	active, err = log.Active()
	require.NoError(t, err)
	require.Nil(t, active, "the running root sees the operator's clear")
}

// The operator's command needs the reviewed id to clear.
func TestTheSigningFaultCommandNeedsTheReviewedID(t *testing.T) {
	home := t.TempDir()
	cmd := rootSigningFaultCmd(&baseFlags{HomeDir: home})
	cmd.SetArgs([]string{"--clear", "--reason", "fine"})
	require.ErrorContains(t, cmd.Execute(), "--id")
	cmd = rootSigningFaultCmd(&baseFlags{HomeDir: home})
	cmd.SetArgs([]string{})
	require.NoError(t, cmd.Execute(), "showing a record that does not exist is fine")
}

// Concurrent writers never lose a conflict: every one is in the record.
func TestConcurrentWritersKeepEveryConflict(t *testing.T) {
	h := newFaultHome(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := h.open(t).Record(rootSigningFault{Key: "02aa", Kind: "retained state", Epoch: 2, Round: uint64(i), Evidence: fmt.Sprint(i)})
			require.NoError(t, err)
		}(i)
	}
	wg.Wait()
	active, err := h.open(t).ActiveAll()
	require.NoError(t, err)
	require.Len(t, active, 8)
}

// The gate refuses every signature while a conflict is recorded, while the record cannot be read, and while a temporary hold stands; the consensus
// key every other component holds asks the same gate.
func TestTheGateFencesEverySigner(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	gate := newSigningGate(log)
	key, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	signer := gate.signer(key)
	require.Nil(t, gate.signer(nil), "a root without a key stays without one")

	_, err = signer.SignBytes([]byte("readiness"))
	require.NoError(t, err)

	gate.Hold(holdResume, "waiting for a peer")
	require.ErrorIs(t, gate.Refusal(2), ErrSigningHeld)
	require.ErrorIs(t, gate.Refusal(2), consensus.ErrSigningUnavailable)
	_, err = signer.SignBytes([]byte("readiness"))
	require.ErrorIs(t, err, ErrSigningHeld, "the VR member's readiness is held like a vote")
	_, err = signer.SignHash(make([]byte, 32))
	require.ErrorIs(t, err, ErrSigningHeld)
	_, err = signer.Verifier()
	require.NoError(t, err, "the public key passes")
	require.Equal(t, map[string]string{holdResume: "waiting for a peer"}, gate.Holds())
	gate.Release(holdResume)
	require.NoError(t, gate.Refusal(2))

	f := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
	require.ErrorIs(t, gate.Refusal(2), ErrSigningFenced)
	require.ErrorIs(t, gate.Refusal(2), consensus.ErrSigningConflict)
	_, err = signer.SignBytes([]byte("commitment"))
	require.ErrorIs(t, err, ErrSigningFenced)
	require.NoError(t, h.open(t).Clear(f.ID, "reviewed", time.Now()))
	require.NoError(t, gate.Refusal(2), "another process's clear is seen")

	require.NoError(t, os.WriteFile(log.Path(), []byte("not a record\n"), 0o600))
	require.ErrorIs(t, gate.Refusal(2), ErrSigningFenced)
	require.ErrorIs(t, gate.Refusal(2), consensus.ErrSigningUnavailable, "a record that cannot be read is no clearance")
	require.Error(t, (*signingGate)(nil).Refusal(2))
}

// fakeSigningState is this root's retained signing state as the start sees it.
type fakeSigningState struct {
	mu         sync.Mutex
	key        string
	continuity error
	conflict   error
	highest    uint64
	epoch      uint64
	round      uint64
	checked    int
}

func (f *fakeSigningState) CheckSigningContinuity() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checked++
	return f.continuity
}

func (f *fakeSigningState) setContinuity(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.continuity = err
}

func (f *fakeSigningState) SigningConflict(*drctypes.QuorumCert) error { return f.conflict }
func (f *fakeSigningState) HighestSignedRound() uint64                 { return f.highest }
func (f *fakeSigningState) CommittedPosition() (uint64, uint64)        { return f.epoch, f.round }
func (f *fakeSigningState) SigningKey() string                         { return f.key }
func (f *fakeSigningState) SigningEvidence(*drctypes.QuorumCert) (string, string) {
	return "ours", "theirs"
}

// A retained state that cannot be read yet does not hold the start -- a healthy node with nothing to install needs no wait -- but it holds every
// signature until a read succeeds.
func TestAStateThatCannotBeReadHoldsSignaturesNotTheStart(t *testing.T) {
	h := newFaultHome(t)
	gate := newSigningGate(h.open(t))
	state := &fakeSigningState{key: "02aa", continuity: consensus.ErrSigningUnavailable}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, checkRetainedAtStart(ctx, slog.New(slog.DiscardHandler), state, gate), "the start goes on")
	require.ErrorIs(t, gate.Refusal(1), ErrSigningHeld, "and signs nothing")
	state.setContinuity(nil)
	require.Eventually(t, func() bool { return gate.Refusal(1) == nil }, 5*time.Second, 20*time.Millisecond, "the retried read releases the hold")
}

// A retained state that contradicts itself is recorded and the start waits for the operator; once this very conflict is cleared, the same state does
// not fence the root again.
func TestARetainedStateConflictIsRecordedAndHoldsTheStart(t *testing.T) {
	defer restoreFaultPoll(t)()
	h := newFaultHome(t)
	log := h.open(t)
	gate := newSigningGate(log)
	state := &fakeSigningState{key: "02aa", continuity: fmt.Errorf("%w: the retained vote is above the mark", consensus.ErrSigningConflict), epoch: 2, round: 9}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- checkRetainedAtStart(ctx, slog.New(slog.DiscardHandler), state, gate) }()
	var f *rootSigningFault
	require.Eventually(t, func() bool {
		var err error
		f, err = log.Active()
		return err == nil && f != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, "02aa", f.Key)
	require.Equal(t, "retained state", f.Kind)
	require.ErrorIs(t, gate.Refusal(2), ErrSigningFenced)
	require.NoError(t, h.open(t).Clear(f.ID, "the home is the original one", time.Now()))
	require.NoError(t, <-done)
	require.NoError(t, gate.Refusal(2))

	// the next start: the same conflict was decided, so it does not fence again
	require.NoError(t, checkRetainedAtStart(context.Background(), slog.New(slog.DiscardHandler), state, newSigningGate(h.open(t))))
}

// q3activeBundleWithCertificate is an activation of epoch whose checkpoint carries a peer certificate of the epoch before it, for round.
func q3activeBundleWithCertificate(epoch, round uint64) q3active.Bundle {
	return bundleWithCertificate(&drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: epoch - 1, RoundNumber: round},
		Signatures: map[string]hex.Bytes{"node1": {0x01}}})
}

// q3activeBundleEmpty is a bundle that carries no certificate at all.
func q3activeBundleEmpty() q3active.Bundle { return q3active.Bundle{} }

// appendLine writes one record line after the others, as a hand edit would.
func appendLine(t *testing.T, path string, rec rootSigningFault) {
	t.Helper()
	line, err := json.Marshal(rec)
	require.NoError(t, err)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	require.NoError(t, err)
	_, err = f.Write(append(line, '\n'))
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func ptrTime(t time.Time) *time.Time { return &t }

// A clearance is a judgment about one conflict. The same conflict -- the same certificate against the same retained state -- does not fence the root
// again, or a cleared root could never start; a conflict whose evidence differs does.
func TestAClearedConflictDoesNotFenceTheRootAgain(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	gate := newSigningGate(log)
	state := &fakeSigningState{key: "02aa", conflict: consensus.ErrSigningConflict}
	installation := bundleWithCertificate(newSlotCertificate(2, 7))

	require.ErrorIs(t, refuseContradictingActivation(state, gate, installation), ErrSigningFenced)
	active, err := log.Active()
	require.NoError(t, err)
	require.NotNil(t, active)
	require.NoError(t, log.Clear(active.ID, "this home is the original one", time.Now()))

	// the retained state still contradicts the same certificate, but the operator has decided: the switch is admitted, now and later
	require.NoError(t, refuseContradictingActivation(state, gate, installation))
	require.NoError(t, refuseContradictingActivation(state, gate, installation))

	// another certificate at another slot is another conflict: it fences the root again and waits for its own clearance
	require.ErrorIs(t, refuseContradictingActivation(state, gate, bundleWithCertificate(newSlotCertificate(2, 8))), ErrSigningFenced)
	active, err = log.Active()
	require.NoError(t, err)
	require.NotNil(t, active, "the new conflict is recorded")
	require.EqualValues(t, 8, active.Round)
	require.EqualValues(t, 2, active.Epoch, "the slot is the certificate's own epoch")
}

// An operator's clearance predating indexed corruption evidence is a judgment
// about the original evidence. The changed evidence needs its own review.
func TestGenericCorruptionClearanceDoesNotClearIndexedEvidence(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	gate := newSigningGate(log)
	state := &fakeSigningState{key: "02aa", conflict: fmt.Errorf("%w: %v", consensus.ErrSigningConflict, storage.ErrCorruptDecision)}
	installation := bundleWithCertificate(newSlotCertificate(2, 7))
	require.ErrorIs(t, refuseContradictingActivation(state, gate, installation), ErrSigningFenced)
	active, err := log.Active()
	require.NoError(t, err)
	require.NotNil(t, active)
	require.NoError(t, log.Clear(active.ID, "reviewed original framing error", time.Now()))
	require.NoError(t, refuseContradictingActivation(state, gate, installation))
	state.conflict = fmt.Errorf("%w: the decision of epoch 2 round 7: %v", consensus.ErrSigningConflict, storage.ErrCorruptDecision)
	require.ErrorIs(t, refuseContradictingActivation(state, gate, installation), ErrSigningFenced)
	indexed, err := log.Active()
	require.NoError(t, err)
	require.NotNil(t, indexed)
	require.NotEqual(t, active.ID, indexed.ID)
	require.Equal(t, active.Round, indexed.Round)
	require.Equal(t, active.Epoch, indexed.Epoch)
	require.Contains(t, indexed.Evidence, "the decision of epoch 2 round 7")
}

// failFaultSync makes every directory sync of the record fail while fail returns true, and puts the real one back afterwards.
func failFaultSync(t *testing.T, fail func() bool) {
	t.Helper()
	previous := faultSyncDir
	faultSyncDir = func(dir string) error {
		if fail() {
			return errors.New("injected directory sync failure")
		}
		return previous(dir)
	}
	t.Cleanup(func() { faultSyncDir = previous })
}

// A writer that stopped between its rename and its directory sync left a publication that may not survive a crash, and released the lock with it.
// A reader completes the sync under the lock before it acts on the content, and one that cannot reads nothing: the gate refuses (#1611).
func TestAnInterruptedPublicationIsCompletedByItsReader(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	f := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})

	// the operator's clear, published by a writer that died after the rename: the new file is visible, its directory entry not synced
	raw, err := os.ReadFile(log.Path())
	require.NoError(t, err)
	cleared := f
	now := time.Now().UTC()
	cleared.At, cleared.Cleared, cleared.ClearedReason = now, &now, "reviewed"
	line, err := json.Marshal(cleared)
	require.NoError(t, err)
	tmp := log.Path() + ".tmp-crashed"
	require.NoError(t, os.WriteFile(tmp, append(raw, append(line, '\n')...), 0o600))
	require.NoError(t, os.Rename(tmp, log.Path()))

	var failing sync.Mutex
	broken := true
	failFaultSync(t, func() bool { failing.Lock(); defer failing.Unlock(); return broken })
	reader := h.open(t)
	_, err = reader.ActiveAll()
	require.ErrorIs(t, err, ErrSigningFaultRecord, "a publication whose durability the reader cannot complete is not read as a clear")
	gate := newSigningGate(reader)
	require.ErrorIs(t, gate.Refusal(2), consensus.ErrSigningUnavailable)
	require.Error(t, gate.settled(), "and nothing is installed on it")

	failing.Lock()
	broken = false
	failing.Unlock()
	active, err := reader.ActiveAll()
	require.NoError(t, err)
	require.Empty(t, active, "synced by the reader, the clear stands")
	require.NoError(t, gate.Refusal(2))
}

// A confirmed conflict whose write fails is latched before the write and fences at once; the write is retried until it succeeds, and no later
// clean comparison releases the root meanwhile. A write that fails after its rename restores the previous record, and says so when that fails too.
func TestAFailedFaultWriteIsLatchedAndRetried(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	var mu sync.Mutex
	broken := true
	failFaultSync(t, func() bool { mu.Lock(); defer mu.Unlock(); return broken })
	gate := newSigningGate(log)
	gate.retry = installRetry{first: time.Millisecond, max: 5 * time.Millisecond}
	gate.Hold(holdResume, "a restart into epoch 2")
	state := &fakeSigningState{key: "02aa", highest: 9, epoch: 1, round: 7}
	report := resumeReport(discard(), state, gate)

	conflict := fmt.Errorf("%w: our vote at 1/41 differs", consensus.ErrSigningConflict)
	require.True(t, report(consensus.ResumeEvidence{Epoch: 1, Certificate: newSlotCertificate(1, 41), Err: conflict}), "the check is decided")
	require.Len(t, gate.Latched(), 1, "the conflict is latched although its write failed")
	require.ErrorIs(t, gate.Refusal(1), consensus.ErrSigningConflict)
	require.ErrorIs(t, gatedSigner{gate: gate}.SigningAdmitted(), consensus.ErrSigningConflict)
	require.True(t, report(consensus.ResumeEvidence{Epoch: 1, Certificates: []*drctypes.QuorumCert{newSlotCertificate(1, 42)}}))
	require.NotContains(t, gate.Holds(), holdResume)
	require.ErrorIs(t, gate.Refusal(1), consensus.ErrSigningConflict, "a later clean comparison does not release a latched conflict")
	require.ErrorIs(t, refuseContradictingActivation(&fakeSigningState{key: "02aa"}, gate, q3activeBundleWithCertificate(2, 50)), ErrSigningFenced,
		"and no activation is installed on it")
	status := fencedStatusOf(gate)
	require.True(t, status.Fenced)
	require.Len(t, status.SigningFaults, 1, "the status reports the latched conflict")

	mu.Lock()
	broken = false
	mu.Unlock()
	require.Eventually(t, func() bool { return len(gate.Latched()) == 0 }, 5*time.Second, 5*time.Millisecond, "the retried write succeeds")
	active, err := h.open(t).ActiveAll()
	require.NoError(t, err)
	require.Len(t, active, 1, "the conflict is in the record")
	require.EqualValues(t, 41, active[0].Round)
	require.ErrorIs(t, gate.Refusal(1), consensus.ErrSigningConflict, "and the record fences from now on")

	// a publication that fails after its rename puts the previous record back; when that fails as well, the error says so
	calls := 0
	failFaultSync(t, func() bool { mu.Lock(); defer mu.Unlock(); calls++; return calls > 1 })
	_, err = log.Record(rootSigningFault{Key: "02aa", Kind: "retained state", Epoch: 3, Round: 1, Evidence: "x"})
	require.ErrorIs(t, err, ErrSigningFaultRecord)
	require.ErrorContains(t, err, "restoring the previous record failed as well")
}

// The hand-over from a temporary hold to a confirmed conflict is atomic for every reading of the gate (#1611 round 4): a retained-state read that
// confirms a conflict latches it and then releases its hold, and a reading that read the record before the conflict and the holds after the
// release would see a clean record and no hold. The transition is driven deterministically between a reading's record read and its check, for
// a signature and for an installation, with the conflict's write succeeding and failing.
func TestTheHandOverFromAHoldToAConflictIsAtomic(t *testing.T) {
	for _, written := range []bool{true, false} {
		for _, reading := range []string{"signing", "installation"} {
			t.Run(fmt.Sprintf("%s, written %v", reading, written), func(t *testing.T) {
				h := newFaultHome(t)
				gate := newSigningGate(h.open(t))
				gate.retry = installRetry{first: time.Millisecond, max: 5 * time.Millisecond}
				var mu sync.Mutex
				broken := false
				failFaultSync(t, func() bool { mu.Lock(); defer mu.Unlock(); return broken })
				gate.Hold(holdRetainedState, "not read yet")
				state := &fakeSigningState{key: "02aa", continuity: fmt.Errorf("%w: the retained vote is above the mark", consensus.ErrSigningConflict),
					epoch: 2, round: 9}
				var once sync.Once
				gate.afterRecordRead = func() {
					once.Do(func() {
						mu.Lock()
						broken = !written
						mu.Unlock()
						settled, err := settleRetained(discard(), state, gate)
						require.NoError(t, err)
						require.True(t, settled)
					})
				}
				var err error
				if reading == "signing" {
					err = gate.Refusal(2)
				} else {
					err = gate.settled()
				}
				require.NotContains(t, gate.Holds(), holdRetainedState, "the transition happened during the reading")
				require.ErrorIs(t, err, consensus.ErrSigningConflict, "the reading sees the conflict, never the clean record and the empty holds together")
				require.Equal(t, !written, len(gate.Latched()) == 1)

				mu.Lock()
				broken = false
				mu.Unlock()
				require.Eventually(t, func() bool { return len(gate.Latched()) == 0 }, 5*time.Second, 5*time.Millisecond)
				require.ErrorIs(t, gate.Refusal(2), consensus.ErrSigningConflict)
			})
		}
	}
}

func TestSigningScrubFencesOnHistoricalCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := storage.NewBoltStorage(path, storage.WithNoSync())
	require.NoError(t, err)
	_, err = db.RecordSignedDecision(storage.DecisionVote, 1, 3, []byte{1}, []byte{2})
	require.NoError(t, err)
	require.NoError(t, db.SetHighestVotedRound(6))
	require.NoError(t, db.Close())
	key := binary.BigEndian.AppendUint64([]byte{byte(storage.DecisionVote)}, 1)
	key = binary.BigEndian.AppendUint64(key, 3)
	raw, err := bbolt.Open(path, 0600, nil)
	require.NoError(t, err)
	require.NoError(t, raw.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte("decisions")).Put(key, []byte{1}) }))
	require.NoError(t, raw.Close())
	db, err = storage.NewBoltStorage(path, storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	_, err = db.PeekSigningSummary(true)
	require.NoError(t, err, "startup reads only the voted mark")
	faults := newFaultHome(t).open(t)
	gate := newSigningGate(faults)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	gated := gate.signer(signer)
	_, err = gated.SignBytes([]byte("before scrub"))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	defer func() { cancel(); require.NoError(t, <-done) }()
	go func() {
		done <- scrubSigningHistory(ctx, slog.New(slog.DiscardHandler), &fakeSigningState{key: "02aa"}, gate, db.ScrubSigningDecisions, 5*time.Millisecond)
	}()
	require.Eventually(t, func() bool { return errors.Is(gate.Refusal(1), ErrSigningFenced) }, time.Second, time.Millisecond)
	_, err = gated.SignBytes([]byte("after scrub"))
	require.ErrorIs(t, err, ErrSigningFenced)
	require.ErrorIs(t, gated.(gatedSigner).SigningAdmitted(), ErrSigningFenced, "retransmissions use the same gate")
	require.Eventually(t, func() bool {
		fault, err := faults.Active()
		return err == nil && fault != nil && fault.Epoch == 1 && fault.Round == 3 && bytes.Contains([]byte(fault.Evidence), []byte(fmt.Sprintf("%x", key)))
	}, time.Second, time.Millisecond)
}

func TestSigningScrubHoldsOnUnavailableRead(t *testing.T) {
	gate := newSigningGate(newFaultHome(t).open(t))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	retry := make(chan struct{})
	defer func() { cancel(); require.NoError(t, <-done) }()
	calls := 0
	go func() {
		done <- scrubSigningHistory(ctx, slog.New(slog.DiscardHandler), &fakeSigningState{key: "02aa"}, gate, func(after []byte, _ int) ([]byte, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("unavailable")
			}
			select {
			case <-retry:
			case <-ctx.Done():
			}
			return nil, nil
		}, 5*time.Millisecond)
	}()
	require.Eventually(t, func() bool { return errors.Is(gate.Refusal(1), ErrSigningHeld) }, time.Second, time.Millisecond)
	close(retry)
	require.Eventually(t, func() bool { return gate.Refusal(1) == nil }, time.Second, time.Millisecond)
}
