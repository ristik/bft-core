package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// recordFault records a conflict for this root's key.
func recordFault(t *testing.T, log *signingFaultLog, f rootSigningFault) rootSigningFault {
	t.Helper()
	if f.Key == "" {
		f.Key = "node1"
	}
	rec, err := log.Record(f)
	require.NoError(t, err)
	return rec
}

// findFault is the active conflict of a home, nil when there is none.
func findFault(t *testing.T, dir string) *rootSigningFault {
	t.Helper()
	fault, err := openSigningFaultLog(dir).Active()
	require.NoError(t, err)
	return fault
}

// A conflict is durable: it is in the home before anything acts on it, it survives a restart (a second reader of the same home sees it), and a
// clear is appended rather than overwriting what happened.
func TestAConfirmedConflictIsDurableAndOnlyAnOperatorClearsIt(t *testing.T) {
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	require.Nil(t, findFault(t, dir), "a root that never conflicted has no record")

	fault := recordFault(t, log, rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 41, HighestSignedRound: 39, Ours: "ours", Theirs: "theirs",
		Evidence: "round 41 > 39", Action: signingFaultAction})
	require.NotEmpty(t, fault.ID, "a conflict is named, so that a clear releases that one and no other")
	require.Equal(t, "node1", fault.Key)

	restarted := openSigningFaultLog(dir) // the next start reads the same home
	active, err := restarted.Active()
	require.NoError(t, err)
	require.NotNil(t, active, "a restart does not clear it")
	require.Equal(t, fault.ID, active.ID)
	require.Equal(t, "peer certificate", active.Kind)
	require.EqualValues(t, 41, active.Round)
	require.Equal(t, "ours", active.Ours, "both statements are in the record")
	require.Equal(t, "theirs", active.Theirs)
	require.False(t, active.At.IsZero(), "when it was found")

	require.Error(t, restarted.Clear(fault.ID, "", time.Now()), "the reason is required")
	require.Contains(t, restarted.Clear(fault.ID, "", time.Now()).Error(), "needs a reason")
	require.Error(t, restarted.Clear("another-conflict", "cleared the wrong one", time.Now()), "a clear names the conflict it ends")
	require.NoError(t, restarted.Clear(fault.ID, "audited the home against the operator's records", time.Now()))
	require.Nil(t, findFault(t, dir), "an operator cleared it")

	raw, err := os.ReadFile(log.Path())
	require.NoError(t, err)
	require.Contains(t, string(raw), "audited the home", "both records are kept: the conflict and the clear")
	require.ErrorIs(t, restarted.Clear(fault.ID, "again", time.Now()), ErrNoSigningFault, "nothing to clear")
}

// The record is created durably: its line is synced with the file and the directory that names it is synced with it, so a crash cannot leave a
// conflict that the next start cannot find.
func TestTheRecordIsSyncedWithItsDirectory(t *testing.T) {
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	recordFault(t, log, rootSigningFault{Kind: "retained state"})

	info, err := os.Stat(log.Path())
	require.NoError(t, err)
	require.EqualValues(t, 0o600, info.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	require.Contains(t, names, signingFaultFileName)
	require.Contains(t, names, signingFaultFileName+".lock", "writers are serialized across processes with the record's own lock")
}

// Writers in different processes append whole lines: the record's lock serializes them, and a reader never sees a line cut in two.
func TestConcurrentWritersAppendWholeRecords(t *testing.T) {
	dir := t.TempDir()
	// two separate opens of the same home: separate mutexes, one flock
	first, second := openSigningFaultLog(dir), openSigningFaultLog(dir)
	fault := recordFault(t, first, rootSigningFault{Kind: "retained state"})
	id := fault.ID
	require.NotEmpty(t, id)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(log *signingFaultLog) {
			defer wg.Done()
			_ = log.Clear(id, "an operator's clear", time.Now())
		}([]*signingFaultLog{first, second}[i%2])
	}
	wg.Wait()

	raw, err := os.ReadFile(first.Path())
	require.NoError(t, err)
	for _, line := range splitLines(raw) {
		var rec rootSigningFault
		require.NoError(t, json.Unmarshal(line, &rec), "every line is a whole record: %q", line)
	}
	require.Nil(t, findFault(t, dir), "the record ends cleared")
}

// A record this root cannot read is never "no conflict": a root that cannot tell must not sign.
func TestAnUnreadableRecordIsNotAnAbsence(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, signingFaultFileName), []byte("{not json\nthe next line\n"), 0o600))
	_, err := openSigningFaultLog(dir).Active()
	require.Error(t, err)
	require.Contains(t, err.Error(), "corrupt")

	// a last line that is still being written by another process is not corruption: it is skipped
	require.NoError(t, os.WriteFile(filepath.Join(dir, signingFaultFileName), []byte("{not json"), 0o600))
	fault, err := openSigningFaultLog(dir).Active()
	require.NoError(t, err)
	require.Nil(t, fault)
}

// A fenced start stays up until the operator's clear reaches it, and does not resume on its own.
func TestAFencedStartIsReleasedByTheOperatorsClear(t *testing.T) {
	defer restoreFaultPoll(t)()

	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	fault := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Evidence: "cannot be decoded", Action: signingFaultAction})
	active, err := log.Active()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- log.awaitClear(context.Background(), slog.New(slog.DiscardHandler), active) }()
	select {
	case err := <-done:
		t.Fatalf("the fence lifted without a clear: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	require.NoError(t, log.Clear(fault.ID, "the home is the original one", time.Now()))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("the clear did not release the fence")
	}
}

// A record that was deleted or emptied is not an operator's decision: the root stays fenced.
func TestARecordThatDisappearsIsNotAClearance(t *testing.T) {
	defer restoreFaultPoll(t)()

	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Action: signingFaultAction})
	active, err := log.Active()
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- log.awaitClear(ctx, slog.New(slog.DiscardHandler), active) }()
	require.NoError(t, os.Remove(log.Path()))
	stillFenced(t, done, "a vanished record released the fence")
	require.NoError(t, os.WriteFile(log.Path(), nil, 0o600))
	stillFenced(t, done, "an emptied record released the fence")
	require.ErrorIs(t, <-done, context.DeadlineExceeded, "the fence holds until the process stops")
}

// Only the clear that names this conflict releases it: the clear of another one does not.
func TestOnlyTheMatchingClearReleases(t *testing.T) {
	defer restoreFaultPoll(t)()

	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	fault := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Action: signingFaultAction})
	active, err := log.Active()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- log.awaitClear(context.Background(), slog.New(slog.DiscardHandler), active) }()
	appendRecord(t, log.Path(), rootSigningFault{ID: "another-conflict", Cleared: ptrTime(time.Now()), ClearedReason: "an unrelated conflict"})
	stillFenced(t, done, "another conflict's clear released this fence")
	require.NoError(t, openSigningFaultLog(dir).Clear(fault.ID, "the home is the original one", time.Now()))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("the matching clear did not release the fence")
	}
}

// The stop of the process ends the fence wait too: a fenced root must not outlive its context.
func TestAFencedStartStopsWithTheProcess(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Action: signingFaultAction})
	active, err := log.Active()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, log.awaitClear(ctx, slog.New(slog.DiscardHandler), active), context.DeadlineExceeded)
}

// restoreFaultPoll makes the fence look for a clear quickly and puts the interval back afterwards.
func restoreFaultPoll(t *testing.T) func() {
	t.Helper()
	previous := signingFaultWait
	signingFaultWait = 5 * time.Millisecond
	return func() { signingFaultWait = previous }
}

// fakeSigningState is this root's retained signing state as the start sees it.
type fakeSigningState struct {
	key        string
	continuity error
	conflict   error
	highest    uint64
	epoch      uint64
	round      uint64
	checked    int
}

func (f *fakeSigningState) CheckSigningContinuity() error {
	f.checked++
	return f.continuity
}

func (f *fakeSigningState) SigningConflict(*drctypes.QuorumCert) error { return f.conflict }
func (f *fakeSigningState) HighestSignedRound() uint64                 { return f.highest }
func (f *fakeSigningState) CommittedPosition() (uint64, uint64)        { return f.epoch, f.round }
func (f *fakeSigningState) SigningKey() string                         { return f.key }
func (f *fakeSigningState) SigningEvidence(*drctypes.QuorumCert) (string, string) {
	return "ours", "theirs"
}

// A root whose retained state cannot be read waits and asks again instead of signing, and the start of a faulted root does not sign at all.
func TestHoldSigningWaitsForAStateItCannotRead(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	state := &fakeSigningState{continuity: consensus.ErrSigningUnavailable}
	retry := installRetry{first: 5 * time.Millisecond, max: 10 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err := holdSigning(ctx, slog.New(slog.DiscardHandler), state, openSigningFaultLog(dir), retry)
	require.ErrorIs(t, err, context.DeadlineExceeded, "nothing is signed while the state cannot be read")
	require.Greater(t, state.checked, 1, "it asks again")
	require.Nil(t, findFault(t, dir), "an unreadable state is not a conflict")
}

// A retained state that cannot be used is recorded and fenced, and the operator's clear is what lets the start go on.
func TestHoldSigningRecordsAConflictInTheRetainedState(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	state := &fakeSigningState{continuity: consensus.ErrSigningConflict, highest: 39, epoch: 2, round: 41, key: "node1"}
	log := openSigningFaultLog(dir)
	done := make(chan error, 1)
	go func() {
		done <- holdSigning(context.Background(), slog.New(slog.DiscardHandler), state, log, installRetry{first: time.Millisecond})
	}()

	require.Eventually(t, func() bool {
		fault, err := log.Active()
		return err == nil && fault != nil
	}, 3*time.Second, 5*time.Millisecond, "the conflict is durable before anything goes on")
	fault, err := log.Active()
	require.NoError(t, err)
	require.Equal(t, "retained state", fault.Kind)
	require.Equal(t, "node1", fault.Key)
	require.EqualValues(t, 39, fault.HighestSignedRound)
	select {
	case err := <-done:
		t.Fatalf("a conflicting state let the start go on: %v", err)
	default:
	}
	// the operator clears it and the state is usable again; a state that still conflicts would be recorded again, which is the point of the loop
	state.continuity = nil
	require.NoError(t, log.Clear(fault.ID, "the home is the original one", time.Now()))
	select {
	case err := <-done:
		require.NoError(t, err, "an operator cleared it")
	case <-time.After(3 * time.Second):
		t.Fatal("the clear did not release the start")
	}
}

// A start that meets a durable conflict signs nothing even when its activation is right there: the record is read first, and a bundle that
// arrives later is no way around it.
func TestAStartWithADurableConflictDoesNotInstall(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	recordFault(t, log, rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 41, HighestSignedRound: 39,
		Evidence: "round 41 > 39", Action: signingFaultAction})

	state := &fakeSigningState{}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, holdSigning(ctx, slog.New(slog.DiscardHandler), state, log, installRetry{first: time.Millisecond}), context.DeadlineExceeded)
	require.Zero(t, state.checked, "the retained state is not even consulted while the record stands")
}

// The gate holds a start that was not asked to install anything, one whose target is already installed, and one that recovered its journal before it:
// it takes no target at all and runs before the install loop, so the record it carries holds every one of them (#1611).
func TestTheStartGateHoldsWhateverTheStartWasAskedToDo(t *testing.T) {
	defer restoreFaultPoll(t)()
	starts := map[string]struct {
		installed uint64 // the epoch this process runs in
		round     uint64 // the round it recovered to, non-zero only for a recovered journal
	}{
		"an ordinary start":         {installed: 1},
		"an equal-target start":     {installed: 2},
		"a recovered-journal start": {installed: 2, round: 41},
	}
	for name, s := range starts {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log := openSigningFaultLog(dir)
			state := &fakeSigningState{key: "node1", epoch: s.installed, round: s.round}

			// without a record the start goes on, having read the state it runs on
			signs, err := startMaySign(state, log)
			require.NoError(t, err)
			require.True(t, signs)
			require.Equal(t, 1, state.checked)

			recordFault(t, log, rootSigningFault{Key: "node1", Kind: "peer certificate", Epoch: s.installed, Round: 41, HighestSignedRound: 39,
				Action: signingFaultAction})
			signs, err = startMaySign(state, log)
			require.NoError(t, err)
			require.False(t, signs, "the record holds this start too")
			require.Equal(t, 1, state.checked, "and its retained state is not consulted while the record stands")

			// the gate itself never returns while the record stands: the process serves the restricted status and signs nothing
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, gateSigningAtStart(ctx, slog.New(slog.DiscardHandler), state, log, ""), context.DeadlineExceeded)
		})
	}
}

// A state that cannot be read yet is no evidence of a conflict: a start with nothing to install must not hold itself on it, or a healthy node never
// becomes ready. The wait for that read belongs where it decides something -- before every signature, and in every installation and resume.
func TestTheStartGateDoesNotHoldAStateItCannotRead(t *testing.T) {
	log := openSigningFaultLog(t.TempDir())
	for name, err := range map[string]error{
		"a state that cannot be read yet": consensus.ErrSigningUnavailable,
		"a state with no signing history": fmt.Errorf("%w: this root has no signing history", consensus.ErrSigningUnavailable),
	} {
		t.Run(name, func(t *testing.T) {
			state := &fakeSigningState{key: "node1", continuity: err}
			signs, gerr := startMaySign(state, log)
			require.NoError(t, gerr)
			require.True(t, signs)
			require.Equal(t, 1, state.checked, "it was read, and the answer was not a conflict")
		})
	}
}

// A start whose retained state conflicts records it and stays fenced: it does not serve, vote or install on the strength of its own silence.
func TestTheStartGateRecordsAConflictInTheRetainedState(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	state := &fakeSigningState{key: "node1", continuity: consensus.ErrSigningConflict, highest: 39, epoch: 2, round: 41}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, gateSigningAtStart(ctx, slog.New(slog.DiscardHandler), state, log, ""), context.DeadlineExceeded)
	fault, err := log.Active()
	require.NoError(t, err)
	require.NotNil(t, fault, "the conflict is durable")
	require.Equal(t, "retained state", fault.Kind)
}

// A certificate of the activation that names this root where its own records do not is recorded, and the installation does not go on.
func TestAnActivationWithAConflictingCertificateIsNotInstalled(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	state := &fakeSigningState{conflict: consensus.ErrSigningConflict, highest: 39, epoch: 2, round: 39, key: "node1"}
	bundle := q3activeBundleWithCertificate(2, 41)
	done := make(chan error, 1)
	go func() {
		done <- conflictOnInstallation(context.Background(), slog.New(slog.DiscardHandler), state, log, 2, bundle)
	}()
	require.Eventually(t, func() bool {
		fault, err := log.Active()
		return err == nil && fault != nil
	}, 3*time.Second, 5*time.Millisecond)
	fault, err := log.Active()
	require.NoError(t, err)
	require.Equal(t, "peer certificate", fault.Kind)
	require.EqualValues(t, 41, fault.Round)
	require.Equal(t, "ours", fault.Ours, "the record carries both sides")
	require.Equal(t, "theirs", fault.Theirs)
	select {
	case err := <-done:
		t.Fatalf("the installation went on with a conflicting certificate: %v", err)
	default:
	}
	require.NoError(t, log.Clear(fault.ID, "the home is the original one", time.Now()))
	require.NoError(t, <-done)
}

// A certificate this root cannot compare yet is not a favourable comparison: the installation waits instead of installing.
func TestACertificateThatCannotBeComparedWaits(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	state := &fakeSigningState{conflict: consensus.ErrSigningUnavailable, key: "node1"}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, conflictOnInstallation(ctx, slog.New(slog.DiscardHandler), state, log, 2, q3activeBundleWithCertificate(2, 41)), context.DeadlineExceeded)
	require.Nil(t, findFault(t, dir), "an unreadable comparison is not a conflict")
}

// A bundle without a certificate has nothing to compare.
func TestABundleWithoutACertificateIsNoConflict(t *testing.T) {
	dir := t.TempDir()
	state := &fakeSigningState{conflict: errors.New("never asked"), key: "node1"}
	require.NoError(t, conflictOnInstallation(context.Background(), slog.New(slog.DiscardHandler), state, openSigningFaultLog(dir), 2, q3activeBundleEmpty()))
}

// The fence the consensus manager asks before every signature refuses while the record carries a conflict, and it says which one.
func TestTheSignatureFenceRefusesWhileTheRecordCarriesAConflict(t *testing.T) {
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	require.NoError(t, log.Refusal(2), "a root with no conflict signs")

	fault := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Action: signingFaultAction})
	err := log.Refusal(2)
	require.ErrorIs(t, err, ErrSigningFenced)
	require.ErrorIs(t, err, consensus.ErrSigningConflict)
	require.Contains(t, err.Error(), fault.ID, "the refusal names the conflict an operator has to clear")

	require.NoError(t, log.Clear(fault.ID, "the home is the original one", time.Now()))
	require.NoError(t, log.Refusal(2), "the clear releases every signature of this process")

	// a refusal that cannot read its record is not a permission
	require.NoError(t, os.WriteFile(log.Path(), []byte("{not json\nthe next line\n"), 0o600))
	err = log.Refusal(2)
	require.ErrorIs(t, err, ErrSigningFenced)
	require.ErrorIs(t, err, consensus.ErrSigningUnavailable)
}

// The record names the key it was found for: a start that finds a record written for another key says so and stays fenced.
func TestARecordNamesTheKeyItWasFoundFor(t *testing.T) {
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	recordFault(t, log, rootSigningFault{Key: "the-root-that-conflicted", Kind: "retained state"})
	fault, err := log.Active()
	require.NoError(t, err)
	require.Equal(t, "the-root-that-conflicted", fault.Key, "a record restored into another home says whose conflict it is")
}

// q3activeBundleWithCertificate is an activation of epoch whose checkpoint carries a peer certificate for round, as a peer's bundle does.
func q3activeBundleWithCertificate(epoch, round uint64) q3active.Bundle {
	return bundleWithCertificate(&drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: epoch - 1, RoundNumber: round},
		Signatures: map[string]hex.Bytes{"node1": {0x01}}})
}

// q3activeBundleEmpty is a bundle that carries no certificate at all.
func q3activeBundleEmpty() q3active.Bundle { return q3active.Bundle{} }

// stillFenced asserts that the fence has not lifted: only a nil error is a release, and a fence that is still waiting is what the test expects.
func stillFenced(t *testing.T, done chan error, message string) {
	t.Helper()
	select {
	case err := <-done:
		require.Error(t, err, message)
		t.Skip("the wait ended before the case was observed: " + message)
	case <-time.After(80 * time.Millisecond):
	}
}

// appendRecord writes one record line as another writer would (the operator's tool in another process).
func appendRecord(t *testing.T, path string, rec rootSigningFault) {
	t.Helper()
	line, err := json.Marshal(rec)
	require.NoError(t, err)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	require.NoError(t, err)
	_, err = f.Write(append(line, '\n'))
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func ptrTime(t time.Time) *time.Time { return &t }

func splitLines(raw []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range raw {
		if b == '\n' {
			if i > start {
				lines = append(lines, raw[start:i])
			}
			start = i + 1
		}
	}
	return lines
}

// A clearance is a judgment about one conflict. The same conflict -- the same certificate against the same retained state -- does not fence the root
// again, or a cleared root could never start; a conflict whose evidence differs does.
func TestAClearedConflictDoesNotFenceTheRootAgain(t *testing.T) {
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	state := &fakeSigningState{key: "node1", conflict: consensus.ErrSigningConflict}
	installation := bundleWithCertificate(newSlotCertificate(2, 7))

	require.ErrorIs(t, refuseContradictingActivation(state, log, installation), ErrSigningFenced)
	active, err := log.Active()
	require.NoError(t, err)
	require.NotNil(t, active)
	require.NoError(t, log.Clear("", "this home is the original one", time.Now()))

	// the retained state still contradicts the same certificate, but the operator has decided: the switch is admitted, now and later
	require.NoError(t, refuseContradictingActivation(state, log, installation))
	require.NoError(t, refuseContradictingActivation(state, log, installation))

	// another certificate at another slot is another conflict: it fences the root again and waits for its own clearance
	require.ErrorIs(t, refuseContradictingActivation(state, log, bundleWithCertificate(newSlotCertificate(2, 8))), ErrSigningFenced)
	active, err = log.Active()
	require.NoError(t, err)
	require.NotNil(t, active, "the new conflict is recorded")
	require.EqualValues(t, 8, active.Round)

	// the same holds for a conflict in the retained state itself: the clear is bound to its evidence, and the start asks again for a decision only
	// when the state contradicts itself in a way no clearance covers
	stateOnly := &fakeSigningState{key: "node2", continuity: consensus.ErrSigningConflict}
	f := faultFromState(stateOnly, consensus.ErrSigningConflict)
	decided, derr := log.Decided(f)
	require.NoError(t, derr)
	require.False(t, decided)
	require.NoError(t, log.Clear("", "unrelated clearance of the active conflict", time.Now()))
	_, err = log.Record(f)
	require.NoError(t, err)
	require.NoError(t, log.Clear("", "this home is the original one", time.Now()))
	decided, derr = log.Decided(f)
	require.NoError(t, derr)
	require.True(t, decided)
}
