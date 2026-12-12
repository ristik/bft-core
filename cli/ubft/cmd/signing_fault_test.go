package cmd

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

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

	fault := rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 41, HighestSignedRound: 39, Evidence: "round 41 > 39", Action: signingFaultAction}
	require.NoError(t, log.Record(fault))
	restarted := openSigningFaultLog(dir) // the next start reads the same home
	active, err := restarted.Active()
	require.NoError(t, err)
	require.NotNil(t, active, "a restart does not clear it")
	require.Equal(t, "peer certificate", active.Kind)
	require.EqualValues(t, 41, active.Round)
	require.False(t, active.At.IsZero(), "when it was found")

	err = restarted.Clear("", time.Now())
	require.Error(t, err, "the reason is required")
	require.Contains(t, err.Error(), "needs a reason")
	require.NoError(t, restarted.Clear("audited the home against the operator's records", time.Now()))
	require.Nil(t, findFault(t, dir), "an operator cleared it")

	raw, err := os.ReadFile(log.Path())
	require.NoError(t, err)
	require.Contains(t, string(raw), "audited the home", "both records are kept: the conflict and the clear")
	require.ErrorIs(t, restarted.Clear("again", time.Now()), ErrNoSigningFault, "nothing to clear")
}

// A record this root cannot read is never "no conflict": a root that cannot tell must not sign.
func TestAnUnreadableRecordIsNotAnAbsence(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, signingFaultFileName), []byte("{not json\n"), 0o600))
	_, err := openSigningFaultLog(dir).Active()
	require.Error(t, err)
	require.Contains(t, err.Error(), "corrupt")
}

// A fenced start stays up until the operator's clear reaches it, and does not resume on its own.
func TestAFencedStartIsReleasedByTheOperatorsClear(t *testing.T) {
	defer restoreFaultPoll(t)()

	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	require.NoError(t, log.Record(rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Evidence: "cannot be decoded", Action: signingFaultAction}))
	active, err := log.Active()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- log.awaitClear(context.Background(), slog.New(slog.DiscardHandler), active) }()
	select {
	case err := <-done:
		t.Fatalf("the fence lifted without a clear: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	require.NoError(t, log.Clear("the home is the original one", time.Now()))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("the clear did not release the fence")
	}
}

// The stop of the process ends the fence wait too: a fenced root must not outlive its context.
func TestAFencedStartStopsWithTheProcess(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	require.NoError(t, log.Record(rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Action: signingFaultAction}))
	active, err := log.Active()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, log.awaitClear(ctx, slog.New(slog.DiscardHandler), active), context.DeadlineExceeded)
}

// restoreFaultPoll makes the fence look for a clear quickly and puts the interval back afterwards.
func restoreFaultPoll(t *testing.T) func() {
	t.Helper()
	previous := faultPollEvery
	faultPollEvery = 5 * time.Millisecond
	return func() { faultPollEvery = previous }
}

// fakeSigningState is this root's retained signing state as the start sees it.
type fakeSigningState struct {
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
	state := &fakeSigningState{continuity: consensus.ErrSigningConflict, highest: 39, epoch: 2, round: 41}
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
	require.EqualValues(t, 39, fault.HighestSignedRound)
	select {
	case err := <-done:
		t.Fatalf("a conflicting state let the start go on: %v", err)
	default:
	}
	// the operator clears it and the state is usable again; a state that still conflicts would be recorded again, which is the point of the loop
	state.continuity = nil
	require.NoError(t, log.Clear("the home is the original one", time.Now()))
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
	require.NoError(t, log.Record(rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 41, HighestSignedRound: 39,
		Evidence: "round 41 > 39", Action: signingFaultAction}))

	state := &fakeSigningState{}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, holdSigning(ctx, slog.New(slog.DiscardHandler), state, log, installRetry{first: time.Millisecond}), context.DeadlineExceeded)
	require.Zero(t, state.checked, "the retained state is not even consulted while the record stands")
}

// A certificate of the activation that names this root where its own records do not is recorded, and the start does not go on to install it.
func TestAnActivationWithAConflictingCertificateIsNotInstalled(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	state := &fakeSigningState{conflict: consensus.ErrSigningConflict, highest: 39, epoch: 2, round: 39}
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
	require.Contains(t, fault.Evidence, "names this root")
	select {
	case err := <-done:
		t.Fatalf("the installation went on with a conflicting certificate: %v", err)
	default:
	}
	require.NoError(t, log.Clear("the home is the original one", time.Now()))
	require.NoError(t, <-done)
}

// A certificate this root cannot compare yet is not a conflict, and the state is asked again before the next step.
func TestACertificateThatCannotBeComparedIsNotAConflict(t *testing.T) {
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	state := &fakeSigningState{conflict: consensus.ErrSigningUnavailable}
	require.NoError(t, conflictOnInstallation(context.Background(), slog.New(slog.DiscardHandler), state, log, 2, q3activeBundleWithCertificate(2, 41)))
	require.Nil(t, findFault(t, dir))
}

// A bundle without a certificate has nothing to compare.
func TestABundleWithoutACertificateIsNoConflict(t *testing.T) {
	dir := t.TempDir()
	state := &fakeSigningState{conflict: errors.New("never asked")}
	require.NoError(t, conflictOnInstallation(context.Background(), slog.New(slog.DiscardHandler), state, openSigningFaultLog(dir), 2, q3activeBundleEmpty()))
}

// q3activeBundleWithCertificate is an activation of epoch whose checkpoint carries a peer certificate for round, as a peer's bundle does.
func q3activeBundleWithCertificate(epoch, round uint64) q3active.Bundle {
	return q3active.Bundle{Snapshot: &abdrc.CommittedBlock{
		CommitQc: &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: epoch - 1, RoundNumber: round}, Signatures: map[string]hex.Bytes{"node1": {0x01}}},
	}}
}

// q3activeBundleEmpty is a bundle that carries no certificate at all.
func q3activeBundleEmpty() q3active.Bundle { return q3active.Bundle{} }
