package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// installTarget is a start's manager and runtime, as the installation loop drives them.
type installTarget struct {
	fakeSigningState
	installed  uint64
	needsVotes bool
	// eligibility is the answer of the installed roster, when the fake has one to give
	eligibility error

	mu        sync.Mutex
	activated []uint64
	awaited   []uint64
	report    func(consensus.ResumeEvidence) bool
}

func (t *installTarget) InstalledEpoch() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.installed
}

func (t *installTarget) MayResumeInInstalledEpoch() (bool, error) { return t.needsVotes, t.eligibility }

func (t *installTarget) StartResumeCheck(report func(consensus.ResumeEvidence) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.report = report
}

func (t *installTarget) resumeReport() func(consensus.ResumeEvidence) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.report
}

func (t *installTarget) Authenticate(q3active.Bundle) error { return nil }

func (t *installTarget) Activate(_ context.Context, b q3active.Bundle) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	epoch := b.Snapshot.CommitQc.VoteInfo.Epoch + 1
	t.activated = append(t.activated, epoch)
	t.installed = epoch
	return nil
}

func (t *installTarget) Await(target uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.awaited = append(t.awaited, target)
}

func (t *installTarget) installedEpochs() []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]uint64(nil), t.activated...)
}

func (t *installTarget) awaitedEpochs() []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]uint64(nil), t.awaited...)
}

// bundleForEpoch is an activation of the epoch, which is all the loop reads of it once it is chosen.
func bundleForEpoch(t *testing.T, epoch uint64) q3active.Bundle {
	t.Helper()
	return q3activeBundleWithCertificate(epoch, epoch)
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

// An installation with a bundle in hand still installs nothing while a conflict an operator has not cleared is on record: a restart is no way
// around it, and neither is a peer that finally serves the activation (#1611).
func TestARestartWithAnAvailableBundleStaysFenced(t *testing.T) {
	defer restoreFaultPoll(t)()
	h := newFaultHome(t)
	log := h.open(t)
	f := recordFault(t, log, rootSigningFault{Kind: "peer certificate", Epoch: 1, Round: 41, HighestSignedRound: 39})
	target := &installTarget{installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) { return bundleForEpoch(t, 2), nil }
	gate := newSigningGate(log)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err := installQ3EpochsInto(ctx, discard(), nil, nil, target, own, 2, installRetry{first: time.Millisecond}, true, gate)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the start waits instead of installing")
	require.Empty(t, target.installedEpochs(), "nothing was installed")

	// the operator clears it: the same start now installs the bundle it always had
	require.NoError(t, log.Clear(f.ID, "the home is the original one", time.Now()))
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	require.NoError(t, installQ3EpochsInto(ctx2, discard(), nil, nil, target, own, 2, installRetry{first: time.Millisecond}, true, gate))
	require.Equal(t, []uint64{2}, target.installedEpochs())
}

// An activation this root holds is installed as it always was, and the loop goes on to the next epoch. The resume check does not depend on the
// successor being unavailable: the start that installed still signs nothing until a peer's certificate of the epoch it ends up in was compared.
func TestAnInstallationHoldsSignaturesUntilTheResumeCheck(t *testing.T) {
	target := &installTarget{installed: 1}
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) { return bundleForEpoch(t, epoch), nil }
	gate := newSigningGate(newFaultHome(t).open(t))
	require.NoError(t, installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 3, installRetry{}, true, gate))
	require.Equal(t, []uint64{2, 3}, target.installedEpochs())
	report := target.resumeReport()
	require.NotNil(t, report, "the resume check was started")
	require.ErrorIs(t, gate.Refusal(3), ErrSigningHeld, "nothing is signed before it completes")

	require.False(t, report(consensus.ResumeEvidence{Epoch: 3, Err: consensus.ErrSigningUnavailable}), "a comparison that could not be made is not one")
	require.ErrorIs(t, gate.Refusal(3), ErrSigningHeld)
	require.True(t, report(consensus.ResumeEvidence{Epoch: 3, Certificates: []*drctypes.QuorumCert{newSlotCertificate(3, 4)}}))
	require.NoError(t, gate.Refusal(3), "a peer's certificate that agrees releases the hold")
}

// A start with nothing to install is an ordinary start: no hold, no resume check, no peer (#1611, the rev4 profile gate).
func TestAStartWithNothingToInstallNeedsNoPeer(t *testing.T) {
	target := &installTarget{installed: 3}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		t.Fatal("nothing is asked")
		return q3active.Bundle{}, nil
	}
	gate := newSigningGate(newFaultHome(t).open(t))
	require.NoError(t, installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 3, installRetry{}, true, gate))
	require.Nil(t, target.resumeReport())
	require.NoError(t, gate.Refusal(3))
}

// A refusal that says this root holds something wrong stops the start with its cause, and no peer is asked for the epoch.
func TestATerminalRefusalStopsTheInstallation(t *testing.T) {
	target := &installTarget{installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3CertificateInvalid
	}
	err := installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 2, installRetry{}, true, newSigningGate(newFaultHome(t).open(t)))
	require.ErrorIs(t, err, consensus.ErrQ3CertificateInvalid)
	require.Empty(t, target.installedEpochs())
	require.Empty(t, target.awaitedEpochs())
}

// A voter of the installed epoch that holds nothing starts in it and waits for the switch, held until a peer's certificate of that epoch has been
// compared; it does not wait for the successor (#1611).
func TestAnEligibleVoterResumesHeldByTheResumeCheck(t *testing.T) {
	target := &installTarget{installed: 1, needsVotes: true}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}
	gate := newSigningGate(newFaultHome(t).open(t))
	require.NoError(t, installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 2, installRetry{wait: time.Millisecond}, true, gate))
	require.Equal(t, []uint64{2}, target.awaitedEpochs(), "it waits for the switch rather than for the epoch")
	require.Empty(t, target.installedEpochs())
	require.ErrorIs(t, gate.Refusal(1), ErrSigningHeld)
	require.True(t, target.resumeReport()(consensus.ResumeEvidence{Epoch: 1, AnchorOnly: true}))
	require.NoError(t, gate.Refusal(1))
}

// A peer's certificate that contradicts the retained state is recorded with the certificate's own slot and this root's consensus key, and fences the
// root from then on; a conflict an operator has already cleared releases the hold.
func TestAResumeIsFencedByAContradictingCertificate(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	gate := newSigningGate(log)
	state := &fakeSigningState{key: "02aa", highest: 9, epoch: 1, round: 5}
	gate.Hold(holdResume, "test")
	report := resumeReport(discard(), state, gate)
	cert := newSlotCertificate(2, 7)
	conflict := fmt.Errorf("%w: the statement differs", consensus.ErrSigningConflict)
	require.True(t, report(consensus.ResumeEvidence{Epoch: 2, Certificates: []*drctypes.QuorumCert{cert}, Certificate: cert, Err: conflict}))
	f, err := log.Active()
	require.NoError(t, err)
	require.NotNil(t, f, "the contradiction is durable")
	require.Equal(t, "02aa", f.Key)
	require.EqualValues(t, 2, f.Epoch, "the certificate's own epoch")
	require.EqualValues(t, 7, f.Round)
	require.Equal(t, "ours", f.Ours)
	require.Equal(t, "theirs", f.Theirs)
	require.ErrorIs(t, gate.Refusal(2), ErrSigningFenced, "the record fences instead of the hold")
	require.Empty(t, gate.Holds())

	require.NoError(t, log.Clear(f.ID, "reviewed", time.Now()))
	gate.Hold(holdResume, "the next start")
	require.True(t, report(consensus.ResumeEvidence{Epoch: 2, Certificate: cert, Err: conflict}), "the same conflict was decided")
	require.NoError(t, gate.Refusal(2))
}

// Eligibility the installed roster cannot answer is not a resume: the start says what it could not read instead of voting on a lookup that is not
// evidence.
func TestAResumeNeedsEligibilityFromTheRoster(t *testing.T) {
	target := &installTarget{installed: 1, needsVotes: true, eligibility: consensus.ErrSigningUnavailable}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}
	err := installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 2, installRetry{}, true, newSigningGate(newFaultHome(t).open(t)))
	require.ErrorIs(t, err, consensus.ErrSigningUnavailable)
	require.Empty(t, target.awaitedEpochs())
}

// A root that would not vote in the installed epoch has nothing to resume for and says why.
func TestANonVoterDoesNotResume(t *testing.T) {
	target := &installTarget{installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, errors.Join(consensus.ErrQ3EvidenceAbsent, errors.New("no peer"))
	}
	err := installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 2, installRetry{wait: time.Millisecond}, true, newSigningGate(newFaultHome(t).open(t)))
	require.ErrorIs(t, err, errNoQ3Bundle)
	require.Empty(t, target.awaitedEpochs())
}

// installTarget satisfies the loop's interface.
var _ q3Installer = (*installTarget)(nil)

// newSlotCertificate is a peer's certificate naming this root at (epoch, round).
func newSlotCertificate(epoch, round uint64) *drctypes.QuorumCert {
	return &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Version: 1, Epoch: epoch, RoundNumber: round},
		Signatures: map[string]hex.Bytes{"node1": {0x01}}}
}

// bundleWithCertificate is a peer's activation carrying the given commit certificate.
func bundleWithCertificate(cert *drctypes.QuorumCert) q3active.Bundle {
	return q3active.Bundle{Snapshot: &abdrc.CommittedBlock{CommitQc: cert}}
}

// The in-process switch stages no activation while a conflict is recorded -- not even one whose certificate agrees -- and one whose certificate
// contradicts the retained state is recorded and refused.
func TestTheSwitchIsFencedLikeTheStart(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	gate := newSigningGate(log)
	agreeing := &fakeSigningState{key: "02aa"}
	f := recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 1, Round: 3})
	require.ErrorIs(t, refuseContradictingActivation(agreeing, gate, q3activeBundleWithCertificate(2, 41)), ErrSigningFenced,
		"an active conflict refuses every activation")
	require.NoError(t, log.Clear(f.ID, "reviewed", time.Now()))
	require.NoError(t, refuseContradictingActivation(agreeing, gate, q3activeBundleWithCertificate(2, 41)))

	state := &fakeSigningState{conflict: consensus.ErrSigningConflict, key: "02aa", highest: 9, epoch: 1, round: 7}
	err := refuseContradictingActivation(state, gate, q3activeBundleWithCertificate(2, 41))
	require.ErrorIs(t, err, ErrSigningFenced)
	require.ErrorIs(t, err, consensus.ErrSigningConflict)
	fault, ferr := log.Active()
	require.NoError(t, ferr)
	require.NotNil(t, fault, "the conflict is durable before the switch retries")
	require.EqualValues(t, 41, fault.Round)
	require.EqualValues(t, 1, fault.Epoch, "the epoch of the certificate, not the epoch the activation installs")

	require.ErrorIs(t, refuseContradictingActivation(state, nil, q3activeBundleWithCertificate(2, 41)), ErrSigningFenced)
	require.NoError(t, log.Clear(fault.ID, "reviewed", time.Now()))
	require.NoError(t, refuseContradictingActivation(state, gate, q3activeBundleEmpty()))
}

// The restricted status is served from the moment the record is open until the full RPC takes the address over: it reports every conflict, the
// record it could not read, and the temporary holds. A listener that cannot be bound is reported, and stopping frees the address.
func TestTheRestrictedStatusReportsEveryHold(t *testing.T) {
	h := newFaultHome(t)
	log := h.open(t)
	gate := newSigningGate(log)
	gate.Hold(holdResume, "waiting for a peer")

	rec := httptest.NewRecorder()
	fencedStatusHandler(gate)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/signing-fault", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp fencedStatusResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.True(t, resp.Fenced, "a hold is a fence")
	require.Equal(t, map[string]string{holdResume: "waiting for a peer"}, resp.Holds)
	require.Nil(t, resp.SigningFault)
	require.Equal(t, log.Path(), resp.Record)

	recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7})
	recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 8})
	resp = fencedStatusOf(gate)
	require.Len(t, resp.SigningFaults, 2)
	require.EqualValues(t, 7, resp.SigningFault.Round)

	require.NoError(t, os.WriteFile(log.Path(), []byte("{not json\nthe next line\n"), 0o600))
	resp = fencedStatusOf(gate)
	require.Nil(t, resp.SigningFault)
	require.True(t, resp.Fenced)
	require.NotEmpty(t, resp.Error, "a record it cannot read is reported as that, never as no conflict")

	// served over a real listener, and the address is free again once it stops
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	stop := serveFencedStatus(discard(), addr, gate)
	res, err := http.Get("http://" + addr + "/api/v1/signing-fault")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.NoError(t, res.Body.Close())
	res, err = http.Get("http://" + addr + "/api/v1/roundInfo")
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, res.StatusCode, "a round-info poll is told the root does not serve rounds yet")
	require.NoError(t, res.Body.Close())

	var logged bytes.Buffer
	stopSecond := serveFencedStatus(slog.New(slog.NewTextHandler(&logged, nil)), addr, gate)
	stopSecond()
	require.Contains(t, logged.String(), "cannot be served", "a listener failure is reported")
	stop()
	ln, err = net.Listen("tcp", addr)
	require.NoError(t, err, "the full RPC server can take the address")
	require.NoError(t, ln.Close())
}
