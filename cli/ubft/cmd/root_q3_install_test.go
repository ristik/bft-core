package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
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

// A one-time --install-handoff-epoch left in a service definition must not keep a root down after later epochs:
// a fulfilled request is an ordinary start that asks no peer and holds no signature. A store that is not at its verified history's epoch is still
// refused.
func TestAFulfilledInstallRequestIsAnOrdinaryStart(t *testing.T) {
	for _, want := range []uint64{3, 5, 6} {
		var logged bytes.Buffer
		log := slog.New(slog.NewTextHandler(&logged, nil))
		require.NoError(t, checkInstallFulfilled(log, want, 6, 6))
		require.Contains(t, logged.String(), "can be removed")

		gate := newSigningGate(newFaultHome(t).open(t))
		armInstallHold(gate, want)
		target := &installTarget{installed: 6}
		require.NoError(t, installQ3EpochsInto(context.Background(), log, nil, nil, target, nil, want, installRetry{}, true, gate))
		require.Empty(t, target.installedEpochs())
		require.Nil(t, target.resumeReport())
		require.NoError(t, gate.Refusal(6), "it signs as after a start without the flag")

		require.ErrorContains(t, checkInstallFulfilled(discard(), want, 6, 5), "do not belong together")
		require.ErrorContains(t, checkInstallFulfilled(discard(), want, 6, 7), "do not belong together")
	}
	var logged bytes.Buffer
	require.NoError(t, checkInstallFulfilled(slog.New(slog.NewTextHandler(&logged, nil)), 7, 6, 6), "an epoch that is not installed yet")
	require.Empty(t, logged.String())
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
	rpc := serveFencedStatus(discard(), addr, gate)
	require.NotNil(t, rpc)
	defer rpc.stop()
	res, err := http.Get("http://" + addr + "/api/v1/signing-fault")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.NoError(t, res.Body.Close())
	res, err = http.Get("http://" + addr + "/api/v1/roundInfo")
	require.NoError(t, err)
	require.Equal(t, http.StatusServiceUnavailable, res.StatusCode, "a round-info poll is told the root does not serve rounds yet")
	require.NoError(t, res.Body.Close())

	var logged bytes.Buffer
	second := serveFencedStatus(slog.New(slog.NewTextHandler(&logged, nil)), addr, gate)
	require.Nil(t, second)
	require.Contains(t, logged.String(), "cannot be served", "a listener failure is reported")
	require.ErrorIs(t, second.run(t.Context(), addr, http.NewServeMux()), syscall.EADDRINUSE)
	require.Nil(t, serveFencedStatus(discard(), "", gate))
	require.Nil(t, serveFencedStatus(discard(), addr, nil))
	rpc.stop()
	ln, err = net.Listen("tcp", addr)
	require.NoError(t, err, "shutdown frees the address")
	require.NoError(t, ln.Close())
}

func TestRootRPCSwitchUnderLoad(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	rpc := serveFencedStatus(discard(), addr, newSigningGate(newFaultHome(t).open(t)))
	require.NotNil(t, rpc)
	defer rpc.stop()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const workers = 8
	ready := make(chan struct{}, workers)
	results := make(chan error, workers)
	for worker := range workers {
		go func() {
			client := &http.Client{Transport: &http.Transport{DisableKeepAlives: worker%2 == 0}}
			defer client.CloseIdleConnections()
			for request := 0; ; request++ {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/v1/roundInfo", nil)
				if err != nil {
					results <- err
					return
				}
				res, err := client.Do(req)
				if err != nil {
					results <- err
					return
				}
				body, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil {
					results <- err
					return
				}
				if request > 0 && res.StatusCode == http.StatusOK && string(body) == "full" {
					results <- nil
					return
				}
				if res.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(body, []byte(`"starting":true`)) {
					results <- fmt.Errorf("unexpected response %d: %s", res.StatusCode, body)
					return
				}
				if request == 0 {
					ready <- struct{}{}
				}
			}
		}()
	}
	for range workers {
		select {
		case <-ready:
		case err := <-results:
			t.Fatalf("before switch: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- rpc.run(ctx, addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "full")
		}))
	}()
	for range workers {
		require.NoError(t, <-results)
	}
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	ln, err = net.Listen("tcp", addr)
	require.NoError(t, err)
	require.NoError(t, ln.Close())
}

// The provisional install hold of a start covers the window between a retained state found coherent early and the installer's decision (#1611):
// the VR member, which re-offers a saved readiness through SigningAdmitted, and every other signer stay fenced until the installer releases the
// hold with nothing to install, or the resume check releases it. A start without an install target arms nothing.
func TestTheProvisionalInstallHoldOutlivesACoherentRetainedState(t *testing.T) {
	arm := func(want uint64) *signingGate {
		gate := newSigningGate(newFaultHome(t).open(t))
		gate.Hold(holdRetainedState, "not read yet")
		armInstallHold(gate, want)
		return gate
	}
	ctx := context.Background()
	coherent := &fakeSigningState{key: "02aa"}

	gate := arm(3)
	require.NoError(t, checkRetainedAtStart(ctx, discard(), coherent, gate))
	require.NotContains(t, gate.Holds(), holdRetainedState, "the retained state is read")
	require.ErrorIs(t, gate.Refusal(3), ErrSigningHeld, "and the installer has not decided yet")
	require.ErrorIs(t, gatedSigner{gate: gate}.SigningAdmitted(), ErrSigningHeld, "a saved readiness is not re-offered either")
	nothing := &installTarget{installed: 3}
	require.NoError(t, installQ3EpochsInto(ctx, discard(), nil, nil, nothing, nil, 3, installRetry{}, true, gate))
	require.NoError(t, gate.Refusal(3), "nothing to install: the provisional hold comes down without a peer")

	gate = arm(3)
	require.NoError(t, checkRetainedAtStart(ctx, discard(), coherent, gate))
	target := &installTarget{installed: 1}
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) { return bundleForEpoch(t, epoch), nil }
	require.NoError(t, installQ3EpochsInto(ctx, discard(), nil, nil, target, own, 3, installRetry{}, true, gate))
	require.ErrorIs(t, gate.Refusal(3), ErrSigningHeld, "something was installed: the hold stands until the resume check")
	require.True(t, target.resumeReport()(consensus.ResumeEvidence{Epoch: 3, Certificates: []*drctypes.QuorumCert{newSlotCertificate(3, 4)}}))
	require.NoError(t, gate.Refusal(3))

	gate = arm(0)
	require.NoError(t, checkRetainedAtStart(ctx, discard(), coherent, gate))
	require.NoError(t, gate.Refusal(3), "an ordinary start holds nothing once its retained state is read")
}

// The start arms its holds before anything that can sign exists (#1611): the record, the gate and both holds come first, then the gated key, the
// manager, the retained-state read, the VR services and handoff member, the bootstrap, the journal recovery and, last, the installation.
func TestTheStartArmsItsHoldsBeforeAnythingSigns(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "root_node.go", nil, 0)
	require.NoError(t, err)
	var run *ast.FuncDecl
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "rootNodeRun" {
			run = fn
		}
	}
	require.NotNil(t, run)
	first := map[string]token.Pos{}
	ast.Inspect(run.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := ""
		switch f := call.Fun.(type) {
		case *ast.Ident:
			name = f.Name
		case *ast.SelectorExpr:
			name = f.Sel.Name
			if id, ok := f.X.(*ast.Ident); ok && id.Name == "gate" && f.Sel.Name == "Hold" && len(call.Args) > 0 {
				if arg, ok := call.Args[0].(*ast.Ident); ok {
					name = "Hold(" + arg.Name + ")"
				}
			}
		}
		if _, seen := first[name]; !seen {
			first[name] = call.Pos()
		}
		return true
	})
	// the store is opened with either durability setting, and a custody home checked against it, before the record is read; the gate wraps the
	// key (signer) before the transport, the manager and the VR handoff hold it, whatever the --signing-durability and --boundary-durability
	// flags say
	order := []string{"OpenRootBoltStorageWithDurability", "requireCustodyStore", "openSigningFaultLog", "newSigningGate", "Hold(holdRetainedState)",
		"armInstallHold", "signer", "wrapRootNet", "WithSigningRefusal", "NewConsensusManager", "checkRetainedAtStart", "enableVRServices", "enableVRHandoffInVRMode",
		"BootstrapConnect", "settledBeforeRecovery", "attachRootQ3", "installQ3Epochs"}
	for i, name := range order {
		require.Contains(t, first, name, "rootNodeRun calls %s", name)
		if i > 0 {
			require.Less(t, first[order[i-1]], first[name], "%s comes before %s", order[i-1], name)
		}
	}
}

// comparesAfter is a root whose comparison with its retained state cannot be made for the first failures certificates.
type comparesAfter struct {
	*installTarget
	mu       sync.Mutex
	failures int
}

func (c *comparesAfter) SigningConflict(*drctypes.QuorumCert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failures > 0 {
		c.failures--
		return fmt.Errorf("%w: the entry of this root does not verify", consensus.ErrSigningUnavailable)
	}
	return nil
}

// An activation whose certificate cannot be compared is not compared for ever: after a bounded number of attempts it is fetched again, and a
// peer's answer that cannot be compared is discarded so that another peer is asked. Bytes that do not verify are never a recorded conflict, and a
// conflict still passes the peer check so that it is recorded (#1611, design 6).
func TestAnActivationThatCannotBeComparedIsFetchedAgain(t *testing.T) {
	previous := activationCompareRetry
	activationCompareRetry = installRetry{first: time.Millisecond, max: time.Millisecond}
	defer func() { activationCompareRetry = previous }()
	base := &installTarget{installed: 1}
	target := &comparesAfter{installTarget: base, failures: activationCompareAttempts + 2}
	fetched := 0
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
		fetched++
		return bundleForEpoch(t, epoch), nil
	}
	gate := newSigningGate(newFaultHome(t).open(t))
	require.NoError(t, installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 2, installRetry{}, true, gate))
	require.Equal(t, 2, fetched, "the activation was fetched again after a bounded number of comparisons")
	require.Equal(t, []uint64{2}, base.installedEpochs())
	active, err := gate.faults.ActiveAll()
	require.NoError(t, err)
	require.Empty(t, active, "invalid bytes are never a conflict")
	require.Empty(t, gate.Latched())

	require.ErrorIs(t, acceptActivation(&comparesAfter{installTarget: &installTarget{}, failures: 1}, bundleForEpoch(t, 2)), errActivationNotComparable,
		"a peer's answer that cannot be compared is discarded")
	conflicting := &installTarget{fakeSigningState: fakeSigningState{conflict: consensus.ErrSigningConflict}}
	require.NoError(t, acceptActivation(conflicting, bundleForEpoch(t, 2)), "a conflict passes, so that it is recorded")
}

// An unresolved read of the retained state blocks replacing the evidence it needs: neither the start's installer nor the in-process switch installs
// anything before that read has settled (#1611, design 3).
func TestNothingIsInstalledBeforeTheRetainedStateIsRead(t *testing.T) {
	defer restoreFaultPoll(t)()
	gate := newSigningGate(newFaultHome(t).open(t))
	gate.Hold(holdRetainedState, "not read yet")
	target := &installTarget{installed: 1}
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) { return bundleForEpoch(t, epoch), nil }
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, installQ3EpochsInto(ctx, discard(), nil, nil, target, own, 2, installRetry{}, true, gate), context.DeadlineExceeded)
	require.Empty(t, target.installedEpochs())
	require.ErrorIs(t, refuseContradictingActivation(&fakeSigningState{key: "02aa"}, gate, q3activeBundleWithCertificate(2, 41)), ErrSigningHeld)

	gate.Release(holdRetainedState)
	require.NoError(t, refuseContradictingActivation(&fakeSigningState{key: "02aa"}, gate, q3activeBundleWithCertificate(2, 41)))
	require.NoError(t, installQ3EpochsInto(context.Background(), discard(), nil, nil, target, own, 2, installRetry{}, true, gate))
	require.Equal(t, []uint64{2}, target.installedEpochs())
}

// An unfinished install journal is not recovered before this root's retained signing state has been read (#1611 round 4): recovery could complete a
// pending installation and replace the anchor and the marks the read checks. A read that is delayed holds the recovery back without any peer; one
// that confirms a conflict keeps it back until an operator clears it.
func TestJournalRecoveryWaitsForTheRetainedRead(t *testing.T) {
	defer restoreFaultPoll(t)()
	gate := newSigningGate(newFaultHome(t).open(t))
	gate.Hold(holdRetainedState, "not read yet")
	state := &fakeSigningState{key: "02aa", continuity: consensus.ErrSigningUnavailable}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, checkRetainedAtStart(ctx, discard(), state, gate), "the start goes on while the read is retried")
	var recovered atomic.Bool
	done := make(chan error, 1)
	go func() {
		done <- settledBeforeRecovery(ctx, discard(), gate, "02aa", func() error {
			require.NotContains(t, gate.Holds(), holdRetainedState, "the retained state was read before the recovery")
			recovered.Store(true)
			return nil
		})
	}()
	time.Sleep(200 * time.Millisecond)
	require.False(t, recovered.Load(), "the unfinished journal waits for the delayed read")
	state.setContinuity(nil)
	require.NoError(t, <-done)
	require.True(t, recovered.Load())

	// a read that confirms a conflict keeps the recovery back
	gate = newSigningGate(newFaultHome(t).open(t))
	gate.Hold(holdRetainedState, "not read yet")
	conflicting := &fakeSigningState{key: "02aa", continuity: fmt.Errorf("%w: the retained vote is above the mark", consensus.ErrSigningConflict), epoch: 2, round: 9}
	settled, err := settleRetained(discard(), conflicting, gate)
	require.NoError(t, err)
	require.True(t, settled)
	short, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	require.ErrorIs(t, settledBeforeRecovery(short, discard(), gate, "02aa", func() error {
		t.Fatal("a conflicting state is not recovered over")
		return nil
	}), context.DeadlineExceeded)
}
