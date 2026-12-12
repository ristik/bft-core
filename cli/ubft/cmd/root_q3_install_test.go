package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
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
	// evidence is the activation a root peer serves for the comparison a resume needs, nil when it serves none
	evidence func(epoch uint64) (q3active.Bundle, error)

	mu        sync.Mutex
	activated []uint64
	awaited   []uint64
	compared  []uint64
}

func (t *installTarget) InstalledEpoch() uint64 { return t.installed }

func (t *installTarget) MayResumeInInstalledEpoch() (bool, error) { return t.needsVotes, t.eligibility }

func (t *installTarget) PeerEvidence(_ context.Context, epoch uint64) (q3active.Bundle, error) {
	t.mu.Lock()
	t.compared = append(t.compared, epoch)
	t.mu.Unlock()
	if t.evidence == nil {
		return q3active.Bundle{}, errors.New("no root peer serves the installed epoch")
	}
	return t.evidence(epoch)
}

func (t *installTarget) Authenticate(q3active.Bundle) error { return nil }

func (t *installTarget) Activate(_ context.Context, b q3active.Bundle) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.activated = append(t.activated, b.Snapshot.CommitQc.VoteInfo.Epoch+1)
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

func (t *installTarget) comparisons() []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]uint64(nil), t.compared...)
}

// bundleForEpoch is an activation of the epoch, which is all the loop reads of it once it is chosen.
func bundleForEpoch(t *testing.T, epoch uint64) q3active.Bundle {
	t.Helper()
	return q3activeBundleWithCertificate(epoch, epoch)
}

// An installation with a bundle in hand still signs nothing while a conflict an operator has not cleared is on record: a restart is no way
// around it, and neither is a peer that finally serves the activation (#1611).
func TestARestartWithAnAvailableBundleStaysFenced(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	recordFault(t, log, rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 41, HighestSignedRound: 39,
		Evidence: "round 41 > 39", Action: signingFaultAction})
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) { return bundleForEpoch(t, 2), nil }

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err := installQ3EpochsInto(ctx, slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{first: time.Millisecond}, true, log)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the start waits instead of installing")
	require.Empty(t, target.installedEpochs(), "nothing was installed")
	require.Empty(t, target.awaitedEpochs())
	require.Zero(t, target.checked, "the retained state is not even consulted")

	// the operator clears it: the same start now installs the bundle it always had
	target.fakeSigningState = fakeSigningState{}
	require.NoError(t, log.Clear("", "the home is the original one", time.Now()))
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	require.NoError(t, installQ3EpochsInto(ctx2, slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{first: time.Millisecond}, true, log))
	require.Equal(t, []uint64{2}, target.installedEpochs())
}

// An activation this root holds is installed as it always was, and the loop then goes on to the next epoch: the fence changes nothing about
// the ordinary path.
func TestAnInstallationThisRootCanDoInstallsEveryEpoch(t *testing.T) {
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1}
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) { return bundleForEpoch(t, epoch), nil }
	require.NoError(t, installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 3, installRetry{}, true, openSigningFaultLog(t.TempDir())))
	require.Equal(t, []uint64{2, 3}, target.installedEpochs())
	require.Empty(t, target.comparisons(), "a root that installs its own evidence needs no peer comparison")
}

// A refusal that says this root holds something wrong stops the start with its cause, and no peer is asked for the epoch.
func TestATerminalRefusalStopsTheInstallation(t *testing.T) {
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3CertificateInvalid
	}
	err := installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{}, true, openSigningFaultLog(t.TempDir()))
	require.ErrorIs(t, err, consensus.ErrQ3CertificateInvalid)
	require.Empty(t, target.installedEpochs())
	require.Empty(t, target.awaitedEpochs())
}

// A voter of the installed epoch that holds nothing resumes in it once its signing state is intact and a peer's certificate of that epoch does not
// contradict it, and the switch installs the successor later: this is the start that keeps the quorum that has to endorse the successor from
// deadlocking (#1611).
func TestAnEligibleVoterResumesAfterAPeersComparison(t *testing.T) {
	defer restoreFaultPoll(t)()
	cert := newSlotCertificate(1, 7)
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1, needsVotes: true,
		evidence: func(epoch uint64) (q3active.Bundle, error) { return bundleWithCertificate(cert), nil }}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}
	require.NoError(t, installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{wait: time.Millisecond}, true, openSigningFaultLog(t.TempDir())))
	require.Equal(t, []uint64{1}, target.comparisons(), "the epoch this root is about to vote in")
	require.Equal(t, []uint64{2}, target.awaitedEpochs(), "it waits for the switch rather than for the epoch")
	require.Empty(t, target.installedEpochs())
	require.NotZero(t, target.checked, "the fence was consulted before it may sign again")
}

// No peer answering is not a comparison: a root that would resume stays fenced and keeps asking instead of voting on its own word.
func TestAResumeWithoutAPeersCertificateStaysFenced(t *testing.T) {
	defer restoreFaultPoll(t)()
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1, needsVotes: true}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err := installQ3EpochsInto(ctx, slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{first: time.Millisecond, wait: time.Millisecond}, true, openSigningFaultLog(t.TempDir()))
	require.ErrorIs(t, err, context.DeadlineExceeded, "it asks again rather than resuming")
	require.Empty(t, target.awaitedEpochs(), "nothing was resumed")
	require.Greater(t, len(target.comparisons()), 1, "it keeps asking")
}

// A peer's certificate that contradicts the retained state fences the resume, and only the operator's clear releases it.
func TestAResumeIsFencedByAContradictingCertificate(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	cert := newSlotCertificate(1, 7)
	target := &installTarget{fakeSigningState: fakeSigningState{conflict: consensus.ErrSigningConflict, key: "node1", highest: 9, epoch: 1, round: 7},
		installed: 1, needsVotes: true, evidence: func(uint64) (q3active.Bundle, error) { return bundleWithCertificate(cert), nil }}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, installQ3EpochsInto(ctx, slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{first: time.Millisecond, wait: time.Millisecond}, true, log),
		context.DeadlineExceeded)
	require.Empty(t, target.awaitedEpochs(), "the contradiction fenced the resume")
	fault, err := log.Active()
	require.NoError(t, err)
	require.NotNil(t, fault, "the contradiction is durable before anything else happens")
	require.Equal(t, "node1", fault.Key)

	// an operator who decides that the retained state is the original one releases it, and the start resumes: the certificate still contradicts the
	// state, and the clearance is the decision about exactly that, so it is not made again against the same certificate
	require.NoError(t, log.Clear(fault.ID, "re-provisioned from the operator's records", time.Now()))
	require.NoError(t, installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 2,
		installRetry{wait: time.Millisecond}, true, log))
	require.Equal(t, []uint64{2}, target.awaitedEpochs())
}

// An unreadable comparison is not a favourable one: the resume waits.
func TestAResumeWaitsForAComparisonItCannotMake(t *testing.T) {
	defer restoreFaultPoll(t)()
	target := &installTarget{fakeSigningState: fakeSigningState{conflict: consensus.ErrSigningUnavailable}, installed: 1, needsVotes: true,
		evidence: func(uint64) (q3active.Bundle, error) { return bundleWithCertificate(newSlotCertificate(1, 7)), nil }}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, installQ3EpochsInto(ctx, slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{first: time.Millisecond, wait: time.Millisecond}, true,
		openSigningFaultLog(t.TempDir())), context.DeadlineExceeded)
	require.Empty(t, target.awaitedEpochs())
}

// Eligibility the installed roster cannot answer is not a resume: the start says what it could not read instead of voting on a lookup that is not
// evidence.
func TestAResumeNeedsEligibilityFromTheRoster(t *testing.T) {
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1, needsVotes: true, eligibility: consensus.ErrSigningUnavailable}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}
	err := installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{}, true, openSigningFaultLog(t.TempDir()))
	require.ErrorIs(t, err, consensus.ErrSigningUnavailable)
	require.Empty(t, target.awaitedEpochs())
	require.Empty(t, target.comparisons())
}

// A root that would not vote in the installed epoch has nothing to resume for and says why.
func TestANonVoterDoesNotResume(t *testing.T) {
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, errors.Join(consensus.ErrQ3EvidenceAbsent, errors.New("no peer"))
	}
	err := installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{wait: time.Millisecond}, true, openSigningFaultLog(t.TempDir()))
	require.ErrorIs(t, err, errNoQ3Bundle)
	require.Empty(t, target.awaitedEpochs())
	require.Empty(t, target.comparisons())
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

// The activation the switch is about to stage is compared with the retained state there too: a contradiction is durable, refused, and the root stays
// fenced, so a later attempt cannot get past it.
func TestAnActivationThatContradictsTheSigningStateIsNotStaged(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	state := &fakeSigningState{conflict: consensus.ErrSigningConflict, key: "node1", highest: 9, epoch: 1, round: 7}
	bundle := q3activeBundleWithCertificate(2, 41)
	err := refuseContradictingActivation(state, log, bundle)
	require.ErrorIs(t, err, ErrSigningFenced)
	require.ErrorIs(t, err, consensus.ErrSigningConflict)
	fault, ferr := log.Active()
	require.NoError(t, ferr)
	require.NotNil(t, fault, "the conflict is durable before the switch retries")
	require.Equal(t, "node1", fault.Key)
	require.EqualValues(t, 41, fault.Round)
	require.EqualValues(t, 2, fault.Epoch, "the epoch the activation installs")

	// a record that cannot be read refuses the activation, and one without a certificate has nothing to compare
	require.ErrorIs(t, refuseContradictingActivation(state, nil, bundle), ErrSigningFenced)
	require.NoError(t, refuseContradictingActivation(state, log, q3activeBundleEmpty()))
}

// The restricted status is what a fenced root serves: the conflict that fences it, and where its record is. It changes nothing.
func TestTheRestrictedStatusReportsTheFence(t *testing.T) {
	dir := t.TempDir()
	log := openSigningFaultLog(dir)
	recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 2, Round: 7, Action: signingFaultAction})

	rec := httptest.NewRecorder()
	fencedStatusHandler(log)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/signing-fault", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp fencedStatusResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.True(t, resp.Fenced)
	require.NotNil(t, resp.SigningFault)
	require.Equal(t, "retained state", resp.SigningFault.Kind)
	require.Equal(t, log.Path(), resp.Record)

	// a record it cannot read is reported as that, never as "no conflict"
	require.NoError(t, os.WriteFile(log.Path(), []byte("{not json\nthe next line\n"), 0o600))
	rec = httptest.NewRecorder()
	resp = fencedStatusResponse{}
	fencedStatusHandler(openSigningFaultLog(dir))(rec, httptest.NewRequest(http.MethodGet, "/api/v1/signing-fault", nil))
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Nil(t, resp.SigningFault)
	require.Contains(t, resp.Error, "corrupt")
}

// Two incumbents restart together with their original homes, no successor bundle and one silent peer: neither signs or replays anything before a
// peer's certificate has been compared, and both then wait for the in-process switch that a later authenticated activation completes (#1611). The
// multi-root run on a lane is the dev-server validation; this is the ordering the start is built on.
func TestTwoRestartedIncumbentsSignNothingBeforeAFirstContact(t *testing.T) {
	defer restoreFaultPoll(t)()
	dir := t.TempDir()
	// one peer serves a certificate of the installed epoch, the other is silent
	serving := &installTarget{fakeSigningState: fakeSigningState{key: "node1"}, installed: 1, needsVotes: true,
		evidence: func(uint64) (q3active.Bundle, error) { return bundleWithCertificate(newSlotCertificate(1, 7)), nil }}
	silent := &installTarget{fakeSigningState: fakeSigningState{key: "node2"}, installed: 1, needsVotes: true}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, target := range []*installTarget{serving, silent} {
		wg.Add(1)
		go func(i int, target *installTarget) {
			defer wg.Done()
			errs[i] = installQ3EpochsInto(ctx, slog.New(slog.DiscardHandler), nil, nil, target, own, 2,
				installRetry{first: time.Millisecond, wait: time.Millisecond}, true, openSigningFaultLog(dir))
		}(i, target)
	}
	wg.Wait()
	require.NoError(t, errs[0], "the incumbent whose peer answered resumes")
	require.Equal(t, []uint64{2}, serving.awaitedEpochs(), "and waits for the switch that installs the successor later")
	require.Empty(t, serving.installedEpochs(), "it installs nothing itself: no successor bundle exists")
	require.Equal(t, []uint64{1}, serving.comparisons(), "the comparison is of the epoch it will vote in")

	require.ErrorIs(t, errs[1], context.DeadlineExceeded, "the incumbent whose peer stayed silent stays fenced")
	require.Empty(t, silent.awaitedEpochs(), "and does not resume")
	require.Empty(t, silent.installedEpochs())
	require.Greater(t, len(silent.comparisons()), 1, "it keeps asking for a certificate to compare")
}
