package cmd

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// installTarget is a start's manager and runtime, as the installation loop drives them.
type installTarget struct {
	fakeSigningState
	installed  uint64
	needsVotes bool

	mu        sync.Mutex
	activated []uint64
	awaited   []uint64
	verify    int
}

func (t *installTarget) InstalledEpoch() uint64          { return t.installed }
func (t *installTarget) MayResumeInInstalledEpoch() bool { return t.needsVotes }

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
	require.NoError(t, log.Record(rootSigningFault{Kind: "peer certificate", Epoch: 2, Round: 41, HighestSignedRound: 39,
		Evidence: "round 41 > 39", Action: signingFaultAction}))
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) { return bundleForEpoch(t, 2), nil }

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	err := installQ3EpochsInto(ctx, slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{first: time.Millisecond}, true, log)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the start waits instead of installing")
	require.Empty(t, target.installedEpochs(), "nothing was installed")
	require.Empty(t, target.awaited)
	require.Zero(t, target.checked, "the retained state is not even consulted")

	// the operator clears it: the same start now installs the bundle it always had
	target.fakeSigningState = fakeSigningState{}
	require.NoError(t, log.Clear("the home is the original one", time.Now()))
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
}

// A refusal that says this root holds something wrong stops the start with its cause, and no peer is asked for the epoch.
func TestATerminalRefusalStopsTheInstallation(t *testing.T) {
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3CertificateInvalid
	}
	err := installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, []peer.AddrInfo{{}}, target, own, 2, installRetry{}, true, openSigningFaultLog(t.TempDir()))
	require.ErrorIs(t, err, consensus.ErrQ3CertificateInvalid)
	require.Empty(t, target.installedEpochs())
	require.Empty(t, target.awaited)
}

// A voter of the installed epoch that holds nothing resumes in it once its signing state is intact, and the switch installs the successor later:
// this is the start that keeps the quorum that has to endorse the successor from deadlocking (#1611).
func TestAnEligibleVoterResumesInTheInstalledEpoch(t *testing.T) {
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1, needsVotes: true}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, consensus.ErrQ3EvidenceAbsent
	}
	require.NoError(t, installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{wait: time.Millisecond}, true, openSigningFaultLog(t.TempDir())))
	require.Equal(t, []uint64{2}, target.awaited, "it waits for the switch rather than for the epoch")
	require.Empty(t, target.installedEpochs())
	require.NotZero(t, target.checked, "the fence was consulted before it may sign again")
}

// A root that would not vote in the installed epoch has nothing to resume for and says why.
func TestANonVoterDoesNotResume(t *testing.T) {
	target := &installTarget{fakeSigningState: fakeSigningState{}, installed: 1}
	own := func(context.Context, uint64) (q3active.Bundle, error) {
		return q3active.Bundle{}, errors.Join(consensus.ErrQ3EvidenceAbsent, errors.New("no peer"))
	}
	err := installQ3EpochsInto(context.Background(), slog.New(slog.DiscardHandler), nil, nil, target, own, 2, installRetry{wait: time.Millisecond}, true, openSigningFaultLog(t.TempDir()))
	require.ErrorIs(t, err, errNoQ3Bundle)
	require.Empty(t, target.awaited)
}
