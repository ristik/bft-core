package consensus

import (
	"bytes"
	"crypto"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// offLoopStatements asks a root for the statements that are signed outside the consensus loop: an operator's control submission, and the
// readiness side of the handoff (its admission, and a rule-support commitment under that admission).
func offLoopStatements(v *votingFollower, salt byte) (submission, readiness, commitment error) {
	cm := v.rc.fresh.cm
	witness := []byte{0x81, salt}
	submission = cm.SubmitPosControl(v.rc.c.t.Context(), retirement(witness), witness)
	readiness = cm.ReadinessAdmitted()
	word := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	_, commitment = cm.IssueSupportCommitment(5, rulesupport.SupportCommitment{Network: 5, StakingID: word(1), Generation: uint64(salt),
		RootKeyHash: keccakOf(cm.CustodyPublicKey()), BindingRef: word(2), RuleID: word(3), ReleaseDigest: word(4)})
	return submission, readiness, commitment
}

func startSubmittingFollower(t *testing.T) *votingFollower {
	t.Helper()
	v := &votingFollower{}
	v.rc = startReturningCustody(t, v.replaysJumps(t), custodyHooks{fresh: func(_ *rulesCluster, fresh *rulesRoot) {
		fresh.cm.SetPosServices(&storage.PosServices{Deployment: testDeployment, Authority: noAuthority{}})
	}})
	require.NoError(t, v.rc.journal.SetGate(true, v.rc.generation))
	require.Eventually(t, func() bool { return v.rc.fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
	return v
}

func requireInstalling(t *testing.T, errs ...error) {
	t.Helper()
	for _, err := range errs {
		require.ErrorIs(t, err, ErrCheckpointVotingClosed)
		require.ErrorContains(t, err, "installing a recovered state")
	}
}

// A recovered head is written together with the gap it leaves before its store replaces the one in memory. In between nothing is signed: the
// store the gate reads still stands at the old head, whose duties are complete. After the swap the gate judges the new head and opens once the
// gap is reconstructed, also after several installs in a row.
func TestNothingIsSignedWhileARecoveredStateIsInstalled(t *testing.T) {
	v := startSubmittingFollower(t)
	cm := v.rc.fresh.cm

	type seen struct {
		errs   [3]error
		status *VotingStatus
	}
	var mu sync.Mutex
	var installs []seen
	hook := func() error {
		gap, err := v.rc.fresh.db.ReadCheckpointReplayGap()
		if err != nil {
			return err
		}
		if gap == nil || gap.Round <= cm.blockStore().CommittedRound() {
			return nil // an adjacent install leaves no new gap
		}
		mu.Lock()
		defer mu.Unlock()
		var s seen
		s.errs[0], s.errs[1], s.errs[2] = offLoopStatements(v, byte(100+len(installs)))
		s.status = cm.CheckpointVoting()
		installs = append(installs, s)
		return nil
	}
	for i := range 2 {
		require.Eventually(t, func() bool { return cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond, "the gate is open before jump %d", i)
		cm.recoveryBeforeSwap.Store(&hook)
		v.jump(t)
		require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(installs) > i }, 30*time.Second, 20*time.Millisecond)
		require.Eventually(t, func() bool { return cm.CheckpointVoting().Missing != PrereqInstall }, 10*time.Second, 20*time.Millisecond,
			"the install ends")
		cm.recoveryBeforeSwap.Store(nil)
		require.Eventually(t, func() bool {
			submission, readiness, commitment := offLoopStatements(v, byte(i))
			return submission == nil && readiness == nil && commitment == nil
		}, replayWait, 50*time.Millisecond, "the same statements are signed once the gap is reconstructed")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, s := range installs {
		requireInstalling(t, s.errs[:]...)
		require.False(t, s.status.Voting)
		require.False(t, s.status.Readiness)
		require.Equal(t, PrereqInstall, s.status.Missing)
		require.Equal(t, PrereqInstall, s.status.ReadinessMissing)
	}
	_, conflicts := v.rc.log.snapshot()
	require.Empty(t, conflicts)
}

// When a step after the write fails, the root's loop ends and the gate stays closed: the operator's entry points answer until the process is down.
func TestAFailedInstallLeavesTheGateClosed(t *testing.T) {
	v := startSubmittingFollower(t)
	cm := v.rc.fresh.cm
	// The write may repair a missing pending block at the same head.
	// In that case the hook still fires but the gap count never changes.
	var failed atomic.Pointer[storage.BlockStore]
	hook := func() error {
		failed.Store(cm.blockStore())
		return errors.New("the install fails after its write")
	}
	cm.recoveryBeforeSwap.Store(&hook)
	v.cutAndRelease(t)
	require.Eventually(t, func() bool { return failed.Load() != nil }, 60*time.Second, 20*time.Millisecond)
	for range 20 {
		submission, readiness, commitment := offLoopStatements(v, 1)
		requireInstalling(t, submission, readiness, commitment)
		time.Sleep(20 * time.Millisecond)
	}
	require.Same(t, failed.Load(), cm.blockStore(), "the old store stays in memory")
}

// The gate is closed only by an install: a state refused before any write opens it again, and so does a completed one; a failed write does not.
func TestTheGateFollowsTheOutcomeOfAnInstall(t *testing.T) {
	c := newAnchorCluster(t)
	state := c.pastTheFirstSuccessor()
	require.NotEmpty(t, state.Pending)
	gated := func(t *testing.T) *ConsensusManager {
		root := latchProbe(t, c)
		root.voting = &votingGate{journal: newCustodyKey(t, nil).j, installing: &atomic.Bool{}}
		return root
	}
	t.Run("refused before a write", func(t *testing.T) {
		root := gated(t)
		bad, head := *state, *state.CommittedHead
		control := *head.Control
		control.Network++
		head.Control, bad.CommittedHead = &control, &head
		require.ErrorIs(t, recoverTo(t, root, &bad), storage.ErrRefusedBeforeWrite)
		require.False(t, root.voting.installing.Load())
		require.NoError(t, recoverTo(t, root, state), "the next state installs")
		require.False(t, root.voting.installing.Load())
	})
	t.Run("failed after a write", func(t *testing.T) {
		root := gated(t)
		faulty, err := storage.NewFromCheckpoint(crypto.SHA256, firstReplica(c.replicas).oldHead, failPendingWrites{root.blockStore().GetDB()},
			root.orchestration, root.log, storage.GenesisPins{}, storage.ProfileHandoff)
		require.NoError(t, err)
		root.storeRef.Store(faulty)
		require.ErrorContains(t, recoverTo(t, root, state), "disk full")
		require.True(t, root.voting.installing.Load())
	})
}
