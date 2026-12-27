package consensus

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func TestRecoveryPollAndLiveTarget(t *testing.T) {
	for _, live := range []bool{false, true} {
		for _, mode := range []string{"complete", "refused", "waiting"} {
			name := map[bool]string{false: "poll", true: "live"}[live]
			t.Run(name+"/"+mode, func(t *testing.T) {
				c := newAnchorCluster(t)
				state := clone(t, c.pastTheFirstSuccessor())
				root := restartedRoot(t, firstReplica(c.replicas))
				defer root.recovery.Clear()
				root.checkpointEntry[0] = 1
				requests := 0
				root.net = &recoveryRequestNet{RootNet: root.net, send: func(req *abdrc.StateRequestMsg, _ []peer.ID) error {
					require.Equal(t, root.recovery.ToRound(), req.Round)
					requests++
					return nil
				}}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				started, err := root.beginPolledRecovery(state, messageOrigin{known: true, from: root.Validators()[0]})
				require.NoError(t, err)
				require.True(t, started)
				release := make(chan struct{})
				root.stageEvidence = func(ctx context.Context, _ *drctypes.BlockData, _ *handoffstate.ControlState) storage.StagedEvidence {
					select {
					case <-release:
					case <-ctx.Done():
					}
					return storage.StagedEvidence{}
				}
				a := &recoveryAnswer{state: state, done: make(chan error, 1)}
				require.NoError(t, root.acceptAnswer(ctx, a))
				require.Same(t, a, root.recovery.active)
				require.Nil(t, root.recovery.tick())
				if live {
					for range 3 {
						require.ErrorContains(t, root.onProposalMsg(ctx, c.advance()), "triggers recovery")
					}
					require.NotNil(t, root.recovery.tick())
					require.Equal(t, 1, requests)
				}
				if mode == "waiting" {
					c.advance()
					next := &recoveryAnswer{state: clone(t, c.state()), done: make(chan error, 1)}
					require.NoError(t, root.acceptAnswer(ctx, next))
					require.Same(t, next, root.recovery.waiting)
				}
				close(release)
				select {
				case err = <-root.recovery.results():
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if mode != "complete" {
					err = errors.New("unavailable")
				}
				err = root.finishFetch(ctx, err)
				if mode == "refused" {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				if mode == "waiting" {
					require.NotNil(t, root.recovery.active)
					select {
					case <-root.recovery.results():
						require.Error(t, root.finishFetch(ctx, errors.New("unavailable")))
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				}
				require.Nil(t, root.recovery.active)
				require.Equal(t, live, root.recovery.InRecovery())
				require.Equal(t, live, root.recovery.tick() != nil)
				if live && mode == "complete" {
					require.Equal(t, 2, requests)
					require.Equal(t, state.CommittedHead.GetRound(), root.blockStore().CommittedRound())
				}
			})
		}
	}
}

func TestRecoveryPollUsesTheLoopWhileWaitingForEvidence(t *testing.T) {
	s := newStuckRoot(t)
	s.checkpointEntry[0] = 1
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	s.stageEvidence = func(ctx context.Context, _ *drctypes.BlockData, _ *handoffstate.ControlState) storage.StagedEvidence {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return storage.StagedEvidence{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.follow.requested, s.follow.until = s.collector, time.Now().Add(5*time.Second)
	done := make(chan error, 1)
	go func() { done <- s.loop(ctx) }()
	defer func() {
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
	}()
	s.transport.Receive(&abdrc.CommitCertMsg{CommitQc: s.certificate(t)})
	require.Eventually(t, func() bool {
		return len(s.transport.SentMessages(network.ProtocolRootStateReq)) > 0
	}, 2*time.Second, 10*time.Millisecond)
	require.Empty(t, started)
	s.transport.Receive(clone(t, s.answer))
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	s.transport.Receive(&abdrc.CommitCertRequestMsg{NodeId: s.collector.String()})
	require.Eventually(t, func() bool {
		return len(s.transport.SentMessages(network.ProtocolRootCommitCertResp)) > 0
	}, 2*time.Second, 10*time.Millisecond)
	close(release)
}

func TestRecoveryLockPassFinishesItsAnswers(t *testing.T) {
	for _, outcome := range []string{"accepted", "unavailable", "waiting"} {
		t.Run(outcome, func(t *testing.T) {
			c := newAnchorCluster(t)
			state := clone(t, c.pastTheFirstSuccessor())
			root := restartedRoot(t, firstReplica(c.replicas))
			r := root.recovery
			defer r.Clear()
			qc := state.CommittedHead.CommitQc
			require.True(t, r.setTarget(recoveryTarget{qc: qc, trigger: qc, lock: true}))
			r.startRequests(root.Validators(), root.id)
			release := make(chan struct{})
			root.stageEvidence = func(ctx context.Context, _ *drctypes.BlockData, _ *handoffstate.ControlState) storage.StagedEvidence {
				select {
				case <-release:
				case <-ctx.Done():
				}
				return storage.StagedEvidence{}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			a := &recoveryAnswer{state: state, done: make(chan error, 1)}
			require.NoError(t, root.acceptAnswer(ctx, a))
			if outcome == "waiting" {
				c.advance()
				next := &recoveryAnswer{state: clone(t, c.state()), done: make(chan error, 1)}
				require.NoError(t, root.acceptAnswer(ctx, next))
				require.Same(t, next, r.waiting)
			}
			for r.tick() != nil {
				r.retry(r.tick())
			}
			require.Same(t, a, r.active)
			require.True(t, r.InRecovery())
			close(release)
			select {
			case err := <-r.results():
				require.NoError(t, err)
				if outcome != "accepted" {
					err = errors.New("unavailable")
				}
				err = root.finishFetch(ctx, err)
				if outcome == "unavailable" {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if outcome == "waiting" {
				require.True(t, r.InRecovery())
				select {
				case err := <-r.results():
					require.NoError(t, root.finishFetch(ctx, err))
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			require.False(t, r.InRecovery())
			require.Nil(t, r.tick())
			if outcome == "unavailable" {
				require.Equal(t, 1, r.lockPasses)
				require.False(t, root.holds(qc))
			} else {
				require.Zero(t, r.lockPasses)
				require.True(t, root.holds(qc))
			}
		})
	}
}
