package consensus

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

// Live, through the production recovery delivery (#1611): the activated weighted epoch commits, every validator stops, and three of them -- the
// heavy one and two light ones, a quorum of 8 of 9 -- restart with a resume check while the fourth stays silent. No restarted validator signs or
// replays anything (no proposal, vote or timeout leaves it) before one peer has served it the state of the installed epoch and its authenticated
// certificates were compared with its retained signing state; the silent member holds nobody. Then the three vote again, commit, and no author ever
// signed two statements for one round.
func TestLiveRestartedValidatorsSignNothingBeforeAFirstContact(t *testing.T) {
	c := newQ3Live(t)
	c.activate()
	for i := range c.replicas {
		c.start(i)
	}
	anchorSlot := c.replicas[0].manager.epochAnchor.Slot
	require.Eventually(t, func() bool {
		for i := range c.replicas {
			if c.committedRound(i) < anchorSlot+4 {
				return false
			}
		}
		return true
	}, 60*time.Second, 50*time.Millisecond, "the four validators commit live in the activated epoch")
	c.stopAll()
	committed := c.committedRound(0)

	restarted := []int{0, 1, 2} // the heavy validator and two light ones; replica 3 stays silent
	var mu sync.Mutex
	contact := map[peer.ID]ResumeEvidence{}
	var early []string
	tap := func(from peer.ID, msg any) {
		var kind string
		switch msg.(type) {
		case *abdrc.ProposalMsg:
			kind = "proposal"
		case *abdrc.VoteMsg:
			kind = "vote"
		case *abdrc.TimeoutMsg:
			kind = "timeout"
		default:
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if _, ok := contact[from]; !ok {
			early = append(early, from.String()+" sent a "+kind+" before its first contact")
		}
	}
	c.tap.Store(&tap)

	for _, i := range restarted {
		r := c.replicas[i]
		r.close()
		r.mustOpen(true)
		require.NoError(t, r.rt.Recover(context.Background()))
		id := r.id()
		r.manager.StartResumeCheck(func(ev ResumeEvidence) bool {
			if ev.Err != nil {
				return false
			}
			mu.Lock()
			defer mu.Unlock()
			contact[id] = ev
			return true
		})
		require.True(t, r.manager.ResumeCheckPending())
		require.ErrorIs(t, r.manager.refuseSignature(2), ErrResumeUnchecked, "nothing is signed before the first contact")
	}
	for _, i := range restarted {
		c.start(i)
	}

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(contact) == len(restarted)
	}, 60*time.Second, 50*time.Millisecond, "every restarted validator had its first contact, the silent member notwithstanding")
	mu.Lock()
	for _, i := range restarted {
		ev := contact[c.replicas[i].id()]
		require.EqualValues(t, 2, ev.Epoch, "compared in the installed epoch")
		require.NotEmpty(t, ev.Certificates, "with the authenticated certificates of that epoch a peer's committed state carries")
		require.False(t, ev.AnchorOnly)
		for _, qc := range ev.Certificates {
			require.EqualValues(t, 2, qc.VoteInfo.Epoch)
		}
		require.False(t, c.replicas[i].manager.ResumeCheckPending())
	}
	mu.Unlock()

	require.Eventually(t, func() bool { return c.committedRound(0) >= committed+3 }, 90*time.Second, 100*time.Millisecond,
		"the three vote again and commit")
	mu.Lock()
	require.Empty(t, early, "nothing was signed or replayed before a first contact")
	mu.Unlock()
	require.Empty(t, c.doubleSigned())
}

// A resume check compares a peer's certificates only in the installed epoch: a peer state that carries none of them is no comparison, and a confirmed
// conflict in one of them outweighs every comparison that could not be made.
func TestTheResumeCheckComparesOnlyTheInstalledEpoch(t *testing.T) {
	c := newQ3Live(t)
	c.activate()
	for i := range c.replicas {
		c.start(i)
	}
	anchorSlot := c.replicas[0].manager.epochAnchor.Slot
	require.Eventually(t, func() bool { return c.committedRound(1) >= anchorSlot+4 }, 60*time.Second, 50*time.Millisecond)
	c.stopAll()

	peerState, err := c.replicas[1].manager.blockStore().GetState()
	require.NoError(t, err)
	m := c.replicas[0].manager
	var reports []ResumeEvidence
	m.StartResumeCheck(func(ev ResumeEvidence) bool { reports = append(reports, ev); return ev.Err == nil })

	// a state of another epoch says nothing about this one
	other := *peerState
	head := *peerState.CommittedHead
	head.Qc, head.CommitQc, head.Anchor = nil, nil, nil
	other.CommittedHead, other.Pending = &head, nil
	m.checkResumeState(t.Context(), &other, messageOrigin{})
	require.Empty(t, reports)
	require.True(t, m.ResumeCheckPending())

	// a certificate that does not verify is no comparison either
	forged := *peerState
	fhead := *peerState.CommittedHead
	qc := *fhead.Qc
	qc.Signatures = nil
	fhead.Qc, fhead.CommitQc = &qc, nil
	forged.CommittedHead, forged.Pending = &fhead, nil
	m.checkResumeState(t.Context(), &forged, messageOrigin{})
	require.Empty(t, reports)

	// the peer's real committed state completes it
	m.checkResumeState(t.Context(), peerState, messageOrigin{})
	require.Len(t, reports, 1)
	require.NoError(t, reports[0].Err)
	require.False(t, m.ResumeCheckPending())
	require.NoError(t, m.refuseSignature(2))
}

// The durable refusal of the process is asked before the resume check, and both before every signature.
func TestTheSigningRefusalComesFirst(t *testing.T) {
	refused := errors.New("a conflict is recorded")
	m := &ConsensusManager{signingRefusal: func(uint64) error { return refused }}
	require.ErrorIs(t, m.refuseSignature(2), refused)
	m.signingRefusal = nil
	require.NoError(t, m.refuseSignature(2))
	m.StartResumeCheck(func(ResumeEvidence) bool { return true })
	require.ErrorIs(t, m.refuseSignature(2), ErrResumeUnchecked)
	require.ErrorIs(t, m.refuseSignature(2), ErrSigningUnavailable)
}

// Every root restarted into a fresh epoch at once holds no certificate of it yet: an answer at the epoch's anchor completes the check, or the restart
// that every root makes together would wait for its own votes (#1611). It stands for the anchor only when this root's own committed head is that
// anchor, the answer was asked of another root of the installed epoch and arrived from it, and its head reconstructs and verifies against the
// locally verified installation at the same block position.
func TestTheResumeCheckCompletesAtTheEpochsAnchor(t *testing.T) {
	c := newQ3Live(t)
	c.activate()
	peer1 := c.replicas[1].id()
	peerState, err := c.replicas[1].manager.blockStore().GetState()
	require.NoError(t, err)
	m := c.replicas[0].manager
	var reports []ResumeEvidence
	start := func() {
		m.StartResumeCheck(func(ev ResumeEvidence) bool { reports = append(reports, ev); return ev.Err == nil })
		m.resume.Load().asked[peer1] = true // the poll asked it
	}
	from := messageOrigin{from: peer1, known: true}
	start()

	refused := func(name string, rsp *abdrc.StateMsg, origin messageOrigin) {
		t.Helper()
		m.checkResumeState(t.Context(), rsp, origin)
		require.Empty(t, reports, name)
		require.True(t, m.ResumeCheckPending(), name)
	}
	refused("an unknown sender", peerState, messageOrigin{})
	refused("this root's own answer", peerState, messageOrigin{from: m.id, known: true})
	refused("an answer that was not asked for", peerState, messageOrigin{from: c.replicas[2].id(), known: true})
	withHead := func(change func(*abdrc.CommittedBlock)) *abdrc.StateMsg {
		other := *peerState
		head := *peerState.CommittedHead
		block := *head.Block
		head.Block = &block
		anchor := *head.Anchor
		head.Anchor = &anchor
		change(&head)
		other.CommittedHead = &head
		return &other
	}
	refused("another anchor", withHead(func(h *abdrc.CommittedBlock) { h.Anchor.Slot++ }), from)
	refused("another block position", withHead(func(h *abdrc.CommittedBlock) { h.Block.Round++ }), from)
	refused("a head that does not reconstruct", withHead(func(h *abdrc.CommittedBlock) { h.Block.Timestamp++ }), from)

	m.checkResumeState(t.Context(), peerState, from)
	require.Len(t, reports, 1, "the peer's verified state at the anchor of the installed epoch is a comparison")
	require.True(t, reports[0].AnchorOnly)
	require.EqualValues(t, 2, reports[0].Epoch)
	require.False(t, m.ResumeCheckPending())
}

// Live, across an authenticated in-process switch (#1611): a root is down while the others hand off to the successor, and restarts with its resume
// check pending and without the successor. Its peers' answers carry no certificate of the epoch it is installed in, so they are no comparison and it
// signs nothing; it acquires the successor's activation from a peer, authenticated against its own history, and switches in process. The check then
// completes against the epoch installed when a peer's answer arrives -- the successor -- and the root votes again.
func TestTheResumeCheckFollowsALaterSwitchFromAMissingSuccessor(t *testing.T) {
	c := newRulesCluster(t)
	late := c.roots[3]
	id := late.node.PeerConf.ID
	var mu sync.Mutex
	var signed []string
	var checked []ResumeEvidence
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id {
			switch msg.(type) {
			case *abdrc.VoteMsg, *abdrc.TimeoutMsg, *abdrc.ProposalMsg:
				mu.Lock()
				if len(checked) == 0 {
					signed = append(signed, fmt.Sprintf("%T", msg))
				}
				mu.Unlock()
			}
		}
		return false
	})
	c.run()
	require.True(t, c.commits(1, 2, 30*time.Second))
	stop := late.stop
	late.stop = nil
	stop()

	// the handoff is made by the three others while the late root is down
	all := c.roots
	others := all[:3]
	plan := func() abdrc.HandoffApprovalMsg { // planned for the whole committee, endorsed by the three
		c.roots = all
		defer func() { c.roots = others }()
		return c.plan(nil)
	}
	c.roots = others
	require.NoError(t, c.handoff(plan))
	// the successor reweights (6,1,1,1): when the late root holds the heavy weight, the others wait for it at the epoch's anchor, where its check
	// completes on a verified anchor answer; otherwise they commit on and it compares their certificates
	c.all(60*time.Second, "the others installed the successor", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	c.roots = all

	// the restart: the successor is missing here, and the root acquires it from a peer
	late.fetch = func(ctx context.Context, from peer.ID, epoch uint64) (q3active.Bundle, error) {
		for _, r := range others {
			if r.node.PeerConf.ID == from {
				b, ok, err := r.rt.StagedBundleAt(ctx, epoch)
				if err != nil || !ok {
					return q3active.Bundle{}, fmt.Errorf("root %s does not serve epoch %d: %v", from, epoch, err)
				}
				return b, nil
			}
		}
		return q3active.Bundle{}, fmt.Errorf("unknown root %s", from)
	}
	c.open(late)
	require.EqualValues(t, 1, late.cm.InstalledRootEpoch(), "the successor is missing at the restart")
	mu.Lock()
	signed = nil
	mu.Unlock()
	late.cm.StartResumeCheck(func(ev ResumeEvidence) bool {
		if ev.Err != nil {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		checked = append(checked, ev)
		return true
	})
	c.runRoot(late)

	require.Eventually(t, func() bool { return late.cm.InstalledRootEpoch() == 2 }, 60*time.Second, 20*time.Millisecond,
		"the late root installed the successor in process")
	require.Eventually(t, func() bool { return !late.cm.ResumeCheckPending() }, 60*time.Second, 50*time.Millisecond)
	mu.Lock()
	require.Len(t, checked, 1)
	require.EqualValues(t, 2, checked[0].Epoch, "compared in the epoch installed when the answer arrived")
	t.Logf("the check completed on %d certificates (anchor only: %v)", len(checked[0].Certificates), checked[0].AnchorOnly)
	require.Empty(t, signed, "the late root signed nothing before its check completed")
	mu.Unlock()
	require.True(t, c.commits(2, 3, 60*time.Second), "the late root takes part again")
}
