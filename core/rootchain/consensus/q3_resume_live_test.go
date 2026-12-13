package consensus

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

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
	m.checkResumeState(t.Context(), &other)
	require.Empty(t, reports)
	require.True(t, m.ResumeCheckPending())

	// a certificate that does not verify is no comparison either
	forged := *peerState
	fhead := *peerState.CommittedHead
	qc := *fhead.Qc
	qc.Signatures = nil
	fhead.Qc, fhead.CommitQc = &qc, nil
	forged.CommittedHead, forged.Pending = &fhead, nil
	m.checkResumeState(t.Context(), &forged)
	require.Empty(t, reports)

	// the peer's real committed state completes it
	m.checkResumeState(t.Context(), peerState)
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

// Every root restarted into a fresh epoch at once holds no certificate of it yet: a peer that stands at the epoch's own anchor completes the check,
// or the restart that every root makes together would wait for its own votes (#1611).
func TestTheResumeCheckCompletesAtTheEpochsAnchor(t *testing.T) {
	c := newQ3Live(t)
	c.activate()
	peerState, err := c.replicas[1].manager.blockStore().GetState()
	require.NoError(t, err)
	m := c.replicas[0].manager
	var reports []ResumeEvidence
	m.StartResumeCheck(func(ev ResumeEvidence) bool { reports = append(reports, ev); return ev.Err == nil })
	m.checkResumeState(t.Context(), peerState)
	require.Len(t, reports, 1, "the peer's state at the anchor of the installed epoch is a comparison")
	require.True(t, reports[0].AnchorOnly)
	require.EqualValues(t, 2, reports[0].Epoch)
	require.False(t, m.ResumeCheckPending())

	// an anchor of another epoch is not
	m.StartResumeCheck(func(ev ResumeEvidence) bool { reports = append(reports, ev); return ev.Err == nil })
	other := *peerState
	head := *peerState.CommittedHead
	anchor := *head.Anchor
	anchor.Slot++
	head.Anchor = &anchor
	other.CommittedHead = &head
	m.checkResumeState(t.Context(), &other)
	require.Len(t, reports, 1)
	require.True(t, m.ResumeCheckPending())
}
