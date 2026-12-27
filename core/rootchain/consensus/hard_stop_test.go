package consensus

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
)

// All roots stop hard while the head each one has synced is its latest one. A synced head comes with the certificate that commits it, which is
// for the block of the next round, and that block is not synced. A root that does not get it back from the blocks it kept with its votes cannot
// handle a message with this certificate, and asks others that lack the block too. Here all roots are restarted cleanly, which syncs their
// heads, and stop hard before they run a round.
func stopOnASyncedHead(t *testing.T, hard bool) (progress bool) {
	cc := newCrashCluster(t, 1, crashTimeout)
	var highest uint64
	for _, r := range cc.roots {
		highest = max(highest, r.cm.blockStore().CommittedRound())
	}
	// all stop cleanly and are opened again: each one syncs its head
	cc.discard()
	for _, r := range cc.roots {
		require.NoError(t, r.db.Close())
		cc.reopen(t, r, r.path)
	}
	if hard {
		// before they run a round, all stop hard: what is synced stays, the chain database is gone
		for _, stop := range cc.observers {
			stop()
		}
		cc.observers = nil
		for _, r := range cc.roots {
			image := lockImage(t, r.path)
			require.NoError(t, r.db.Close())
			cc.reopen(t, r, image)
		}
	}
	for i, r := range cc.roots {
		high := r.cm.blockStore().GetHighQc().GetRound()
		_, err := r.cm.blockStore().Block(high)
		t.Logf("root %d opened: committed=%d highest certificate=%d, holds the block of that certificate=%t, lock=%d", i, r.cm.blockStore().CommittedRound(), high, err == nil,
			mustRound(t, r.cm.safety.storage.GetHighestQcRound))
	}
	cc.run()
	for deadline := time.Now().Add(120 * time.Second); time.Now().Before(deadline) && !progress; time.Sleep(100 * time.Millisecond) {
		progress = !slices.ContainsFunc(cc.roots, func(r *rulesRoot) bool { return r.cm.blockStore().CommittedRound() <= highest+3 })
	}
	for i, r := range cc.roots {
		t.Logf("root %d at the end: round=%d committed=%d (was at most %d) highest certificate=%d recovery=%s", i, r.cm.pacemaker.GetCurrentRound(), r.cm.blockStore().CommittedRound(), highest,
			r.cm.blockStore().GetHighQc().GetRound(), r.cm.recovery.String())
	}
	return progress
}

func TestAllRootsStopHardOnASyncedHead(t *testing.T) {
	require.True(t, stopOnASyncedHead(t, true), "the chain goes on")
}

// Control: the same without the hard stop.
func TestAllRootsRestartCleanly(t *testing.T) {
	require.True(t, stopOnASyncedHead(t, false), "after a clean restart of all roots the chain goes on")
}

// One faulty member and one hard restart of an honest root, in a cluster of four. A and B are honest and run through. M is faulty: it sends its
// timeouts to X only, and is silent at the end. X is honest, its round timer is longer, and for a while it hears only M.
//
//  1. Round r times out. A and B sign their timeouts. M has theirs and its own, and so the timeout certificate of r. A and B do not have it.
//  2. M sends X its timeout of r+1 with that certificate. X enters r+1 without a signature in r, and signs its timeout of r+1, which does not
//     reach A and B.
//  3. X stops hard and starts again. If it does not have the certificate any more it stands in r, where it may not sign.
//  4. The network is whole again, and M is silent. A and B need X to leave round r.
//
// With clean, X is stopped cleanly instead.
func jumpThenRestart(t *testing.T, clean bool) (progress bool) {
	cc := newCrashCluster(t, 1, crashTimeout)
	var m, x *rulesRoot
	var ab []*rulesRoot
	for _, r := range cc.roots {
		switch {
		case cc.started[r] != nil:
			m = r
		case x == nil:
			x = r
		default:
			ab = append(ab, r)
		}
	}
	require.NotNil(t, m)
	require.Len(t, ab, 2)
	mID, xID := m.node.PeerConf.ID, x.node.PeerConf.ID
	observerOfX := cc.observers[slices.Index(cc.roots, x)]

	// X with a longer round timer
	x.stop()
	x.stop = nil
	observerOfX()
	require.NoError(t, x.db.Close())
	cc.reopen(t, x, x.path)
	observerOfX = cc.observers[len(cc.observers)-1]
	x.cm.pacemaker.maxRoundLen = 6 * time.Second
	cc.runRoot(x)
	require.True(t, cc.commits(2, 5, replayWait))

	base := cc.net.getFilter()
	var attack, silent atomic.Bool
	cc.net.setFilter(func(from, to peer.ID, msg any) bool {
		if base != nil && base(from, to, msg) {
			return true
		}
		if from == to {
			return false
		}
		if silent.Load() && from == mID {
			return true // the faulty member says nothing any more
		}
		if !attack.Load() {
			return false
		}
		if _, proposal := msg.(*abdrc.ProposalMsg); proposal {
			return true // every round times out
		}
		if (from == xID || to == xID) && from != mID && to != mID {
			return true // X hears M only
		}
		_, timeout := msg.(*abdrc.TimeoutMsg)
		return timeout && from == mID && to != xID // M sends its timeouts to X only
	})
	attack.Store(true)

	// A and B stay in one round: they have two timeouts of it. M and X pass it.
	var r uint64
	require.Eventually(t, func() bool {
		r = ab[0].cm.pacemaker.GetCurrentRound()
		return ab[1].cm.pacemaker.GetCurrentRound() == r && mustRound(t, x.db.GetHighestVotedRound) > r && x.cm.pacemaker.GetCurrentRound() > r &&
			mustRound(t, ab[0].db.GetHighestVotedRound) == r && mustRound(t, ab[1].db.GetHighestVotedRound) == r
	}, 90*time.Second, 50*time.Millisecond, "X signs in a round after the one A and B stay in")
	time.Sleep(1500 * time.Millisecond) // nothing moves any more
	require.Equal(t, r, ab[0].cm.pacemaker.GetCurrentRound())
	require.Equal(t, r, ab[1].cm.pacemaker.GetCurrentRound())
	epoch := x.cm.InstalledRootEpoch()
	keeps := func(root *rulesRoot, round uint64) bool {
		statement, _, err := root.db.SignedDecision(storage.DecisionTimeout, epoch, round)
		require.NoError(t, err)
		return statement != nil
	}
	t.Logf("before the restart: A and B in round %d, keep a timeout of it: %t %t; X in round %d, has signed up to %d, keeps a timeout of round %d: %t; M in round %d",
		r, keeps(ab[0], r), keeps(ab[1], r), x.cm.pacemaker.GetCurrentRound(), mustRound(t, x.db.GetHighestVotedRound), r, keeps(x, r), m.cm.pacemaker.GetCurrentRound())
	require.False(t, keeps(x, r), "X passed the round without a timeout of its own")

	// X stops and starts again; then the network is whole and M is silent
	x.stop()
	x.stop = nil
	observerOfX()
	path := x.path
	if !clean {
		path = lockImage(t, x.path)
	}
	require.NoError(t, x.db.Close())
	silent.Store(true)
	attack.Store(false)
	cc.reopen(t, x, path)
	cc.runRoot(x)

	honest := append(slices.Clone(ab), x)
	head := ab[0].cm.blockStore().CommittedRound()
	for deadline := time.Now().Add(120 * time.Second); time.Now().Before(deadline) && !progress; time.Sleep(100 * time.Millisecond) {
		progress = !slices.ContainsFunc(honest, func(root *rulesRoot) bool { return root.cm.blockStore().CommittedRound() <= head+3 })
	}
	for i, root := range honest {
		name := []string{"A", "B", "X"}[i]
		round := root.cm.pacemaker.GetCurrentRound()
		t.Logf("%s at the end: round=%d highQC=%d committed=%d (was %d) has signed up to %d, keeps a timeout of its round: %t", name, round,
			root.cm.blockStore().GetHighQc().GetRound(), root.cm.blockStore().CommittedRound(), head, mustRound(t, root.db.GetHighestVotedRound), keeps(root, round))
	}
	return progress
}

func TestHardRestartAfterJumpOverTimedOutRound(t *testing.T) {
	require.True(t, jumpThenRestart(t, false), "X keeps the certificate over a hard stop")
}

// Control: the same with a clean stop of X, which keeps the timeout certificate.
func TestCleanRestartAfterJumpOverTimedOutRound(t *testing.T) {
	require.True(t, jumpThenRestart(t, true), "X keeps the certificate over a clean stop and the chain goes on")
}

// All roots stop hard after rounds that ended by a timeout certificate. A and B run through, C is down while the rounds time out and joins the
// others by their certificate, D signs the timeouts and is lost in the stop. C has no timeout for the first of these rounds: without the
// certificate that led to its last signature, A, B and C could never leave that round.
func timeoutRoundsThenStop(t *testing.T, cDown, dGone bool) (progress bool) {
	cc := newCrashCluster(t, 1, crashTimeout)
	var c, d *rulesRoot
	for _, r := range cc.roots {
		switch {
		case cc.started[r] != nil:
			d = r
		case c == nil:
			c = r
		}
	}
	require.NotNil(t, c)
	require.NotNil(t, d)
	name := func(r *rulesRoot) string {
		switch r {
		case c:
			return "C"
		case d:
			return "D"
		}
		return fmt.Sprintf("root%d", slices.Index(cc.roots, r))
	}
	base := cc.net.getFilter()
	var noProposals atomic.Bool
	filter := func(from, to peer.ID, msg any) bool {
		if base != nil && base(from, to, msg) {
			return true
		}
		_, proposal := msg.(*abdrc.ProposalMsg)
		return proposal && noProposals.Load()
	}
	cc.net.setFilter(filter)

	var image string
	if cDown {
		c.stop()
		c.stop = nil
		cc.observers[slices.Index(cc.roots, c)]()
		image = lockImage(t, c.path)
		require.NoError(t, c.db.Close())
	}
	running := slices.DeleteFunc(slices.Clone(cc.roots), func(r *rulesRoot) bool { return cDown && r == c })
	// the three others go on without C
	at := running[0].cm.blockStore().CommittedRound()
	require.Eventually(t, func() bool {
		return !slices.ContainsFunc(running, func(r *rulesRoot) bool { return r.cm.blockStore().CommittedRound() < at+4 })
	}, 60*time.Second, 20*time.Millisecond, "the others commit without C")

	// from here no proposal arrives: every round ends by a timeout certificate
	noProposals.Store(true)
	time.Sleep(200 * time.Millisecond)
	var from uint64
	for _, r := range running {
		from = max(from, r.cm.pacemaker.GetCurrentRound())
	}
	require.Eventually(t, func() bool {
		return !slices.ContainsFunc(running, func(r *rulesRoot) bool { return r.cm.pacemaker.GetCurrentRound() < from+3 })
	}, 90*time.Second, 20*time.Millisecond, "three rounds time out")
	for _, r := range running {
		t.Logf("%s after the timeout rounds: round=%d highQC=%d committed=%d voted=%d", name(r), r.cm.pacemaker.GetCurrentRound(),
			r.cm.blockStore().GetHighQc().GetRound(), r.cm.blockStore().CommittedRound(), mustRound(t, r.db.GetHighestVotedRound))
	}
	if cDown {
		// C returns: the timeouts of the others carry the certificate of the round before, C joins them in the round they are in
		cc.reopen(t, c, image)
		cc.runRoot(c)
		require.Eventually(t, func() bool { return mustRound(t, c.db.GetHighestVotedRound) >= from+3 }, 90*time.Second, 20*time.Millisecond,
			"C signs a timeout in a round of the others")
		t.Logf("C is back: round=%d highQC=%d voted=%d", c.cm.pacemaker.GetCurrentRound(), c.cm.blockStore().GetHighQc().GetRound(), mustRound(t, c.db.GetHighestVotedRound))
	}
	// all stop hard. D is lost.
	kept := cc.stopHard(t)
	noProposals.Store(false)
	var gone []*rulesRoot
	if dGone {
		gone = append(gone, d)
	}
	cc.restart(t, kept, func(peer.ID, peer.ID, any) bool { return false }, gone...)
	for _, r := range cc.roots {
		t.Logf("%s reopened: highQC=%d committed=%d voted=%d lock=%d", name(r), r.cm.blockStore().GetHighQc().GetRound(), r.cm.blockStore().CommittedRound(),
			mustRound(t, r.db.GetHighestVotedRound), mustRound(t, r.db.GetHighestQcRound))
	}
	cc.run()
	for deadline := time.Now().Add(120 * time.Second); time.Now().Before(deadline) && !progress; time.Sleep(100 * time.Millisecond) {
		progress = !slices.ContainsFunc(cc.roots, func(r *rulesRoot) bool { return r.cm.blockStore().CommittedRound() <= kept.highest+3 })
	}
	for _, r := range cc.roots {
		round := r.cm.pacemaker.GetCurrentRound()
		statement, _, err := r.db.SignedDecision(storage.DecisionTimeout, r.cm.InstalledRootEpoch(), round)
		require.NoError(t, err)
		t.Logf("%s after 120 s or progress: round=%d highQC=%d committed=%d (highest before the stop %d) voted=%d lock=%d keeps a timeout of this round=%t", name(r), round,
			r.cm.blockStore().GetHighQc().GetRound(), r.cm.blockStore().CommittedRound(), kept.highest, mustRound(t, r.db.GetHighestVotedRound),
			mustRound(t, r.db.GetHighestQcRound), statement != nil)
	}
	return progress
}

func TestAllRootsStopHardAfterTimeoutRoundsOneWasDownOneIsLost(t *testing.T) {
	require.True(t, timeoutRoundsThenStop(t, true, true), "the three roots that are left go on")
}

// Control: the same, but D is back too. The three signers of each timed-out round are there.
func TestAllRootsStopHardAfterTimeoutRoundsOneWasDown(t *testing.T) {
	require.True(t, timeoutRoundsThenStop(t, true, false), "with all four roots back the chain goes on")
}

// Control: C was up in the timeout rounds and signed them. D is lost.
func TestAllRootsStopHardAfterTimeoutRoundsOneIsLost(t *testing.T) {
	require.True(t, timeoutRoundsThenStop(t, false, true), "three roots that signed every timed-out round go on")
}

// signedAfterTimeouts is a root that signed its timeout in a round entered by a timeout certificate, and the rest of its committee.
func signedAfterTimeouts(t *testing.T) (c *anchorCluster, root *anchorReplica, tc *rctypes.TimeoutCert) {
	t.Helper()
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c = startAnchorCluster(t, replicas, anchor)
	for range 5 {
		c.advance()
	}
	advanceByTimeouts(c)
	root = firstReplica(replicas)
	tc = root.manager.pacemaker.LastRoundTC()
	require.NotNil(t, tc)
	root.manager.onLocalTimeout(t.Context())
	require.Equal(t, tc.GetRound()+1, mustRound(t, root.db.GetHighestVotedRound))
	root.manager.pacemaker.Stop()
	return c, root, tc
}

// After an unclean stop the root is in the round it signed in, and sends the timeout it signed there again.
func TestHardStopKeepsTheRound(t *testing.T) {
	_, root, tc := signedAfterTimeouts(t)
	m, db := startFrom(t, root, lockImage(t, root.dbPath), nil)
	last, err := m.blockStore().GetLastTC()
	require.NoError(t, err)
	require.Less(t, last.GetRound(), tc.GetRound(), "the chain database has lost it")
	require.NoError(t, restoreOnly(t, m))
	require.NoError(t, m.startContext(t.Context()))
	voted := mustRound(t, db.GetHighestVotedRound)
	require.Equal(t, voted, m.pacemaker.GetCurrentRound())
	m.onLocalTimeout(t.Context())
	sent := m.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootTimeout)
	require.NotEmpty(t, sent)
	require.Equal(t, voted, sent[0].Message.(*abdrc.TimeoutMsg).GetRound())
}

// A certificate that is not valid, or of another epoch, does not stop the start and is not used. The marks stay, and the root signs nothing below them.
func TestHardStopWithAnUnusableRoundCertificate(t *testing.T) {
	for name, damage := range map[string]func(*rctypes.TimeoutCert){
		"signature":     func(tc *rctypes.TimeoutCert) { firstVote(tc).Signature[5] ^= 1 },
		"round":         func(tc *rctypes.TimeoutCert) { tc.Timeout.Round += 100 },
		"another epoch": func(tc *rctypes.TimeoutCert) { tc.Timeout.Epoch-- },
		"no quorum":     func(tc *rctypes.TimeoutCert) { tc.Signatures = nil },
		"unreadable":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			_, root, tc := signedAfterTimeouts(t)
			path := lockImage(t, root.dbPath)
			raw, err := bbolt.Open(path+".signing", 0600, nil)
			require.NoError(t, err)
			require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
				require.NoError(t, tx.Bucket([]byte("votes")).Delete([]byte("vote"))) // the timeout itself carries the certificate too
				b := tx.Bucket([]byte("safety"))
				require.NotNil(t, b.Get([]byte("roundTC")))
				if damage == nil {
					return b.Put([]byte("roundTC"), []byte{0xff})
				}
				bad := clone(t, tc)
				damage(bad)
				return b.Put([]byte("roundTC"), revBytes(t, bad))
			}))
			require.NoError(t, raw.Close())
			m, db := startFrom(t, root, path, nil)
			voted := mustRound(t, db.GetHighestVotedRound)
			require.NoError(t, restoreOnly(t, m))
			require.NoError(t, m.startContext(t.Context()))
			require.Less(t, m.pacemaker.GetCurrentRound(), voted)
			m.onLocalTimeout(t.Context())
			require.Empty(t, m.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootTimeout))
			require.Equal(t, voted, mustRound(t, db.GetHighestVotedRound))
		})
	}
}

func firstVote(tc *rctypes.TimeoutCert) *rctypes.TimeoutVote {
	for _, v := range tc.Signatures {
		return v
	}
	return nil
}

// The last signature is a vote in a round that was entered by a timeout certificate: the root starts in that round again (review of #1850).
func TestHardStopKeepsTheRoundOfAVote(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 5 {
		c.advance()
	}
	advanceByTimeouts(c) // the next proposal follows a timeout certificate
	proposal := c.proposals[len(c.proposals)-1]
	require.NotNil(t, proposal.LastRoundTc)
	c.advance() // everyone votes for it
	checked := 0
	for _, root := range replicas {
		voted := mustRound(t, root.db.GetHighestVotedRound)
		if voted != proposal.Block.Round {
			continue
		}
		checked++
		kept, err := root.db.RoundTC()
		require.NoError(t, err)
		require.Equal(t, proposal.Block.Round-1, kept.GetRound())
		root.manager.pacemaker.Stop()
		m, _ := startFrom(t, root, lockImage(t, root.dbPath), nil)
		require.NoError(t, restoreOnly(t, m))
		require.NoError(t, m.startContext(t.Context()))
		require.Equal(t, voted, m.pacemaker.GetCurrentRound())
		_, err = m.blockStore().Block(voted)
		require.NoError(t, err)
	}
	require.NotZero(t, checked, "somebody voted in the round after the timeout")
}

func TestMoveSignerAfterVoteFollowingTimeout(t *testing.T) {
	for _, empty := range []bool{false, true} {
		t.Run(fmt.Sprintf("empty store %v", empty), func(t *testing.T) {
			replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
			c := startAnchorCluster(t, replicas, anchor)
			moved := firstReplica(replicas)
			path := lockImage(t, moved.dbPath)
			for range 5 {
				c.advance()
			}
			if !empty {
				path = lockImage(t, moved.dbPath)
			}
			advanceByTimeouts(c)
			proposal := c.proposals[len(c.proposals)-1]
			round := proposal.Block.Round
			require.NotNil(t, proposal.LastRoundTc)
			for _, r := range replicas {
				require.NoError(t, r.manager.onProposalMsg(t.Context(), proposal))
				require.Equal(t, round, mustRound(t, r.db.GetHighestVotedRound))
				r.manager.pacemaker.Stop()
			}
			journal := moveSignerWithRoundTC(t, moved, proposal.LastRoundTc)
			header, err := journal.Header()
			require.NoError(t, err)
			require.NoError(t, journal.SetGate(true, header.Binding.Generation))
			permitCheckpointVoting(t, header.Binding.Generation)
			for _, r := range replicas {
				image := path
				if r != moved {
					image = lockImage(t, r.dbPath)
				}
				m, db := startFrom(t, r, image, nil)
				if r == moved {
					require.Less(t, mustRound(t, db.GetHighestVotedRound), round)
					if empty {
						require.Nil(t, m.blockStore().GetHighQc())
					}
					m.safety.storage = &custodySafetyStore{root: db, journal: journal}
				}
				require.NoError(t, restoreOnly(t, m))
				require.NoError(t, m.startContext(t.Context()))
				require.Equal(t, round, m.pacemaker.GetCurrentRound())
				r.manager = m
				r.net = m.net.(*testnetwork.MockNet)
			}
			m := moved.manager
			require.Equal(t, round, mustRound(t, m.safety.storage.GetHighestVotedRound))
			require.Equal(t, revBytes(t, proposal.LastRoundTc), revBytes(t, m.pacemaker.LastRoundTC()))
			require.ErrorIs(t, m.safety.isSafeToVote(proposal.Block, m.pacemaker.LastRoundTC()), ErrAlreadyVotedForRound)
			if empty {
				// The checkpoint has no parent block. Recover it before checking
				// the conflicting vote so the voted mark is what refuses it.
				m.requestLock(t.Context())
				for _, r := range replicas {
					if r != moved && m.recovery.InRecovery() {
						_ = m.onStateResponse(t.Context(), clone(t, revState(t, r.manager)))
					}
				}
				require.False(t, m.recovery.InRecovery())
			}
			gate := &votingGate{
				journal: journal, binding: header.Binding, trust: moved.store,
				installed: m.InstalledRootEpoch,
				committed: func() (uint64, uint64) { return anchor.Epoch, m.blockStore().CommittedRound() },
				highQC:    func() *rctypes.QuorumCert { return m.blockStore().GetHighQc() },
				duties:    dutiesFunc(func(uint64, uint64) error { return nil }),
			}
			m.safety.voting = gate
			m.safety.signer = gate.signer(ordinaryConsensus)
			vote, err := m.safety.MakeVote(proposal.Block, make([]byte, 32), m.blockStore().GetHighQc(), m.pacemaker.LastRoundTC())
			require.ErrorIs(t, err, ErrAlreadyVotedForRound)
			require.Nil(t, vote)
			rev2Timeouts(t, replicas)
			for _, r := range replicas {
				require.Equal(t, round+1, r.manager.pacemaker.GetCurrentRound())
			}
		})
	}
}

func moveSignerWithRoundTC(t *testing.T, r *anchorReplica, tc *rctypes.TimeoutCert) *signerjournal.Journal {
	t.Helper()
	dir := t.TempDir()
	_, err := signerjournal.InitHome(dir)
	require.NoError(t, err)
	dest, err := signerjournal.PrepareImport(dir)
	require.NoError(t, err)
	state, err := r.db.FenceSignerTransfer(dest)
	require.NoError(t, err)
	require.Equal(t, revBytes(t, tc), state.RoundTC)
	key := r.manager.safety.signer
	verifier, err := key.Verifier()
	require.NoError(t, err)
	pub, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	binding := signerjournal.Binding{Network: 5, Generation: [32]byte{1}, NodeID: r.manager.id.String(), Key: pub}
	transfer := TransferSigningState(state)
	verify := func(tc *rctypes.TimeoutCert) error {
		return VerifyTransferRoundTC(tc, r.store, r.manager.epochAnchor)
	}
	for name, damage := range map[string]func(*rctypes.TimeoutCert){
		"signature": func(tc *rctypes.TimeoutCert) { firstVote(tc).Signature[0] ^= 1 },
		"epoch":     func(tc *rctypes.TimeoutCert) { tc.Timeout.Epoch++ },
		"round":     func(tc *rctypes.TimeoutCert) { tc.Timeout.Round++ },
		"quorum":    func(tc *rctypes.TimeoutCert) { tc.Signatures = nil },
	} {
		bad := clone(t, tc)
		damage(bad)
		transfer.RoundTC = revBytes(t, bad)
		pkg, err := signerjournal.BuildTransfer(binding, key, transfer, dest)
		require.NoError(t, err)
		_, err = signerjournal.ImportWithRoundTC(dir, pkg, binding, verify)
		require.ErrorIs(t, err, signerjournal.ErrNotATransfer, name)
	}
	transfer.RoundTC = []byte{0xff}
	badPkg, err := signerjournal.BuildTransfer(binding, key, transfer, dest)
	require.NoError(t, err)
	_, err = signerjournal.ImportWithRoundTC(dir, badPkg, binding, verify)
	require.ErrorIs(t, err, signerjournal.ErrNotATransfer)
	transfer.RoundTC = state.RoundTC
	pkg, err := signerjournal.BuildTransfer(binding, key, transfer, dest)
	require.NoError(t, err)
	j, err := signerjournal.ImportWithRoundTC(dir, pkg, binding, verify)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, j.Close()) })
	return j
}

// A root that timed out in a round without a vote there is in that round again after an unclean stop, also if it did not vote for the block of
// the certificate it signed the timeout with: its lock is lower, so the lock does not show that something is missing.
func TestHardStopKeepsTheRoundOfAQuorumCertificate(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 5 {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1]
	round := last.Block.Round
	root := c.replicas[c.leader(round)] // it has made the certificate of the round before
	high := root.manager.blockStore().GetHighQc().GetRound()
	require.Equal(t, round-1, high)
	require.Less(t, mustRound(t, root.db.GetHighestQcRound), high)
	root.manager.onLocalTimeout(t.Context())
	require.Equal(t, round, mustRound(t, root.db.GetHighestVotedRound))
	root.manager.pacemaker.Stop()

	for _, kept := range []bool{true, false} {
		path := lockImage(t, root.dbPath)
		if !kept {
			dropVoteBlocks(t, path)
		}
		m, _ := startFrom(t, root, path, nil)
		require.NoError(t, restoreOnly(t, m))
		require.NoError(t, m.startContext(t.Context()))
		require.Equal(t, round, m.pacemaker.GetCurrentRound())
		_, missing, err := m.missingLock()
		require.NoError(t, err)
		require.Equal(t, !kept, missing)
		m.onLocalTimeout(t.Context())
		sent := m.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootTimeout)
		require.NotEmpty(t, sent, "the timeout it has signed")
		require.Equal(t, round, sent[0].Message.(*abdrc.TimeoutMsg).GetRound())
	}
}

// The block of the last vote is in the block tree again after an unclean stop, so that this root can give it to one that holds its certificate.
func TestHardStopKeepsTheBlockOfTheLastVote(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 5 {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-2].Block // all have voted for it, and only the leader of the next round has its certificate
	for id, root := range replicas {
		if id == c.leader(last.Round+1) {
			continue
		}
		root.manager.pacemaker.Stop()
		require.Equal(t, last.Round, mustRound(t, root.db.GetHighestVotedRound))
		m, _ := startFrom(t, root, lockImage(t, root.dbPath), nil)
		require.NoError(t, restoreOnly(t, m))
		require.Equal(t, last.Round-1, m.blockStore().GetHighQc().GetRound())
		block, err := m.blockStore().Block(last.Round)
		require.NoError(t, err)
		require.Equal(t, revBytes(t, last), revBytes(t, block.BlockData))
		require.True(t, slices.ContainsFunc(revState(t, m).Pending, func(b *rctypes.BlockData) bool { return b.Round == last.Round }))
	}
}
