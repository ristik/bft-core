package consensus

import (
	"errors"
	"maps"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

// eachEndorsementRule plays a schedule under both rules (#1493). By the committing-vote rule a root signs the successor entry in the vote that would commit
// the handoff, and the tests expect the violations that allows: they show that the schedule still reaches the weak point. By the final rule the same schedule
// must leave no honest signature on an entry that never committed, and the committed entry must get its quorum. play returns the finished world, and both
// rules must have committed the same handoff, so it is the same attack.
func eachEndorsementRule(t *testing.T, play func(t *testing.T, final bool) *utbWorld4) {
	var committed [2]map[string]uint64
	for i, name := range []string{"endorsed with the committing vote", "endorsed once final"} {
		t.Run(name, func(t *testing.T) { committed[i] = play(t, i == 1).committed })
	}
	if !t.Failed() {
		require.Equal(t, committed[0], committed[1], "the schedule has the same outcome under both rules")
	}
}

const (
	utbF = 0 // the faulty root
	utbA = 1
	utbC = 2
	utbD = 3
)

// utbAbandonedOrdering is the schedule of the violation in an epoch of the legacy leader policy, the one of a genesis epoch. The head is round 40; H1
// and H2 are two orderings of the same handoff, with different activation rounds.
func utbAbandonedOrdering() []utbRound {
	const fad, acd, fac = 0b1011, 0b1110, 0b0111
	return []utbRound{
		// 41: A orders H1. C alone forms the certificate, elects F for round 43 and proposes 42, which only C gets. C endorses H1's entry to F.
		{proposal: utbAll, votes: utbAll, timeout: fad},
		{timeout: fad}, {timeout: fad}, {timeout: fad}, {timeout: fad}, {timeout: fad}, // 42-46: the certificates of F, A and D know nothing above the head
		// 47: D orders H2 on the head. F forms the certificate and keeps it.
		{proposal: utbAll, votes: utbAll, timeout: acd},
		{timeout: acd}, {timeout: acd}, // 48, 49: the certificates of A, C and D know H1 and not H2
		// 50: C proposes on H1. D alone forms the certificate and proposes 51, which only D gets. D endorses H1's entry to F.
		{proposal: utbAll, votes: utbAll, timeout: fac},
		{timeout: fac}, // 51: F has reported its certificate of H2: every later round extends it
	}
}

// utbLegacyWorld is a head in round 40 and a time at which C elects F.
func utbLegacyWorld(t *testing.T, change func(*utbWorldOptions)) *utbWorld4 {
	o := utbWorldOptions{faulty: utbF, base: 40, freeze: 38, activation: 46, author: utbD, now: 4102444810}
	if change != nil {
		change(&o)
	}
	return newUTBWorld4(t, o)
}

func (w *utbWorld4) trace() {
	for _, s := range w.log {
		w.t.Log(s)
	}
}

// The faulty root gets a quorum of raw signatures for the entry of an ordering that was abandoned, and the handoff commits with another entry. It
// never signs a conflicting consensus message: it holds its certificate back, and signs the abandoned entry.
func TestUTBAbandonedOrderingGetsAQuorum(t *testing.T) {
	eachEndorsementRule(t, func(t *testing.T, final bool) *utbWorld4 {
		// The genesis selector draws from the certified head, which binds the shard's reference and the start
		// of its EVM order. This time keeps the same round-43 premise for both codecs.
		w := utbLegacyWorld(t, func(o *utbWorldOptions) { o.now, o.final = 4102444825, final })
		w.play(utbAbandonedOrdering()[:1])
		elected, err := w.roots[utbC].cm.leaderSelector.GetLeaderForRound(43)
		require.NoError(t, err)
		require.Equal(t, utbF, w.index(elected), "premise: C gives its vote for round 42 to F")
		w.playFrom(1, utbAbandonedOrdering())
		require.True(t, w.settleHandoff())
		w.trace()
		require.Len(t, w.committed, 1, "the handoff commits once")
		requireAbandoned(t, w, true)
		return w
	})
}

// requireAbandoned checks the faulty root's shares (or, if only issued is meant, all shares ever signed) after a schedule.
func requireAbandoned(t *testing.T, w *utbWorld4, collected bool) {
	t.Helper()
	of := w.issued
	if collected {
		of = w.held
	}
	if w.o.final {
		require.NoError(t, w.check(w.issued), "no quorum exists for an entry whose handoff never committed")
		require.Empty(t, w.abandoned(w.issued), "nor a single honest signature")
		if len(w.committed) != 0 {
			w.requireEndorsed()
		} else {
			require.Empty(t, w.issued)
		}
		return
	}
	require.Error(t, w.check(of), "today's rule allows the violation")
	var accepted int
	for _, unsigned := range w.abandoned(of) {
		if w.witness(unsigned, of[unsigned]) == nil { // a client that has the predecessor accepts the entry of a handoff that never committed
			accepted++
		}
	}
	require.Equal(t, 1, accepted)
}

// The same with an expired handoff: H1 is abandoned, the next ordered record is the mandatory abort, and the epoch does not change at all. A second
// attempt with another body then commits, on the stores of the first, and the two entries have the same predecessor.
func TestUTBAbortedHandoffGetsAQuorum(t *testing.T) {
	eachEndorsementRule(t, func(t *testing.T, final bool) *utbWorld4 {
		w := utbLegacyWorld(t, func(o *utbWorldOptions) { o.freeze, o.now, o.final = 20, 4102444819, final }) // it expires in round 45
		w.play(utbAbandonedOrdering()[:1])
		elected, err := w.roots[utbC].cm.leaderSelector.GetLeaderForRound(43)
		require.NoError(t, err)
		require.Equal(t, utbF, w.index(elected), "premise: C gives its vote for round 42 to F; the time above selects it for this state root")
		w.playFrom(1, utbAbandonedOrdering())
		require.True(t, w.settleHandoff())
		w.trace()
		require.Empty(t, w.committed, "the handoff is aborted")
		requireAbandoned(t, w, true)

		first := slices.Collect(maps.Keys(w.issued))
		w.again(func(o *utbWorldOptions) { o.base, o.freeze, o.activation, o.stake = 100, 98, 106, "-second" })
		require.True(t, w.settleHandoff())
		require.Len(t, w.committed, 1)
		if final {
			w.requireEndorsed()
		}
		w.trace()
		for unsigned := range w.committed {
			require.NotContains(t, first, unsigned)
			require.NoError(t, w.witness(unsigned, w.issued[unsigned]), "the second attempt has its own quorum from the same predecessor")
		}
		return w
	})
}

// By the committing-vote rule, a crash between signing and sending: C's endorsement of round 42 is durable and never leaves it. A restarted root does not send it again: it
// retransmits its timeout, not its vote. So the faulty root does not get it, and the shares that exist reach a quorum all the same.
func TestUTBEndorsementOfACrashedRoot(t *testing.T) {
	w := utbLegacyWorld(t, nil)
	w.roots[utbC].crashOnVote = true
	s := utbAbandonedOrdering()
	w.play(s[:6])
	require.True(t, w.roots[utbC].down)
	require.Len(t, w.issued, 1, "the crashed root's share is durable")
	require.Empty(t, w.held)
	w.restart(utbC)
	w.play(append(make([]utbRound, 6, len(s)), s[6:]...))
	require.True(t, w.settleHandoff())
	w.trace()
	require.Len(t, w.committed, 1)
	require.NoError(t, w.check(w.held))
	requireAbandoned(t, w, false)
}

// The key signs before the vote is durable, so a root whose disk fails has made a share it knows nothing of, and after a restart it may vote for another block of
// that round. The share exists all the same: by the final rule it is on the entry of the committed handoff, like the one the root makes later.
func TestUTBEndorsementWhoseWriteFails(t *testing.T) {
	for _, scheme := range []uint64{votesig.SchemeLegacy, votesig.SchemeDomainBound} {
		t.Run("scheme "+strconv.FormatUint(scheme, 10), func(t *testing.T) {
			w := suffixWorld(t, scheme)
			w.roots[utbF].mute = true // the quorum needs the root whose write fails
			c := w.roots[utbC]
			c.failWrite = true
			require.True(t, w.runUntil(func() bool { return c.failed }))
			require.Len(t, w.committed, 1)
			require.Len(t, w.issued, 1)
			for _, shares := range w.issued {
				require.Contains(t, shares, utbC, "the share was made")
			}
			require.NoError(t, w.check(w.issued))
			round := w.signings[slices.IndexFunc(w.signings, func(s utbSigning) bool { return s.root == utbC })].round
			statement, _, err := c.db.SignedDecision(storage.DecisionVote, 1, round)
			require.NoError(t, err)
			require.Nil(t, statement, "and the root has no record of it")
			c.down, c.inbox = true, nil
			w.restart(utbC)
			w.requireEndorsed()
			w.trace()
			require.Len(t, w.issued, 1)
		})
	}
}

// utbFixedRotation is root-wrr-v1. With equal weights it is a plain rotation: the root before F in it leads every round whose votes go to F.
func utbFixedRotation(w *utbWorld4) Leader {
	l, err := leader.NewWeighted(4, w.trust.RootNodes)
	require.NoError(w.t, err)
	return l
}

// Under a fixed rotation the same schedule gives the faulty root one share less. The round of an abandoned endorsement is led by its only honest
// endorser (any other honest root that got the proposal would hold the certificate of H1 as well, and no later timeout certificate could miss
// both), and the votes of a round go to the next leader: F gets endorsements in the rounds its predecessor leads, all from that one root. The shares
// that were signed and sent reach a quorum, so this is a limit of F's collection and not of the rule.
func TestUTBAbandonedOrderingUnderAFixedRotation(t *testing.T) {
	for _, scheme := range []uint64{votesig.SchemeLegacy, votesig.SchemeDomainBound} {
		t.Run("scheme "+strconv.FormatUint(scheme, 10), func(t *testing.T) {
			eachEndorsementRule(t, func(t *testing.T, final bool) *utbWorld4 {
				w := utbLegacyWorld(t, func(o *utbWorldOptions) {
					o.selector, o.final = utbFixedRotation, final
					o.useScheme(scheme)
				})
				w.play(utbAbandonedOrdering())
				require.True(t, w.settleHandoff())
				w.trace()
				require.Len(t, w.committed, 1)
				require.NoError(t, w.check(w.held))
				requireAbandoned(t, w, false)
				return w
			})
		})
	}
}

// useScheme selects the signing scheme. The head of a scheme 2 world is one round earlier: its commit certificate is of the empty block after it, so the
// schedule starts in the same round.
func (o *utbWorldOptions) useScheme(scheme uint64) {
	if scheme == votesig.SchemeDomainBound {
		o.base--
		o.signing = votesig.Config{Scheme: votesig.SchemeDomainBound, Network: 5, Genesis: [32]byte{7}, UTB: true}
	}
}

// utbRecoveryRun isolates the four unconditional recovery rounds. The surrounding
// rounds use the fixture's fixed rotation so the same messages reach the run.
type utbRecoveryRun struct {
	Leader
	runs *leader.EpochReputation
}

const utbRun = 1000 // the first round of the faulty root's recovery run

func (s utbRecoveryRun) GetLeaderForRound(round uint64) (peer.ID, error) {
	if round >= utbRun && round < utbRun+leader.RecoveryRun {
		return s.runs.GetLeaderForRound(round)
	}
	return s.Leader.GetLeaderForRound(round)
}

func utbRecoverySelector(w *utbWorld4) Leader {
	const start = utbRun - 20 - leader.RecoverySpacing + leader.RecoveryRun
	rotation, err := leader.NewWeighted(start, w.trust.RootNodes)
	require.NoError(w.t, err)
	runs, err := leader.NewEpochReputation(make([]byte, 32), 1, start, w.trust.QuorumThreshold, w.trust.RootNodes,
		func() (leader.LeaderHead, error) { return leader.LeaderHead{}, errors.New("not asked in a run") })
	require.NoError(w.t, err)
	require.True(w.t, runs.RecoveryRunStart(utbRun))
	return utbRecoveryRun{Leader: rotation, runs: runs}
}

// takeVotes is the faulty root taking the votes of a round for itself: it forms the certificate, and its manager never sees them.
func (w *utbWorld4) takeVotes(round uint64) *drctypes.QuorumCert {
	register := NewVoteRegister()
	var qc *drctypes.QuorumCert
	for _, e := range slices.Clone(w.wire) {
		if e.kind != "vote" || e.round != round || e.to != w.faulty {
			continue
		}
		e.done = true
		w.wire = slices.DeleteFunc(w.wire, func(x *utbEnvelope) bool { return x == e })
		w.keep(e)
		got, err := register.InsertVote(e.decode(w.t).(*abdrc.VoteMsg), profile2QuorumInfo{w.trust})
		require.NoError(w.t, err)
		if got != nil {
			qc = got
		}
	}
	return qc
}

// proposeAs sends a suffix block the faulty root signs with its own key, next to what its manager proposes.
func (w *utbWorld4) proposeAs(round uint64, qc *drctypes.QuorumCert, tc *drctypes.TimeoutCert, to ...int) {
	m := w.members[w.faulty]
	p := &abdrc.ProposalMsg{LastRoundTc: tc, Block: &drctypes.BlockData{Version: 3, Author: m.ID, Round: round, Epoch: 1, Timestamp: w.now, Qc: qc,
		Payload: &drctypes.Payload{Version: 3}}}
	require.NoError(w.t, p.Sign(m.Signer))
	raw, err := types.Cbor.Marshal(p)
	require.NoError(w.t, err)
	for _, i := range to {
		w.deliver(&utbEnvelope{from: w.faulty, to: i, kind: "proposal", round: round, typ: reflect.TypeOf(*p), raw: raw})
	}
}

// heardTimeouts is what the timeout votes the faulty root received for the round give it: the highest certificate and the timeout certificate.
func (w *utbWorld4) heardTimeouts(round uint64) (high *drctypes.QuorumCert, tc *drctypes.TimeoutCert) {
	register := NewVoteRegister()
	for _, m := range w.heard {
		if m.Timeout.Round != round || tc != nil {
			continue
		}
		got, _, err := register.InsertTimeoutVote(m, profile2QuorumInfo{w.trust})
		require.NoError(w.t, err)
		if high == nil || m.Timeout.HighQc.GetRound() > high.GetRound() {
			high = m.Timeout.HighQc
		}
		tc = got
	}
	return high, tc
}

// The recovery run of root-reputation-v2, the policy of every later epoch, gives the faulty root four rounds in a row, and with them the votes of the
// round before and of its first three. Here it signs two proposals of one round, which its key alone allows.
func TestUTBAbandonedOrderingInARecoveryRun(t *testing.T) {
	eachEndorsementRule(t, playUTBRecoveryRun)
}

func playUTBRecoveryRun(t *testing.T, final bool) *utbWorld4 {
	const r = uint64(utbRun)
	w := newUTBWorld4(t, utbWorldOptions{faulty: utbF, base: r - 4, freeze: r - 6, activation: r + 3, author: utbA, now: 4102444800, selector: utbRecoverySelector, final: final,
		signing: votesig.Config{Scheme: votesig.SchemeDomainBound, Network: 5, Genesis: [32]byte{7}, UTB: true}}) // the policy needs scheme 2
	is := func(kind string, round uint64) func(*utbEnvelope) bool {
		return func(e *utbEnvelope) bool { return e.kind == kind && e.round == round }
	}
	// R-2: C orders H1. D alone forms the certificate and proposes R-1, which only D gets. D endorses H1's entry to F.
	w.pump(is("proposal", r-2))
	w.pump(is("vote", r-2))
	w.pump(is("vote", r-1))
	// R: the certificates of F, A and C know nothing above the head. F orders H2 on it and keeps the certificate.
	w.endRound(r-2, utbF, utbA, utbC)
	w.endRound(r-1, utbF, utbA, utbC)
	w.pump(is("proposal", r))
	w.pump(is("vote", r))
	require.EqualValues(t, r, w.roots[utbF].cm.blockStore().GetHighQc().GetRound())
	// R+1: the timeouts of A, C and D make a certificate that knows H1 and not H2. F proposes on H1.
	w.endRound(r, utbA, utbC, utbD)
	h1, tc := w.heardTimeouts(r)
	require.EqualValues(t, r-2, h1.GetRound(), "D reported its certificate of H1")
	require.NotNil(t, tc)
	w.proposeAs(r+1, h1, tc, utbA, utbC, utbD)
	qc := w.takeVotes(r + 1)
	require.NotNil(t, qc)
	// R+2: only A gets the next block on it. A endorses H1's entry to F.
	w.proposeAs(r+2, qc, nil, utbA)
	require.Nil(t, w.takeVotes(r+2))
	// From here F reports its certificate of H2, and every later round extends it.
	w.endRound(r+1, utbF, utbC, utbD)
	w.endRound(r+2, utbF, utbC, utbD)
	resolved := w.settleHandoff()
	w.trace()
	require.True(t, resolved)
	require.Len(t, w.committed, 1)
	requireAbandoned(t, w, true)
	return w
}

// utbRandomGroups gives the old committee of a later epoch equal or unequal weights, and the handoff a successor that keeps its members or has none of them. No
// single root has a third of the weight, so the three honest ones are a quorum.
func utbRandomGroups(rng *rand.Rand, scheme uint64, o *utbWorldOptions) {
	if scheme == votesig.SchemeDomainBound {
		o.weights = [][]uint64{nil, {1, 2, 2, 2}, {3, 3, 3, 1}, {3, 2, 3, 3}, {5, 4, 4, 3}}[rng.IntN(5)]
	}
	o.disjoint = rng.IntN(2) == 0
}

// utbRandomSchedule is either a schedule of independent random rounds in a random world, or the known one with up to three random rounds in it.
func utbRandomSchedule(rng *rand.Rand, o *utbWorldOptions) []utbRound {
	triples := []uint8{0b0111, 0b1011, 0b1101, 0b1110}
	random := func() utbRound {
		r := utbRound{votes: utbAll}
		switch rng.IntN(3) {
		case 0:
			r.proposal = utbAll
		case 1:
			r.proposal = uint8(rng.IntN(16))
		}
		if rng.IntN(5) == 0 {
			r.votes = uint8(rng.IntN(16))
		}
		if rng.IntN(5) != 0 {
			r.timeout = triples[rng.IntN(4)]
		}
		return r
	}
	if rng.IntN(2) == 0 {
		o.faulty, o.author, o.freeze = rng.IntN(4), rng.IntN(4), []uint64{20, 24, 38}[rng.IntN(3)]
		s := make([]utbRound, 6+rng.IntN(9))
		for i := range s {
			s[i] = random()
		}
		return s
	}
	o.faulty, o.author, o.freeze = utbF, utbD, []uint64{20, 38}[rng.IntN(2)]
	s := utbAbandonedOrdering()
	for range rng.IntN(4) {
		s[rng.IntN(len(s))] = random()
	}
	return s
}

// A bounded random search, reproducible by its seed. UTB_SCHEDULES sets the number of schedules of each policy, UTB_SEED the first seed. It runs under the
// final rule, with both signing schemes; UTB_COMMITTING=1 searches for the violations of the committing-vote rule instead.
func TestUTBEndorsementRandomSchedules(t *testing.T) {
	number := func(name string, or uint64) uint64 {
		v, err := strconv.ParseUint(os.Getenv(name), 10, 64)
		if err != nil {
			return or
		}
		return v
	}
	schedules, first, final := number("UTB_SCHEDULES", 16), number("UTB_SEED", 1), os.Getenv("UTB_COMMITTING") == ""
	for _, policy := range []struct {
		name     string
		selector func(*utbWorld4) Leader
		scheme   uint64
	}{{"legacy", nil, votesig.SchemeLegacy}, {"fixed rotation", utbFixedRotation, votesig.SchemeLegacy}, {"fixed rotation, scheme 2", utbFixedRotation, votesig.SchemeDomainBound}} {
		t.Run(policy.name, func(t *testing.T) {
			var ran, stuck, collected, issued, conflicts, unsigned atomic.Int64
			t.Cleanup(func() {
				t.Logf("%d schedules from seed %d: %d with a quorum of an uncommitted entry in the faulty root's hands, %d counting every share signed; %d not resolved within the bound",
					ran.Load(), first, collected.Load(), issued.Load(), stuck.Load())
				require.Zero(t, conflicts.Load(), "two handoffs committed")
				if policy.selector != nil {
					require.Zero(t, collected.Load(), "a fixed rotation never gives the faulty root the quorum")
				}
				if final {
					require.Zero(t, stuck.Load(), "once the network is synchronous again, every handoff commits or aborts")
					require.Zero(t, issued.Load())
					require.Zero(t, unsigned.Load(), "every committed entry got its quorum")
				}
			})
			for seed := first; seed < first+schedules; seed++ {
				t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
					t.Parallel()
					rng := rand.New(rand.NewPCG(seed, 1493))
					o := utbWorldOptions{base: 40, activation: 46, now: 4102444800 + uint64(rng.IntN(1000)), selector: policy.selector, final: final}
					s := utbRandomSchedule(rng, &o)
					if final {
						utbRandomGroups(rng, policy.scheme, &o)
					}
					o.useScheme(policy.scheme)
					w := newUTBWorld4(t, o)
					w.play(s)
					ran.Add(1)
					if !w.settleHandoff() {
						stuck.Add(1)
						w.trace()
						t.Logf("not resolved: %+v, %+v", s, o)
					}
					if len(w.committed) > 1 {
						conflicts.Add(1)
					}
					if final && len(w.committed) == 1 {
						if !w.settleEndorsement() {
							unsigned.Add(1)
							w.trace()
							t.Logf("no quorum: %+v, %+v", s, o)
						}
						require.Empty(t, w.abandoned(w.issued))
						w.requireSignedAfterTheCommit()
					}
					if err := w.check(w.issued); err != nil {
						issued.Add(1)
						if err := w.check(w.held); err != nil {
							collected.Add(1)
							t.Logf("collected: %+v, faulty %d, freeze %d, author %d, now %d", s, o.faulty, o.freeze, o.author, o.now)
						}
					}
				})
			}
		})
	}
}

// suffixWorld is a world of the final rule, up to a chosen point of an ordinary handoff.
func suffixWorld(t *testing.T, scheme uint64) *utbWorld4 {
	w := utbLegacyWorld(t, func(o *utbWorldOptions) {
		o.selector, o.final = utbFixedRotation, true
		o.useScheme(scheme)
	})
	return w
}

// runUntil lets the network run synchronously, with timeouts only where the roots are stuck, until done.
func (w *utbWorld4) runUntil(done func() bool) bool {
	for range 60 {
		for n := 0; n < 400 && len(w.wire) != 0; n++ {
			if done() {
				return true
			}
			w.deliver(w.wire[0])
		}
		if done() {
			return true
		}
		w.timeout(0, 1, 2, 3)
	}
	return false
}

// A crash at the new signature: the suffix vote is durable and never leaves the root. After the restart the same proposal gets the same vote, byte for
// byte, and nothing else for that round. The faulty root is silent throughout, so the quorum needs the crashed root: it is not lost for the handoff.
func TestUTBSuffixVoteOfACrashedRootIsRepeatedIdentically(t *testing.T) {
	for _, scheme := range []uint64{votesig.SchemeLegacy, votesig.SchemeDomainBound} {
		t.Run("scheme "+strconv.FormatUint(scheme, 10), func(t *testing.T) {
			w := suffixWorld(t, scheme)
			w.roots[utbF].mute = true
			w.roots[utbC].crashOnVote = true
			require.True(t, w.runUntil(func() bool { return w.roots[utbC].down }), "C signs the entry in the suffix")
			require.Len(t, w.issued, 1)
			require.Len(t, w.committed, 1, "the handoff was final before the first signature")
			for _, r := range w.roots {
				if !r.down {
					require.Nil(t, r.endorsement(), "nobody holds a quorum yet")
				}
			}

			var first abdrc.VoteMsg
			require.NoError(t, types.Cbor.Unmarshal(w.roots[utbC].unsent, &first))
			proposal := *w.proposals[first.VoteInfo.RoundNumber]
			w.restart(utbC)
			sent := len(w.wire)
			proposal.to, proposal.done = utbC, false
			w.deliver(&proposal)
			var again []byte
			for _, e := range w.wire[sent:] {
				if e.from == utbC && e.kind == "vote" && e.round == first.VoteInfo.RoundNumber {
					again = e.raw
				}
			}
			require.Equal(t, w.roots[utbC].unsent, again, "the recorded vote leaves, not a new one")
			w.requireEndorsed()
			w.trace()
		})
	}
}

// A handoff is final and the suffix goes through more rounds without a certificate than the margin of eight before its activation. The entry that gets its
// quorum later is the same one: nothing of the rounds in between is in it.
func TestUTBEndorsementAfterManyTimeouts(t *testing.T) {
	for _, scheme := range []uint64{votesig.SchemeLegacy, votesig.SchemeDomainBound} {
		t.Run("scheme "+strconv.FormatUint(scheme, 10), func(t *testing.T) {
			w := suffixWorld(t, scheme)
			require.True(t, w.runUntil(func() bool { return len(w.committed) == 1 }))
			require.Nil(t, w.roots[utbA].endorsement())
			for range 12 { // no vote arrives anywhere, every round ends by its timeout votes
				w.wire = slices.DeleteFunc(w.wire, func(e *utbEnvelope) bool { return e.kind == "vote" || e.kind == "proposal" })
				round := w.roots[utbA].round()
				w.endRound(round, 0, 1, 2, 3)
				require.Greater(t, w.roots[utbA].round(), round)
			}
			w.requireEndorsed()
			w.trace()
			require.Len(t, w.issued, 1, "one entry, whatever the rounds its signatures are from")
		})
	}
}

// Without an old quorum the final handoff waits for its entry, and the remaining roots can do nothing about it: here two roots go down at their signature,
// before it leaves them. When they return, the entry gets its signatures.
func TestUTBEndorsementWaitsForAnOldQuorum(t *testing.T) {
	w := suffixWorld(t, votesig.SchemeLegacy)
	w.roots[utbF].crashOnVote, w.roots[utbC].crashOnVote = true, true
	require.True(t, w.runUntil(func() bool { return w.roots[utbF].down && w.roots[utbC].down }))
	require.Len(t, w.committed, 1)
	require.False(t, w.settleEndorsement())
	for _, i := range []int{utbA, utbD} {
		require.Nil(t, w.roots[i].endorsement(), "two of four signatures are no endorsement")
		require.False(t, w.roots[i].down)
	}
	w.restart(utbF)
	w.restart(utbC)
	w.requireEndorsed()
	w.trace()
}

// One root is gone and the three others are a quorum. They have voted for the block whose certificate commits the handoff, and only one of them has that
// certificate when all three are restarted: an install restart that finds no package anywhere. Back in the old epoch, they make the entry's quorum.
func TestUTBEndorsementAfterARestartOfAllVoters(t *testing.T) {
	for _, scheme := range []uint64{votesig.SchemeLegacy, votesig.SchemeDomainBound} {
		t.Run("scheme "+strconv.FormatUint(scheme, 10), func(t *testing.T) {
			w := suffixWorld(t, scheme)
			w.roots[utbF].down = true
			w.roots[utbF].stop()
			holders := func() (n int) {
				for _, r := range w.roots[utbA:] {
					if _, _, held := r.cm.blockStore().CommittedHandoff(); held {
						n++
					}
				}
				return n
			}
			require.True(t, w.runUntil(func() bool { return holders() != 0 }))
			require.Equal(t, 1, holders(), "premise: one root has the certificate")
			for _, shares := range w.issued {
				require.Len(t, shares, 1, "premise: only that root may have signed the entry, with its own next block")
			}
			round := w.roots[slices.IndexFunc(w.roots, func(r *utbRoot4) bool {
				_, _, held := r.cm.blockStore().CommittedHandoff()
				return !r.down && held
			})].cm.blockStore().GetHighQc().GetRound()
			w.wire = nil // what was on its way is lost with the processes
			for _, i := range []int{utbA, utbC, utbD} {
				r := w.roots[i]
				statement, _, err := r.db.SignedDecision(storage.DecisionVote, 1, round)
				require.NoError(t, err)
				require.NotNil(t, statement, "premise: root %d has voted for the block that commits the handoff", i)
				r.down, r.inbox = true, nil
			}
			for _, i := range []int{utbA, utbC, utbD} {
				w.restart(i)
			}
			w.requireEndorsed()
			w.trace()
			require.Len(t, w.committed, 1)
			w.requireSignedAfterTheCommit()
		})
	}
}
