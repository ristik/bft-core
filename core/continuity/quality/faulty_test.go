package quality

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	"github.com/unicitynetwork/bft-go-base/types"
)

// turnTrace drives a state as execution does: certificates, results and the
// next authorization, in this order.
type turnTrace struct {
	t      *testing.T
	state  *State
	order  *evmorder.Order
	round  uint64
	slot   uint64
	leader uint64
}

func newTurnTrace(t *testing.T, s *State) *turnTrace {
	t.Helper()
	seats := make([]evmorder.Seat, len(s.assignment.ids))
	for i, id := range s.assignment.ids {
		seats[i] = evmorder.Seat{ID: id, NodeID: fmt.Sprint(id)}
	}
	order, err := evmorder.New(8, types.ShardID{}, s.rootEpoch, seats)
	require.NoError(t, err)
	r := &turnTrace{t: t, state: s, order: order, leader: order.Leader(0).ID}
	r.root(s.assignment.ids[0], nil)
	return r
}

// root applies a block whose parent certificate has the given voters.
func (r *turnTrace) root(collector uint64, voters []uint64) {
	r.t.Helper()
	epoch := r.state.rootEpoch
	r.round++
	require.NoError(r.t, r.state.ApplyOrdinary(OrdinaryChild{ParentRound: r.round - 1, ChildRound: r.round, ParentEpoch: epoch, ChildEpoch: epoch,
		ParentOrdinary: voters != nil, Leader: collector, NextCollector: collector, ParentVoters: voters}))
}

func (r *turnTrace) owner() uint64 { return r.order.Leader(r.slot).ID }

func (r *turnTrace) resolve(kind Resolution) {
	r.t.Helper()
	require.NoError(r.t, r.state.ApplyEVMResolution(kind, r.leader, r.owner()))
	r.slot++
	require.NoError(r.t, r.state.PassOver(r.owner()))
	r.leader = r.order.LeaderWithout(r.slot, r.state.PassedOver).ID
}

func (r *turnTrace) health() string {
	var b strings.Builder
	for _, h := range r.state.health {
		absent := 0
		if h.absent {
			absent = 1
		}
		fmt.Fprintf(&b, "%d%d%d", absent, h.failed, h.passed)
	}
	return b.String()
}

func weighted(t *testing.T, weights [][2]uint64) *Assignment {
	t.Helper()
	pool := testMembers(t, MaxMembers+1)
	members := make([]continuity.Member, len(weights))
	for i, w := range weights {
		members[i] = pool[w[0]-1]
		members[i].Weight = w[1]
	}
	a, err := NewAssignment(members)
	require.NoError(t, err)
	return a
}

// The expected values come from an independent model that derives each one from
// the complete history of the epoch.
func TestFaultyLeaderVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/faulty-leaders.json")
	require.NoError(t, err)
	var cases map[string]struct {
		Profile Profile
		Epochs  []struct {
			Epoch   uint64
			Members [][2]uint64
			Events  [][]json.RawMessage
		}
	}
	require.NoError(t, json.Unmarshal(raw, &cases))
	require.NotEmpty(t, cases)
	read := func(raw json.RawMessage, v any) { require.NoError(t, json.Unmarshal(raw, v)) }
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var state *State
			for _, e := range c.Epochs {
				a := weighted(t, e.Members)
				if state == nil {
					state, err = NewState(c.Profile, e.Epoch, a)
				} else {
					state, err = state.Reset(c.Profile, e.Epoch, a, false)
				}
				require.NoError(t, err)
				trace := newTurnTrace(t, state)
				for k, event := range e.Events {
					var kind string
					read(event[0], &kind)
					if kind == "c" {
						var collector, mask uint64
						read(event[1], &collector)
						read(event[2], &mask)
						var voters []uint64
						for i, id := range a.ids {
							if mask>>i&1 != 0 {
								voters = append(voters, id)
							}
						}
						trace.root(collector, voters)
						continue
					}
					var success, leader uint64
					var passedOver uint16
					var health string
					var counts [][2]uint8
					for i, v := range []any{&success, &leader, &passedOver, &health, &counts} {
						read(event[i+1], v)
					}
					resolution := []Resolution{Timeout, Block}[success]
					if success == 0 && k%2 == 0 {
						resolution = Impossible
					}
					trace.resolve(resolution)
					at := fmt.Sprintf("epoch %d, event %d", e.Epoch, k)
					require.Equal(t, health, trace.health(), at)
					require.Equal(t, passedOver, trace.state.passedOver, at)
					require.Equal(t, leader, trace.leader, at)
					for i, row := range trace.state.Summary(1, 1).Rows {
						require.Equal(t, counts[i], [2]uint8{row.EVMTurns, row.EVMSuccesses}, at)
					}
					// A restarted root goes on with the same values.
					encoded := trace.state.Encode()
					trace.state, err = DecodeState(encoded, c.Profile, e.Epoch, a)
					require.NoError(t, err, at)
					require.Equal(t, encoded, trace.state.Encode())
				}
				state = trace.state
			}
		})
	}
}

func allBut(a *Assignment, missing ...uint64) (voters []uint64) {
	for _, id := range a.ids {
		if !containsID(missing, id) {
			voters = append(voters, id)
		}
	}
	return voters
}

func containsID(ids []uint64, id uint64) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// Dishonest collectors within the fault allowance leave out a vote for as long
// as they like. That alone must not make the member absent.
func TestAbsenceNeedsCollectorsBeyondTheFaultAllowance(t *testing.T) {
	s, err := NewState(TestProfile, 1, assignmentFor(t, 7))
	require.NoError(t, err)
	r := newTurnTrace(t, s)
	for k := range 60 {
		r.root(uint64(1+k%2), allBut(s.assignment, 5)) // members 1 and 2 of seven
	}
	require.False(t, s.health[4].absent)
	r.root(3, allBut(s.assignment, 5))
	require.True(t, s.health[4].absent)
	require.False(t, s.health[4].faulty(), "its EVM turns still succeed")
	r.root(1, allBut(s.assignment))
	require.False(t, s.health[4].absent, "one recorded vote is enough")
}

// The certified evidence against a dead member is the same as if it had lost
// all its turns: the contract calls it silent in the same slot.
func TestDeadMemberIsJudgedInTheSameSlot(t *testing.T) {
	const dead = 3
	a := assignmentFor(t, 7)
	for _, profile := range []Profile{TestProfile, MainProfile} {
		l, q, _ := profile.limits()
		skipping, err := NewState(profile, 1, a)
		require.NoError(t, err)
		r := newTurnTrace(t, skipping)
		plain, err := NewState(profile, 1, a)
		require.NoError(t, err)
		lost, failures := 0, 0
		reached := false
		for range (q + 3) * a.Size() {
			for k := range 4 {
				collector := []uint64{1, 2, 4, 5}[k]
				r.root(collector, allBut(a, dead))
			}
			kind := Block
			if r.owner() == dead {
				kind = Timeout
				failures++
			}
			require.NoError(t, plain.ApplyEVMResolution(kind, r.owner(), r.owner()))
			kind = Block
			if r.leader == dead {
				kind = Timeout
				lost++
			}
			r.resolve(kind)
			row, want := skipping.Summary(1, 1).Rows[dead-1], plain.Summary(1, 1).Rows[dead-1]
			require.Equal(t, want.EVMTurns, row.EVMTurns)
			require.Zero(t, row.EVMSuccesses)
			reached = reached || int(row.EVMTurns) == q
		}
		require.True(t, reached)
		require.Equal(t, q+3, failures)
		wait := map[Profile]int{TestProfile: 2, MainProfile: 8}[profile]
		require.Equal(t, 1+(q+2)/(wait+1), lost, "of %d turns; window %d", failures, l)
	}
}

// A member that votes and works again after two failures must not look like
// poor service while it waits for its trial, although it got no turn to show it.
func TestTurnsWaitingForATrialAreNotHeldAgainstAVoter(t *testing.T) {
	s, err := NewState(TestProfile, 1, assignmentFor(t, 4))
	require.NoError(t, err)
	r := newTurnTrace(t, s)
	row := func() [2]uint8 {
		row := s.Summary(1, 1).Rows[1]
		return [2]uint8{row.EVMTurns, row.EVMSuccesses}
	}
	until := func(done func() bool, kind Resolution) {
		t.Helper()
		for start := r.slot; !done(); {
			require.Less(t, r.slot, start+200)
			if r.leader == 2 {
				r.resolve(kind)
			} else {
				r.resolve(Block)
			}
		}
	}
	until(func() bool { return row()[1] == 8 }, Block)
	until(func() bool { return s.health[1].failed == 2 }, Timeout)
	require.Equal(t, [2]uint8{8, 6}, row())
	until(func() bool { return s.health[1].passed == 2 }, Timeout)
	require.Equal(t, [2]uint8{8, 6}, row(), "nothing new is known about it")
	for k := range 8 {
		r.root(uint64(1+2*(k%2)), allBut(s.assignment, 2))
	}
	r.root(4, allBut(s.assignment, 2))
	require.True(t, s.health[1].absent)
	require.Equal(t, [2]uint8{8, 4}, row(), "without votes they count at once")
	r.root(1, allBut(s.assignment))
	require.Equal(t, [2]uint8{8, 6}, row(), "and no longer after its next vote")

	s.health[1] = health{failed: 2, passed: 2}
	until(func() bool { return s.health[1].failed == 3 }, Timeout)
	require.Equal(t, [2]uint8{8, 3}, row(), "the failed trial confirms the two turns before it")
	until(func() bool { return s.health[1].passed == 4 }, Timeout)
	require.Equal(t, [2]uint8{8, 3}, row())
	until(func() bool { return s.health[1].failed == 0 }, Block)
	require.Equal(t, [2]uint8{7, 4}, row(), "a success deletes all of them")
}

// The votes and root rounds of a distant member never succeed, but its blocks
// do. One failed turn must not make its EVM look poor or the member silent.
func TestOneFailureOfADistantMember(t *testing.T) {
	const distant = 2
	for profile, want := range map[Profile][2]uint8{TestProfile: {8, 5}, MainProfile: {64, 55}} {
		l, turnMin, _ := profile.limits()
		s, err := NewState(profile, 1, assignmentFor(t, 4))
		require.NoError(t, err)
		r := newTurnTrace(t, s)
		worst := [2]uint8{0, 255}
		for k := range (l + 20) * 4 {
			for c := range 3 {
				r.root([]uint64{1, 3, 4}[c], allBut(s.assignment, distant))
			}
			kind := Block
			if k/4 == l && r.leader == distant {
				kind = Timeout
			}
			r.resolve(kind)
			if row := s.Summary(1, 1).Rows[distant-1]; k/4 >= l {
				if row.EVMSuccesses < worst[1] {
					worst = [2]uint8{row.EVMTurns, row.EVMSuccesses}
				}
				require.Less(t, int(row.EVMTurns-row.EVMSuccesses), turnMin, "never poor")
			}
		}
		require.True(t, s.health[distant-1].absent)
		require.Equal(t, want, worst)
		require.Zero(t, s.health[distant-1].failed, "the trial succeeded")
	}
}

// One vote just before each own turn ends the absence, but not the failures.
func TestAVoteDoesNotClearFailures(t *testing.T) {
	const member = 2
	// more collectors than the fault allowance have to leave the member out
	for n, collectors := range map[int][]uint64{4: {1, 3, 4}, 16: {1, 3, 4, 5, 6, 7}} {
		a := assignmentFor(t, n)
		s, err := NewState(TestProfile, 1, a)
		require.NoError(t, err)
		r := newTurnTrace(t, s)
		led, own := 0, 0
		for own < 40 {
			for k := range 12 {
				r.root(collectors[k%len(collectors)], allBut(a, member))
			}
			if r.order.Leader(r.slot+1).ID == member {
				require.True(t, s.health[member-1].absent, "%d members", n)
				r.root(1, allBut(a))
				require.False(t, s.health[member-1].absent)
			}
			if r.owner() == member {
				own++
			}
			kind := Block
			if r.leader == member {
				led++
				kind = Timeout
			}
			r.resolve(kind)
		}
		require.Equal(t, 7, led, "of 40 own turns, %d members", n)
	}
}

// The vote can come back while another member leads the turn. The member keeps
// its failure, so the state stays one that a restarted root accepts.
func TestVoteReturnsDuringATurnPassedOver(t *testing.T) {
	const member = 2
	s, err := NewState(TestProfile, 1, assignmentFor(t, 4))
	require.NoError(t, err)
	r := newTurnTrace(t, s)
	for r.owner() != member || !s.PassedOver(member) {
		require.Less(t, r.slot, uint64(100))
		for k := range 12 {
			r.root([]uint64{1, 3, 4}[k%3], allBut(s.assignment, member))
		}
		kind := Block
		if r.leader == member {
			kind = Timeout
		}
		r.resolve(kind)
	}
	r.root(1, allBut(s.assignment))
	require.Equal(t, health{failed: 1}, s.health[member-1])
	r.resolve(Block)
	require.Equal(t, health{failed: 1, passed: 1}, s.health[member-1])
	require.False(t, s.health[member-1].faulty(), "it leads its next own turn")
	encoded := s.Encode()
	got, err := DecodeState(encoded, TestProfile, 1, s.assignment)
	require.NoError(t, err)
	require.Equal(t, encoded, got.Encode())

	s.passedOver = 0b0001
	_, err = DecodeState(s.Encode(), TestProfile, 1, s.assignment)
	require.ErrorIs(t, err, ErrBounds, "passed over without a failure")
}

// A member that votes but whose EVM is dead still gets enough evidence for its
// removal: at its fifth own turn in the short window, at the 37th in the long one.
func TestDeadEVMOfAVoterIsJudgedAfterAFailedTrial(t *testing.T) {
	a := assignmentFor(t, 7)
	for profile, want := range map[Profile]int{TestProfile: 5, MainProfile: 37} {
		_, q, _ := profile.limits()
		s, err := NewState(profile, 1, a)
		require.NoError(t, err)
		r := newTurnTrace(t, s)
		reached := 0
		for own := 0; own < want+20; {
			if r.owner() == 3 {
				own++
			}
			kind := Block
			if r.leader == 3 {
				kind = Timeout
			}
			r.resolve(kind)
			if poor := int(s.Summary(1, 1).Rows[2].EVMTurns) >= q; poor && reached == 0 {
				reached = own
			} else {
				require.Equal(t, reached != 0, poor, "own turn %d", own)
			}
		}
		require.Equal(t, want, reached)
	}
}

func TestSuccessDeletesPassedOverTurns(t *testing.T) {
	s, err := NewState(TestProfile, 1, assignmentFor(t, 4))
	require.NoError(t, err)
	r := newTurnTrace(t, s)
	for s.health[1].passed < 2 {
		require.Less(t, r.slot, uint64(100))
		kind := Block
		if r.leader == 2 {
			kind = Impossible
		}
		r.resolve(kind)
	}
	require.EqualValues(t, 2, s.Summary(1, 1).Rows[1].EVMTurns, "two failures")
	require.Len(t, s.turns[1].evm, 4, "and two turns passed over")
	for r.leader != 2 {
		require.Less(t, r.slot, uint64(100))
		r.resolve(Block)
	}
	r.resolve(Block) // the trial
	row := s.Summary(1, 1).Rows[1]
	require.EqualValues(t, 3, row.EVMTurns)
	require.EqualValues(t, 1, row.EVMSuccesses)
	require.Equal(t, health{}, s.health[1])
}

func TestMemberHealthAcrossEpochs(t *testing.T) {
	members := testMembers(t, 5)
	old, err := NewAssignment(members[:4])
	require.NoError(t, err)
	s, err := NewState(TestProfile, 1, old)
	require.NoError(t, err)
	for i := range s.health {
		s.health[i] = health{absent: true, failed: uint8(i + 1), passed: uint8(i)}
	}
	s.passedOver = 0b0010

	// The second member leaves, the third has another key, the last one is new.
	changed := []continuity.Member{members[0], members[2], members[3], members[4]}
	changed[1].EVMKey = testMembers(t, 6)[5].EVMKey
	changed[2].Weight += 3
	a, err := NewAssignment(changed)
	require.NoError(t, err)
	next, err := s.Reset(TestProfile, 2, a, false)
	require.NoError(t, err)
	require.Equal(t, []health{s.health[0], {}, s.health[3], {}}, next.health)
	require.Zero(t, next.passedOver, "a new assignment starts by the plain order")
	_, err = s.Reset(TestProfile, 2, a, true)
	require.ErrorIs(t, err, ErrMismatch)

	next, err = s.Reset(TestProfile, 2, old, true)
	require.NoError(t, err)
	require.Equal(t, s.health, next.health)
	require.Equal(t, s.passedOver, next.passedOver, "the authorized turn goes on")
}

func TestResolutionRefusesALeaderOutsideTheDecision(t *testing.T) {
	s, err := NewState(TestProfile, 1, assignmentFor(t, 4))
	require.NoError(t, err)
	before := s.Encode()
	require.ErrorIs(t, s.ApplyEVMResolution(Block, 2, 1), ErrMismatch, "nobody is passed over")
	s.passedOver = 0b0010
	require.ErrorIs(t, s.ApplyEVMResolution(Block, 2, 2), ErrMismatch, "the leader itself is passed over")
	require.ErrorIs(t, s.ApplyEVMResolution(Block, 3, 1), ErrMismatch, "the owner isn't passed over")
	require.ErrorIs(t, s.ApplyEVMResolution(Block, 3, 99), ErrBounds)
	s.passedOver = 0
	require.Equal(t, before, s.Encode())
}
