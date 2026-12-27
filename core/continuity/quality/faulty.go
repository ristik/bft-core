package quality

import (
	"fmt"
	"math/bits"
)

// A faulty member gets no EVM leader turns, apart from a rare trial. All values
// come from the agreed state, so every root passes over the same members.
const (
	maxFailed = 4 // consecutive failed EVM turns that are told apart
	maxPassed = 8 // the longest wait for a trial, in the member's own turns
)

// health is what decides about a member's next EVM leader turns. It outlives
// the observation windows at an epoch change.
type health struct {
	absent bool  // the latest root certificates lack its votes
	failed uint8 // failed EVM turns in a row
	passed uint8 // own turns passed over since its last scored one
}

func (h health) faulty() bool { return h.failed >= 2 || h.absent && h.failed >= 1 }

// trialDue tells whether a faulty member may lead its own turn as a trial. A
// member without votes can be a distant one whose blocks succeed. Its turns
// passed over count at once, so its trial comes before these and one failure
// reach the number of misses from which the election calls its EVM poor.
func (h health) trialDue(turnMin int) bool {
	if h.absent {
		return int(h.passed) >= min(maxPassed, turnMin-2)
	}
	return h.passed >= 1<<(h.failed-1)
}

// observeVotes updates the absence of all members after a new sample.
func (s *State) observeVotes() {
	voters := s.samples[len(s.samples)-1].voters
	for i := range s.health {
		h := &s.health[i]
		switch {
		case hasVoter(voters, i):
			// Only a success clears the failures. Else one vote before each own
			// turn would be enough to fail them all and still keep them.
			h.absent = false
		case !h.absent:
			h.absent = s.missesVotes(i)
		}
	}
}

// missesVotes tells whether the certificates since the member's last recorded
// vote are enough to call it absent. Their collectors must exceed the fault
// allowance, so that dishonest collectors can't bring this about by themselves.
func (s *State) missesVotes(member int) bool {
	var collectors uint16
	count := 0
	for k := len(s.samples) - 1; k >= 0 && !hasVoter(s.samples[k].voters, member); k-- {
		collectors |= 1 << s.samples[k].collector
		count++
	}
	return count >= max(8, s.assignment.Size()) && s.assignment.weightOf(collectors) > s.assignment.fault()
}

// scoreTurn updates the leader's failures after its turn. A success also
// deletes the turns for which it was passed over: they are no failures.
func (s *State) scoreTurn(member uint8, success bool) {
	h := &s.health[member]
	h.passed = 0
	if !success {
		h.failed = min(h.failed+1, maxFailed)
		return
	}
	h.failed = 0
	kept := s.turns[member].evm[:0]
	for _, t := range s.turns[member].evm {
		if !t.passed {
			kept = append(kept, t)
		}
	}
	s.turns[member].evm = kept
}

// scored is the number of entries up to the member's last own result. Those
// after it are turns passed over that wait for the next trial.
func scored(evm []turn) int {
	k := len(evm)
	for k > 0 && evm[k-1].passed {
		k--
	}
	return k
}

// countedEVM returns the EVM turns that the election counts. Turns passed over
// are not held against a member that votes until its next trial has failed too:
// it may have recovered long ago. Without votes they count at once, so that a
// silent member can be classified using all its missed turns. The contract
// separately checks how long the member has been silent before discounting it.
func (s *State) countedEVM(member, limit int) []turn {
	evm := s.turns[member].evm
	if !s.health[member].absent {
		evm = evm[:scored(evm)]
	}
	return evm[max(0, len(evm)-limit):]
}

// PassOver decides who is passed over for the EVM turn that is authorized
// next and belongs to the given member by the fixed order. The decision stays
// in the state until the next one, so that a restored root can check the leader.
func (s *State) PassOver(owner uint64) error {
	i, err := s.assignment.index(owner)
	if err != nil {
		return err
	}
	s.passedOver = 0
	var faulty uint16
	for k, h := range s.health {
		if h.faulty() {
			faulty |= 1 << k
		}
	}
	// More than the fault allowance is a general slowdown, not a set of faulty
	// members. Its failures mustn't cost the last ones to recover their turns, so
	// those who vote start again with a single failure.
	if s.assignment.weightOf(faulty) > s.assignment.fault() {
		for k := range s.health {
			if h := &s.health[k]; !h.absent && h.failed > 1 {
				*h = health{failed: 1}
			}
		}
		return nil
	}
	_, turnMin, _ := s.profile.limits()
	if faulty&(1<<i) != 0 && s.health[i].trialDue(turnMin) {
		faulty &^= 1 << i
	}
	s.passedOver = faulty
	return nil
}

// PassedOver tells whether a member is passed over for the authorized EVM turn.
func (s *State) PassedOver(id uint64) bool {
	i, err := s.assignment.index(id)
	return err == nil && s.passedOver&(1<<i) != 0
}

func (a *Assignment) fault() uint64 { return (a.total - 1) / 3 }

func (a *Assignment) weightOf(members uint16) (w uint64) {
	for ; members != 0; members &= members - 1 {
		w += a.weights[bits.TrailingZeros16(members)]
	}
	return w
}

const healthSize = 3

func (s *State) encodeHealth() []byte {
	out := make([]byte, 0, healthSize*len(s.health))
	for _, h := range s.health {
		absent := byte(0)
		if h.absent {
			absent = 1
		}
		out = append(out, absent, h.failed, h.passed)
	}
	return out
}

func (s *State) readHealth(raw []byte, passedOver uint64) error {
	if len(raw) != healthSize*len(s.health) {
		return fmt.Errorf("%w: member health", ErrLength)
	}
	for i := range s.health {
		b := raw[i*healthSize:]
		if b[0] > 1 || b[1] > maxFailed || b[2] > maxPassed || (b[1] == 0 && b[2] != 0) {
			return fmt.Errorf("%w: member health", ErrBounds)
		}
		s.health[i] = health{absent: b[0] == 1, failed: b[1], passed: b[2]}
	}
	if passedOver>>len(s.health) != 0 || s.assignment.weightOf(uint16(passedOver)) > s.assignment.fault() {
		return fmt.Errorf("%w: members passed over", ErrBounds)
	}
	for i, h := range s.health {
		if passedOver>>i&1 != 0 && h.failed == 0 {
			return fmt.Errorf("%w: member passed over without a failure", ErrBounds)
		}
	}
	s.passedOver = uint16(passedOver)
	return nil
}
