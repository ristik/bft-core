package vrschedule

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
)

func stakesPayload(t *testing.T, minBond, votingLimit int64) []byte {
	t.Helper()
	p, err := rootregistry.EncodeChange(rootregistry.KindSetStakeValues, big.NewInt(minBond), big.NewInt(votingLimit))
	require.NoError(t, err)
	return p
}

// Members with a stake of 13, a minimum bond of 10 and a voting limit of 20 at the genesis, and a result that carries new values.
func stakesResult(t *testing.T, minBond, votingLimit int64) nativeResult {
	genesis := [3]int64{1, 10, 20}
	return nativeResult{interval: "8s", kind: rootregistry.KindSetStakeValues, payload: stakesPayload(t, minBond, votingLimit), least: 4,
		genesis: genesis, policy: genesis, sitting: 13, second: 13}
}

// A change of the stake values passes the whole way at the roots. It is staged with the handoff and comes into force with the acknowledgement. The
// Boundary reports the verdict to the registry.
func TestStakeValuesThroughTheirAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name           string
		minimum, limit int64
		rejected       uint16
	}{
		{"every member has the new minimum", 13, 18, 0},
		{"no member has the new minimum", 14, 18, 1},
		{"the most votes for a member", 13, assignment.MaxSeatVotes, 0},
		{"too many votes for a member", 13, assignment.MaxSeatVotes + 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, leaders := governedNative(t, stakesResult(t, tc.minimum, tc.limit))
			plan, witness := f.planned(t)
			step := f.step(t, plan, f.parent, 11, witness)
			require.Len(t, step.Records, 2, step.Reason)
			h := f.add(t, leaders.child(f.parent, 1_010, step.Records))
			require.Equal(t, "committed", h.ShardState.Control.Phase)
			next := &rootregistry.Stakes{MinBond: big.NewInt(tc.minimum), VotingLimit: big.NewInt(tc.limit)}
			s := rootStateOf(t, h)
			require.Equal(t, tc.rejected, s.StagedBitmap)
			require.Nil(t, s.Stakes)
			if tc.rejected != 0 {
				next = nil
			}
			require.Equal(t, next, s.StagedStakes)

			first := f.nextEpoch(t, leaders, h, plan.Body)
			require.Nil(t, rootStateOf(t, first).Stakes, "the new root epoch alone changes nothing")
			idle := f.add(t, leaders.child(first, first.BlockData.Timestamp, nil))
			ack := f.acknowledged(t, leaders, first, idle)
			boundaries := 0
			for _, r := range ack.ShardState.Records {
				if r.Kind == rootrecords.KindBoundary {
					b, err := recordcodec.DecodeBoundary(r.Data)
					require.NoError(t, err)
					require.Equal(t, tc.rejected, b.RejectedBitmap)
					boundaries++
				}
			}
			require.Equal(t, 1, boundaries)
			s = rootStateOf(t, ack)
			require.Equal(t, next, s.Stakes)
			require.Nil(t, s.StagedStakes)
		})
	}
}

// A result must have been made with the values in force: those of the genesis, and after a change those of the control state.
func TestResultNeedsTheStakeValuesInForce(t *testing.T) {
	changed := [3]int64{1, 12, 18}
	for name, tc := range map[string]struct {
		policy  [3]int64
		inForce *rootregistry.Stakes
		derived bool
	}{
		"the genesis values":                 {[3]int64{1, 10, 20}, nil, true},
		"another minimum":                    {[3]int64{1, 11, 20}, nil, false},
		"another limit":                      {[3]int64{1, 10, 19}, nil, false},
		"the changed values":                 {changed, &rootregistry.Stakes{MinBond: big.NewInt(12), VotingLimit: big.NewInt(18)}, true},
		"the genesis values after a change":  {[3]int64{1, 10, 20}, &rootregistry.Stakes{MinBond: big.NewInt(12), VotingLimit: big.NewInt(18)}, false},
		"the changed values before a change": {changed, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := stakesResult(t, 13, 18)
			n.policy = tc.policy
			f, leaders := governedNative(t, n)
			s := rootStateOf(t, f.parent)
			s.Stakes = tc.inForce
			raw, err := s.Encode()
			require.NoError(t, err)
			f.parent.ShardState.Control.VR = raw
			q, on, err := f.store.VRQueryAt(f.parent)
			require.NoError(t, err)
			require.True(t, on)
			_, ok, err := f.intents.Derive(q)
			require.Equal(t, tc.derived, ok && err == nil, "%v", err)
			if !tc.derived {
				return
			}

			// the leader asks the same question before it orders the handoff, and every voter in the block that orders it
			plan, witness := f.planned(t)
			step := f.step(t, plan, f.parent, 11, witness)
			require.Len(t, step.Records, 2, step.Reason)
			check := func() error {
				round := f.parent.GetRound()
				return f.store.VRCandidateCheck(round, round+1, plan.Certificate.Assembly.Candidate, plan.Body, plan.Attempt, plan.Predecessor)
			}
			require.NoError(t, check())
			s.Stakes = &rootregistry.Stakes{MinBond: big.NewInt(11), VotingLimit: big.NewInt(18)}
			f.parent.ShardState.Control.VR, err = s.Encode()
			require.NoError(t, err)
			require.ErrorContains(t, check(), "not those in force")
			_, err = f.store.Add(leaders.child(f.parent, 1_010, step.Records), nil)
			require.Error(t, err)
		})
	}
}
