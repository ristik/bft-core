package continuity

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGovernedDifferential(t *testing.T) {
	data, err := os.ReadFile("testdata/governed-limits.json")
	require.NoError(t, err)
	var corpus struct {
		Model  string
		Shared string
		Cases  []struct {
			Old, Next                      [][]json.RawMessage
			Minimum, Maximum               int
			Mode                           Mode
			Healthy, Poor, Silent, Unknown uint16
			Reasons                        []Departure
			Accepted                       bool
		}
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	require.Equal(t, "b46cfad88e12fa9bd29b07bcef674ff2a3c159ae", corpus.Model)
	require.Equal(t, "15fb75af17f59215acd8f78d987dfa3ab29195fd", corpus.Shared)
	require.Len(t, corpus.Cases, 13*26+6+4)
	decode := func(rows [][]json.RawMessage) []Member {
		units := make([]uint64, len(rows))
		raw, votes := make([]uint64, len(rows)), make([]uint64, len(rows))
		members := make([]Member, len(rows))
		for i, row := range rows {
			require.Len(t, row, 5)
			var id, binding uint64
			require.NoError(t, json.Unmarshal(row[0], &id))
			require.NoError(t, json.Unmarshal(row[1], &binding))
			for j, dst := range []*uint64{&units[i], &raw[i], &votes[i]} {
				var str string
				require.NoError(t, json.Unmarshal(row[j+2], &str))
				*dst, err = strconv.ParseUint(str, 10, 64)
				require.NoError(t, err)
			}
			binary.BigEndian.PutUint64(members[i].ID[24:], id)
			members[i].RootNodeID = strconv.FormatUint(id, 10)
			members[i].EVMNodeID = strconv.FormatUint(binding, 10)
			members[i].Weight = votes[i]
		}
		gotRaw, gotVotes, err := CappedVotes(units)
		require.NoError(t, err)
		require.Equal(t, raw, gotRaw)
		require.Equal(t, votes, gotVotes)
		return members
	}
	var accepted int
	for i, c := range corpus.Cases {
		o, n := decode(c.Old), decode(c.Next)
		d := Decision{Authority: ServicePoS, Mode: c.Mode, Classes: Classes{Healthy: c.Healthy, Poor: c.Poor, Silent: c.Silent, Unmeasured: c.Unknown, PoorVotes: c.Poor}, Reasons: c.Reasons}
		err := CheckGoverned(o, n, d)
		ok := err == nil && TowardRange(len(o), len(n), c.Minimum, c.Maximum)
		require.Equal(t, c.Accepted, ok, "case %d: %v", i, err)
		if ok {
			accepted++
		}
	}
	require.Positive(t, accepted)
	require.Less(t, accepted, len(corpus.Cases))
}

func TestGovernedFullWidthAndRange(t *testing.T) {
	y, b, err := CappedVotes([]uint64{math.MaxUint64 - 3, 1, 1, 1})
	require.NoError(t, err)
	require.Equal(t, []uint64{1, 1, 1, 1}, y)
	require.Equal(t, y, b)
	_, _, err = CappedVotes([]uint64{math.MaxUint64 - 2, 1, 1, 1})
	require.Error(t, err)
	for _, c := range []struct {
		old, next, min, max int
		ok                  bool
	}{{7, 8, 8, 16, true}, {7, 8, 9, 16, true}, {7, 7, 8, 16, false}, {8, 7, 4, 7, true}, {8, 7, 4, 6, true}, {7, 8, 4, 6, false}} {
		require.Equal(t, c.ok, TowardRange(c.old, c.next, c.min, c.max))
	}
}

func TestHoldRefusesUniformWeightChange(t *testing.T) {
	old, next := make([]Member, 4), make([]Member, 4)
	for i := range old {
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = 1
		next[i] = old[i]
		next[i].Weight = 2
	}
	d := Decision{Authority: ServicePoS, Mode: Hold, Reasons: make([]Departure, 4)}
	require.Error(t, CheckGoverned(old, next, d))
	require.NoError(t, CheckGoverned(old, old, d))
}

func TestNativeGovernedRoutineBounds(t *testing.T) {
	old := make([]Member, 5)
	for i := range old {
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = 1
	}
	d := Decision{Authority: Native, Mode: Routine, Reasons: []Departure{Retained, Retained, Retained, Retained, GovernanceRemoval}}
	require.NoError(t, CheckGoverned(old, old[:4], d))
	replacement := append([]Member(nil), old...)
	replacement[4].ID[31] = 6
	require.Error(t, CheckGoverned(old, replacement, d))
	d.Mode = EmergencyRepair
	require.Error(t, CheckGoverned(old, old[:4], d))
}

// These are the same inputs as test/p85/fixtures/registry-feasibility.json
// in the contracts repository. The registry owns age, consent and scheduling.
// Go checks the exact proposed roster, independently of those clocks.
func TestRegistryFeasibility(t *testing.T) {
	var vectors struct {
		Removals []struct {
			Seats    int
			Feasible bool
		}
		Exits []struct {
			Boundary, Excluded, Reserved bool
		}
	}
	data, err := os.ReadFile("testdata/registry-feasibility.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.Len(t, vectors.Removals, 4)
	require.Len(t, vectors.Exits, 3)
	roster := func(first, n int) []Member {
		t.Helper()
		units := make([]uint64, n)
		for i := range units {
			units[i] = 1
		}
		_, votes, err := CappedVotes(units)
		require.NoError(t, err)
		members := make([]Member, n)
		for i := range members {
			m := &members[i]
			binary.BigEndian.PutUint64(m.ID[24:], uint64(first+i))
			m.Weight = votes[i]
			m.RootNodeID = strconv.Itoa(first + i)
			m.EVMNodeID = m.RootNodeID
		}
		return members
	}
	for _, row := range vectors.Removals {
		old, next := roster(1, row.Seats), roster(2, row.Seats-1)
		d := Decision{Authority: Native, Mode: Routine, Reasons: make([]Departure, len(old))}
		d.Reasons[0] = GovernanceRemoval
		err := CheckGoverned(old, next, d)
		require.Equal(t, row.Feasible, err == nil && TowardRange(len(old), len(next), 4, 16), "%d seats: %v", row.Seats, err)
		if !row.Feasible {
			require.ErrorContains(t, err, "surviving group")
		}
	}
	old := roster(1, 4)
	for _, row := range vectors.Exits {
		d := Decision{Authority: ServicePoS, Mode: Routine, Classes: Classes{Healthy: 15}, Reasons: make([]Departure, 4)}
		d.Reasons[0] = VoluntaryExit
		require.Error(t, CheckGoverned(old, old[1:], d))
		d.Reasons[0] = Retained
		// Removing a barred seat would cross the hard floor. Its bar
		// persists while independent boundary work binds without turnover.
		if row.Excluded {
			d.Excluded = 2
			d.Reasons[1] = EvidenceExclusion
			require.Error(t, CheckGoverned(old, []Member{old[0], old[2], old[3]}, d))
			d.Reasons[1] = Retained
		}
		err := CheckGoverned(old, old, d)
		require.Equal(t, row.Reserved, row.Boundary && err == nil, "%+v: %v", row, err)
	}
}

func TestSingleSwapAtTenVotes(t *testing.T) {
	for _, tc := range []struct {
		size, poor int
		mixed      bool
	}{{7, 2, false}, {10, 3, false}, {7, 2, true}} {
		old := make([]Member, tc.size)
		for i := range old {
			old[i].ID[31] = byte(i + 1)
			old[i].Weight = 10
		}
		if tc.mixed {
			old[tc.size-1].Weight = 20
		}
		poor := uint16(1<<tc.poor) - 1
		d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: make([]Departure, tc.size)}
		d.Classes = Classes{Healthy: uint16(1<<tc.size) - 1 - poor, Poor: poor, PoorEVM: poor}
		next := append([]Member(nil), old[1:]...)
		next = append(next, Member{Weight: 10})
		next[tc.size-1].ID[31] = byte(tc.size + 1)
		d.Reasons[0] = PoorService
		require.NoError(t, CheckGoverned(old, next, d))
		require.Error(t, CheckGoverned(old, old[1:], d))

		d.Reasons[0] = AuthorizedRebinding
		rebound := append([]Member(nil), old...)
		rebound[0].RootNodeID = "new"
		require.ErrorContains(t, CheckGoverned(old, rebound, d), "uncertainty reserve")
		d.Reasons[0] = GovernanceRemoval
		d.Classes.Poor, d.Classes.PoorEVM, d.Classes.Unmeasured = poor-1, poor-1, 1
		require.ErrorContains(t, CheckGoverned(old, next, d), "uncertainty reserve")
		d.Classes.Poor, d.Classes.PoorEVM, d.Classes.Unmeasured = poor, poor, 0
		next[tc.size-1].Weight = 20
		require.ErrorContains(t, CheckGoverned(old, next, d), "retained exclusions and uncertainty")

		if tc.size == 10 {
			d.Reasons[1] = GovernanceRemoval
			next[tc.size-1].Weight = 10
			next[0].ID[31] = byte(tc.size + 2)
			require.ErrorContains(t, CheckGoverned(old, next, d), "uncertainty reserve")
		}
	}
}

func TestSingleSwapUsesServiceState(t *testing.T) {
	old := make([]Member, 7)
	for i := range old {
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = 10
	}
	old[0].Weight = 15
	next := append([]Member(nil), old[1:]...)
	next = append(next, Member{Weight: 10})
	next[6].ID[31] = 8
	d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: make([]Departure, 7)}
	for _, reason := range []Departure{PoorService, VoluntaryExit, GovernanceRemoval} {
		d.Reasons[0] = reason
		d.Classes = Classes{Healthy: 124, Poor: 3, PoorEVM: 3}
		require.NoError(t, CheckGoverned(old, next, d))
		d.Classes.Silent = 1
		require.NoError(t, CheckGoverned(old, next, d))
		d.Classes = Classes{Healthy: 124, Unmeasured: 1, Poor: 2, PoorEVM: 2}
		require.Error(t, CheckGoverned(old, next, d))
	}
	d.Classes = Classes{Healthy: 124, Poor: 3, PoorEVM: 3}
	d.Reasons[0] = AuthorizedRebinding
	rebound := append([]Member(nil), old...)
	rebound[0].RootNodeID = "new"
	require.Error(t, CheckGoverned(old, rebound, d))
}

func TestRebindingPreservesUncertaintyReserve(t *testing.T) {
	weights := []uint64{12, 11, 10, 10, 9, 9, 9}
	old := make([]Member, len(weights))
	for i, weight := range weights {
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = weight
	}
	next := append([]Member(nil), old...)
	d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: make([]Departure, len(old))}
	d.Classes = Classes{Healthy: 124, Poor: 3, PoorEVM: 3}
	require.NoError(t, CheckGoverned(old, next, d))
	next[0].RootNodeID = "new"
	d.Reasons[0] = AuthorizedRebinding
	require.ErrorContains(t, CheckGoverned(old, next, d), "uncertainty reserve")
}

func TestPhasedEvidenceDepartureUsesCertifiedPoorSwapOnly(t *testing.T) {
	old := make([]Member, 7)
	for i := range old {
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = 1
	}
	next := append([]Member(nil), old[1:]...)
	next = append(next, Member{Weight: 1})
	next[6].ID[31] = 8
	d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: make([]Departure, 7)}
	d.Reasons[0] = EvidenceExclusion
	d.Excluded, d.DoubleSigned = 1, 1
	d.Classes = Classes{Healthy: 124, Poor: 3, PoorEVM: 3}
	require.NoError(t, CheckGoverned(old, next, d))
	d.Reasons[1] = EvidenceExclusion
	require.Error(t, CheckGoverned(old, next, d), "the second seat is retained")
	d.Reasons[1] = Retained
	d.Classes = Classes{Healthy: 120, Poor: 7, PoorEVM: 7}
	require.Error(t, CheckGoverned(old, next, d), "uncertainty above F")
	d.Classes = Classes{Healthy: 125, Poor: 2, PoorEVM: 2}
	require.Error(t, CheckGoverned(old, next, d), "no poor certification for departing seat")
	d.Classes = Classes{Healthy: 127}
	require.NoError(t, CheckGoverned(old, next, d))
	d.Reasons[0] = Retained
	require.Error(t, CheckGoverned(old, next, d))
}

func TestPoorDoubleSignerUnequalSwapMargin(t *testing.T) {
	old := make([]Member, 5)
	for i, weight := range []uint64{9999, 9999, 9999, 5000, 4999} {
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = weight
	}
	d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: make([]Departure, 5),
		Classes: Classes{Healthy: 7, Poor: 24, PoorEVM: 24}}
	d.Reasons[3] = EvidenceExclusion
	d.Excluded, d.DoubleSigned = 8, 8
	for _, tc := range []struct {
		heavy, entrant uint64
		allowed        bool
	}{
		{8999, 4000, true}, {10000, 5001, true}, {10000, 5005, false}, {10000, 10000, false},
	} {
		next := append([]Member(nil), old...)
		for i := 0; i < 3; i++ {
			next[i].Weight = tc.heavy
		}
		next[3] = old[4]
		next[4] = Member{Weight: tc.entrant}
		next[4].ID[31] = 6
		err := CheckGoverned(old, next, d)
		require.Equal(t, tc.allowed, err == nil, "%+v: %v", tc, err)
	}
}

func TestGovernedSurvivingGroups(t *testing.T) {
	for n := 4; n <= 16; n++ {
		old := make([]Member, n)
		for i := range old {
			old[i].ID[31] = byte(i + 1)
			old[i].RootNodeID = strconv.Itoa(i)
			old[i].EVMNodeID = strconv.Itoa(i)
			old[i].Weight = 1
		}
		next := append([]Member(nil), old...)
		next[0].Weight = 2
		d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: make([]Departure, n), Classes: Classes{Healthy: uint16((1 << n) - 1)}}
		if n >= 7 {
			require.NoError(t, CheckGoverned(old, next, d), "permitted promotion n=%d", n)
		} else {
			require.Error(t, CheckGoverned(old, next, d), "n=%d", n)
		}
		if n == 7 {
			next[0].RootNodeID = "other"
			d.Reasons[0] = AuthorizedRebinding
			require.ErrorContains(t, CheckGoverned(old, next, d), "uncertainty reserve")
		}
	}
}
