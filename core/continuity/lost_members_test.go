package continuity

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Rows are shared with test/p85/fixtures/lost-members.json. Departures
// come from the end of the roster, and only the first member raises. Service is 0 for healthy,
// 1 for silent and 2 for poor without silence.
func TestLostMembers(t *testing.T) {
	data, err := os.ReadFile("testdata/lost-members.json")
	require.NoError(t, err)
	var cases struct {
		Rows          [][9]int
		Replacements  [][6]int
		ReducedAwards [][9]int
		Groups        [][35]uint64
	}
	require.NoError(t, json.Unmarshal(data, &cases))
	require.NotEmpty(t, cases.Rows)
	for i, row := range cases.Rows {
		n, large, mode, reason, count, proof, service, raise, expected := row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8]
		old := make([]Member, n)
		d := Decision{Authority: ServicePoS, Mode: Mode(mode), Reasons: make([]Departure, n)}
		for j := range old {
			old[j].ID[31] = byte(j + 1)
			old[j].Weight = 10
			bit := uint16(1) << j
			if j >= n-count {
				d.Reasons[j] = Departure(reason)
				if reason == int(EvidenceExclusion) {
					d.Excluded |= bit
				}
				if proof != 0 {
					d.DoubleSigned |= bit
				}
				if service == 1 {
					d.Classes.Silent |= bit
				}
				if service != 0 || reason == int(PoorService) || proof != 0 {
					d.Classes.Poor |= bit
					d.Classes.PoorEVM |= bit
					continue
				}
			}
			d.Classes.Healthy |= bit
		}
		if large != 0 {
			old[0].Weight = 20
		}
		next := append([]Member(nil), old[:n-count]...)
		if raise != 0 {
			next[0].Weight = min(20, uint64((len(next)-1)*10/3))
		}
		err := CheckGoverned(old, next, d)
		require.Equal(t, expected == 1, err == nil, "row %d %v: %v", i, row, err)
	}
	// Size, votes, poor members, heavy last seat, award, accepted.
	for _, row := range cases.Replacements {
		n, votes, poor, heavy, award, expected := row[0], row[1], row[2], row[3], row[4], row[5]
		old := make([]Member, n)
		for i := range old {
			old[i].ID[31] = byte(i + 1)
			old[i].Weight = uint64(votes)
		}
		if heavy != 0 {
			old[n-1].Weight = 20
		}
		next := append([]Member(nil), old[1:]...)
		next = append(next, Member{Weight: uint64(award)})
		next[n-1].ID[31] = byte(n + 1)
		mask := uint16(1<<poor) - 1
		d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: make([]Departure, n)}
		d.Classes = Classes{Healthy: uint16(1<<n) - 1 - mask, Poor: mask, PoorEVM: mask}
		d.Reasons[0] = PoorService
		err := CheckGoverned(old, next, d)
		require.Equal(t, expected == 1, err == nil, "replacement %v: %v", row, err)
	}
	// Budget, limit and answer, then the old and the new votes of 16 members. The answers come from a check of all groups.
	require.NotEmpty(t, cases.Groups)
	for i, row := range cases.Groups {
		var old []Member
		next := make(map[StakingID]Member)
		for j := range 16 {
			m := Member{Weight: row[3+j]}
			m.ID[31] = byte(j + 1)
			if m.Weight != 0 {
				old = append(old, m)
			}
			m.Weight = row[19+j]
			next[m.ID] = m
		}
		require.Equal(t, row[2] == 1, preservesGroups(old, next, row[0], row[1]), "group case %d", i)
	}
	for _, row := range cases.ReducedAwards {
		old := make([]Member, 7)
		for i := range old {
			old[i].ID[31] = byte(i + 1)
			old[i].Weight = uint64(row[i])
		}
		next := append([]Member(nil), old[1:]...)
		next = append(next, Member{Weight: 10})
		next[6].ID[31] = 8
		d := Decision{Authority: ServicePoS, Mode: Routine, Reasons: []Departure{PoorService, 0, 0, 0, 0, 0, 0}}
		d.Classes = Classes{Healthy: 124, Poor: 3, PoorEVM: 3}
		if row[7]/10 > 10 {
			d.Capped = 1 << 6
		}
		err := CheckGoverned(old, next, d)
		require.Equal(t, row[8] == 1, err == nil, "reduced award %v: %v", row, err)
	}
}

func TestKeyChangeKeepsAllowance(t *testing.T) {
	weights := []uint64{14, 13, 10, 17, 11, 10, 10}
	old := make([]Member, len(weights))
	for i, w := range weights {
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = w
	}
	next := append([]Member(nil), old...)
	next[0].RootNodeID = "new"
	next[0].Weight = 10
	d := Decision{
		Authority: ServicePoS, Mode: Routine,
		Classes: Classes{Healthy: 126, Poor: 1, PoorEVM: 1, Silent: 1},
		Reasons: []Departure{AuthorizedRebinding, 0, 0, 0, 0, 0, 0},
	}
	// The surviving 13 and 11 fit the old allowance of 24.
	// Their sum exceeds the new allowance of 23.
	require.ErrorContains(t, CheckGoverned(old, next, d), "surviving group")
	next[0].Weight = 15
	require.NoError(t, CheckGoverned(old, next, d))
}

func FuzzLostMemberGroups(f *testing.F) {
	f.Add(uint64(34121), uint8(6), true)
	f.Add(uint64(0), uint8(7), false)
	f.Fuzz(func(t *testing.T, seed uint64, size uint8, lost bool) {
		n := 5 + int(size%5)
		old := make([]Member, n)
		next := make(map[StakingID]Member)
		var total, after, charge uint64
		for i := range old {
			old[i].ID[31] = byte(i + 1)
			old[i].Weight = 10 + (seed>>(i*6))%11
			total += old[i].Weight
			if i == n-1 {
				if lost {
					charge = old[i].Weight
				}
				continue
			}
			member := old[i]
			member.Weight -= (seed >> (i*6 + 4)) % 3
			next[member.ID] = member
			after += member.Weight
		}
		budget, limit := (total-1)/3, (after-1)/3
		allowed := preservesGroups(old, next, budget-min(budget, charge), limit)
		expected := true
		for subset := 0; subset < 1<<(n-1); subset++ {
			cost, value := charge, uint64(0)
			for i, m := range old[:n-1] {
				if subset&(1<<i) != 0 {
					cost += m.Weight
					value += next[m.ID].Weight
				}
			}
			if cost <= budget && value > limit {
				expected = false
			}
		}
		require.Equal(t, expected, allowed)
	})
}
