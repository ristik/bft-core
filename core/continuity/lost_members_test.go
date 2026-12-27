package continuity

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Rows are shared with test/p85/fixtures/lost-members.json. Departures
// come from the end of the roster, and only the first member raises.
func TestLostMembers(t *testing.T) {
	data, err := os.ReadFile("testdata/lost-members.json")
	require.NoError(t, err)
	var cases struct{ Rows [][9]int }
	require.NoError(t, json.Unmarshal(data, &cases))
	require.NotEmpty(t, cases.Rows)
	for i, row := range cases.Rows {
		n, large, mode, reason, count, proof, silent, raise, expected := row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8]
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
				if silent != 0 {
					d.Classes.Silent |= bit
				}
				if silent != 0 || reason == int(PoorService) || proof != 0 {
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
