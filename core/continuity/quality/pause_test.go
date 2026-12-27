package quality

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"math/bits"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

type pauseCase struct {
	ID         string `json:"id"`
	Profile    string `json:"profile"`
	Assignment string `json:"assignment"`
	Service    string `json:"service"`
	Healthy    string `json:"healthy"`
	Counted    string `json:"counted"`
	Continues  bool   `json:"continues"`
}

func (c pauseCase) state(t testing.TB) *State {
	t.Helper()
	profile, err := strconv.ParseUint(c.Profile, 10, 8)
	require.NoError(t, err)
	raw, err := hex.DecodeString(c.Assignment[2:])
	require.NoError(t, err)
	a, err := DecodeAssignment(raw)
	require.NoError(t, err)
	raw, err = hex.DecodeString(c.Service[2:])
	require.NoError(t, err)
	s, err := DecodeState(raw, Profile(profile), 1, a)
	require.NoError(t, err)
	return s
}

func pauseCases(t testing.TB) []pauseCase {
	t.Helper()
	path := vectorDir + "/pause.json"
	if other := os.Getenv("QUALITY_PAUSE_CASES"); other != "" {
		path = other // a longer random file written by pause.py --random
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var file struct {
		Schema string      `json:"schema"`
		Cases  []pauseCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "validator-quality-pause/1", file.Schema)
	require.NotEmpty(t, file.Cases)
	return file.Cases
}

// TestCountedMembersVectors compares the search with the Python reference and checks that it leaves the state alone.
func TestCountedMembersVectors(t *testing.T) {
	groups := 0
	for _, c := range pauseCases(t) {
		t.Run(c.ID, func(t *testing.T) {
			s := c.state(t)
			before := s.Encode()
			sum := s.Summary(1, 1)
			got := s.CountedMembers(sum)
			require.Equal(t, c.Counted, strconv.Itoa(int(got)))
			require.Equal(t, before, s.Encode(), "the search changes nothing")
			require.Equal(t, sum, s.Summary(1, 1), "the summary stays as it is")
			require.Equal(t, got, s.Clone().CountedMembers(sum))

			healthy, err := strconv.ParseUint(c.Healthy, 10, 16)
			require.NoError(t, err)
			weight := s.assignment.maskWeights()
			suffice := 2*weight(uint16(healthy)) > s.assignment.total
			require.Equal(t, c.Continues, suffice || got != 0)
			if got != 0 {
				groups++
				require.False(t, suffice, "no mask when the healthy members suffice")
				require.Greater(t, 2*weight(got), s.assignment.total)
			}
		})
	}
	require.NotZero(t, groups)
}

// A mask is a set of member indices, so its weight must match a plain sum for every set.
func TestMaskWeights(t *testing.T) {
	members := testMembers(t, 16)
	for i := range members {
		members[i].Weight = uint64(3 + i%2)
	}
	a, err := NewAssignment(members)
	require.NoError(t, err)
	weight := a.maskWeights()
	for m := range 1 << 16 {
		var want uint64
		for rest := uint(m); rest != 0; rest &= rest - 1 {
			want += a.weights[bits.TrailingZeros(rest)]
		}
		if weight(uint16(m)) != want {
			t.Fatalf("weight of %016b is %d, want %d", m, weight(uint16(m)), want)
		}
	}
}

// countedPlainly is the search written out turn by turn, without tables. It returns the counted members for one state.
func countedPlainly(s *State, sum Summary) uint16 {
	n := s.assignment.Size()
	l, q, _ := s.profile.limits()
	healthy, eligible := sum.serving(s.assignment)
	weight := func(m uint16) (w uint64) {
		for i, v := range s.assignment.weights {
			if m>>i&1 == 1 {
				w += v
			}
		}
		return w
	}
	if 2*weight(healthy) > s.assignment.total {
		return 0
	}
	for group := 1; group < 1<<n; group++ {
		if weight(uint16(group)) > (s.assignment.total-1)/3 {
			continue
		}
		var counted uint16
		var ti, mi, to, mo int
		for i := range n {
			if (eligible&^uint16(group))>>i&1 == 0 {
				continue
			}
			var in, inMiss, out, outMiss int
			root := s.turns[i].root
			for k := range root {
				t, miss := root[len(root)-1-k], 0
				if !t.success {
					miss = 1
				}
				switch {
				case group>>t.nextCollector&1 == 0:
					if k < l || out < q {
						out, outMiss = out+1, outMiss+miss
					}
				case k < l:
					in, inMiss = in+1, inMiss+miss
				}
			}
			if out < q || 8*(out-outMiss) < 7*out {
				continue
			}
			counted |= 1 << i
			if healthy>>i&1 == 0 {
				ti, mi, to, mo = ti+in, mi+inMiss, to+out, mo+outMiss
			}
		}
		if 2*weight(counted) > s.assignment.total && mi*to >= 3*mo*ti {
			return counted
		}
	}
	return 0
}

// searchState has a full vote window, and draws each member's 2L turns from pick.
func searchState(t testing.TB, weights []uint64, pick func(member, age int) (collector int, success bool)) *State {
	t.Helper()
	members := testMembers(t, len(weights))
	for i := range members {
		members[i].Weight = weights[i]
	}
	a, err := NewAssignment(members)
	require.NoError(t, err)
	s, err := NewState(MainProfile, 1, a)
	require.NoError(t, err)
	n, all := len(weights), make([]uint64, len(weights))
	for i := range all {
		all[i] = uint64(i + 1)
	}
	voters, err := a.bitmap(all)
	require.NoError(t, err)
	s.rootSlot, s.evmSlot = uint64(128*n), uint64(64*n)
	for k := range 64 * n {
		s.samples = append(s.samples, sample{uint8(k % n), voters})
	}
	for i := range n {
		for k := range 128 {
			c, ok := pick(i, 127-k)
			s.turns[i].root = append(s.turns[i].root, turn{slot: uint64(k*n + i + 1), success: ok, nextCollector: uint8(c)})
		}
		for k := range 64 {
			s.turns[i].evm = append(s.turns[i].evm, turn{slot: uint64(k*n + i + 1), success: true})
		}
	}
	return s
}

func fourHeavy() []uint64 {
	w := make([]uint64, 16)
	for i := range w {
		w[i] = 1
		if i < 4 {
			w[i] = 100
		}
	}
	return w
}

// TestCountedMembersPlainSearch compares the search with the plain one on histories that often need older turns.
func TestCountedMembersPlainSearch(t *testing.T) {
	r := rand.New(rand.NewPCG(1795, 2))
	groups, pauses := 0, 0
	for k := range 60 {
		weights := make([]uint64, 4+r.IntN(6))
		for i := range weights {
			weights[i] = 1 + r.Uint64N(4)
		}
		if k%20 == 19 {
			weights = fourHeavy()
		}
		n := len(weights)
		busy, bad, noise := r.IntN(n), r.Float64(), []float64{0, .02, .06}[r.IntN(3)]
		s := searchState(t, weights, func(int, int) (int, bool) {
			c := busy
			if r.IntN(3) == 0 {
				c = r.IntN(n)
			}
			return c, r.Float64() >= noise && (c != busy || r.Float64() >= bad)
		})
		sum := s.Summary(1, 1)
		require.Equal(t, countedPlainly(s, sum), sum.Counted, "history %d", k)
		if sum.Counted != 0 {
			groups++
		} else if healthy, _ := sum.serving(s.assignment); 2*s.assignment.maskWeights()(healthy) <= s.assignment.total {
			pauses++
		}
	}
	require.Greater(t, groups, 5)
	require.Greater(t, pauses, 5)
}

// TestSummaryRefusesBadMask changes only the mask, or only what it depends on, in a summary whose mask is needed.
func TestSummaryRefusesBadMask(t *testing.T) {
	for _, c := range pauseCases(t) {
		if c.ID != "one-drops" {
			continue
		}
		s := c.state(t)
		sum := s.Summary(1, 1)
		require.EqualValues(t, 0b1110, sum.Counted)
		require.NoError(t, sum.ValidateAssignment(s.assignment))
		raw, err := sum.Encode()
		require.NoError(t, err)
		require.Equal(t, []byte{0, 0b1110}, raw[68:70])
		decoded, err := DecodeSummary(raw)
		require.NoError(t, err)
		require.Equal(t, sum, decoded)
		raw[69] |= 1 << 4
		_, err = DecodeSummary(raw)
		require.ErrorIs(t, err, ErrBounds, "a fifth member of four")

		// A new epoch starts without a mask.
		raw, err = EncodePair(Record{Summary: sum}, Record{Summary: sum})
		require.NoError(t, err)
		pair, err := DecodePair(raw)
		require.NoError(t, err)
		next, err := s.Reset(TestProfile, 2, s.assignment, true)
		require.NoError(t, err)
		start := next.Summary(2, 0)
		_, err = pair.ResetSummary(start)
		require.NoError(t, err)
		start.Counted = 0b1110
		_, err = pair.ResetSummary(start)
		require.ErrorIs(t, err, ErrBounds)

		for name, change := range map[string]func(*Summary){
			"exactly half":      func(x *Summary) { x.Counted = 0b0110 },
			"poor EVM service":  func(x *Summary) { x.Rows[1].EVMSuccesses = 6 },
			"few EVM turns":     func(x *Summary) { x.Rows[1].EVMTurns, x.Rows[1].EVMSuccesses = 3, 3 },
			"poor votes":        func(x *Summary) { x.Rows[1].Lower = Fraction{3, 4} },
			"poor root duty":    func(x *Summary) { x.Rows[1].RootSuccesses, x.Rows[1].NextCollectorWeight = 4, 2 },
			"short vote window": func(x *Summary) { x.Samples-- },
			"healthy suffice":   func(x *Summary) { x.Rows[1].RootSuccesses, x.Rows[2].RootSuccesses = 7, 7 },
		} {
			bad := sum
			bad.Rows = append([]Row(nil), sum.Rows...)
			change(&bad)
			require.ErrorIs(t, bad.validateCounted(s.assignment), ErrBounds, name)
			bad.Counted = 0
			require.NoError(t, bad.validateCounted(s.assignment), name)
		}
		return
	}
	t.Fatal("no such case")
}

func TestLowestBits(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	for range 20000 {
		x, k := r.Uint64()&r.Uint64(), r.IntN(65)
		if r.IntN(8) == 0 {
			x = math.MaxUint64
		}
		var want uint64
		for rest, left := x, k; rest != 0 && left > 0; rest, left = rest&(rest-1), left-1 {
			want |= rest & -rest
		}
		require.Equal(t, want, lowestBits(x, k))
	}
}

// BenchmarkCountedMembers measures full searches at 16 members in which no group suffices.
func BenchmarkCountedMembers(b *testing.B) {
	even := make([]uint64, 16)
	for i := range even {
		even[i] = 1
	}
	spread := func(i, age int) (int, bool) { return (i + 1 + (7*age+age/16)%15) % 16, age%4 != 0 }
	// Turns before the light members, so that groups of them need older turns. One turn in five fails before a heavy one.
	light := func(i, age int) (int, bool) {
		if age%4 == 3 {
			return (i + 1 + age/4%3) % 4, age%16 != 3
		}
		return 4 + (5*age+i)%12, age%8 != 0
	}
	// Misses before everyone, just too many to be healthy: most groups count every member and fail the last comparison.
	nearly := func(i, age int) (int, bool) { return (i + 1 + (7*age+age/16)%15) % 16, age%7 != 0 }
	for _, c := range []struct {
		name    string
		weights []uint64
		pick    func(int, int) (int, bool)
	}{{"even", even, spread}, {"four-heavy", fourHeavy(), spread}, {"four-heavy-older", fourHeavy(), light}, {"four-heavy-nearly", fourHeavy(), nearly}} {
		b.Run(c.name, func(b *testing.B) {
			s := searchState(b, c.weights, c.pick)
			sum := s.Summary(1, 1)
			require.Zero(b, sum.Counted)
			healthy, eligible := sum.serving(s.assignment)
			require.Zero(b, healthy)
			require.EqualValues(b, 0xffff, eligible)
			for _, v := range []struct {
				name string
				find func() uint16
			}{{"search", func() uint16 { return s.CountedMembers(sum) }}, {"plain", func() uint16 { return countedPlainly(s, sum) }},
				{"summary", func() uint16 { return s.Summary(1, 1).Counted }}} {
				b.Run(v.name, func(b *testing.B) {
					for b.Loop() {
						if v.find() != 0 {
							b.Fatal("a group suffices")
						}
					}
				})
			}
		})
	}
}
