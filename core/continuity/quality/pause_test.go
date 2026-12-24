package quality

import (
	"encoding/hex"
	"encoding/json"
	"math/bits"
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

// BenchmarkCountedMembers measures a full search at 16 members in which no group suffices.
func BenchmarkCountedMembers(b *testing.B) {
	for _, c := range pauseCases(b) {
		if c.ID != "below-three-times" {
			continue
		}
		s := c.state(b)
		sum := s.Summary(1, 1)
		for b.Loop() {
			if s.CountedMembers(sum) != 0 {
				b.Fatal("a group suffices")
			}
		}
	}
}
