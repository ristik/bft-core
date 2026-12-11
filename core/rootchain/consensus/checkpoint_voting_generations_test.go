package consensus

import (
	"strings"
	"testing"
)

// The build allowlist is reported exactly as it was set: canonical 0x-prefixed ids, in order, with malformed entries left
// out (they permit nothing, as CheckpointVotingPermitted already does). build-images.py and generate.py compare this report
// with the generation they build for, so a production build must report none.
func TestCheckpointVotingGenerationsReport(t *testing.T) {
	prior := checkpointVotingGenerations
	t.Cleanup(func() { checkpointVotingGenerations = prior })
	one := strings.Repeat("ab", 32)
	two := strings.Repeat("cd", 32)
	for _, tc := range []struct {
		name    string
		value   string
		reports []string
	}{
		{"the production build", "", []string{}},
		{"one generation", "0x" + one, []string{"0x" + one}},
		{"bare hex is canonicalized", one, []string{"0x" + one}},
		{"two, in allowlist order", two + ",0x" + one, []string{"0x" + two, "0x" + one}},
		{"short, long and non-hex entries permit nothing", "0xab,0x" + one + "ff,zz,0x" + two, []string{"0x" + two}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkpointVotingGenerations = tc.value
			got := CheckpointVotingGenerations()
			if len(got) != len(tc.reports) {
				t.Fatalf("reported %v, want %v", got, tc.reports)
			}
			for i := range got {
				if got[i] != tc.reports[i] {
					t.Fatalf("reported %v, want %v", got, tc.reports)
				}
			}
		})
	}
}
