package consensus

import (
	"encoding/hex"
	"strings"
	"testing"
)

// The build allowlist is reported exactly as it was set: canonical 0x-prefixed ids, in order, with malformed entries left
// out (they permit nothing, as CheckpointVotingPermitted already does). build-images.py and generate.py compare this report
// with the generation they build for, so a production build must report none.
// declaredCheckpointVotingGenerations captures the value the source declares, at package initialization, before any test assigns it.
var declaredCheckpointVotingGenerations = checkpointVotingGenerations

// A build without -ldflags permits no checkpoint-started voter: nobody may put a default value in source.
func TestDefaultBuildAllowlistIsEmpty(t *testing.T) {
	if declaredCheckpointVotingGenerations != "" {
		t.Fatalf("checkpointVotingGenerations defaults to %q: only a -ldflags -X testnet package build may set it", declaredCheckpointVotingGenerations)
	}
	if got := CheckpointVotingGenerations(); len(got) != 0 {
		t.Fatalf("a default build reports %v", got)
	}
}

// The report and the gate read one parse: Permitted(g) iff g is in the report, for malformed lists too.
func TestCheckpointVotingReportAndGateAgree(t *testing.T) {
	prior := checkpointVotingGenerations
	t.Cleanup(func() { checkpointVotingGenerations = prior })
	one, two := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	for _, value := range []string{"", one, "0x" + one + "," + two, "0xab,zz," + two + ",0x" + one + "ff", " 0X" + one, "0x" + strings.ToUpper(one)} {
		checkpointVotingGenerations = value
		reported := map[string]bool{}
		for _, id := range CheckpointVotingGenerations() {
			reported[id] = true
		}
		for _, hexID := range []string{one, two, strings.Repeat("ef", 32)} {
			raw, _ := hex.DecodeString(hexID)
			if got := CheckpointVotingPermitted([32]byte(raw)); got != reported["0x"+hexID] {
				t.Fatalf("value %q: permitted(%s)=%t but reported=%t", value, hexID, got, reported["0x"+hexID])
			}
		}
	}
}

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
