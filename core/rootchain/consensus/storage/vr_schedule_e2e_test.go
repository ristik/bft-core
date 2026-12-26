package storage_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
)

func schedulePayload(t *testing.T, rule string, epoch uint64) []byte {
	p, err := rootregistry.EncodeChange(rootregistry.KindScheduleActivation, rules.RuleID(rule), vrword.Keccak([]byte("release")), epoch, uint64(10_000), "test")
	require.NoError(t, err)
	return p
}

// The activation schedule through the real executor (VT-07a, design section 7.1): an Accepted ScheduleActivation enters the
// committed root schedule in the block that orders the handoff (Active: its E is after the installed epoch), and the fold gives the next schedule
// of the rule its verdict from that committed schedule. A schedule past the cutoff (successor epoch 2 > E - 2) is Rejected and never enters it.
func TestVRScheduleActivationIsCommittedWithTheHandoff(t *testing.T) {
	f := newVXFixture(t)
	f.extraChanges = append(f.extraChanges,
		rootregistry.RegistryChange{ID: 5, Kind: uint64(rootregistry.KindScheduleActivation), Payload: schedulePayload(t, "fork-a", 4), Verdict: uint64(rootregistry.VerdictAccepted)},
		rootregistry.RegistryChange{ID: 6, Kind: uint64(rootregistry.KindScheduleActivation), Payload: schedulePayload(t, "fork-b", 3), Verdict: uint64(rootregistry.VerdictPastCutoff)})
	f.build()
	g := f.genesis()
	require.Empty(t, rootState(t, g).Schedule)
	block := f.handoff(g, 11, 1_010, f.freezeV5(0))
	h := f.must(g, block)
	hs := rootState(t, h)
	require.Len(t, hs.Schedule, 1, "only the Accepted change")
	require.Equal(t, rules.RuleID("fork-a"), hs.Schedule[0].RuleID)
	require.EqualValues(t, 5, hs.Schedule[0].ChangeID)
	require.Equal(t, rules.ActActive, hs.Schedule[0].State, "E = 4 is after the installed epoch 2: not latched")
	require.EqualValues(t, 4, hs.Schedule[0].RootEpoch)

	// replay: the same blocks give the same state
	h2 := f.must(g, block)
	require.Equal(t, h.RootHash, h2.RootHash)
}
