package vrrules

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
)

func TestFenceAndPending(t *testing.T) {
	known := epochrules.RuleID("known")
	unk := epochrules.RuleID("unknown")
	s := Set{known: "known"}
	sched := []epochrules.Activation{
		{RuleID: unk, ReleaseDigest: vrword.Word{1}, RootEpoch: 7, State: epochrules.ActSuperseded, ChangeID: 1},
		{RuleID: unk, ReleaseDigest: vrword.Word{2}, RootEpoch: 9, State: epochrules.ActActive, ChangeID: 2},
		{RuleID: known, RootEpoch: 5, State: epochrules.ActLatched, ChangeID: 3},
	}
	require.Len(t, Pending(sched, s), 1)
	require.NoError(t, Fence(sched, s, 8), "before E")
	err := Fence(sched, s, 9)
	require.ErrorIs(t, err, ErrUpgradeRequired)
	var u *UpgradeRequired
	require.True(t, errors.As(err, &u))
	require.Equal(t, vrword.Word{2}, u.ReleaseDigest, "the superseded entry never counts")
	require.EqualValues(t, 9, u.RootEpoch)
	require.NoError(t, Fence(nil, s, 100))
	require.Equal(t, testRuleKnown, Known().Has(epochrules.RuleID(TestRuleName)), "the build profile decides whether the test rule is known")
}
