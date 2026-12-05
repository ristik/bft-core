package shardnode

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type fixedLease struct{ token uint64 }

func (f fixedLease) Lease() (uint64, bool) { return f.token, true }

func TestNodeFollowOnlyClosesEveryGate(t *testing.T) {
	n := &Node{client: &BFTClient{}, round: &Round{}, health: NewHealth()}
	n.SetRole(fixedLease{5})
	n.Health().SetRoleSource(func() (uint64, bool) { return 2, true })
	require.True(t, n.Health().Snapshot().Voting)

	const reason = "started from a certified base"
	n.SetFollowOnly(reason)
	check := func() {
		t.Helper()
		for _, role := range []*roleHolder{n.client.role.Load(), n.round.role.Load()} {
			token, active := role.current()
			require.False(t, active)
			require.False(t, role.admits(token))
			require.NotZero(t, token, "the token still names the published role")
		}
		require.False(t, n.round.takeLease())
		_, err := n.round.certSigner.Sign(context.Background(), nil, nil, nil) // the signature gate, apart from the role
		require.ErrorIs(t, err, ErrFollowOnly)
		s := n.Health().Snapshot()
		require.False(t, s.Voting)
		require.True(t, s.FollowOnly)
		require.Equal(t, reason, s.NonVotingReason)
		require.Equal(t, "follower", s.Role)
		require.EqualValues(t, 2, s.RoleEpoch)
	}
	check()
	// what a later activation, a restart path or a round would do
	n.SetRole(fixedLease{9})
	n.SetCertificationSigner(LocalKeySigner(nil))
	n.health.updateVoting(true, "")
	check()
}
