package shardnode_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/shardnode/executortest"
	"github.com/unicitynetwork/bft-go-base/types"
)

// countingSigner signs whatever it is asked to, and counts.
type countingSigner struct{ calls int }

func (c *countingSigner) Sign(_ context.Context, _ *types.UnicityCertificate, _ *certification.TechnicalRecord, p *certification.BlockCertificationRequest) (*certification.BlockCertificationRequest, error) {
	c.calls++
	return p, nil
}

// A follow-only round signs and sends nothing with an active role and a working signer, in whichever order they are installed, and both gates
// hold alone. Without it the same round signs once.
func TestRound_FollowOnlyNeverSigns(t *testing.T) {
	active := func() *leaseRole {
		role := &leaseRole{}
		role.token.Store(7)
		role.active.Store(true)
		return role
	}
	for name, tt := range map[string]struct {
		setup func(*shardnode.Round, *countingSigner)
		want  int
	}{
		"control: an ordinary round signs": {func(r *shardnode.Round, s *countingSigner) { r.SetRole(active()); r.SetCertificationSigner(s) }, 1},
		"last": {func(r *shardnode.Round, s *countingSigner) {
			r.SetRole(active())
			r.SetCertificationSigner(s)
			r.SetFollowOnly()
		}, 0},
		"first": {func(r *shardnode.Round, s *countingSigner) {
			r.SetFollowOnly()
			r.SetRole(active())
			r.SetCertificationSigner(s)
		}, 0},
		"no role, the local key": {func(r *shardnode.Round, _ *countingSigner) { r.SetFollowOnly() }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			sub, signer := &recordingSubmitter{}, &countingSigner{}
			r, id := newTestRound(t, executortest.New(), sub)
			tt.setup(r, signer)
			for range 3 { // the certificate and its repeats
				_ = r.HandleCertificate(context.Background(), genesisUC(1000), tr(1, 0, id))
			}
			require.Equal(t, tt.want, signer.calls)
			require.Equal(t, tt.want > 0, len(sub.got) > 0)
		})
	}
}
