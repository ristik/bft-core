package consensus

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// An activation the switch is about to exchange is compared with this root's retained signing state first, and one that contradicts it is neither
// authenticated into a captured activation nor staged nor installed (#1611). The refusal is the root's own, not the peer's: nothing about the
// installation is retried against another peer for it.
func TestASwitchDoesNotAdoptAnActivationThatContradictsTheSigningState(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	r := newQ3Replica(t, f, f.NewNodes[3])
	r.mustOpen(true)
	t.Cleanup(r.close)
	require.NoError(t, r.rt.Recover(context.Background()))

	raw, err := q3active.EncodeBundle(r.bundle())
	require.NoError(t, err)

	refused := &Q3EpochSwitch{Runtime: r.rt, Check: func(q3active.Bundle) error {
		return fmt.Errorf("%w: a certificate above the retained mark", ErrSigningConflict)
	}}
	_, err = refused.AdoptActivation(context.Background(), raw, f.Claim.Epoch)
	require.ErrorIs(t, err, ErrActivationNotAdmitted)
	require.ErrorIs(t, err, ErrSigningConflict, "the reason is kept with the refusal")
	_, activated := r.rt.Activated(f.Claim.Epoch)
	require.False(t, activated, "nothing was activated")

	// the same activation without the contradiction is adopted as it always was
	allowed := &Q3EpochSwitch{Runtime: r.rt}
	_, err = allowed.AdoptActivation(context.Background(), raw, f.Claim.Epoch)
	require.NoError(t, err)
	_, activated = r.rt.Activated(f.Claim.Epoch)
	require.False(t, activated, "adoption stages nothing: Activate is still the only way in")
}
