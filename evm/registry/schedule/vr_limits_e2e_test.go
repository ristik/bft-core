package vrschedule

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

// Committee limits through the real block executor (VT-06b; design sections 5.2 item 4 and 6.4): the Freeze v5 judges a module output by
// the limits in force in the VR state proven at the frozen parent, not by the CommitteeLimits change the output itself binds (that one is
// active at its boundary and judges the next output). The fixture's module output swaps one member: |K| = |J| = 4.
func TestVRFreezeJudgesAModuleOutputByTheLimitsInForce(t *testing.T) {
	for _, c := range []struct {
		name   string
		limits vrschema.CommitteeLimits
		admit  bool
	}{
		{"in range", vrschema.CommitteeLimits{NMin: 4, NTarget: 4, NMax: 7}, true},
		{"nMax 16 with a committee of 4", vrschema.CommitteeLimits{NMin: 1, NTarget: 8, NMax: 16}, true},
		{"nMax lowered below the size: no progress", vrschema.CommitteeLimits{NMin: 1, NTarget: 3, NMax: 3}, false},
		{"nMin raised above the size: no progress", vrschema.CommitteeLimits{NMin: 5, NTarget: 5, NMax: 16}, false},
		{"MaxCommittee for both bounds", vrschema.CommitteeLimits{NMin: 16, NTarget: 16, NMax: 16}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRegistryExecutorFixtureWithLimits(t, &c.limits)
			d := f.derive(t, f.parent)
			f.BC = d.Body
			a := f.Assembly(d.Intent, d.Digest, 0, f.PoPs(d.Intent))
			cert, _, _ := f.Certificate(d.Intent, a)
			keys, _ := f.Incumbents()
			plan, err := VerifyPlan(d, keys, 0, cert)
			require.NoError(t, err)
			step := f.step(t, plan, f.parent, 11, func(_, _ [32]byte) ([]byte, error) {
				w, _, err := vrstate.BuildOutputWitness(context.Background(), f.world, f.pins, f.R)
				return w, err
			})
			err = f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, step.Records), nil)
			if c.admit {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, storage.ErrVRFreeze)
			}
		})
	}
}
