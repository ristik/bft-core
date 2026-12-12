package consensus

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestRootDurabilityHandoffAndReplicaRebuildWithAnExactQuorum(t *testing.T) {
	c := newQ3LiveWith(t, q3fixture.Options{Assignment: true}, func(_ int, r *q3Replica) {
		r.rootDurability = &storage.RootDurability{}
		r.switchFor = ownSwitch
		r.tune = func(p *Parameters) { p.LocalTimeout = 2 * time.Second }
	})
	for _, r := range c.replicas {
		require.NoError(t, r.rt.Recover(t.Context()))
	}
	// The heavy stayer plus one light stayer supply precisely the successor's
	// quorum of seven. The other light members are never started.
	require.EqualValues(t, 7, c.f.Members[0].Weight+c.f.Members[1].Weight)
	c.start(0)
	c.start(1)
	require.Eventually(t, func() bool {
		for i := range 2 {
			epoch, round := committedEpoch(c.replicas[i])
			if epoch != 2 || round <= anchorSlot(c.replicas[i]) {
				return false
			}
		}
		return true
	}, q4bDeadline, 30*time.Millisecond, "the running roots switch epochs and certify with an exact quorum")

	c.stop(1)
	returning := c.replicas[1]
	past := c.committedRound(1)
	returning.close()
	require.NoError(t, os.Remove(filepath.Join(returning.dir, "root.db.chain")))
	returning.mustOpen(true)
	require.NoError(t, returning.rt.Recover(t.Context()))
	c.start(1)
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		for i := range 2 {
			r := c.replicas[i]
			marks, err := r.db.ReadSafetySnapshot()
			assert.NoError(check, err)
			assert.Greater(check, c.committedRound(i), past,
				"replica %d at round %d with high QC %d, voted through %d, recovering %t",
				i, r.manager.CurrentRound(), c.highQCRound(i), marks.HighestVotedRound, r.manager.recovery.InRecovery())
		}
	}, q4bDeadline, 30*time.Millisecond, "the same quorum resumes after rebuilding the light root's cache")
	require.Empty(t, c.doubleSigned())
}
