package consensus

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// backupOf copies a key-value database whose values are byte strings.
func backupOf(t *testing.T, db *memorydb.MemoryDB) *memorydb.MemoryDB {
	t.Helper()
	out := memorydb.New()
	for it := db.First(); it.Valid(); it.Next() {
		var v []byte
		require.NoError(t, it.Value(&v))
		require.NoError(t, out.Write(it.Key(), v))
	}
	return out
}

// twoEpochs is a root that has installed epochs 2 and 3 in two process lives; between them it calls at.
func twoEpochs(t *testing.T, o q3fixture.Options, at func(r *q3Replica)) *q3Replica {
	t.Helper()
	ctx := context.Background()
	first := q3fixture.New(t, o)
	second := q3fixture.New(t, q3fixture.Options{After: first})
	r := newQ3Replica(t, first, second.NewNodes[0])
	r.noCheckpoint = true
	r.mustOpen(true)
	t.Cleanup(r.close)
	require.NoError(t, r.rt.Recover(ctx))
	require.NoError(t, r.rt.Activate(ctx, r.bundle()))
	r.close()
	at(r)
	r.mustOpen(true)
	require.NoError(t, r.rt.Recover(ctx))
	require.NoError(t, r.rt.Activate(ctx, secondBundle(second)))
	require.EqualValues(t, 3, r.manager.InstalledRootEpoch())
	r.close()

	r.mustOpen(true)
	require.NoError(t, r.rt.Recover(ctx), "the control: an ordinary restart")
	require.NoError(t, r.rt.Admit(3))
	r.close()
	return r
}

// A copy of the root database from before the last installation, next to the current journal and trust store: the root must not sign with it, because it does
// not know what its key has signed since. The other way round, a journal behind the root database, is refused too.
func TestARootDoesNotStartFromAnOlderDatabase(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{"final rule": {UTBFinal: true}, "no signed entries": {}} {
		t.Run("root database: "+name, func(t *testing.T) {
			var older []byte
			file := func(r *q3Replica) string { return filepath.Join(r.dir, "root.db") }
			r := twoEpochs(t, o, func(r *q3Replica) {
				var err error
				older, err = os.ReadFile(file(r))
				require.NoError(t, err)
			})
			require.NoError(t, os.WriteFile(file(r), older, 0600))
			r.mustOpen(true)
			require.EqualValues(t, 2, r.manager.InstalledRootEpoch(), "premise: the copy is consistent in itself")
			require.ErrorContains(t, r.rt.Recover(context.Background()), ErrStaleRootDatabase.Error())
			require.Error(t, r.rt.Admit(3))
			require.Error(t, r.rt.Admit(2))
			require.Error(t, r.manager.safety.Sign(2, &abdrc.ProposalMsg{}), "nothing is signed with the older record")
		})
		t.Run("journal: "+name, func(t *testing.T) {
			var older *memorydb.MemoryDB
			r := twoEpochs(t, o, func(r *q3Replica) { older = backupOf(t, r.journalDB) })
			r.journalDB = older
			require.Error(t, r.open(true))
		})
	}
}

// An older copy of the entry database holds nothing the root signs by, so the root repairs it: every missing entry is in the package its journal keeps.
func TestARootRebuildsAnOlderEntryDatabase(t *testing.T) {
	ctx := context.Background()
	var ofEpoch2 *memorydb.MemoryDB
	r := twoEpochs(t, q3fixture.Options{UTBFinal: true}, func(r *q3Replica) { ofEpoch2 = backupOf(t, r.utbDB) })
	current := r.utbDB
	for name, older := range map[string]*memorydb.MemoryDB{"only the genesis entry": memorydb.New(), "without the last entry": ofEpoch2} {
		t.Run(name, func(t *testing.T) {
			r.utbDB = older
			r.mustOpen(true)
			defer r.close()
			require.Less(t, r.manager.utbStore.Tip().Epoch, uint64(3), "premise: it is an older one")
			require.NoError(t, r.rt.Recover(ctx))
			require.EqualValues(t, 3, r.manager.utbStore.Tip().Epoch)
			was := openGenesisUTBStore(t, current, r.f.Old)
			for epoch := uint64(2); epoch <= 3; epoch++ {
				want, err := was.Get(epoch)
				require.NoError(t, err)
				got, err := r.manager.utbStore.Get(epoch)
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
			entry, _ := r.rt.Activated(3)
			r.manager.utbStore = openGenesisUTBStore(t, memorydb.New(), r.f.Old)
			require.Error(t, r.manager.HoldsVerifiedEpoch(entry), "an epoch without its entry is not installed")
		})
	}
}
