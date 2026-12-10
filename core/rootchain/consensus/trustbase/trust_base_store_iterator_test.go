package trustbase

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
)

// growOnRead starts, at the first read after it is armed, a write large enough to need a bolt remap, and gives it time to reach the remap. A read
// begun while an iterator still held its read transaction then waited for that writer, which waited for the iterator.
type growOnRead struct {
	keyvaluedb.KeyValueDB
	armed   bool
	once    sync.Once
	written chan error
}

func (g *growOnRead) Read(key []byte, v any) (bool, error) {
	if g.armed {
		g.once.Do(func() {
			go func() { g.written <- g.KeyValueDB.Write([]byte("z/grow"), make([]byte, 8<<20)) }()
			time.Sleep(300 * time.Millisecond)
		})
	}
	return g.KeyValueDB.Read(key, v)
}

func TestLoadFirstAndLastDoNotReadWhileTheirIteratorHoldsAReadTransaction(t *testing.T) {
	for name, load := range map[string]func(*TrustBaseStore) (*types.RootTrustBaseV1, error){
		"LoadFirst": (*TrustBaseStore).LoadFirst,
		"LoadLast":  (*TrustBaseStore).LoadLast,
	} {
		t.Run(name, func(t *testing.T) {
			db, err := boltdb.New(filepath.Join(t.TempDir(), "tb.db"))
			require.NoError(t, err)
			seed, err := NewTrustBaseStore(db, logger.New(t))
			require.NoError(t, err)
			signer, err := abcrypto.NewInMemorySecp256K1Signer()
			require.NoError(t, err)
			verifier, err := signer.Verifier()
			require.NoError(t, err)
			tb, err := types.NewTrustBase(5, []*types.NodeInfo{trustbase.NewNodeInfoFromVerifier(t, "test", verifier)})
			require.NoError(t, err)
			require.NoError(t, tb.Sign("test", signer))
			require.NoError(t, seed.Store(tb))

			// a fresh store has an empty cache, so the load falls through to the db
			g := &growOnRead{KeyValueDB: db, written: make(chan error, 1)}
			store, err := NewTrustBaseStore(g, logger.New(t))
			require.NoError(t, err)
			g.armed = true
			type result struct {
				tb  *types.RootTrustBaseV1
				err error
			}
			done := make(chan result, 1)
			go func() { got, err := load(store); done <- result{got, err} }()
			select {
			case r := <-done:
				require.NoError(t, r.err)
				require.Equal(t, uint64(1), r.tb.Epoch)
			case <-time.After(10 * time.Second):
				t.Fatal("deadlocked: the load read while its iterator held a read transaction and a writer waited to remap")
			}
			select {
			case err := <-g.written:
				require.NoError(t, err)
			case <-time.After(10 * time.Second):
				t.Fatal("the growing write never finished")
			}
			require.NoError(t, db.Close())
		})
	}
}
