package trustbase

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

type blockedEpochRead struct {
	keyvaluedb.KeyValueDB
	started chan struct{}
	release chan struct{}
	reads   atomic.Int32
}

func (db *blockedEpochRead) Read(key []byte, value any) (bool, error) {
	if bytes.Equal(key, toDBKey(1, 2)) {
		if db.reads.Add(1) == 1 {
			close(db.started)
		}
		<-db.release
	}
	return db.KeyValueDB.Read(key, value)
}

func TestTrustBaseColdLoadDoesNotBlockCacheHits(t *testing.T) {
	db := &blockedEpochRead{KeyValueDB: threeEpochStore(t).db, started: make(chan struct{}), release: make(chan struct{})}
	store, err := NewTrustBaseStore(db, logger.New(t))
	require.NoError(t, err)
	first, err := store.GetByEpoch(1)
	require.NoError(t, err)

	type result struct {
		base *types.RootTrustBaseV1
		err  error
	}
	const callers = 8
	misses := make(chan result, callers)
	hit := make(chan result, 1)
	read := func(epoch uint64, done chan<- result) {
		tb, err := store.GetByEpoch(epoch)
		done <- result{tb, err}
	}
	for i := 0; i < callers; i++ {
		go read(2, misses)
	}
	t.Cleanup(func() {
		select {
		case <-db.release:
		default:
			close(db.release)
		}
	})
	select {
	case <-db.started:
	case <-time.After(10 * time.Second):
		t.Fatal("cold load did not begin")
	}

	go read(1, hit)
	select {
	case got := <-hit:
		require.NoError(t, got.err)
		require.Same(t, first, got.base)
	case <-time.After(10 * time.Second):
		t.Fatal("cache hit waited for a different epoch's DB read")
	}
	close(db.release)

	for i := 0; i < callers; i++ {
		select {
		case got := <-misses:
			require.NoError(t, got.err)
			require.EqualValues(t, 2, got.base.Epoch)
		case <-time.After(10 * time.Second):
			t.Fatal("cold load did not finish")
		}
	}
	require.EqualValues(t, 1, db.reads.Load())
}
