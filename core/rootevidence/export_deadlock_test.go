package rootevidence_test

import (
	"encoding/binary"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	. "github.com/unicitynetwork/bft-core/core/rootevidence"
)

// growOnRead starts, at the first record read, a write large enough to need a bolt remap, and gives it time to
// reach the remap. A read begun while Export still held an iterator then waited for that writer, which waited for the iterator.
type growOnRead struct {
	keyvaluedb.KeyValueDB
	armed   bool
	reads   int
	once    sync.Once
	written chan error
}

func (g *growOnRead) Read(key []byte, v any) (bool, error) {
	if g.armed {
		g.reads++
	}
	if g.reads == 2 { // the first read is NextSeq, before the iterator opens
		g.once.Do(func() {
			go func() { g.written <- g.KeyValueDB.Write([]byte("z/grow"), make([]byte, 8<<20)) }()
			time.Sleep(300 * time.Millisecond)
		})
	}
	return g.KeyValueDB.Read(key, v)
}

func TestExportDoesNotReadWhileItsIteratorHoldsAReadTransaction(t *testing.T) {
	f := newFixture(t)
	db, err := boltdb.New(filepath.Join(t.TempDir(), "evidence.db"))
	require.NoError(t, err)
	g := &growOnRead{KeyValueDB: db, written: make(chan error, 1)}
	j, err := NewJournal(g, 0)
	require.NoError(t, err)
	for r := uint64(10); r < 14; r++ {
		_, err := j.Record(f.Observe(t, "1", 2, r, false, 0x01))
		require.NoError(t, err)
	}
	type result struct {
		page *Page
		err  error
	}
	done := make(chan result, 1)
	g.armed = true
	go func() { p, err := j.Export(0, 0); done <- result{p, err} }()
	select {
	case r := <-done:
		require.NoError(t, r.err)
		require.Len(t, r.page.Records, 4)
	case <-time.After(10 * time.Second):
		t.Fatal("Export deadlocked: it read while its iterator held a read transaction and a writer waited to remap")
	}
	select {
	case err := <-g.written:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the growing write never finished")
	}
	require.NoError(t, db.Close())
}

func TestExportDoesNotDecodeTheLookaheadEntryBeforeThePageIsFull(t *testing.T) {
	f := newFixture(t)
	db := memorydb.New()
	j, err := NewJournal(db, 0)
	require.NoError(t, err)
	_, err = j.Record(f.Observe(t, "1", 2, 10, false, 0x01))
	require.NoError(t, err)
	// a malformed index entry directly after the valid event
	require.NoError(t, db.Write(binary.BigEndian.AppendUint64([]byte("q/"), 2), "not a slot key"))
	page, err := j.Export(0, 1)
	require.NoError(t, err)
	require.Len(t, page.Records, 1)
	require.True(t, page.More)
	require.Equal(t, uint64(1), page.NextSeq)
	_, err = j.Export(1, 1)
	require.Error(t, err, "the malformed entry is reported once the exporter reaches it")
}
