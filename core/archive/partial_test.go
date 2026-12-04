package archive

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The mark is durable before MarkPartialHistory returns, can be repeated after a failure, and changes nothing of what the store holds.
func TestPartialHistoryMark(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "archive")
	s, err := Open(dir)
	require.NoError(t, err)
	q, r := fixture()
	require.NoError(t, s.Put(q, r))
	before, err := s.Get(q)
	require.NoError(t, err)
	partial, err := PartialHistory(dir)
	require.NoError(t, err)
	require.False(t, partial)

	boom := errors.New("boom")
	files, dirs := 0, 0
	s.disk = &diskOps{syncFile: func(f *os.File) error { files++; return f.Sync() }, rename: realDiskOps.rename,
		syncDir: func(d string) error { dirs++; require.Equal(t, dir, d); return boom }}
	require.ErrorIs(t, s.MarkPartialHistory(), boom)
	s.disk.syncDir = func(string) error { dirs++; return nil }
	require.NoError(t, s.MarkPartialHistory())
	require.Equal(t, 2, files)
	require.Equal(t, 2, dirs, "the retry syncs again, although the file is there")

	partial, err = PartialHistory(dir)
	require.NoError(t, err)
	require.True(t, partial)
	got, err := s.Get(q)
	require.NoError(t, err)
	require.Equal(t, before, got)
	var names []string
	require.NoError(t, StoredNames(dir, 8, func(n []string) error { names = append(names, n...); return nil }))
	require.Len(t, names, 1, "the mark is no record")

	// a directory that cannot be read is not a full history
	_, err = PartialHistory(filepath.Join(dir, partialHistoryFile))
	require.Error(t, err)
}
