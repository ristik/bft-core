package archive

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// partialHistoryFile marks, in the store's own directory, an archive of a node that started at a certified block: it has no record below that
// block. Its presence is the mark. Readers of records and bundles do not look at it.
const partialHistoryFile = "partial-history"

const partialHistoryText = "This archive belongs to a shard node that started at a certified block. It holds no records below that block and cannot be the source of a full history.\n"

// MarkPartialHistory makes the mark durable. It is written before the first record of such an archive, so that no copy of the directory holds
// records without it; repeating it is harmless.
func (s *Store) MarkPartialHistory() error {
	unlock, err := lockCoverage(s.dir, true)
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.dir, partialHistoryFile), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(partialHistoryText)
	if err == nil {
		err = s.ops().syncFile(f)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return s.ops().syncDir(s.dir)
}

// PartialHistory reports whether the archive directory is marked as one without the full history. It needs neither the node nor a store.
func PartialHistory(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, partialHistoryFile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading the archive's history mark: %w", err)
	}
	return true, nil
}
