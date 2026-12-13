package vrschedule

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// DeferredBoundaryWrites keeps atomic replacement while deferring file and
// directory syncs to shutdown. A nil policy syncs every replacement.
type DeferredBoundaryWrites struct {
	mu     sync.Mutex
	paths  map[string]struct{}
	closed bool
}

// MemberWrites defers a key-specific VR decision only if both policies allow it.
func (d *DeferredBoundaryWrites) MemberWrites(signingDurability bool) *DeferredBoundaryWrites {
	if signingDurability {
		return nil
	}
	return d
}

func (d *DeferredBoundaryWrites) Replace(path string, data []byte) error {
	if d == nil {
		return writeDurable(path, data, true)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errors.New("root boundary files are closed")
	}
	if err := writeDurable(path, data, false); err != nil {
		return err
	}
	if d.paths == nil {
		d.paths = make(map[string]struct{})
	}
	d.paths[path] = struct{}{}
	return nil
}

// Close drains file replacements and syncs their final contents before
// flushing their containing directories.
func (d *DeferredBoundaryWrites) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	dirs := make(map[string]struct{})
	var result error
	for path := range d.paths {
		f, err := os.Open(path)
		if err == nil {
			err = errors.Join(f.Sync(), f.Close())
		}
		result = errors.Join(result, err)
		dirs[filepath.Dir(path)] = struct{}{}
	}
	for dir := range dirs {
		result = errors.Join(result, syncDir(dir))
	}
	return result
}
