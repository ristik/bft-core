package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
)

// bbolt v1.4.0 writes native-endian meta pages. Its page header is 16 bytes,
// followed by the 64-byte meta (including the FNV-1a checksum). Read from the
// file descriptor before bbolt can mmap or grow the authoritative database.
// This checks the selected committed extent, including when the latest meta
// is invalid and bbolt would select the previous valid transaction.
type signingMeta struct {
	pageSize, pages, txid uint64
}

func readSigningMeta(f *os.File, offset int64) (signingMeta, bool) {
	var raw [80]byte
	if _, err := f.ReadAt(raw[:], offset); err != nil {
		return signingMeta{}, false
	}
	m := raw[16:]
	order := binary.NativeEndian
	h := fnv.New64a()
	_, _ = h.Write(m[:56])
	if order.Uint32(m[:4]) != 0xED0CDAED || order.Uint32(m[4:8]) != 2 || order.Uint64(m[56:]) != h.Sum64() {
		return signingMeta{}, false
	}
	return signingMeta{uint64(order.Uint32(m[8:12])), order.Uint64(m[40:48]), order.Uint64(m[48:56])}, true
}

func supportedSigningPageSize(n uint64) bool {
	return n >= 1024 && n <= 16<<20 && n&(n-1) == 0
}

func checkSigningExtent(f *os.File, size int64) error {
	first, validFirst := readSigningMeta(f, 0)
	pageSize := first.pageSize
	if !validFirst {
		// Same search for the second meta as bbolt.getPageSizeFromSecondMeta.
		for candidate := int64(1024); candidate <= 16<<20 && candidate < size-1024; candidate *= 2 {
			if m, valid := readSigningMeta(f, candidate); valid {
				pageSize = m.pageSize
				if pageSize != uint64(candidate) {
					return errors.New("signing database has inconsistent meta page sizes")
				}
				break
			}
		}
	}
	if !supportedSigningPageSize(pageSize) {
		return errors.New("signing database has no valid meta with a supported page size")
	}
	second, validSecond := readSigningMeta(f, int64(pageSize))
	if validSecond && second.pageSize != pageSize {
		return errors.New("signing database meta page sizes differ")
	}
	if !validFirst && !validSecond {
		return errors.New("signing database has no valid committed meta page")
	}
	selected := first
	if validSecond && (!validFirst || second.txid > first.txid) {
		selected = second
	}
	// Division avoids multiplying an untrusted high-water page ID. Require
	// the whole committed extent, even if a shorter mmap would succeed.
	if selected.pages < 4 || size < 0 || selected.pages > uint64(size)/pageSize {
		return fmt.Errorf("signing database is truncated: committed extent %d pages of %d bytes, file length %d", selected.pages, pageSize, size)
	}
	return nil
}

func openWithSigningExtent(path string, flags int, mode os.FileMode) (*os.File, error) {
	f, err := openExistingDatabase(path, flags, mode)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = checkSigningExtent(f, info.Size())
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}
