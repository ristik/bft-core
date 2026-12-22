package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSigningOpenRefusesDamagedCommittedFileBeforeGrowth(t *testing.T) {
	for _, split := range []bool{false, true} {
		for _, damage := range []string{"truncated", "invalid meta"} {
			label := "unsplit"
			if split {
				label = "split"
			}
			t.Run(label+"/"+damage, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "root.db")
				var db BoltDB
				var err error
				file := path
				if split {
					db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
					file = signingPath(path)
				} else {
					db, err = NewBoltStorage(path)
				}
				require.NoError(t, err)
				_, err = db.RecordSignedDecision(DecisionVote, 1, 10, []byte{1}, bytes.Repeat([]byte{2}, 1<<20))
				require.NoError(t, err)
				require.NoError(t, db.Close())
				f, err := os.OpenFile(file, os.O_RDWR, 0600)
				require.NoError(t, err)
				first, ok := readSigningMeta(f, 0)
				require.True(t, ok)
				second, ok := readSigningMeta(f, int64(first.pageSize))
				require.True(t, ok)
				selected := first
				if second.txid > first.txid {
					selected = second
				}
				if damage == "truncated" {
					require.NoError(t, f.Truncate(int64(selected.pages*selected.pageSize)-1))
				} else {
					// Damage both checksum fields, leaving the page sizes intact.
					for _, offset := range []int64{72, int64(first.pageSize) + 72} {
						var original [1]byte
						_, err := f.ReadAt(original[:], offset)
						require.NoError(t, err)
						_, err = f.WriteAt([]byte{original[0] ^ 0xff}, offset)
						require.NoError(t, err)
					}
				}
				require.NoError(t, f.Close())
				before, err := os.ReadFile(file)
				require.NoError(t, err)
				_, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
				require.ErrorContains(t, err, "signing database")
				after, err := os.ReadFile(file)
				require.NoError(t, err)
				require.True(t, bytes.Equal(before, after), "refusal leaves the damaged signing file untouched")
			})
		}
	}
}

func TestSigningExtentUsesPreviousValidMeta(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	_, err = db.RecordSignedDecision(DecisionVote, 1, 10, []byte{1}, bytes.Repeat([]byte{2}, 1<<20))
	require.NoError(t, err)
	require.NoError(t, db.Close())
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	require.NoError(t, err)
	defer f.Close()
	first, ok := readSigningMeta(f, 0)
	require.True(t, ok)
	second, ok := readSigningMeta(f, int64(first.pageSize))
	require.True(t, ok)
	latestOffset := int64(0)
	previous := second
	if second.txid > first.txid {
		latestOffset = int64(first.pageSize)
		previous = first
	}
	var checksum [1]byte
	_, err = f.ReadAt(checksum[:], latestOffset+72)
	require.NoError(t, err)
	_, err = f.WriteAt([]byte{checksum[0] ^ 0xff}, latestOffset+72)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(int64(previous.pageSize*previous.pages)))
	info, err := f.Stat()
	require.NoError(t, err)
	require.NoError(t, checkSigningExtent(f, info.Size()))
}
