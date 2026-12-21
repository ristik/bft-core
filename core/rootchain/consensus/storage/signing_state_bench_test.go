package storage

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

// BenchmarkSigningStateHistory isolates the signing-state read used in the
// activation comparison. The synthetic rows exercise the same framing and
// copying as a retained vote, without using a validator's signing data.
func BenchmarkSigningStateHistory(b *testing.B) {
	for _, size := range []int{1000, 100000, 1000000} {
		b.Run(fmt.Sprintf("decisions=%d", size), func(b *testing.B) {
			path := syntheticSigningHistory(b, size)
			db, err := OpenRootBoltStorage(path)
			require.NoError(b, err)
			b.Cleanup(func() { require.NoError(b, db.Close()) })
			compare := func(b *testing.B, full bool) {
				b.ReportAllocs()
				for b.Loop() {
					var state SigningState
					var err error
					if full {
						state, err = db.PeekSigningState()
						require.Len(b, state.Decisions, size)
					} else {
						state, err = db.PeekSigningSummary(false)
						require.Empty(b, state.Decisions)
					}
					require.NoError(b, err)
					statement, message, err := db.SignedDecision(DecisionVote, uint64((size-1)/2500+1), uint64(size))
					require.NoError(b, err)
					require.Len(b, statement, 128)
					require.Len(b, message, 1408)
				}
			}
			b.Run("before", func(b *testing.B) { compare(b, true) })
			b.Run("after", func(b *testing.B) { compare(b, false) })
		})
	}
}

// Create actual Bolt pages with the production decision framing in a split
// signing store, then close it so the benchmark can reopen the files.
func syntheticSigningHistory(b *testing.B, size int) string {
	b.Helper()
	path := filepath.Join(b.TempDir(), "root.db")
	db, err := OpenRootBoltStorage(path)
	require.NoError(b, err)
	db.signing.NoSync = true // fixture creation only
	value := decisionValue(bytes.Repeat([]byte{1}, 128), bytes.Repeat([]byte{2}, 1408))
	for begin := 0; begin < size; begin += 1000 {
		require.NoError(b, db.signingDB().Update(func(tx *bbolt.Tx) error {
			bucket, err := tx.CreateBucketIfNotExists(bucketDecisions)
			if err != nil {
				return err
			}
			for i := begin; i < min(begin+1000, size); i++ {
				if err := bucket.Put(decisionKey(DecisionVote, uint64(i/2500+1), uint64(i+1)), value); err != nil {
					return err
				}
			}
			return nil
		}))
	}
	require.NoError(b, db.Close())
	info, err := os.Stat(signingPath(path))
	require.NoError(b, err)
	b.Logf("synthetic journal: %d decisions, %d file bytes", size, info.Size())
	return path
}

// Run each sub-benchmark with -benchtime=1x in a separate process to
// measure peak RSS including both fixture creation and reopen/admission.
func BenchmarkSigningJournalRestart(b *testing.B) {
	path := syntheticSigningHistory(b, 760000)
	for _, audit := range []bool{false, true} {
		name := "before"
		if audit {
			name = "after"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				db, err := OpenRootBoltStorage(path)
				require.NoError(b, err)
				if audit {
					state, err := db.PeekSigningSummary(true)
					require.NoError(b, err)
					require.Empty(b, state.Decisions)
				} else {
					state, err := db.PeekSigningState()
					require.NoError(b, err)
					require.Len(b, state.Decisions, 760000)
				}
				require.NoError(b, db.Close())
			}
		})
	}
}
