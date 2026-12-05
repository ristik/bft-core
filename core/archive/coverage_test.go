package archive

import (
	"encoding/binary"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

func coverageFixture(t *testing.T, height uint64, parent [32]byte) (Request, *Record) {
	t.Helper()
	q, rec := fixture()
	h := &gethtypes.Header{Number: new(big.Int).SetUint64(height), ParentHash: parent, Difficulty: new(big.Int)}
	q.BlockHash = h.Hash()
	var err error
	rec.Header, err = rlp.EncodeToBytes(h)
	require.NoError(t, err)
	tr := &certification.TechnicalRecord{Round: height + 1, Epoch: q.Context.ShardEpoch, Leader: "leader",
		StatHash: make([]byte, 32), FeeHash: make([]byte, 32)}
	trHash, err := tr.Hash()
	require.NoError(t, err)
	rec.ResultingTR, err = types.Cbor.Marshal(tr)
	require.NoError(t, err)
	rec.ResultingUC, err = types.Cbor.Marshal(&types.UnicityCertificate{Version: 1,
		InputRecord:            &types.InputRecord{Version: 1, RoundNumber: height, BlockHash: q.BlockHash[:]},
		TRHash:                 trHash,
		ShardConfHash:          q.Context.FullShardConfHash[:],
		ShardTreeCertificate:   types.ShardTreeCertificate{Shard: q.Context.ShardID},
		UnicityTreeCertificate: &types.UnicityTreeCertificate{Version: 1, Partition: q.Context.PartitionID},
		UnicitySeal:            &types.UnicitySeal{Version: 1, NetworkID: q.Context.NetworkID, Epoch: q.Context.RootEpoch, RootChainRoundNumber: height + 100}})
	require.NoError(t, err)
	return q, rec
}

func writePackedCoverageFixture(t *testing.T, dir string, q Request, rec *Record) {
	t.Helper()
	v2 := HasReceiptList(rec)
	name, err := location(q, v2)
	require.NoError(t, err)
	path := packedPath(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	fields, err := allFields(rec)
	require.NoError(t, err)
	manifest, keys, err := encodeManifest(q, rec, fields, func() error { return nil })
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, packRecord(manifest, keys, fields), 0600))
}

func requireIndexedTip(t *testing.T, dir string, tip Request, missing uint64) {
	t.Helper()
	reads := 0
	view, err := readCoverage(dir, func(dir string, q Request, v2 bool, name string) (*Record, error) {
		reads++
		return readNamed(dir, q, v2, name)
	})
	require.NoError(t, err)
	require.Equal(t, tip, view.Request)
	require.Equal(t, missing, view.Missing)
	var header gethtypes.Header
	require.NoError(t, rlp.DecodeBytes(view.Record.Header, &header))
	want := 1
	if missing == 0 && header.Number.Uint64() > 1 {
		want++
	}
	require.Equal(t, want, reads, "the exporter opens only the tip and, for full history, its immediate parent")
}

func TestCoverageTracksGapsAndInterruptedPublication(t *testing.T) {
	const crashDir = "ARCHIVE_COVERAGE_CRASH_DIR"
	if dir := os.Getenv(crashDir); dir != "" {
		view, err := ReadCoverage(dir)
		require.NoError(t, err)
		store, err := Open(dir)
		require.NoError(t, err)
		store.Fault = func(point string) error {
			if point == "after-record-before-coverage" {
				os.Exit(73)
			}
			return nil
		}
		five, r5 := coverageFixture(t, 5, view.Request.BlockHash)
		require.NoError(t, store.Put(five, r5))
		t.Fatal("publication did not reach the crash point")
	}
	dir := t.TempDir()
	store, err := Open(dir)
	require.NoError(t, err)
	base, _ := fixture()
	one, r1 := coverageFixture(t, 1, base.Context.EVMGenesisHash)
	two, r2 := coverageFixture(t, 2, one.BlockHash)
	three, r3 := coverageFixture(t, 3, two.BlockHash)
	four, r4 := coverageFixture(t, 4, three.BlockHash)
	require.NoError(t, store.Put(three, r3))
	requireIndexedTip(t, dir, three, 2)

	foreign := two
	foreign.Context.GenesisCommitment[0]++
	require.NoError(t, store.Put(foreign, r2))
	requireIndexedTip(t, dir, three, 2)
	require.NoError(t, store.Put(one, r1))
	requireIndexedTip(t, dir, three, 2)
	// Fill the gap and advance the tip in the same commit, out of order.
	require.NoError(t, store.PutBatch([]Request{four, two}, []*Record{r4, r2}))
	requireIndexedTip(t, dir, four, 0)

	five, _ := coverageFixture(t, 5, four.BlockHash)
	proc := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCoverageTracksGapsAndInterruptedPublication$")
	proc.Env = append(os.Environ(), crashDir+"="+dir)
	output, err := proc.CombinedOutput()
	var exited *exec.ExitError
	require.ErrorAs(t, err, &exited, "%s", output)
	require.Equal(t, 73, exited.ExitCode(), "%s", output)
	reopened, err := Open(dir)
	require.NoError(t, err)
	_, err = reopened.Get(five)
	require.NoError(t, err, "the interrupted record itself is durable")
	_, err = ReadCoverage(dir)
	require.ErrorIs(t, err, ErrHistoryUnknown, "the pre-crash index must not qualify the archive")
	require.NoError(t, RebuildCoverage(dir))
	requireIndexedTip(t, dir, five, 0)
}

func TestCoverageRebuildsCopiesAndRefusesPrunedHistory(t *testing.T) {
	dir := t.TempDir()
	base, _ := fixture()
	one, r1 := coverageFixture(t, 1, base.Context.EVMGenesisHash)
	two, r2 := coverageFixture(t, 2, one.BlockHash)
	writePackedCoverageFixture(t, dir, one, r1)
	writePackedCoverageFixture(t, dir, two, r2)
	_, err := ReadCoverage(dir)
	require.ErrorIs(t, err, ErrHistoryUnknown, "pre-index archive, with no provenance marker")
	require.NoError(t, RebuildCoverage(dir))
	requireIndexedTip(t, dir, two, 0)

	copyDir := t.TempDir()
	require.NoError(t, os.CopyFS(copyDir, os.DirFS(dir)))
	_, err = ReadCoverage(copyDir)
	require.ErrorIs(t, err, ErrHistoryUnknown, "copied index and files do not attest a different archive directory")
	require.NoError(t, RebuildCoverage(copyDir))
	requireIndexedTip(t, copyDir, two, 0)

	name, err := location(one)
	require.NoError(t, err)
	require.NoError(t, os.Remove(packedPath(copyDir, name)))
	_, err = ReadCoverage(copyDir)
	require.ErrorIs(t, err, ErrHistoryUnknown, "deleting an ancestor invalidates a previously complete index")
	require.NoError(t, RebuildCoverage(copyDir))
	requireIndexedTip(t, copyDir, two, 1)
	bad := *r1
	bad.ResultingTR = []byte("not a technical record")
	writePackedCoverageFixture(t, copyDir, one, &bad)
	require.NoError(t, RebuildCoverage(copyDir))
	requireIndexedTip(t, copyDir, two, 1)

	store, err := Open(dir)
	require.NoError(t, err)
	require.NoError(t, store.MarkPartialHistory())
	view, err := ReadCoverage(dir)
	require.NoError(t, err)
	require.True(t, view.Partial)
	require.Nil(t, view.Record)
}

func TestCoverageIndexedReadOfLargeArchive(t *testing.T) {
	const blocks = 4096
	dir := t.TempDir()
	base, _ := fixture()
	parent := base.Context.EVMGenesisHash
	var tip Request
	for n := uint64(1); n <= blocks; n++ {
		q, rec := coverageFixture(t, n, parent)
		writePackedCoverageFixture(t, dir, q, rec)
		tip, parent = q, q.BlockHash
	}
	require.NoError(t, RebuildCoverage(dir))
	requireIndexedTip(t, dir, tip, 0)
}

func TestCoverageSamplesAnAncestorEvenWhenTheStampMatches(t *testing.T) {
	dir := t.TempDir()
	base, _ := fixture()
	one, r1 := coverageFixture(t, 1, base.Context.EVMGenesisHash)
	two, r2 := coverageFixture(t, 2, one.BlockHash)
	writePackedCoverageFixture(t, dir, one, r1)
	writePackedCoverageFixture(t, dir, two, r2)
	require.NoError(t, RebuildCoverage(dir))
	before, err := coverageStamp(dir, false)
	require.NoError(t, err)
	name, err := location(one, HasReceiptList(r1))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(packedPath(dir, name), []byte("damaged in place"), 0600))
	after, err := coverageStamp(dir, false)
	require.NoError(t, err)
	require.Equal(t, before, after, "the stamp only covers directory changes")
	_, err = ReadCoverage(dir)
	require.ErrorIs(t, err, ErrHistoryUnknown)
	require.NoError(t, RebuildCoverage(dir))
	requireIndexedTip(t, dir, two, 1)
}

func TestCoverageRebuildRetriesAnIOErrorWithoutPublishing(t *testing.T) {
	for _, failedHeight := range []uint64{1, 2} {
		t.Run(strconv.FormatUint(failedHeight, 10), func(t *testing.T) {
			dir := t.TempDir()
			base, _ := fixture()
			one, r1 := coverageFixture(t, 1, base.Context.EVMGenesisHash)
			two, r2 := coverageFixture(t, 2, one.BlockHash)
			writePackedCoverageFixture(t, dir, one, r1)
			writePackedCoverageFixture(t, dir, two, r2)
			failing := map[uint64]Request{1: one, 2: two}[failedHeight]
			err := rebuildCoverage(dir, func(dir, name string) (Request, *Record, error) {
				q, rec, err := ReadStored(dir, name)
				if q.BlockHash == failing.BlockHash && err == nil {
					return q, nil, &os.PathError{Op: "read", Path: name, Err: syscall.EIO}
				}
				return q, rec, err
			})
			require.ErrorIs(t, err, syscall.EIO)
			require.NoFileExists(t, coveragePath(dir))
			require.NoError(t, RebuildCoverage(dir))
			requireIndexedTip(t, dir, two, 0)
		})
	}
}

func TestStoredReaderPreservesIOErrors(t *testing.T) {
	dir := t.TempDir()
	base, _ := fixture()
	q, rec := coverageFixture(t, 1, base.Context.EVMGenesisHash)
	writePackedCoverageFixture(t, dir, q, rec)
	name, err := location(q, HasReceiptList(rec))
	require.NoError(t, err)
	path := packedPath(dir, name)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(name, path))
	_, _, err = ReadStored(dir, filepath.Join(recordDir, shardOf(name), name))
	require.ErrorIs(t, err, syscall.ELOOP)
	_, err = readNamed(dir, q, HasReceiptList(rec), name)
	require.ErrorIs(t, err, syscall.ELOOP)
	require.ErrorIs(t, RebuildCoverage(dir), syscall.ELOOP)
}

func TestCoverageRebuildSkipsDirectoriesAtPackedRecordPaths(t *testing.T) {
	dir := t.TempDir()
	base, _ := fixture()
	one, r1 := coverageFixture(t, 1, base.Context.EVMGenesisHash)
	two, r2 := coverageFixture(t, 2, one.BlockHash)
	three, r3 := coverageFixture(t, 3, two.BlockHash)
	writePackedCoverageFixture(t, dir, one, r1)
	writePackedCoverageFixture(t, dir, two, r2)
	name, err := location(three, HasReceiptList(r3))
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(packedPath(dir, name), 0700))
	_, _, err = ReadStored(dir, filepath.Join(recordDir, shardOf(name), name))
	require.ErrorIs(t, err, ErrCorrupt)
	require.NoError(t, RebuildCoverage(dir))
	requireIndexedTip(t, dir, two, 0)

	name, err = location(one, HasReceiptList(r1))
	require.NoError(t, err)
	path := packedPath(dir, name)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0700))
	require.NoError(t, RebuildCoverage(dir))
	requireIndexedTip(t, dir, two, 1)
}

// ARCHIVE_COVERAGE_INDEX_ROWS profiles indexed lookup at mainnet scale without
// materializing millions of record bodies. Only its tip and sampled parent are physical. The ordinary regression above creates
// actual archive files and rebuilds the index from them.
func TestCoverageMainnetIndexReadCount(t *testing.T) {
	n, _ := strconv.ParseUint(os.Getenv("ARCHIVE_COVERAGE_INDEX_ROWS"), 10, 64)
	if n < 2 {
		t.Skip("set ARCHIVE_COVERAGE_INDEX_ROWS to the number of indexed blocks")
	}
	dir := t.TempDir()
	blockHash := func(height uint64) (hash [32]byte) {
		binary.BigEndian.PutUint64(hash[24:], height)
		return hash
	}
	base, _ := fixture()
	parentOfSample := blockHash(n - 2)
	if n == 2 {
		parentOfSample = base.Context.EVMGenesisHash
	}
	sample, sampleRecord := coverageFixture(t, n-1, parentOfSample)
	writePackedCoverageFixture(t, dir, sample, sampleRecord)
	tip, rec := coverageFixture(t, n, sample.BlockHash)
	writePackedCoverageFixture(t, dir, tip, rec)
	stamp, err := startCoverageRebuild(dir)
	require.NoError(t, err)
	db, err := openCoverage(coveragePath(dir), false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, db.Update(makeCoverageBuckets))
	deploy := deploymentKey(tip)
	for low := uint64(1); low < n-1; low += 16384 {
		high := min(low+16384, n-1)
		require.NoError(t, db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(coverageBlocks)
			b.FillPercent = 0.9
			for i := low; i < high; i++ {
				parent := blockHash(i - 1)
				if i == 1 {
					parent = tip.Context.EVMGenesisHash
				}
				key := coverageBlockKey(deploy, blockHash(i))
				if err := b.Put(key[:], coverageRow(parent, i, nil, false)); err != nil {
					return err
				}
			}
			return nil
		}))
	}
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		s := coverageSummary{Version: coverageVersion, Stamp: stamp.hash}
		var err error
		b := tx.Bucket(coverageBlocks)
		if _, err := indexCoverageRecord(b, sample, sampleRecord); err != nil {
			return err
		}
		s.Tip, err = indexCoverageRecord(b, tip, rec)
		if err != nil {
			return err
		}
		s.extendCoverage(b, tip, tip.BlockHash, n, coverageSummary{})
		return writeCoverageSummary(tx, s)
	}))
	require.NoError(t, db.Close())
	begin := time.Now()
	requireIndexedTip(t, dir, tip, 0)
	t.Logf("%d index rows, two archive records read in %s", n, time.Since(begin))
}
