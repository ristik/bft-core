package rootevidence_test

import (
	"context"
	"crypto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	. "github.com/unicitynetwork/bft-core/core/rootevidence"
)

func certificateFor(v *abdrc.VoteMsg) *rctypes.QuorumCert {
	return &rctypes.QuorumCert{Scheme: v.Scheme, VoteInfo: v.VoteInfo, LedgerCommitInfo: v.LedgerCommitInfo,
		Signatures: map[string]hex.Bytes{v.Author: v.Signature}, SealSignatures: map[string]hex.Bytes{v.Author: v.SealSignature}}
}

func evidenceCut(t *testing.T, round uint64, qc *rctypes.QuorumCert) storage.CutEntry {
	t.Helper()
	control := &handoffstate.ControlState{Network: 5, Epoch: 2}
	tree, _, err := (storage.ShardStates{Control: control}).UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	key := storage.CutKey{Network: 5, Epoch: 2, Round: round}
	copy(key.TreeRoot[:], tree.RootHash())
	return storage.CutEntry{Key: key, Cut: storage.DurableCut{Control: control, Path: path, CommitQc: qc}}
}

func TestReconstructExactCertificateEvidence(t *testing.T) {
	f := newFixture(t)
	for _, committing := range []bool{false, true} {
		v := f.Vote(t, "1", 2, 12, committing, 1)
		original, err := Observe(v, f.Store)
		require.NoError(t, err)
		qc := certificateFor(v)
		got, err := Reconstruct(qc, v.Author, f.Store)
		require.NoError(t, err)
		require.Equal(t, original, got)
		require.True(t, original.SameEvidence(got))
		_, err = Reconstruct(qc, "2", f.Store)
		require.ErrorIs(t, err, ErrUnsupported)
		if committing {
			delete(qc.SealSignatures, v.Author)
			_, err = Reconstruct(qc, v.Author, f.Store)
			require.Error(t, err)
		}
		qc.Scheme = 0
		_, err = Reconstruct(qc, v.Author, f.Store)
		require.ErrorIs(t, err, ErrUnsupported)
	}
}

func TestCertificateConflictEitherOrderAcrossRestart(t *testing.T) {
	for _, mode := range []string{"vote first", "certificate first", "two certificates", "rolling vote first", "rolling certificate first"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			dir := t.TempDir()
			v := f.Vote(t, "1", 2, 12, true, 1)
			conflict := f.Vote(t, "1", 2, 12, true, 2)
			original, err := Observe(v, f.Store)
			require.NoError(t, err)
			cut := evidenceCut(t, 11, certificateFor(conflict))
			open := func() (storage.BoltDB, *Journal, *Observer, func()) {
				cuts, err := storage.OpenRootBoltStorageWithDurability(filepath.Join(dir, "root.db"), storage.RootDurability{})
				require.NoError(t, err)
				var j *Journal
				var closeJournal func() error
				if strings.HasPrefix(mode, "rolling") {
					j, err = OpenRollingJournal(filepath.Join(dir, "evidence.db"), 0, nil)
					require.NoError(t, err)
					closeJournal = j.Close
				} else {
					db, err := boltdb.New(filepath.Join(dir, "evidence.db"))
					require.NoError(t, err)
					j, err = NewJournal(db, 0)
					require.NoError(t, err)
					closeJournal = db.Close
				}
				o := NewObserver(j, f.Store, nil, 0).WithCertificates(cuts).WithRound(func() uint64 { return 12 })
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); o.Run(ctx) }()
				return cuts, j, o, func() {
					cancel()
					<-done
					require.NoError(t, closeJournal())
					require.NoError(t, cuts.Close())
				}
			}
			cuts, j, o, closeFirst := open()
			if strings.HasSuffix(mode, "vote first") {
				o.Offer(v)
				require.Eventually(t, func() bool { return o.Stats().Kept == 1 }, 3*time.Second, time.Millisecond)
			} else {
				require.NoError(t, cuts.PutCut(cut))
				require.Eventually(t, func() bool {
					page, err := cuts.CutCertificateEvents(0, 1)
					return err == nil && len(page) == 1
				}, 3*time.Second, time.Millisecond)
				rec, err := j.Get(original.Slot())
				require.NoError(t, err)
				require.Nil(t, rec, "a lone certificate does not duplicate its vote in the journal")
			}
			closeFirst()
			cuts, j, o, closeSecond := open()
			defer closeSecond()
			switch mode {
			case "vote first", "rolling vote first":
				require.NoError(t, cuts.PutCut(cut))
			case "certificate first", "rolling certificate first":
				o.Offer(v)
			case "two certificates":
				require.NoError(t, cuts.PutCut(evidenceCut(t, 12, certificateFor(v))))
			}
			require.Eventually(t, func() bool {
				rec, err := j.Get(original.Slot())
				return err == nil && rec != nil && rec.Paired() && o.Stats().Conflicts == 1
			}, 3*time.Second, time.Millisecond)
			col, err := Collect(j)
			require.NoError(t, err)
			require.Len(t, col.Pairs(), 1)
			pair := col.Pairs()[0]
			require.Contains(t, [][32]byte{pair.First.Digest(), pair.Second.Digest()}, original.S.Digest())
			stored, err := j.Get(original.Slot())
			require.NoError(t, err)
			require.Greater(t, stored.PairSeq, stored.FirstSeq)
			require.EqualValues(t, 1, o.Stats().Conflicts)
		})
	}
}

func TestCertificateBudgetRefusalDefersOnlyTheConflictsThatDoNotFit(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	rootPath, journalPath := filepath.Join(dir, "root.db"), filepath.Join(dir, "evidence.db")
	first := f.Observe(t, "1", 2, 12, false, 1)
	second := f.Observe(t, "1", 2, 13, false, 1)
	large := f.Vote(t, "1", 2, 12, true, 2)
	small := f.Vote(t, "1", 2, 13, false, 2)
	largeHalf, err := Observe(large, f.Store)
	require.NoError(t, err)
	smallHalf, err := Observe(small, f.Store)
	require.NoError(t, err)
	size := func(v *Observation) uint64 {
		raw, err := types.Cbor.Marshal(v)
		require.NoError(t, err)
		return uint64(len(raw))
	}
	require.Greater(t, size(largeHalf), size(smallHalf))
	budget := size(first) + size(second) + size(smallHalf)

	open := func(budget uint64) (storage.BoltDB, *boltdb.BoltDB, *Journal) {
		root, err := storage.NewBoltStorage(rootPath)
		require.NoError(t, err)
		t.Cleanup(func() { _ = root.Close() })
		db, err := boltdb.New(journalPath)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		j, err := NewJournal(db, budget)
		require.NoError(t, err)
		return root, db, j
	}
	paired := func(j *Journal, s Slot) bool {
		r, err := j.Get(s)
		return err == nil && r != nil && r.Paired()
	}
	start := func(root storage.BoltDB, j *Journal) (*Observer, func()) {
		o := NewObserver(j, f.Store, nil, 0).WithCertificates(root)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); o.Run(ctx) }()
		stop := func() { cancel(); <-done }
		t.Cleanup(stop)
		return o, stop
	}

	root, db, j := open(budget)
	_, err = j.Record(first)
	require.NoError(t, err)
	_, err = j.Record(second)
	require.NoError(t, err)
	_, err = root.CutCertificateSource()
	require.NoError(t, err)
	require.NoError(t, root.PutCut(evidenceCut(t, 11, certificateFor(large))))
	require.NoError(t, root.PutCut(evidenceCut(t, 12, certificateFor(small))))
	o, stop := start(root, j)
	require.Eventually(t, func() bool { return paired(j, second.Slot()) }, 3*time.Second, time.Millisecond)
	stop()
	require.False(t, paired(j, first.Slot()))
	require.False(t, o.Healthy())
	require.EqualValues(t, 1, o.Gaps())
	page, err := j.Export(0, 0)
	require.NoError(t, err)
	require.True(t, page.Gap)
	require.EqualValues(t, 1, page.BudgetRefusals)
	require.NoError(t, db.Close())
	require.NoError(t, root.Close())

	root, db, j = open(0)
	defer root.Close()
	defer db.Close()
	page, err = j.Export(0, 0)
	require.NoError(t, err)
	require.True(t, page.Gap, "coverage survives the restart before the pending event is retried")
	o, stop = start(root, j)
	defer stop()
	require.False(t, o.Healthy())
	require.Eventually(t, func() bool { return paired(j, first.Slot()) }, 3*time.Second, time.Millisecond)
	col, err := Collect(j)
	require.NoError(t, err)
	require.Len(t, col.Pairs(), 2)
	require.EqualValues(t, 1, col.BudgetRefusals, "retries do not count as additional refusals")
}

func TestRebuiltCertificateSourceReplaysDeferredAndReusedSequence(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	rootPath, journalPath := filepath.Join(dir, "root.db"), filepath.Join(dir, "evidence.db")
	first := f.Observe(t, "1", 2, 12, false, 1)
	second := f.Observe(t, "1", 2, 13, false, 1)
	third := f.Observe(t, "1", 2, 14, false, 1)
	large := f.Vote(t, "1", 2, 12, true, 2)
	small := f.Vote(t, "1", 2, 13, false, 2)
	newVote := f.Vote(t, "1", 2, 14, false, 2)
	smallHalf, err := Observe(small, f.Store)
	require.NoError(t, err)
	size := func(v any) uint64 {
		raw, err := types.Cbor.Marshal(v)
		require.NoError(t, err)
		return uint64(len(raw))
	}
	open := func(budget uint64) (storage.BoltDB, *boltdb.BoltDB, *Journal) {
		root, err := storage.OpenRootBoltStorageWithDurability(rootPath, storage.RootDurability{})
		require.NoError(t, err)
		db, err := boltdb.New(journalPath)
		require.NoError(t, err)
		j, err := NewJournal(db, budget)
		require.NoError(t, err)
		t.Cleanup(func() { _ = root.Close(); _ = db.Close() })
		return root, db, j
	}
	start := func(root storage.BoltDB, j *Journal) func() {
		o := NewObserver(j, f.Store, nil, 0).WithCertificates(root)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); o.Run(ctx) }()
		stop := func() { cancel(); <-done }
		t.Cleanup(stop)
		return stop
	}
	paired := func(j *Journal, s Slot) bool {
		r, err := j.Get(s)
		return err == nil && r != nil && r.Paired()
	}
	root, db, j := open(size(first) + size(second) + size(third) + size(smallHalf))
	for _, v := range []*Observation{first, second, third} {
		_, err := j.Record(v)
		require.NoError(t, err)
	}
	oldID, err := root.CutCertificateSource()
	require.NoError(t, err)
	require.NoError(t, root.PutCut(evidenceCut(t, 11, certificateFor(large))))
	// Project the first sequence with the ordinary root boundary. The second
	// remains in the disposable replica, but the observer can already see it.
	require.NoError(t, root.WriteBlock(&storage.ExecutedBlock{
		BlockData: &rctypes.BlockData{Version: 3, Epoch: 1, Round: 1, Payload: &rctypes.Payload{Version: 3}},
		CommitQc:  &rctypes.QuorumCert{},
	}, true))
	require.NoError(t, root.PutCut(evidenceCut(t, 12, certificateFor(small))))
	stop := start(root, j)
	require.Eventually(t, func() bool { return paired(j, second.Slot()) }, 3*time.Second, time.Millisecond)
	require.False(t, paired(j, first.Slot()))
	stop()
	require.NoError(t, db.Close())
	require.NoError(t, root.Close())
	require.NoError(t, os.Remove(rootPath+".chain"))

	root, _, j = open(0)
	id, err := root.CutCertificateSource()
	require.NoError(t, err)
	require.NotEqual(t, oldID, id)
	require.NoError(t, root.PutCut(evidenceCut(t, 13, certificateFor(newVote))))
	page, err := root.CutCertificateEvents(0, 10)
	require.NoError(t, err)
	require.Len(t, page, 2)
	require.EqualValues(t, 2, page[1].Seq, "the rebuilt stream reuses the lost sequence under a new source")
	stop = start(root, j)
	defer stop()
	require.Eventually(t, func() bool { return paired(j, first.Slot()) && paired(j, third.Slot()) }, 3*time.Second, time.Millisecond)
	require.True(t, paired(j, second.Slot()), "already collected evidence remains")
	col, err := Collect(j)
	require.NoError(t, err)
	require.Len(t, col.Pairs(), 3)
	require.EqualValues(t, 1, col.BudgetRefusals)
}
