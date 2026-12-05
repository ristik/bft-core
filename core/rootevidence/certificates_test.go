package rootevidence_test

import (
	"context"
	"crypto"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
	for _, mode := range []string{"vote first", "certificate first", "two certificates"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			dir := t.TempDir()
			v := f.Vote(t, "1", 2, 12, true, 1)
			conflict := f.Vote(t, "1", 2, 12, true, 2)
			original, err := Observe(v, f.Store)
			require.NoError(t, err)
			cut := evidenceCut(t, 11, certificateFor(conflict))
			open := func() (storage.BoltDB, *Journal, *Observer, func()) {
				cuts, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"))
				require.NoError(t, err)
				db, err := boltdb.New(filepath.Join(dir, "evidence.db"))
				require.NoError(t, err)
				j, err := NewJournal(db, 0)
				require.NoError(t, err)
				o := NewObserver(j, f.Store, nil, 0).WithCertificates(cuts)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); o.Run(ctx) }()
				return cuts, j, o, func() {
					cancel()
					<-done
					require.NoError(t, db.Close())
					require.NoError(t, cuts.Close())
				}
			}
			cuts, j, o, closeFirst := open()
			if mode == "vote first" {
				o.Offer(v)
				require.Eventually(t, func() bool { return o.Stats().Kept == 1 }, time.Second, time.Millisecond)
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
			case "vote first":
				require.NoError(t, cuts.PutCut(cut))
			case "certificate first":
				o.Offer(v)
			case "two certificates":
				require.NoError(t, cuts.PutCut(evidenceCut(t, 12, certificateFor(v))))
			}
			require.Eventually(t, func() bool {
				rec, err := j.Get(original.Slot())
				return err == nil && rec != nil && rec.Paired()
			}, 3*time.Second, time.Millisecond)
			col, err := Collect(j)
			require.NoError(t, err)
			require.Len(t, col.Pairs(), 1)
			pair := col.Pairs()[0]
			require.Contains(t, [][32]byte{pair.First.Digest(), pair.Second.Digest()}, original.S.Digest())
			stored, err := j.Get(original.Slot())
			require.NoError(t, err)
			require.Greater(t, stored.PairSeq, stored.FirstSeq)
		})
	}
}
