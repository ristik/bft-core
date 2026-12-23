package consensus

import (
	"cmp"
	"crypto"
	"encoding/binary"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	test "github.com/unicitynetwork/bft-core/internal/testutils"
	"github.com/unicitynetwork/bft-go-base/types"
)

var allRoots = []int{0, 1, 2, 3}

func newLowerCommitCluster(t *testing.T) *aheadCluster {
	t.Helper()
	c := &aheadCluster{rulesCluster: newRulesClusterWith(t, q3format.Q3ConfigDerived, nil, false, func(c *rulesCluster) { c.localTimeout = time.Second })}
	for _, r := range c.roots { // the harness replaced the store the manager set this on
		r.cm.blockStore().SetLockRound(r.cm.safety.storage.GetHighestQcRound)
	}
	return c
}

// next is an ordinary round: the block and its certificate, which nobody has processed yet.
func (c *aheadCluster) next(round uint64, qc *rctypes.QuorumCert, tc *rctypes.TimeoutCert, holders ...int) *rctypes.QuorumCert {
	c.t.Helper()
	b := c.block(round, qc, rctypes.Payload{})
	c.add(b, holders...)
	return c.certify(b, tc, holders...)
}

// fork leaves root 0 with the certificate of round 43, on round 41. The certificate of round 42, which commits round 41, is returned: no root
// has processed it. Root 0 has the body of round 42 only if told so.
func (c *aheadCluster) fork(body bool) (commit *rctypes.QuorumCert) {
	c.t.Helper()
	first := c.next(41, c.roots[0].cm.blockStore().GetHighQc(), nil, allRoots...)
	c.learn(first, allRoots...)
	b := c.block(42, first, rctypes.Payload{})
	c.add(b, 1, 2, 3)
	if body {
		c.add(b, 0)
	}
	commit = c.certify(b, nil, 1, 2, 3)
	higher := c.next(43, first, c.timeout(42, nil, allRoots...), allRoots...)
	c.learn(higher, 0)
	require.EqualValues(c.t, 40, c.roots[0].cm.blockStore().CommittedRound())
	return commit
}

// forget gives every root an empty signing history, so that it can break the voting rules.
func (c *aheadCluster) forget() {
	c.t.Helper()
	for _, r := range c.roots {
		db, err := storage.NewBoltStorage(filepath.Join(c.t.TempDir(), "signing.db"), storage.WithNoSync())
		require.NoError(c.t, err)
		c.t.Cleanup(func() { _ = db.Close() })
		safety := *r.cm.safety
		safety.storage = db
		r.cm.safety = &safety
	}
}

func requireMarks(t *testing.T, cm *ConsensusManager, committed, high uint64) {
	t.Helper()
	require.Equal(t, committed, cm.blockStore().CommittedRound())
	require.Equal(t, high, cm.blockStore().GetHighQc().GetRound())
}

func TestLowerCertificateCommits(t *testing.T) {
	c := newLowerCommitCluster(t)
	commit := c.fork(true)
	cm := c.roots[0].cm
	lock, voted := mustRound(t, cm.safety.storage.GetHighestQcRound), mustRound(t, cm.safety.storage.GetHighestVotedRound)
	cm.pacemaker.Reset(t.Context(), 43, nil, nil)
	t.Cleanup(cm.pacemaker.Stop)
	round := cm.pacemaker.GetCurrentRound()
	for range 2 { // the second time there is nothing left to commit
		require.NoError(t, cm.processQC(t.Context(), commit))
		requireMarks(t, cm, 41, 43)
		require.Equal(t, round, cm.pacemaker.GetCurrentRound())
		require.Equal(t, lock, mustRound(t, cm.safety.storage.GetHighestQcRound))
		require.Equal(t, voted, mustRound(t, cm.safety.storage.GetHighestVotedRound))
	}
	_, err := cm.blockStore().Block(43)
	require.NoError(t, err, "the higher branch stays")
	_, err = cm.blockStore().Block(42)
	require.NoError(t, err)
}

// The process stops after it stored a certificate and before the commit. The next message with the certificate makes the commit.
func TestCommitCutOffByAStopIsMadeUpFor(t *testing.T) {
	for name, higher := range map[string]bool{"highest certificate": false, "below the highest certificate": true} {
		t.Run(name, func(t *testing.T) {
			c := newLowerCommitCluster(t)
			commit, own, high := c.fork(true), 0, uint64(43)
			if !higher {
				own, high = 1, 42 // it has the block of round 43, but not its certificate
			}
			r := c.roots[own]
			b, err := r.cm.blockStore().Block(42)
			require.NoError(t, err)
			stored := *b
			stored.Qc = commit
			require.NoError(t, r.db.WriteBlock(&stored, false))
			c.open(r)
			require.EqualValues(t, 40, r.cm.blockStore().CommittedRound())
			require.NoError(t, r.cm.processQC(t.Context(), commit))
			requireMarks(t, r.cm, 41, high)
		})
	}
}

// Without the certified block a lower certificate changes nothing, and asks for nothing.
func TestLowerCertificateOfAMissingBlock(t *testing.T) {
	c := newLowerCommitCluster(t)
	commit, cm := c.fork(false), c.roots[0].cm
	require.NoError(t, cm.processQC(t.Context(), commit))
	require.False(t, cm.recovery.InRecovery())
	requireMarks(t, cm, 40, 43)
}

// faultyStore fails a certificate or commit write before anything is written.
type faultyStore struct {
	storage.BoltDB
	fault       error
	insertFault error
}

func (s *faultyStore) WriteBlock(b *storage.ExecutedBlock, root bool) error {
	if err := s.insertFault; err != nil && !root {
		s.insertFault = nil
		return err
	}
	return s.BoltDB.WriteBlock(b, root)
}

func (s *faultyStore) CommitBlock(b *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry, obs []storage.ObservationInput) error {
	if err := s.fault; err != nil {
		s.fault = nil
		return err
	}
	return s.BoltDB.CommitBlock(b, recs, cut, obs)
}

// productionStore moves the root to a store of two files behind the wrapper of the frontier sampler, as a root node runs.
func (c *aheadCluster) productionStore(r *rulesRoot) *faultyStore {
	t := c.t
	t.Helper()
	disk, err := storage.OpenRootBoltStorageWithDurability(filepath.Join(t.TempDir(), "root.db"), storage.RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = disk.Close() })
	require.NoError(t, disk.SetNetworkProfile(uint64(storage.ProfileHandoff)))
	blocks, err := r.db.LoadBlocks()
	require.NoError(t, err)
	slices.SortFunc(blocks, func(a, b *storage.ExecutedBlock) int { return cmp.Compare(a.GetRound(), b.GetRound()) })
	for _, b := range blocks {
		require.NoError(t, disk.WriteBlock(b, b.CommitQc != nil))
	}
	db := &faultyStore{BoltDB: disk}
	proxy := &frontierPersistentStore{PersistentStore: db, sampler: &frontierSampler{}, reader: db}
	s, err := storage.New(crypto.SHA256, proxy, r.orch, r.cm.log, storage.GenesisPins{}, storage.ProfileHandoff)
	require.NoError(t, err)
	require.NoError(t, configureHandoffAuthorities(s, c.old, nil, r.rt, nil))
	s.SetLeaderInputs(r.cm.blockStore().LeaderInputs())
	r.cm.storeRef.Store(s)
	t.Cleanup(func() { r.cm.recovery.Clear() })
	return db
}

// The local block of round 42 differs from the certified one. Recovery must replace it while keeping the certified sibling and the vote on it.
func TestLowerCertificateRecoveryThroughFrontierStore(t *testing.T) {
	c := newLowerCommitCluster(t)
	commit, r := c.fork(false), c.roots[0]
	other := *c.stored(1, 42)
	other.Timestamp++
	c.add(&other, 0)
	c.learn(commit, 1, 2, 3)

	db := c.productionStore(r)
	cm := r.cm
	t.Cleanup(cm.pacemaker.Stop)
	proxy := cm.blockStore().GetDB().(*frontierPersistentStore)
	safety := *cm.safety
	safety.storage = proxy
	cm.safety = &safety
	cm.blockStore().SetLockRound(proxy.GetHighestQcRound)
	high := cm.blockStore().GetHighQc()
	highBytes := revBytes(t, high)
	c.next(44, high, nil, allRoots...) // vote on round 43 without learning the new certificate
	checkSafety := func() {
		t.Helper()
		require.EqualValues(t, 43, mustRound(t, db.GetHighestQcRound))
		require.EqualValues(t, 44, mustRound(t, db.GetHighestVotedRound))
	}
	checkSafety()
	require.Error(t, cm.processQC(t.Context(), commit))
	require.True(t, cm.recovery.InRecovery())
	require.EqualValues(t, 42, cm.recovery.ToRound())
	reply := clone(t, revState(t, c.roots[1].cm))
	// A store without atomic branch retention still refuses before writing.
	plan, err := cm.blockStore().PrepareRecovery(reply, 42)
	require.NoError(t, err)
	proxy.PersistentStore = struct{ PersistentStore }{db}
	_, err = cm.blockStore().InstallReplay(plan, 40)
	require.ErrorIs(t, err, storage.ErrNoAtomicReplayCommit)
	require.False(t, proxy.sampler.faulted.Load())
	proxy.PersistentStore = db

	require.NoError(t, cm.onStateResponse(t.Context(), reply))
	require.False(t, cm.recovery.InRecovery())
	require.Same(t, proxy, cm.blockStore().GetDB())
	require.Same(t, db, proxy.PersistentStore)
	requireMarks(t, cm, 41, 43)
	require.Equal(t, highBytes, revBytes(t, cm.blockStore().GetHighQc()))
	for _, qc := range []*rctypes.QuorumCert{commit, high} {
		b, err := cm.blockStore().Block(qc.GetRound())
		require.NoError(t, err)
		require.NoError(t, storage.CheckQcOfBlock(qc, b))
	}
	checkSafety()
}

func TestFrontierRecoveryBranchLatchesWriteFault(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	proxy := &frontierPersistentStore{PersistentStore: db, sampler: &frontierSampler{}, reader: db}
	block := &storage.ExecutedBlock{BlockData: &rctypes.BlockData{Round: 43}}
	replay := proxy.WithRecoveryBranch([]*storage.ExecutedBlock{block})
	require.NotNil(t, replay)
	require.NoError(t, db.Close())
	require.Error(t, replay.WriteRootReplay(block, 40))
	require.True(t, proxy.sampler.faulted.Load())
}

// Failure to attach the certificate is an ordinary error, before any uncertain commit write.
func TestLowerCertificateAfterFailedInsert(t *testing.T) {
	c := newLowerCommitCluster(t)
	commit, r := c.fork(true), c.roots[0]
	db := c.productionStore(r)
	db.insertFault = errors.New("certificate write")
	require.NoError(t, r.cm.processQC(t.Context(), commit))
	require.NoError(t, db.insertFault, "the attempted write consumed the fault")
	require.False(t, r.cm.recovery.InRecovery())
	requireMarks(t, r.cm, 40, 43)
	b, err := r.cm.blockStore().Block(42)
	require.NoError(t, err)
	require.Nil(t, b.Qc)
	require.NoError(t, r.cm.processQC(t.Context(), commit))
	requireMarks(t, r.cm, 41, 43)
}

// A write for a lower certificate fails once. The root goes on as if it had skipped the certificate, and the next message with it commits.
func TestLowerCertificateAfterAFailedWrite(t *testing.T) {
	c := newLowerCommitCluster(t)
	commit, r := c.fork(true), c.roots[0]
	c.productionStore(r).fault = errors.New("disk")
	require.NoError(t, r.cm.processQC(t.Context(), commit))
	require.False(t, r.cm.recovery.InRecovery())
	requireMarks(t, r.cm, 40, 43)
	require.NoError(t, r.cm.processQC(t.Context(), commit))
	require.False(t, r.cm.recovery.InRecovery())
	requireMarks(t, r.cm, 41, 43)
}

// The commit by a lower certificate reaches only the synced file of the store, so that no later commit can be written. The lower certificate
// starts no recovery. The next normal commit fails and starts one, to a round above the highest certificate.
func TestLowerCertificateAfterAWriteToTheSyncedFileOnly(t *testing.T) {
	c := newLowerCommitCluster(t)
	commit, r := c.fork(true), c.roots[0]
	high, db := r.cm.blockStore().GetHighQc(), c.productionStore(r)
	field := func(name string) unsafe.Pointer { // the hooks of the store's own crash tests
		return reflect.ValueOf(&db.BoltDB).Elem().FieldByName(name).Addr().UnsafePointer()
	}
	require.NoError(t, (*(**bbolt.DB)(field("db"))).Update(func(tx *bbolt.Tx) error { // enough history for a write to both files
		return tx.Bucket([]byte("metadata")).Put([]byte("pending-cut-history-keys"), binary.BigEndian.AppendUint64(nil, 1024))
	}))
	failed := 0
	hook := (*func(*bbolt.Tx))(field("historyReclaimed"))
	*hook = func(tx *bbolt.Tx) { // the synced file has the commit now; the write to the other one fails
		failed++
		require.NoError(t, tx.DeleteBucket([]byte("boundary-metadata-changes")))
	}
	require.NoError(t, r.cm.processQC(t.Context(), commit))
	require.Equal(t, 1, failed)
	*hook = nil
	require.NoError(t, r.cm.processQC(t.Context(), commit))
	require.False(t, r.cm.recovery.InRecovery())
	requireMarks(t, r.cm, 40, 43)

	next := c.next(44, high, nil, allRoots...)
	require.ErrorContains(t, r.cm.processQC(t.Context(), next), "requires recovery before writing again")
	require.True(t, r.cm.recovery.InRecovery())
	require.EqualValues(t, 44, r.cm.recovery.ToRound())
}

// A lock on a block this root does not hold is no obstacle: the commit removes nothing of it.
func TestLowerCertificateCommitsWithALockOnAnUnknownBlock(t *testing.T) {
	c := newLowerCommitCluster(t)
	commit, cm := c.fork(true), c.roots[0].cm
	cm.blockStore().SetLockRound(func() (uint64, error) { return 60, nil })
	require.NoError(t, cm.processQC(t.Context(), commit))
	requireMarks(t, cm, 41, 43)
}

// conflict lets the roots certify round 43, which commits round 42, and beside them round 44 on round 41.
func (c *aheadCluster) conflict() (parent, commit, beside *rctypes.QuorumCert) {
	c.t.Helper()
	first := c.next(41, c.roots[0].cm.blockStore().GetHighQc(), nil, allRoots...)
	c.learn(first, allRoots...)
	parent = c.next(42, first, nil, allRoots...)
	commit = c.next(43, parent, nil, allRoots...)
	c.forget()
	beside = c.next(44, first, c.timeout(43, c.timeout(42, nil, allRoots...), allRoots...), allRoots...)
	return parent, commit, beside
}

// A commit that would remove the block of a higher certificate is not made, and nothing else changes. The chain goes on: certificates above
// that one commit again.
func TestCommitThatWouldRemoveAHigherCertificatesBlock(t *testing.T) {
	for name, locked := range map[string]bool{"highest certificate": false, "lock": true} {
		t.Run(name, func(t *testing.T) {
			c := newLowerCommitCluster(t)
			_, commit, beside := c.conflict()
			c.forget()
			tc := c.timeout(44, c.timeout(43, c.timeout(42, nil, allRoots...), allRoots...), allRoots...)
			highest := c.next(45, commit, tc, allRoots...)
			last := c.next(46, highest, nil, allRoots...)
			cm, high := c.roots[0].cm, uint64(44)
			cm.blockStore().SetLockRound(func() (uint64, error) { return 44, nil })
			c.learn(beside, 0)
			if locked {
				c.learn(highest, 0)
				high = 45
			}
			for range 2 {
				require.NoError(t, cm.processQC(t.Context(), commit))
				require.False(t, cm.recovery.InRecovery())
				requireMarks(t, cm, 40, high)
				b, err := cm.blockStore().Block(43)
				require.NoError(t, err)
				require.Nil(t, b.Qc, "the certificate is not stored")
				_, err = cm.blockStore().Block(44)
				require.NoError(t, err)
			}
			require.NoError(t, cm.processQC(t.Context(), highest))
			require.NoError(t, cm.processQC(t.Context(), last))
			requireMarks(t, cm, 45, 46)
		})
	}
}

// A certificate above the highest one commits as before. A lock that only names a round does not hold it back.
func TestHigherCertificateCommitsWhateverTheLock(t *testing.T) {
	c := newLowerCommitCluster(t)
	_, commit, _ := c.conflict()
	cm := c.roots[0].cm
	cm.blockStore().SetLockRound(func() (uint64, error) { return 44, nil })
	require.NoError(t, cm.processQC(t.Context(), commit))
	requireMarks(t, cm, 42, 43)
}

// The commit record of a handoff is committed by a certificate below the highest one. The root has to leave the epoch then, all alone.
func TestLowerCertificateEndsTheEpoch(t *testing.T) {
	c := newAheadCluster(t, aheadStart{shown: true})
	freeze := c.roots[c.leaderOf(c.head+1)].cm.blockStore().GetHighQc()
	c.learn(freeze, c.lagging)
	records, err := c.roots[c.leaderOf(c.head+1)].cm.handoffRecordsForRound(c.head+1, freeze)
	require.NoError(t, err)
	require.Len(t, records, 1)
	b := c.block(c.head+1, freeze, rctypes.Payload{HandoffRecords: records})
	c.add(b, allRoots...)
	record := c.certify(b, nil, allRoots...)
	c.learn(record, allRoots...)
	next := func(round uint64, qc *rctypes.QuorumCert, tc *rctypes.TimeoutCert) *rctypes.QuorumCert {
		b := c.block(round, qc, rctypes.Payload{})
		b.Timestamp = qc.VoteInfo.Timestamp // the closing blocks of an epoch keep the time of the record's block
		c.add(b, allRoots...)
		return c.certify(b, tc, allRoots...)
	}
	commit := next(c.head+2, record, nil)
	higher := next(c.head+3, record, c.timeout(c.head+2, nil, allRoots...))
	r := c.roots[c.lagging]
	c.learn(higher, c.lagging)
	require.Equal(t, c.head, r.cm.blockStore().CommittedRound())
	c.learn(commit, c.lagging)
	requireMarks(t, r.cm, c.head+1, c.head+3)
	_, _, control := r.head()
	require.Equal(t, "committed", control.Phase)
	// two more rounds bring the endorsement of the next epoch's trust-base entry
	seal := next(c.head+4, higher, nil)
	c.learn(seal, c.lagging)
	c.learn(next(c.head+5, seal, nil), c.lagging)
	require.EqualValues(t, 1, r.cm.InstalledRootEpoch())
	c.net.setFilter(func(_, _ peer.ID, _ any) bool { return true })
	c.roots = []*rulesRoot{r}
	c.run()
	c.all(30*time.Second, "the root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
}

// stopLevel stops the roots, opens them again and gives every one the newest certificate any of them has, with the blocks below it.
func (c *aheadCluster) stopLevel() *rctypes.QuorumCert {
	c.t.Helper()
	c.stop()
	best := c.roots[0]
	for _, r := range c.roots {
		c.open(r)
		if r.cm.blockStore().GetHighQc().GetRound() > best.cm.blockStore().GetHighQc().GetRound() {
			best = r
		}
	}
	state, high := revState(c.t, best.cm), best.cm.blockStore().GetHighQc()
	slices.SortFunc(state.Pending, func(a, b *rctypes.BlockData) int { return cmp.Compare(a.Round, b.Round) })
	for i, r := range c.roots {
		for _, b := range append([]*rctypes.BlockData{state.CommittedHead.Block}, state.Pending...) {
			if b.Round > high.GetRound() {
				continue
			}
			if _, err := r.cm.blockStore().Block(b.Round); err != nil && b.Round > r.cm.blockStore().CommittedRound() {
				c.learn(b.Qc, i)
				c.add(b, i)
			}
		}
		c.learn(high, i)
	}
	return high
}

// A root collects the certificate of the first block of its recovery run (four rounds in a row, which the turn order gives every root now and
// then), and nobody else sees it. The others go on from an older block, whose certificate commits. Every vote and timeout is signed by the
// safety module of its root, and messages are only late or lost. Then another root goes offline during a handoff: the chain has to go on.
//
//	R-1.. : the commit block's certificate is late; R is on the block below it, and R+4 (Freeze) on the commit block
func TestRootThatHoldsAHigherCertificateStillCommits(t *testing.T) {
	c := &aheadCluster{rulesCluster: newRulesClusterWith(t, q3format.Q3ConfigDerived, nil, false, func(c *rulesCluster) { c.localTimeout = time.Second })}
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(60*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	c.all(30*time.Second, "the shard has a certificate of epoch 2 to build on", func(r *rulesRoot) bool {
		si, err := r.cm.ShardInfo(8, types.ShardID{})
		return err == nil && si.LastCR != nil && si.LastCR.UC.GetRootEpoch() == 2
	})
	c.certifyShard()
	order, ok := c.roots[0].cm.leaderSelector.(*leader.EpochReputation)
	require.True(t, ok)
	own := c.roots[0].cm.pacemaker.GetCurrentRound()
	for !order.RecoveryRunStart(own) {
		own++
	}
	c.all(120*time.Second, "the roots are close to the recovery run", func(r *rulesRoot) bool { return r.cm.blockStore().CommittedRound() > own-60 })
	qc := c.stopLevel()
	c.net.setFilter(func(_, _ peer.ID, _ any) bool { return true })
	var tc *rctypes.TimeoutCert
	round, voted := qc.GetRound()+1, uint64(0)
	for _, r := range c.roots {
		voted = max(voted, mustRound(t, r.cm.safety.storage.GetHighestVotedRound))
	}
	for ; round <= voted; round++ { // rounds the stop interrupted
		tc = c.timeout(round, tc, allRoots...)
	}
	require.Less(t, round, own-20)
	c.lagging = c.leaderOf(own)
	for i := own; i < own+leader.RecoveryRun; i++ {
		require.Equal(t, c.lagging, c.leaderOf(i))
	}
	ordinary := func(to uint64) {
		for ; round < to; round++ {
			qc = c.next(round, qc, tc, allRoots...)
			c.learn(qc, allRoots...)
			tc = nil
		}
	}
	ordinary(own - 12) // a round has its leader once the round 20 before it is committed
	// the root that collects the votes for the commit block, and keeps the certificate for a while, is another one
	commit := own - 2
	for c.leaderOf(commit+1) == c.lagging {
		commit--
	}
	require.Greater(t, commit, own-8)
	c.offline = c.leaderOf(commit + 1)
	evm, prepare, freeze := commit-3, commit-1, own+leader.RecoveryRun
	ordinary(evm)
	online := slices.DeleteFunc(slices.Clone(allRoots), func(i int) bool { return i == c.offline })
	ahead := slices.DeleteFunc(slices.Clone(allRoots), func(i int) bool { return i == c.lagging })
	var approvals []*abdrc.HandoffApprovalMsg
	c.net.setFilter(func(_, _ peer.ID, msg any) bool {
		if m, ok := msg.(*abdrc.HandoffApprovalMsg); ok {
			approvals = append(approvals, m)
		}
		return true
	})
	plan := c.planEpoch(3, nil)
	for _, i := range ahead {
		require.NoError(t, c.roots[i].cm.AcceptHandoffIntent(plan))
	}
	si, err := c.roots[0].cm.ShardInfo(8, types.ShardID{})
	require.NoError(t, err)
	last := si.LastCR
	ir := &types.InputRecord{Version: 1, PreviousHash: last.UC.InputRecord.Hash, Hash: test.RandomBytes(32), BlockHash: test.RandomBytes(32),
		SummaryValue: []byte{1}, RoundNumber: last.Technical.Round, Epoch: last.Technical.Epoch, Timestamp: last.UC.UnicitySeal.Timestamp}
	b := c.block(evm, qc, rctypes.Payload{Requests: []*rctypes.IRChangeReq{{Partition: 8, CertReason: rctypes.Quorum,
		Requests: []*certification.BlockCertificationRequest{testutils.CreateBlockCertificationRequest(t, ir, 8, c.shard)}}}})
	c.add(b, allRoots...)
	qc = c.certify(b, nil, allRoots...)
	c.learn(qc, allRoots...)
	tc = c.timeout(evm+1, nil, allRoots...)
	records, err := c.roots[ahead[0]].cm.handoffRecordsForRound(prepare, qc)
	require.NoError(t, err)
	require.NotEmpty(t, records)
	b = c.block(prepare, qc, rctypes.Payload{HandoffRecords: records})
	c.add(b, allRoots...)
	prepared := c.certify(b, tc, allRoots...)
	c.learn(prepared, allRoots...)
	// everybody has the commit block; its certificate, in the proposal of the next round, is late, and the rounds up to R time out
	b = c.block(commit, prepared, rctypes.Payload{})
	c.add(b, allRoots...)
	commits := c.certify(b, nil, ahead...)
	tc = nil
	for round = commit; round < own; round++ {
		tc = c.timeout(round, tc, online...)
	}
	c.learn(commits, ahead...)
	for _, i := range ahead {
		require.NoError(t, c.roots[i].cm.EndorseHandoff(t.Context(), plan))
	}
	for _, i := range ahead {
		for _, a := range approvals {
			if a.Signer != c.roots[i].cm.id.String() {
				require.NoError(t, c.roots[i].cm.onHandoffApprovalMsg(t.Context(), a))
			}
		}
	}
	// round R: the lagging root's block; as the leader of round R+1 it collects the votes. What it sends from then on is lost for four rounds
	hidden := c.next(own, prepared, tc, online...)
	c.add(c.stored(online[0], own), c.offline)
	c.learn(hidden, c.lagging)
	b = c.block(own+1, hidden, rctypes.Payload{})
	c.add(b, c.lagging)
	executed, err := c.roots[c.lagging].cm.blockStore().Block(own + 1)
	require.NoError(t, err)
	_, err = c.roots[c.lagging].cm.safety.MakeVote(executed.BlockData, executed.RootHash, hidden, nil)
	require.NoError(t, err)
	for round = own; round < freeze; round++ {
		tc = c.timeout(round, tc, ahead...)
	}
	require.Equal(t, commit, tc.GetHqcRound())
	// round R+4: the Freeze on the commit block. The lagging root sees the certificate that commits the Prepare now
	c.learn(commits, c.lagging)
	records, err = c.roots[ahead[0]].cm.handoffRecordsForRound(freeze, commits)
	require.NoError(t, err)
	require.Len(t, records, 2)
	b = c.block(freeze, commits, rctypes.Payload{HandoffRecords: records})
	c.add(b, allRoots...)
	c.learn(c.certify(b, tc, online...), allRoots...)
	t.Logf("run %d, commit block %d, Freeze %d: lagging root committed round %d, the others %d", own, commit, freeze,
		c.roots[c.lagging].cm.blockStore().CommittedRound(), c.roots[ahead[0]].cm.blockStore().CommittedRound())
	c.net.setFilter(nil)
	c.roots = slices.Delete(slices.Clone(c.roots), c.offline, c.offline+1)
	c.run()
	c.all(60*time.Second, "every online root is in epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	c.stop()
	// the lagging root's next run would have freed the chain, but only after a wait of many rounds
	require.Less(t, c.roots[0].cm.epochAnchor.Slot, own+leader.RecoverySpacing)
}

func (c *aheadCluster) stored(root int, round uint64) *rctypes.BlockData {
	c.t.Helper()
	b, err := c.roots[root].cm.blockStore().Block(round)
	require.NoError(c.t, err)
	return b.BlockData
}
