package consensus

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

// lockImage copies the files of a root's store as an unclean stop leaves them: the replica, which is never synced, is of no use after one.
func lockImage(t *testing.T, dbPath string, suffixes ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.db")
	for _, suffix := range append([]string{"", ".signing"}, suffixes...) {
		data, err := os.ReadFile(dbPath + suffix)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path+suffix, data, 0600))
	}
	return path
}

// startFrom is a new process of the root on the files at path. wrap, when set, stands between the manager and the store.
func startFrom(t *testing.T, r *anchorReplica, path string, wrap func(storage.BoltDB) PersistentStore) (*ConsensusManager, storage.BoltDB) {
	t.Helper()
	db, err := storage.OpenRootBoltStorageWithDurability(path, storage.RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	var store PersistentStore = db
	if wrap != nil {
		store = wrap(db)
	}
	old := r.manager
	m, err := NewConsensusManager(old.id, r.store, old.orchestration, testnetwork.NewRootMockNetwork(), old.safety.signer, store, testobservability.Default(t), storage.GenesisPins{}, WithConsensusParams(*old.params), WithRecoveryProfile2(r.history))
	require.NoError(t, err)
	t.Cleanup(m.pacemaker.Stop)
	return m, db
}

// restoreOnly runs the part of the start that brings the lock's certificate back.
func restoreOnly(t *testing.T, m *ConsensusManager) error {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = m.sendCertificates(ctx) }()
	defer func() { cancel(); <-done }()
	return m.restoreLock(ctx)
}

// Only B collected the certificate. Stop B before anyone gets its next
// proposal, and keep another voter offline. No message reinjects the QC.
func TestLockCertificateRestart(t *testing.T) {
	for _, live := range []bool{false, true} {
		for _, name := range []string{"clean", "unclean", "lost replica"} {
			t.Run(fmt.Sprintf("%s, live %v", name, live), func(t *testing.T) {
				t.Parallel()
				rev2LowerCertificate(t, 3, func(t *testing.T, roots map[peer.ID]*anchorReplica, lag *anchorReplica, _ *abdrc.ProposalMsg, n int) (int, map[string]int) {
					old := lag.manager
					old.pacemaker.Stop()
					lock := mustRound(t, lag.db.GetHighestQcRound)
					voted := mustRound(t, lag.db.GetHighestVotedRound)
					require.Equal(t, lock, old.blockStore().GetHighQc().GetRound())
					if name == "clean" {
						require.NoError(t, lag.db.Close())
					}
					suffixes := []string{".chain"}
					if name == "lost replica" {
						suffixes = nil
					}
					m, db := startFrom(t, lag, lockImage(t, lag.dbPath, suffixes...), nil)
					lag.manager = m
					require.Equal(t, lock, mustRound(t, db.GetHighestQcRound))
					require.Equal(t, voted, mustRound(t, db.GetHighestVotedRound))
					defer rev2Marks(t, "reopened", lag)
					if live {
						return revLive(true)(t, roots, lag, nil, n)
					}
					require.NoError(t, restoreOnly(t, m))
					require.Equal(t, lock, m.blockStore().GetHighQc().GetRound())
					require.Equal(t, voted, mustRound(t, db.GetHighestVotedRound))
					require.NoError(t, m.startContext(t.Context()))
					lag.net = m.net.(*testnetwork.MockNet)
					return rev2Drive(t, roots, lag, nil, n)
				})
			})
		}
	}
}

// Nobody can help: every other root is gone, or lost the block in the same power failure. The root signs its timeout from what it kept.
func TestLockCertificateRestartAlone(t *testing.T) {
	rev2LowerCertificate(t, 3, func(t *testing.T, _ map[peer.ID]*anchorReplica, lag *anchorReplica, _ *abdrc.ProposalMsg, _ int) (int, map[string]int) {
		lag.manager.pacemaker.Stop()
		lag.manager.params.LocalTimeout = time.Second
		m, db := startFrom(t, lag, lockImage(t, lag.dbPath), nil)
		lock := mustRound(t, db.GetHighestQcRound)
		require.Less(t, m.blockStore().GetHighQc().GetRound(), lock)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); _ = m.Run(ctx) }()
		defer func() { cancel(); <-done }()
		net := m.net.(*testnetwork.MockNet)
		require.Eventually(t, func() bool { return len(net.SentMessages(network.ProtocolRootTimeout)) > 0 }, 20*time.Second, 20*time.Millisecond)
		require.Equal(t, lock, net.SentMessages(network.ProtocolRootTimeout)[0].Message.(*abdrc.TimeoutMsg).Timeout.HighQc.GetRound())
		require.Empty(t, net.SentMessages(network.ProtocolRootStateReq))
		return 0, nil
	})
}

// A copy that cannot be used gives nothing: the root starts as it would without it, signs no timeout below its lock, and gets the block from
// another root that voted for it.
func TestLockCertificateUnusableCopy(t *testing.T) {
	bucket := []byte("vote-blocks")
	key := func(b *bbolt.Bucket, last bool) []byte { // the voted block is the last one, the block of the lock the one before
		c := b.Cursor()
		k, _ := c.Last()
		if !last {
			k, _ = c.Prev()
		}
		return bytes.Clone(k)
	}
	change := func(t *testing.T, b *bbolt.Bucket, k []byte, f func(*drctypes.BlockData)) {
		data, err := io.ReadAll(flate.NewReader(bytes.NewReader(b.Get(k)[4:])))
		require.NoError(t, err)
		var block drctypes.BlockData
		require.NoError(t, types.Cbor.Unmarshal(data, &block))
		f(&block)
		data, err = types.Cbor.Marshal(&block)
		require.NoError(t, err)
		row := bytes.NewBuffer(binary.BigEndian.AppendUint32(nil, uint32(len(data))))
		w, err := flate.NewWriter(row, flate.BestSpeed)
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
		require.NoError(t, w.Close())
		require.NoError(t, b.Put(k, row.Bytes()))
	}
	for name, test := range map[string]struct {
		damage   func(*testing.T, *bbolt.Tx, *bbolt.Bucket)
		restored bool
	}{
		"unreadable": {damage: func(t *testing.T, _ *bbolt.Tx, b *bbolt.Bucket) {
			require.NoError(t, b.Put(key(b, false), []byte{0xff}))
		}},
		"missing": {damage: func(t *testing.T, _ *bbolt.Tx, b *bbolt.Bucket) { require.NoError(t, b.Delete(key(b, false))) }},
		"changed": {damage: func(t *testing.T, _ *bbolt.Tx, b *bbolt.Bucket) {
			change(t, b, key(b, false), func(x *drctypes.BlockData) { x.Timestamp++ })
		}},
		"another round's block": {damage: func(t *testing.T, _ *bbolt.Tx, b *bbolt.Bucket) {
			first, _ := b.Cursor().First()
			require.NoError(t, b.Put(key(b, false), b.Get(first)))
		}},
		"another epoch's block": {damage: func(t *testing.T, _ *bbolt.Tx, b *bbolt.Bucket) {
			change(t, b, key(b, false), func(x *drctypes.BlockData) { x.Epoch++ })
		}},
		"outdated": {damage: func(t *testing.T, _ *bbolt.Tx, b *bbolt.Bucket) {
			require.NoError(t, b.Delete(key(b, true)))
			require.NoError(t, b.Delete(key(b, true)))
		}},
		"none, as after an upgrade": {damage: func(t *testing.T, tx *bbolt.Tx, _ *bbolt.Bucket) { require.NoError(t, tx.DeleteBucket(bucket)) }},
		// the last vote carries the certificate too
		"changed certificate": {restored: true, damage: func(t *testing.T, _ *bbolt.Tx, b *bbolt.Bucket) {
			change(t, b, key(b, true), func(x *drctypes.BlockData) {
				for id, sig := range x.Qc.Signatures {
					sig[5] ^= 1
					x.Qc.Signatures[id] = sig
				}
			})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rev2LowerCertificate(t, 3, func(t *testing.T, roots map[peer.ID]*anchorReplica, lag *anchorReplica, _ *abdrc.ProposalMsg, n int) (int, map[string]int) {
				lag.manager.pacemaker.Stop()
				path := lockImage(t, lag.dbPath)
				raw, err := bbolt.Open(path+".signing", 0600, nil)
				require.NoError(t, err)
				require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
					test.damage(t, tx, tx.Bucket(bucket))
					return nil
				}))
				require.NoError(t, raw.Close())

				m, db := startFrom(t, lag, path, nil)
				lag.manager, lag.net = m, m.net.(*testnetwork.MockNet)
				lock, voted := mustRound(t, db.GetHighestQcRound), mustRound(t, db.GetHighestVotedRound)
				head, high := m.blockStore().CommittedRound(), m.blockStore().GetHighQc().GetRound()
				require.Less(t, high, lock)
				require.NoError(t, restoreOnly(t, m), "the copy does not prevent the start")
				require.False(t, m.recovery.InRecovery())
				require.Equal(t, lock, mustRound(t, db.GetHighestQcRound))
				require.Equal(t, voted, mustRound(t, db.GetHighestVotedRound))
				if test.restored {
					require.Equal(t, lock, m.blockStore().GetHighQc().GetRound())
					require.NoError(t, m.blockStore().GetHighQc().VerifyWith(lag.store), "the changed certificate was not taken")
					return 0, nil
				}
				require.Equal(t, head, m.blockStore().CommittedRound(), "nothing was installed")
				require.Equal(t, high, m.blockStore().GetHighQc().GetRound())
				require.NoError(t, m.startContext(t.Context()))
				m.onLocalTimeout(t.Context())
				require.Empty(t, lag.net.SentMessages(network.ProtocolRootTimeout), "no timeout below the lock")
				require.Equal(t, lock, m.recovery.ToRound(), "the root asks for the block of its lock")
				return rev2Drive(t, roots, lag, nil, n)
			})
		})
	}
	t.Run("none, live", func(t *testing.T) {
		t.Parallel()
		rev2LowerCertificate(t, 3, func(t *testing.T, roots map[peer.ID]*anchorReplica, lag *anchorReplica, _ *abdrc.ProposalMsg, n int) (int, map[string]int) {
			lag.manager.pacemaker.Stop()
			path := lockImage(t, lag.dbPath)
			raw, err := bbolt.Open(path+".signing", 0600, nil)
			require.NoError(t, err)
			require.NoError(t, raw.Update(func(tx *bbolt.Tx) error { return tx.DeleteBucket(bucket) }))
			require.NoError(t, raw.Close())
			lag.manager, _ = startFrom(t, lag, path, nil)
			return revLive(true)(t, roots, lag, nil, n)
		})
	})
}

// A restoration that fails once it has begun to write ends the start, and the next start, on what it wrote, restores the lock. A failure
// before that changes nothing and does not stop the start. For a checkpoint follower see TestLockCertificateOfACheckpointStartedValidator.
func TestLockRestorationFails(t *testing.T) {
	rev2LowerCertificate(t, 3, func(t *testing.T, _ map[peer.ID]*anchorReplica, lag *anchorReplica, _ *abdrc.ProposalMsg, _ int) (int, map[string]int) {
		lag.manager.pacemaker.Stop()
		path := lockImage(t, lag.dbPath)
		m, db := startFrom(t, lag, path, nil)
		lock, voted, head := mustRound(t, db.GetHighestQcRound), mustRound(t, db.GetHighestVotedRound), m.blockStore().CommittedRound()
		failure := errors.New("injected")
		m.stageRecovery = func(*storage.RecoveryReplay, *drctypes.QuorumCert) error { return failure }
		require.NoError(t, restoreOnly(t, m))
		require.Equal(t, head, m.blockStore().CommittedRound())
		synced, err := db.SyncedRound()
		require.NoError(t, err)
		require.Equal(t, head, synced, "nothing was written")

		m.stageRecovery = nil
		hook := func() error { return failure }
		m.recoveryBeforeSwap.Store(&hook)
		err = m.Run(t.Context())
		require.ErrorIs(t, err, failure)
		require.ErrorContains(t, err, fmt.Sprintf("restoring the certificate of the lock %d", lock))
		require.Empty(t, m.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootTimeout))

		m, db = startFrom(t, lag, lockImage(t, path), nil)
		require.NoError(t, restoreOnly(t, m))
		require.Equal(t, lock, m.blockStore().GetHighQc().GetRound())
		require.Equal(t, lock, mustRound(t, db.GetHighestQcRound))
		require.Equal(t, voted, mustRound(t, db.GetHighestVotedRound))
		return 0, nil
	})
}

// The signer journal is written first, so after a crash it can hold a lock the root's own database does not know. At the limit the path to
// that lock stays too.
func TestVoteRowLimitKeepsThePathOfTheJournalsLock(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 6 {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1].Block
	qc := c.advance().Block.Qc // for last
	var root *anchorReplica
	for id, r := range replicas {
		if id != c.leader(last.Round+1) {
			root = r
		}
	}
	db := root.db
	binding := signerjournal.Binding{Network: 5, Generation: [32]byte{1}, NodeID: root.manager.id.String()}
	home := t.TempDir()
	_, err := signerjournal.InitHome(home)
	require.NoError(t, err)
	journal, err := signerjournal.CreateFirstUse(home, binding, signerjournal.FirstUse{Statement: []byte("fresh key"), Epoch: 2})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, journal.Close()) })
	require.NoError(t, journal.SetGate(true, binding.Generation))
	custody := &custodySafetyStore{root: db, journal: journal}
	root.manager.safety.storage = custody

	// the next vote, which takes last as the lock, reached the journal alone
	next := last.Round + 1
	_, err = journal.RecordSignedDecisionRaising(signerjournal.DecisionVote, 2, next, []byte("statement"), revBytes(t, "message"),
		signerjournal.MarkRaise{Voted: next, QCRound: last.Round, QC: revBytes(t, qc)})
	require.NoError(t, err)
	require.Less(t, mustRound(t, db.GetHighestQcRound), last.Round)
	require.Equal(t, last.Round, mustRound(t, custody.GetHighestQcRound))

	kept := func() map[uint64]*drctypes.BlockData {
		blocks, err := db.VoteBlocks(2)
		require.NoError(t, err)
		return blocks
	}
	fork := c.proposals[len(c.proposals)-3].Block.Qc // two more votes for blocks beside last
	vote := func(round uint64) {
		require.NoError(t, root.manager.stageVote(&drctypes.BlockData{Version: last.Version, Round: round, Epoch: 2, Payload: &drctypes.Payload{Version: last.Payload.Version}, Qc: fork}))
		_, err := custody.RecordSignedDecisionMarked(storage.DecisionVote, 2, round, []byte("statement"), revBytes(t, "message"), DecisionMarks{Voted: round, QCRound: fork.GetRound(), Lock: fork})
		require.NoError(t, err)
	}
	vote(next + 1)
	before := kept()
	require.Contains(t, before, next+1)
	// the store's limit is a constant: lower it to what is there
	limit := reflect.ValueOf(db).FieldByName("voteBlocks").Elem().FieldByName("maxRows")
	*(*int)(limit.Addr().UnsafePointer()) = len(before)
	vote(next + 2)
	after := kept()
	require.Contains(t, after, next+2)
	require.NotContains(t, after, next+1)
	for r := range before {
		if r <= last.Round {
			require.Contains(t, after, r)
		}
	}
	_, err = root.manager.blockStore().VotedState(after, last.Round)
	require.NoError(t, err, "the blocks lead to the journal's lock")
}

// dropVoteBlocks deletes the kept blocks from the files of a stopped root.
func dropVoteBlocks(t *testing.T, path string) {
	raw, err := bbolt.Open(path+".signing", 0600, nil)
	require.NoError(t, err)
	require.NoError(t, raw.Update(func(tx *bbolt.Tx) error { return tx.DeleteBucket([]byte("vote-blocks")) }))
	require.NoError(t, raw.Close())
}

// All roots stop at once, and only one of them can restore its lock by itself. The others get theirs from it, or from each other.
func TestLockCertificateSeveralRootsLackIt(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 6 {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1]
	lacking := 0
	for _, r := range replicas {
		require.NoError(t, r.manager.onProposalMsg(t.Context(), last))
		r.manager.pacemaker.Stop()
		path := lockImage(t, r.dbPath)
		if lacking < 3 {
			lacking++
			dropVoteBlocks(t, path)
		}
		r.manager, _ = startFrom(t, r, path, nil)
		_, missing, err := r.manager.missingLock()
		require.NoError(t, err)
		require.True(t, missing)
	}
	revLive(true)(t, replicas, firstReplica(replicas), nil, 0)
}

// vainLockPass lets a recovery towards the lock ask everybody and get no answer. It returns whom it asked, in order.
func vainLockPass(t *testing.T, m *ConsensusManager, net *testnetwork.MockNet) (asked []peer.ID) {
	net.ResetSentMessages(network.ProtocolRootStateReq)
	m.requestLock(t.Context())
	for i := 0; m.recovery.InRecovery(); i++ {
		require.Less(t, i, 4)
		require.NoError(t, m.sendRecoveryBatch(t.Context(), m.recovery.retry(m.recovery.timer.C)))
	}
	for _, msg := range net.SentMessages(network.ProtocolRootStateReq) {
		asked = append(asked, msg.ID)
	}
	return asked
}

// After a vain pass the root waits, and then asks for the block of the next certificate it knows.
func TestLockRequestPausesAndMovesOn(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 6 {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1]
	higher := c.advance().Block.Qc
	var root *anchorReplica
	for id, r := range replicas {
		if id != c.leader(last.Block.Round+1) { // the leader alone has the higher certificate
			root = r
		}
	}
	path := lockImage(t, root.dbPath)
	dropVoteBlocks(t, path)
	m, _ := startFrom(t, root, path, nil)
	require.NoError(t, restoreOnly(t, m))
	require.Len(t, m.lockCerts, 1, "the last vote and its block carry the same certificate")
	require.Equal(t, last.Block.Qc.GetRound(), m.lockCerts[0].GetRound())
	m.lockCerts = []*drctypes.QuorumCert{higher, m.lockCerts[0]}
	net := m.net.(*testnetwork.MockNet)

	first := vainLockPass(t, m, net)
	require.Len(t, first, 3, "every other root once")
	require.Empty(t, vainLockPass(t, m, net), "a pause")
	m.recovery.lockAgain = time.Now()
	m.requestLock(t.Context())
	require.Equal(t, higher.GetRound(), m.recovery.ToRound())
	for id, r := range replicas {
		if id != m.id && m.recovery.InRecovery() {
			_ = m.onStateResponse(t.Context(), clone(t, revState(t, r.manager)))
		}
	}
	_, missing, err := m.missingLock()
	require.NoError(t, err)
	require.False(t, missing)
}

// Sixteen roots without the certificate of their lock ask in vain for an hour. Each pass asks every other root once, and the passes get rarer.
func TestLockRequestsOfManyRootsStayFew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var committee []peer.ID
		for i := range 16 {
			committee = append(committee, peer.ID(fmt.Sprintf("root %02d", i)))
		}
		qc := &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: 5}}
		end := time.Now().Add(time.Hour)
		var roots sync.WaitGroup
		for _, self := range committee {
			roots.Go(func() {
				var rs recoveryState
				var passes [][]peer.ID
				timeout := time.NewTicker(10 * time.Second)
				defer timeout.Stop()
				for time.Now().Before(end) {
					tick := rs.tick()
					select {
					case <-timeout.C:
						if n, due := rs.lockPass(); due {
							assert.Equal(t, len(passes), n)
							rs.setTarget(recoveryTarget{qc: qc, lock: true})
							passes = append(passes, rs.startRequests(committee, self))
						}
					case <-tick:
						last := len(passes) - 1
						passes[last] = append(passes[last], rs.retry(tick)...)
					}
				}
				rs.Clear()
				assert.LessOrEqual(t, len(passes), 3600/80+4)
				assert.Greater(t, len(passes), 3600/100)
				assert.NotEqual(t, passes[0][0], passes[1][0], "another pass starts with another root")
				for _, asked := range passes[:len(passes)-1] {
					assert.Len(t, asked, 15)
					assert.NotContains(t, asked, self)
					slices.Sort(asked)
					assert.Len(t, slices.Compact(asked), 15)
				}
			})
		}
		roots.Wait()
	})
}

// imageStore copies the synced files whenever a write has changed them.
type imageStore struct {
	storage.BoltDB
	t      *testing.T
	path   *string
	seen   map[[32]byte]bool
	images *[]string
}

func newImageStore(t *testing.T, path *string, images *[]string) func(storage.BoltDB) PersistentStore {
	return func(db storage.BoltDB) PersistentStore {
		return imageStore{BoltDB: db, t: t, path: path, seen: map[[32]byte]bool{}, images: images}
	}
}

func (s imageStore) image() {
	if *s.path == "" {
		return
	}
	h := sha256.New()
	for _, suffix := range []string{"", ".signing"} {
		data, err := os.ReadFile(*s.path + suffix)
		require.NoError(s.t, err)
		h.Write(data)
	}
	if id := [32]byte(h.Sum(nil)); !s.seen[id] {
		s.seen[id] = true
		*s.images = append(*s.images, lockImage(s.t, *s.path))
	}
}

func (s imageStore) WriteBlock(b *storage.ExecutedBlock, root bool) error {
	s.image()
	defer s.image()
	return s.BoltDB.WriteBlock(b, root)
}

func (s imageStore) CommitBlock(b *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry, obs []storage.ObservationInput) error {
	s.image()
	defer s.image()
	return s.BoltDB.CommitBlock(b, recs, cut, obs)
}

func (s imageStore) WriteRootReplay(b *storage.ExecutedBlock, below uint64) error {
	s.image()
	defer s.image()
	return s.BoltDB.WriteRootReplay(b, below)
}

func (s imageStore) WriteTC(tc *drctypes.TimeoutCert) error {
	s.image()
	defer s.image()
	return s.BoltDB.WriteTC(tc)
}

func (s imageStore) WriteVote(vote any) error {
	s.image()
	defer s.image()
	return s.BoltDB.WriteVote(vote)
}

func (s imageStore) SetHighestQcRound(qc, voted uint64) error {
	s.image()
	defer s.image()
	return s.BoltDB.SetHighestQcRound(qc, voted)
}

func (s imageStore) SetHighestVotedRound(voted uint64) error {
	s.image()
	defer s.image()
	return s.BoltDB.SetHighestVotedRound(voted)
}

func (s imageStore) RecordSignedDecisionWithRounds(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, qc, voted uint64) ([]byte, error) {
	s.image()
	defer s.image()
	return s.BoltDB.RecordSignedDecisionWithRounds(kind, epoch, round, statement, message, qc, voted)
}

// advanceByTimeouts lets everyone vote for the latest proposal, loses the votes and ends the round by timeouts.
func advanceByTimeouts(c *anchorCluster) {
	last := c.proposals[len(c.proposals)-1]
	for _, r := range c.replicas {
		if mustRound(c.t, r.db.GetHighestVotedRound) < last.Block.Round {
			require.NoError(c.t, r.manager.onProposalMsg(c.t.Context(), last))
		}
	}
	for {
		rev2Timeouts(c.t, c.replicas)
		if next := c.replicas[c.leader(firstReplica(c.replicas).manager.pacemaker.GetCurrentRound())]; next != nil {
			c.proposals = append(c.proposals, next.net.WaitRootProposal(c.t))
			return
		}
	}
}

// Every state of the synced files between two writes of a root is one an unclean stop can leave. From each the root restores the certificate
// of its lock by itself, and so it does when that restoration is itself stopped between any two of its writes.
func TestLockCertificateStopBetweenAnyWrites(t *testing.T) {
	var images, again []string
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true, store: func(db storage.BoltDB) PersistentStore {
		return newImageStore(t, new(string), &images)(db)
	}}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	ctx, cancel := context.WithCancel(t.Context())
	var senders sync.WaitGroup
	defer func() { cancel(); senders.Wait() }()
	for _, r := range replicas { // a driven root has nobody else to take the certificates of its commits
		senders.Go(func() { _ = r.manager.sendCertificates(ctx) })
	}
	watched := firstReplica(replicas)
	// the images start here, at the watched root only
	*watched.manager.blockStore().GetDB().(imageStore).path = watched.dbPath
	for i := 0; i < 18; i++ {
		if i == 7 || i == 12 { // the watched root misses some rounds, recovers, and votes on top of blocks it never voted for
			delete(c.replicas, watched.manager.id)
			awayLeads := func(after uint64) bool {
				return c.leader(c.proposals[len(c.proposals)-1].Block.Round+after) == watched.manager.id
			}
			for awayLeads(1) || awayLeads(2) {
				advanceByTimeouts(c)
			}
			c.advance()
			c.advance()
			if i == 12 { // after a gap the next certificate commits nothing: the vote's lock is above what the recovered head proves
				for advanceByTimeouts(c); awayLeads(1); {
					advanceByTimeouts(c)
				}
				c.advance()
			}
			last := c.proposals[len(c.proposals)-1]
			var state *abdrc.StateMsg
			for _, r := range c.replicas { // of a root that has not seen the last certificate: it commits a block during the recovery
				if s := revState(t, r.manager); state == nil || s.CommittedHead.GetRound() < state.CommittedHead.GetRound() {
					state = s
				}
			}
			c.replicas[watched.manager.id] = watched
			require.Error(t, watched.manager.onProposalMsg(t.Context(), last))
			require.True(t, watched.manager.recovery.InRecovery())
			require.NoError(t, watched.manager.onStateResponse(t.Context(), clone(t, state)))
			require.Equal(t, last.Block.Round, mustRound(t, watched.db.GetHighestVotedRound))
			advanceByTimeouts(c)
			continue
		}
		if i%5 == 4 { // a round that ends by timeouts: the next block's parent is not the block before it
			advanceByTimeouts(c)
			continue
		}
		c.advance()
	}
	require.Greater(t, len(images), 10)
	restored, notVoted := 0, 0
	check := func(image string, wrap func(storage.BoltDB) PersistentStore) {
		m, db := startFrom(t, watched, image, wrap)
		lock, voted := mustRound(t, db.GetHighestQcRound), mustRound(t, db.GetHighestVotedRound)
		if m.blockStore().GetHighQc().GetRound() < lock && lock > anchor.Slot {
			restored++
		}
		require.NoError(t, restoreOnly(t, m))
		require.LessOrEqual(t, lock, max(anchor.Slot, m.blockStore().GetHighQc().GetRound()))
		_, missing, err := m.missingLock()
		require.NoError(t, err)
		if missing { // the block of a higher certificate, which came with a recovery: only the roots that voted for it keep it
			kept, err := db.VoteBlocks(anchor.Epoch)
			require.NoError(t, err)
			require.NotEmpty(t, m.lockCerts)
			require.Greater(t, m.lockCerts[0].GetRound(), lock)
			require.NotContains(t, kept, m.lockCerts[0].GetRound())
			notVoted++
		}
		require.Equal(t, lock, mustRound(t, db.GetHighestQcRound))
		require.Equal(t, voted, mustRound(t, db.GetHighestVotedRound))
	}
	for i, image := range slices.Clone(images) {
		if i%4 == 0 {
			check(image, newImageStore(t, &image, &again))
		} else {
			check(image, nil)
		}
	}
	first := restored
	require.Greater(t, first, 5, "most images lack the certificate until it is restored")
	require.NotEmpty(t, again)
	for _, image := range again {
		check(image, nil)
	}
	require.Less(t, notVoted, len(images)/2)
	t.Logf("%d stops, %d needed the kept blocks, %d second stops, %d lack a block the root did not vote for", len(images), first, len(again), notVoted)
}

// The recovery a root starts for its own lock ends once it has asked every other root, gives way to any recovery the network's messages ask for, and does not
// keep the root from answering others meanwhile: two such roots can hold what the other needs.
func TestLockRecoveryGivesWay(t *testing.T) {
	c := newAnchorCluster(t)
	for i := 0; i < 5; i++ {
		c.advance()
	}
	root := firstReplica(c.replicas)
	m, net := root.manager, root.net
	n := len(c.proposals)
	low, high := c.proposals[n-2].Block.Qc, c.proposals[n-1].Block.Qc
	ctx := t.Context()

	require.NoError(t, m.requestRecovery(ctx, high, true))
	require.Equal(t, high.GetRound(), m.recovery.ToRound())
	net.ResetSentMessages(network.ProtocolRootStateResp)
	var other peer.ID
	for id := range c.replicas {
		if id != m.id {
			other = id
		}
	}
	require.NoError(t, m.onStateReq(ctx, &abdrc.StateRequestMsg{NodeId: other.String()}))
	require.Len(t, net.SentMessages(network.ProtocolRootStateResp), 1)

	require.NoError(t, m.sendRecoveryRequests(ctx, low))
	require.Equal(t, low.GetRound(), m.recovery.ToRound(), "even for a lower certificate")
	require.Error(t, m.onStateReq(ctx, &abdrc.StateRequestMsg{NodeId: other.String()}))
	m.recovery.Clear()

	net.ResetSentMessages(network.ProtocolRootStateReq)
	require.NoError(t, m.requestRecovery(ctx, high, true))
	for i := 0; m.recovery.InRecovery(); i++ {
		require.Less(t, i, 4)
		require.NoError(t, m.sendRecoveryBatch(ctx, m.recovery.retry(m.recovery.timer.C)))
	}
	asked := map[peer.ID]bool{}
	for _, msg := range net.SentMessages(network.ProtocolRootStateReq) {
		asked[msg.ID] = true
	}
	require.Len(t, asked, len(c.replicas)-1)
}

// A validator started from a checkpoint keeps its lock with the signer journal, and its gate stays closed while the chain does not hold the
// lock's certificate. After an unclean stop it opens the gate again by itself, and the chain, which needs its vote, goes on.
func TestLockCertificateOfACheckpointStartedValidator(t *testing.T) {
	t.Run("own copy", func(t *testing.T) { testCheckpointStartedLock(t, true) })
	// The vote stood on a block the root had just recovered and never voted for: only the vote's own write would have kept it.
	t.Run("never voted for the lock's block", func(t *testing.T) { testCheckpointStartedLock(t, false) })
}

func logLockGate(t *testing.T, cm *ConsensusManager, status *VotingStatus) {
	t.Helper()
	store := cm.blockStore()
	epoch, round := store.CommittedPosition()
	last := cm.duties.last.Load()
	t.Logf("reopened head (%d,%d) voting=%+v", epoch, round, *status)
	if last == nil {
		t.Log("last duty derivation: none")
	} else {
		t.Logf("last duty derivation (%d,%d) same store=%t err=%v", last.at.epoch, last.at.round, last.at.store == store, last.err)
	}
	t.Logf("suffix backfill=%+v replay proof gap=%#v", store.SuffixBackfill(), store.ReplayProofGap())
	report := cm.checkpointDutiesOf(store)
	t.Logf("duty report (%d,%d)", report.Epoch, report.Round)
	for _, d := range report.Duties {
		t.Logf("duty %s state=%s pending=%#v missing=%#v detail=%q", d.Kind, d.State, d.Pending, d.Missing, d.Detail)
	}
}

func testCheckpointStartedLock(t *testing.T, kept bool) {
	v := startVotingFollower(t)
	rc := v.rc
	c, fresh := rc.c, rc.fresh
	reopen := func(path string) {
		var err error
		fresh.db, err = storage.OpenRootBoltStorageWithDurability(path, storage.RootDurability{})
		require.NoError(t, err)
		db := fresh.db
		t.Cleanup(func() { _ = db.Close() })
		c.open(fresh)
		observeEVMShard(t, c, fresh)
		fresh.cm.SetSuffixSources(v.source)
		stop, _ := drainObservationsRecording(t, fresh.cm)
		t.Cleanup(stop)
	}
	// the cluster's stores are single files: the validator goes on with the split store of a production root
	fresh.stop()
	fresh.stop = nil
	v.stopObserver()
	require.NoError(t, fresh.db.Close())
	path := filepath.Join(rc.dir, "root.db")
	reopen(path)
	c.runRoot(fresh)
	require.Eventually(t, func() bool { return fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
	require.True(t, c.commits(2, 8, 60*time.Second))
	// all stop at once, one of them for good
	c.stop()
	image := lockImage(t, path)
	_, before := rc.log.snapshot()
	require.Empty(t, before)
	marks, err := rc.journal.Marks(2)
	require.NoError(t, err)
	require.NotZero(t, marks.QCRound)

	// The journal is written first. Stop before the root store has the last vote with its block: only the journal has the lock's certificate.
	last := marks.QCRound
	if !kept {
		last--
	}
	raw, err := bbolt.Open(image+".signing", 0600, nil)
	require.NoError(t, err)
	require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
		cursor := tx.Bucket([]byte("vote-blocks")).Cursor()
		for k, _ := cursor.Last(); k != nil && binary.BigEndian.Uint64(k) > last; k, _ = cursor.Last() {
			require.NoError(t, cursor.Delete())
		}
		return tx.Bucket([]byte("votes")).Delete([]byte("vote"))
	}))
	require.NoError(t, raw.Close())

	reopen(image)
	_, missing, err := fresh.cm.missingLock()
	require.NoError(t, err)
	require.True(t, missing, "the unclean stop lost the certificate")
	// A hard stop can keep a jump but lose the replay that followed it. Start
	// the same backfill as startContext, leaving lock recovery and consensus
	// stopped. The gate checks duties before it checks the lock.
	store := fresh.cm.blockStore()
	epoch, round := store.CommittedPosition()
	fresh.cm.continueBackfill(t.Context())
	if !assert.Eventually(t, func() bool {
		backfill := store.SuffixBackfill()
		return (backfill == nil || backfill.Complete()) && fresh.cm.duties.DutiesComplete(epoch, round) == nil
	}, replayWait, 10*time.Millisecond, "complete duties at the reopened head (%d,%d)", epoch, round) {
		logLockGate(t, fresh.cm, fresh.cm.CheckpointVoting())
		t.FailNow()
	}
	status := fresh.cm.CheckpointVoting()
	if status.Voting || status.Missing != PrereqLock {
		logLockGate(t, fresh.cm, status)
	}
	require.False(t, status.Voting)
	require.Equal(t, PrereqLock, status.Missing, "voting gate: %s", status.Detail)
	if kept {
		// it also survives a failure in the middle of the restoration, which ends the process
		failure := errors.New("injected")
		hook := func() error { return failure }
		fresh.cm.recoveryBeforeSwap.Store(&hook)
		err := restoreOnly(t, fresh.cm)
		require.ErrorIs(t, err, failure)
		require.ErrorIs(t, err, errRecoveryWrite)
		reopen(lockImage(t, image))
	}
	require.NoError(t, restoreOnly(t, fresh.cm))
	_, missing, err = fresh.cm.missingLock()
	require.NoError(t, err)
	require.Equal(t, !kept, missing, "without the block, the other roots have to help")
	after, err := rc.journal.Marks(2)
	require.NoError(t, err)
	require.Equal(t, marks, after)

	c.roots = slices.Delete(c.roots, 2, 3) // two incumbents and the restarted validator are left
	for _, r := range c.roots[:2] {
		c.open(r)
		observeEVMShard(t, c, r)
	}
	c.run()
	require.True(t, c.commits(2, 5, replayWait), "the chain goes on with the restarted validator's vote")
	_, conflicts := rc.log.snapshot()
	require.Empty(t, conflicts)
}
