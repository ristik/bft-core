package storage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	bucketBlocks       = []byte("blocks")
	bucketCertificates = []byte("certificates")
	bucketVotes        = []byte("votes")
	bucketSafety       = []byte("safety") // safety module state
	bucketMetadata     = []byte("metadata")

	keyDbVersion    = []byte("version")
	keyNetworkProf  = []byte("networkProfile")
	keyTimeoutCert  = []byte("tc")
	keyVote         = []byte("vote")
	keyHighestVoted = []byte("votedRound")
	keyHighestQc    = []byte("qcRound")
	keyEpochAnchor  = []byte("epochAnchor")
	keyHandoffBody  = []byte("handoff/body/")
	keyHandoffProof = []byte("handoff/bundle/")
	// keyHandoffCheckpoint retains the canonical handoff checkpoint of a successor epoch: the committed block that carries the handoff
	// commit record, with its commit certificate and everything a bundle needs. The block itself is pruned from the block store once a
	// later block commits, so this is the only durable copy.
	keyHandoffCheckpoint = []byte("handoff/checkpoint/")
	// keyHandoffEndorsement retains, per successor epoch, the certificate of the old epoch's suffix that carries the endorsement of the successor
	// trust-base entry (votesig.Config.UTBFinal, #1493). It is the second proof an activation needs and is kept apart from the checkpoint, which
	// holds the first.
	keyHandoffEndorsement = []byte("handoff/endorsement/")
	// keyHandoffCandidate retains the verified H3 assignment candidate by the
	// successor body it authorizes; it is committed-history input for the
	// derived EVM configuration, never a local schedule.
	keyHandoffCandidate = []byte("handoff/candidate/")
	// keyHandoffVRCandidate retains the canonical candidate v6 bytes of an admitted Freeze v5 (VR mode), whose v5 view is retained under
	// keyHandoffCandidate for the install, lifecycle and acknowledgement paths.
	keyHandoffVRCandidate = []byte("handoff/vrcandidate/")
	// keyHandoffReceipts retains the verified readiness receipts of a V3 successor body's members, by body identity: the evidence the
	// activation's proof envelope needs beside the body and the candidate.
	keyHandoffReceipts = []byte("handoff/receipts/")
)

func handoffMetadataKey(prefix, id []byte) []byte {
	key := make([]byte, 0, len(prefix)+len(id))
	key = append(key, prefix...)
	return append(key, id...)
}

func validHandoffBodySize(n int) bool   { return n > 0 && n <= 1<<20 }
func validHandoffBundleSize(n int) bool { return n > 0 && n <= 64<<20 }

// StoreHandoffBody retains a verified freeze companion so any root peer can
// later serve the successor body named by the committed control record.
func (db BoltDB) StoreHandoffBody(id, body []byte) error {
	if len(id) != 32 || !validHandoffBodySize(len(body)) {
		return ErrHandoffRecord
	}
	return db.updateBoundaryValue(bucketMetadata, handoffMetadataKey(keyHandoffBody, id), func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		key := handoffMetadataKey(keyHandoffBody, id)
		if existing := b.Get(key); existing != nil && !bytes.Equal(existing, body) {
			return ErrHandoffRecord
		}
		return b.Put(key, body)
	})
}

func (db BoltDB) HandoffBody(id []byte) ([]byte, error) {
	if len(id) != 32 {
		return nil, ErrHandoffRecord
	}
	var data []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		data = bytes.Clone(b.Get(handoffMetadataKey(keyHandoffBody, id)))
		return nil
	})
	return data, err
}

// StoreHandoffCandidate retains the verified H3 candidate preimage. Rewriting
// different bytes under the same body id is refused.
func (db BoltDB) StoreHandoffCandidate(id, candidate []byte) error {
	if len(id) != 32 || len(candidate) == 0 || len(candidate) > 1<<20 {
		return ErrHandoffRecord
	}
	return db.updateBoundaryValue(bucketMetadata, handoffMetadataKey(keyHandoffCandidate, id), func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		key := handoffMetadataKey(keyHandoffCandidate, id)
		if existing := b.Get(key); existing != nil && !bytes.Equal(existing, candidate) {
			return ErrHandoffRecord
		}
		return b.Put(key, candidate)
	})
}

func (db BoltDB) HandoffCandidate(id []byte) ([]byte, error) {
	if len(id) != 32 {
		return nil, ErrHandoffRecord
	}
	var data []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		data = bytes.Clone(b.Get(handoffMetadataKey(keyHandoffCandidate, id)))
		return nil
	})
	return data, err
}

// StoreHandoffReceipts retains the verified readiness receipts of a V3 successor body. Rewriting different bytes under the same body id
// is refused.
func (db BoltDB) StoreHandoffReceipts(id, receipts []byte) error {
	if len(id) != 32 || len(receipts) == 0 || len(receipts) > 1<<20 {
		return ErrHandoffRecord
	}
	return db.updateBoundaryValue(bucketMetadata, handoffMetadataKey(keyHandoffReceipts, id), func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		key := handoffMetadataKey(keyHandoffReceipts, id)
		if existing := b.Get(key); existing != nil && !bytes.Equal(existing, receipts) {
			return ErrHandoffRecord
		}
		return b.Put(key, receipts)
	})
}

func (db BoltDB) HandoffReceipts(id []byte) ([]byte, error) {
	if len(id) != 32 {
		return nil, ErrHandoffRecord
	}
	var data []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		final, err := finalizedFreeze(b, id)
		if err != nil {
			return err
		}
		if final != nil {
			data = final.Receipts
			return nil
		}
		data = bytes.Clone(b.Get(handoffMetadataKey(keyHandoffReceipts, id)))
		return nil
	})
	return data, err
}

// StoreHandoffCheckpoint retains the canonical checkpoint of the handoff into successor epoch `epoch`. The first copy is kept and a second
// store is a no-op, whatever it holds: a replayed commit can carry another valid signature subset of the same certificate, and refusing
// it would fail a commit over bytes that mean the same thing. What the store serves is therefore always the first copy.
func (db BoltDB) StoreHandoffCheckpoint(epoch uint64, data []byte) error {
	return db.updateRootBoundary(func(_ *bbolt.Tx, meta metadataBucket) error {
		return storeHandoffCheckpointTx(meta, epoch, data)
	})
}

func storeHandoffCheckpointTx(meta metadataBucket, epoch uint64, data []byte) error {
	if epoch < 2 || !validHandoffBundleSize(len(data)) {
		return ErrHandoffRecord
	}
	key := handoffMetadataKey(keyHandoffCheckpoint, binary.BigEndian.AppendUint64(nil, epoch))
	existing := meta.Get(key)
	checkpoint := data
	if existing != nil {
		checkpoint = existing // the first copy stays; a repeat only promotes what is still staged for it
	}
	// The output staged for the finalized branch is promoted with its checkpoint.
	var stored canonicalCheckpoint
	if err := types.Cbor.Unmarshal(checkpoint, &stored); err == nil && stored.Block != nil && stored.Block.CommitQc != nil &&
		stored.Block.CommitQc.LedgerCommitInfo != nil {
		if err := promoteHandoffOutput(meta, epoch, stored.Block.CommitQc.LedgerCommitInfo.Hash); err != nil {
			return err
		}
	}
	if existing != nil {
		return nil
	}
	return meta.Put(key, data)
}

// HandoffCheckpoint returns the retained canonical checkpoint of the successor epoch, or nil when none was captured.
func (db BoltDB) HandoffCheckpoint(epoch uint64) ([]byte, error) {
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], epoch)
	var data []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		data = bytes.Clone(b.Get(handoffMetadataKey(keyHandoffCheckpoint, number[:])))
		return nil
	})
	return data, err
}

// StoreHandoffEndorsement retains the endorsement certificate of the handoff into successor epoch `epoch`, in place of the one it holds. The caller has
// verified it, and keeps the first usable one (retainEndorsement): every later certificate of the suffix endorses the same entry.
func (db BoltDB) StoreHandoffEndorsement(epoch uint64, data []byte) error {
	if epoch < 2 || !validHandoffBundleSize(len(data)) {
		return ErrHandoffRecord
	}
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], epoch)
	return db.updateBoundaryValue(bucketMetadata, handoffMetadataKey(keyHandoffEndorsement, number[:]), func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		return b.Put(handoffMetadataKey(keyHandoffEndorsement, number[:]), data)
	})
}

// HandoffEndorsement returns the retained endorsement certificate of the successor epoch, or nil when there is none yet.
func (db BoltDB) HandoffEndorsement(epoch uint64) ([]byte, error) {
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], epoch)
	var data []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		data = bytes.Clone(b.Get(handoffMetadataKey(keyHandoffEndorsement, number[:])))
		return nil
	})
	return data, err
}

func (db BoltDB) StoreHandoffBundle(epoch uint64, data []byte) error {
	if epoch < 2 || !validHandoffBundleSize(len(data)) {
		return ErrHandoffRecord
	}
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], epoch)
	return db.updateBoundaryValue(bucketMetadata, handoffMetadataKey(keyHandoffProof, number[:]), func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		key := handoffMetadataKey(keyHandoffProof, number[:])
		if existing := b.Get(key); existing != nil && !bytes.Equal(existing, data) {
			return ErrHandoffRecord
		}
		return b.Put(key, data)
	})
}

func (db BoltDB) HandoffBundle(epoch uint64) ([]byte, error) {
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], epoch)
	var data []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		data = bytes.Clone(b.Get(handoffMetadataKey(keyHandoffProof, number[:])))
		return nil
	})
	return data, err
}

/*
Implementation of persistent storage for the BlockTree and SafetyModule using bbolt database.
*/
type BoltDB struct {
	// Set on a private value copy for one recovery root transaction.
	recoveryBranch []*ExecutedBlock
	db             *bbolt.DB
	signing        *bbolt.DB
	boundary       *bbolt.DB
	chainSession   bool
	batchSigning   bool
	replica        *replicaLifecycle
	// boundaryPrepared lets crash tests stop at the durable transaction's commit.
	boundaryPrepared func(*bbolt.Tx)
	// historyReclaimed lets crash tests interrupt before the replica commit.
	historyReclaimed func(*bbolt.Tx)
	// lastTC remembers the round of the stored TC for the bytes it was decoded from (LastTCRound); copies of the store share it
	lastTC *lastTCMemo
	// voteBlocks are the blocks the next recorded vote keeps; copies of the store share them
	voteBlocks *stagedVoteBlocks
	// roundTC is the timeout certificate the next recorded signature keeps; copies of the store share it
	roundTC *stagedRoundTC
}

// lastTCMemo is the round of the TC whose stored encoding is raw. It is a cache of a pure function of raw, so it can never be stale: a
// lookup compares the bytes now stored with raw and decodes again when they differ (a write, a delete, a write that failed).
type lastTCMemo struct {
	mu    sync.Mutex
	raw   []byte
	round uint64
}

// Versions 1–4 (including their split and cut-layout flags) belong to regen12.
const currentDBVersion uint64 = 5

// supportedDBVersion reports the store versions this executable reads: a plain store, one bound to a signing rule, a checkpoint follower
// and one whose signing state was transferred out. A store written by a newer executable is refused, never misinterpreted.
func supportedDBVersion(v uint64) bool {
	return v == currentDBVersion || v == boundDBVersion || v == checkpointFollowerDBVersion || v == signerTransferredDBVersion
}

// BoltOption configures a store opened by NewBoltStorage.
type BoltOption func(*bbolt.DB)

// WithNoSync opens the store without syncing each commit to disk (bbolt's NoSync). It is for throwaway
// stores only — test fixtures whose assertions are about consensus rather than durability: a crash can
// lose or corrupt any commit made this way. Production callers never pass it, and TestNewBoltStorage_Sync
// pins that a store opened without it syncs.
//
// Why it exists (#127): the consensus round path makes several synced commits per node per round
// before a vote is sent. On macOS a bbolt sync is F_FULLFSYNC — measured at ~115 ms mean with four
// stores committing concurrently, against ~4 ms in Linux on the same machine — so the four-node test
// fixtures ran rounds of 500–600 ms instead of ~100 ms and ran out of their Linux-calibrated budgets.
func WithNoSync() BoltOption { return func(db *bbolt.DB) { db.NoSync = true } }

func NewBoltStorage(file string, opts ...BoltOption) (BoltDB, error) {
	return newBoltStorage(file, nil, opts...)
}

func newBoltStorage(file string, retainedSigningID []byte, opts ...BoltOption) (db BoltDB, err error) {
	options := &bbolt.Options{Timeout: 3 * time.Second}
	_, err = os.Stat(file)
	newDB := errors.Is(err, fs.ErrNotExist)
	if retainedSigningID != nil {
		newDB = false
	}
	if !newDB {
		options.OpenFile = openWithSigningExtent
	}
	if newDB {
		if err := checkUnboundSigningFile(file); err != nil {
			return db, err
		}
	}

	db.lastTC, db.voteBlocks, db.roundTC = &lastTCMemo{}, newStagedVoteBlocks(), &stagedRoundTC{}
	db.db, err = bbolt.Open(file, 0600, options)
	if err != nil {
		return db, fmt.Errorf("open database: %w", err)
	}
	for _, opt := range opts {
		opt(db.db)
	}
	defer func() {
		if err != nil {
			_ = db.Close()
			db = BoltDB{}
		}
	}()

	if newDB {
		if err := db.db.Update(initBuckets); err != nil {
			return db, fmt.Errorf("initializing new database: %w", err)
		}
		return db, nil
	}

	ver, err := db.getVersion()
	if err != nil {
		return db, fmt.Errorf("reading database version: %w", err)
	}
	if !supportedDBVersion(ver &^ rootVersionBits) {
		return db, fmt.Errorf("unsupported root database version %d (fresh genesis format starts at %d)", ver, currentDBVersion)
	}
	if _, err := db.CheckpointFollowerEntry(); err != nil {
		return db, fmt.Errorf("reading checkpoint follower marker: %w", err)
	}
	if retainedSigningID != nil {
		if err := db.requireRetainedSigningID(ver, retainedSigningID); err != nil {
			return db, err
		}
	}
	if err := db.openSigning(ver, false, 3*time.Second); err != nil {
		return db, fmt.Errorf("opening signing store: %w", err)
	}
	if err := db.openChain(ver, false, 3*time.Second); err != nil {
		return db, err
	}
	return db, nil
}

// initBuckets creates the bucket layout and writes the current version marker
// into a fresh bbolt database.
func initBuckets(tx *bbolt.Tx) error {
	if _, err := tx.CreateBucket(bucketBlocks); err != nil {
		return fmt.Errorf("creating bucket for blocks: %w", err)
	}
	if _, err := tx.CreateBucket(bucketCertificates); err != nil {
		return fmt.Errorf("creating bucket for certificates: %w", err)
	}
	if _, err := tx.CreateBucket(bucketVotes); err != nil {
		return fmt.Errorf("creating bucket for votes: %w", err)
	}
	b, err := tx.CreateBucket(bucketSafety)
	if err != nil {
		return fmt.Errorf("creating bucket for safety: %w", err)
	}
	if err := writeUint64(b, keyHighestQc, rctypes.GenesisRootRound); err != nil {
		return fmt.Errorf("storing highest QC round: %w", err)
	}
	if err := writeUint64(b, keyHighestVoted, rctypes.GenesisRootRound); err != nil {
		return fmt.Errorf("storing highest voted round: %w", err)
	}
	if err := b.Put(keyProposalRecord, []byte{freshProposalRecord}); err != nil {
		return fmt.Errorf("initializing proposal signing record: %w", err)
	}
	if _, err := tx.CreateBucket(bucketMetadata); err != nil {
		return fmt.Errorf("creating bucket for metadata: %w", err)
	}
	return setVersion(tx, currentDBVersion)
}

func (db BoltDB) Close() error {
	if db.replica != nil {
		db.replica.Lock()
		defer db.replica.Unlock()
		if db.replica.closed {
			return db.replica.closeErr
		}
		db.replica.closed = true
		db.replica.closeErr = db.close()
		return db.replica.closeErr
	}
	return db.close()
}

func (db BoltDB) close() error {
	if db.signing == nil {
		return db.db.Close()
	}
	result := db.signing.Close()
	if db.boundary != nil {
		if db.chainSession {
			result = errors.Join(result, db.db.Sync())
			dir, err := os.Open(filepath.Dir(db.db.Path()))
			if err == nil {
				err = errors.Join(dir.Sync(), dir.Close())
			}
			result = errors.Join(result, err)
			if result == nil {
				result = db.finishChainSession()
			}
		}
		result = errors.Join(result, db.boundary.Close())
	}
	return errors.Join(result, db.db.Close())
}

var errNoBlocksBucket = errors.New("blocks bucket not found")

/*
LoadBlocks returns all the blocks in the database.
The list is sorted in descending order of round number.
*/
func (db BoltDB) LoadBlocks() (blocks []*ExecutedBlock, err error) {
	return blocks, db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketBlocks)
		if b == nil {
			return errNoBlocksBucket
		}

		c := b.Cursor()
		for k, v := c.Last(); k != nil; k, v = c.Prev() {
			var b ExecutedBlock
			if err := types.Cbor.Unmarshal(v, &b); err != nil {
				return fmt.Errorf("loading block %x: %w", k, err)
			}
			blocks = append(blocks, &b)
		}
		return nil
	})
}

// ReadCommittedRoot reads the first retained block. Block commits prune
// all earlier entries, leaving this root followed by uncommitted descendants.
func (db BoltDB) ReadCommittedRoot(ctx context.Context) (root *ExecutedBlock, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := tx.Bucket(bucketBlocks)
		if b == nil {
			return errNoBlocksBucket
		}
		_, raw := b.Cursor().First()
		if raw == nil {
			return nil
		}
		root = new(ExecutedBlock)
		if err := types.Cbor.Unmarshal(raw, root); err != nil {
			return fmt.Errorf("load committed root: %w", err)
		}
		return ctx.Err()
	})
	return root, err
}

/*
WriteBlock stores "block" into database. If "root" is "true" older
blocks (based on round number) will be deleted.
*/
func (db BoltDB) WriteBlock(block *ExecutedBlock, root bool) error {
	data, err := types.Cbor.Marshal(block)
	if err != nil {
		return fmt.Errorf("serializing block: %w", err)
	}

	write := func(tx *bbolt.Tx) error { return writeBlockTx(tx, block, data, root) }
	if root {
		return db.updateRootBoundary(func(tx *bbolt.Tx, meta metadataBucket) error {
			if err := retainQualityPairs(meta, block); err != nil {
				return err
			}
			return write(tx)
		})
	}
	return db.writeReplicaBlock(block, write)
}

// WriteRootReplay writes the root and the replay position in one transaction: a crash leaves either both or neither, so a restart can never
// report a head that was reached over unexecuted rounds as continuously replayed.
func (db BoltDB) WriteRootReplay(block *ExecutedBlock, below uint64) error {
	data, err := types.Cbor.Marshal(block)
	if err != nil {
		return fmt.Errorf("serializing block: %w", err)
	}
	return db.updateRootBoundary(func(tx *bbolt.Tx, meta metadataBucket) error {
		if err := retainQualityPairs(meta, block); err != nil {
			return err
		}
		return writeRootReplayTx(tx, meta, block, data, below)
	})
}

func writeRootReplayTx(tx *bbolt.Tx, meta metadataBucket, block *ExecutedBlock, data []byte, below uint64) error {
	// Read the previous epoch before writeBlockTx prunes the head at below.
	belowEpoch := rootBlockEpochTx(tx, below)
	if err := writeBlockTx(tx, block, data, true); err != nil {
		return err
	}
	return mergeReplayGapTx(tx, meta, belowEpoch, below, block.GetRound())
}

// writeBlockTx is WriteBlock inside an open transaction, with the block already serialized.
func writeBlockTx(tx *bbolt.Tx, block *ExecutedBlock, data []byte, root bool) error {
	key := binary.BigEndian.AppendUint64(make([]byte, 0, 8), block.GetRound())
	b := tx.Bucket(bucketBlocks)
	if b == nil {
		return errNoBlocksBucket
	}
	if len(block.witnesses) != 0 {
		var meta metadataBucket = tx.Bucket(bucketMetadata)
		if changes := tx.Bucket(bucketBoundaryChanges); changes != nil {
			meta = trackedMetadata{Bucket: tx.Bucket(bucketMetadata), changes: changes}
		}
		for hash, raw := range block.witnesses {
			if err := putWitness(meta, hash, raw); err != nil {
				return err
			}
		}
	}
	if err := b.Put(key, data); err != nil {
		return fmt.Errorf("storing block: %w", err)
	}

	if !root {
		return nil
	}
	if block.CommitQc == nil && !isEpochAnchorRoot(block) {
		return errors.New("root block must have commit QC")
	}
	if isEpochAnchorRoot(block) {
		// A handoff proof may arrive after the old chain has advanced beyond
		// the fixed successor start. None of that old suffix belongs under
		// the new anchor, regardless of its numerical round.
		var oldKeys [][]byte
		c := b.Cursor()
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			if !bytes.Equal(k, key) {
				oldKeys = append(oldKeys, bytes.Clone(k))
			}
		}
		for _, oldKey := range oldKeys {
			if err := b.Delete(oldKey); err != nil {
				return fmt.Errorf("delete old epoch block %x: %w", oldKey, err)
			}
		}
		return nil
	}

	// we do not keep history so anything older than the root can be deleted
	c := b.Cursor()
	if k, _ := c.Seek(key); !bytes.Equal(k, key) {
		return fmt.Errorf("seeking %x but landed on %x", key, k)
	}
	for k, _ := c.Prev(); k != nil; k, _ = c.Prev() {
		if err := c.Delete(); err != nil {
			return fmt.Errorf("delete key %x: %w", k, err)
		}
	}
	// Above the root only its descendants remain, as in the block tree, which prunes by ancestry: a sibling fork with a higher round
	// number than the new root has lost its ancestor to the loop above, and a store that kept it would not load at the next start
	// ("cannot add block for round N, parent block M not found"). Keys ascend with the round and a parent's round is below its
	// child's, so one pass decides each block after its parent.
	reachable := map[uint64]struct{}{block.GetRound(): {}}
	var abandoned [][]byte
	c = b.Cursor()
	for k, v := c.Seek(key); k != nil; k, v = c.Next() {
		if bytes.Equal(k, key) {
			continue
		}
		var stored ExecutedBlock
		if err := types.Cbor.Unmarshal(v, &stored); err != nil {
			return fmt.Errorf("reading block %x above the new root: %w", k, err)
		}
		if _, ok := reachable[stored.GetParentRound()]; ok {
			reachable[stored.GetRound()] = struct{}{}
		} else {
			abandoned = append(abandoned, bytes.Clone(k))
		}
	}
	for _, k := range abandoned {
		if err := b.Delete(k); err != nil {
			return fmt.Errorf("delete abandoned block %x: %w", k, err)
		}
	}
	return nil
}

var errNoCertificatesBucket = errors.New("certificates bucket not found")

// WriteTC stores the timeout certificate as the last one. The block of the certificate's round is kept: the round can still get its QC.
func (db BoltDB) WriteTC(tc *rctypes.TimeoutCert) error {
	data, err := types.Cbor.Marshal(tc)
	if err != nil {
		return fmt.Errorf("serializing TimeoutCert: %w", err)
	}
	return db.updateChain(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketCertificates)
		if b == nil {
			return errNoCertificatesBucket
		}
		return b.Put(keyTimeoutCert, data)
	})
}

func (db BoltDB) ReadLastTC() (tc *rctypes.TimeoutCert, _ error) {
	// we currently only keep the latest TC, stored to [bucketCertificates -> keyTimeoutCert]
	return tc, db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketCertificates)
		if b == nil {
			return errNoCertificatesBucket
		}
		if k, v := b.Cursor().Seek(keyTimeoutCert); bytes.Equal(k, keyTimeoutCert) {
			return types.Cbor.Unmarshal(v, &tc)
		}
		return nil
	})
}

// LastTCRound is the round of the stored TC (ok false when none is stored), the same as ReadLastTC().GetRound(). Every timeout message carries
// a TC and ProcessTc asks this for each one: the stored certificate is read every time, but decoded only when its bytes differ from the ones
// decoded last time (at 128 roots decoding it was about 40% of the handling of a retransmitted timeout vote, #982).
func (db BoltDB) LastTCRound() (round uint64, ok bool, _ error) {
	return round, ok, db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketCertificates)
		if b == nil {
			return errNoCertificatesBucket
		}
		k, v := b.Cursor().Seek(keyTimeoutCert)
		if !bytes.Equal(k, keyTimeoutCert) {
			return nil
		}
		if m := db.lastTC; m != nil {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.raw != nil && bytes.Equal(m.raw, v) {
				round, ok = m.round, true
				return nil
			}
		}
		var tc *rctypes.TimeoutCert
		if err := types.Cbor.Unmarshal(v, &tc); err != nil {
			return err
		}
		if tc == nil {
			return nil
		}
		round, ok = tc.GetRound(), true
		if m := db.lastTC; m != nil {
			m.raw, m.round = bytes.Clone(v), round // v is valid only inside the transaction
		}
		return nil
	})
}

var errNoVoteBucket = errors.New("vote bucket not found")

const (
	Unknown VoteType = iota
	VoteMsg
	TimeoutVoteMsg
)

type VoteType uint8

type VoteStore struct {
	VoteType VoteType
	VoteMsg  types.RawCBOR
}

func (db BoltDB) WriteVote(vote any) (err error) {
	voteInfo := VoteStore{}
	var kind DecisionKind
	var epoch, round uint64
	switch v := vote.(type) {
	case *abdrc.VoteMsg:
		voteInfo.VoteType, kind = VoteMsg, DecisionVote
		if v.VoteInfo != nil {
			epoch, round = v.VoteInfo.Epoch, v.VoteInfo.RoundNumber
		}
	case abdrc.VoteMsg:
		voteInfo.VoteType, kind = VoteMsg, DecisionVote
		if v.VoteInfo != nil {
			epoch, round = v.VoteInfo.Epoch, v.VoteInfo.RoundNumber
		}
	case *abdrc.TimeoutMsg:
		voteInfo.VoteType, kind = TimeoutVoteMsg, DecisionTimeout
		if v.Timeout != nil {
			epoch, round = v.Timeout.Epoch, v.Timeout.Round
		}
	case abdrc.TimeoutMsg:
		voteInfo.VoteType, kind = TimeoutVoteMsg, DecisionTimeout
		if v.Timeout != nil {
			epoch, round = v.Timeout.Epoch, v.Timeout.Round
		}
	default:
		return fmt.Errorf("unknown vote type %T", vote)
	}

	if voteInfo.VoteMsg, err = types.Cbor.Marshal(vote); err != nil {
		return fmt.Errorf("vote message serialization failed: %w", err)
	}
	stored, err := db.lastVoteIsRecordedDecision(kind, epoch, round, voteInfo.VoteType, voteInfo.VoteMsg)
	if err != nil {
		return err
	}
	if stored {
		return nil
	}

	encoded, err := types.Cbor.Marshal(voteInfo)
	if err != nil {
		return fmt.Errorf("vote info serialization failed: %w", err)
	}
	return db.updateSigning(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketVotes)
		if b == nil {
			return errNoVoteBucket
		}
		return b.Put(keyVote, encoded)
	})
}

// lastVoteIsRecordedDecision reports whether the stored last vote is already this vote: the decision recorded for (kind, epoch, round) has
// exactly these message bytes, and the stored last vote is that recorded message (RecordSignedDecisionWithRounds stores both in one
// transaction). Then a WriteVote of it writes nothing again. Any difference, or no decision, is a write.
func (db BoltDB) lastVoteIsRecordedDecision(kind DecisionKind, epoch, round uint64, voteType VoteType, msg []byte) (bool, error) {
	var same bool
	err := db.signingDB().View(func(tx *bbolt.Tx) error {
		decisions, votes := tx.Bucket(bucketDecisions), tx.Bucket(bucketVotes)
		if decisions == nil || votes == nil {
			return nil
		}
		v := decisions.Get(decisionKey(kind, epoch, round))
		last := votes.Get(keyVote)
		if v == nil || last == nil {
			return nil
		}
		_, recorded, err := splitDecisionValue(v)
		if err != nil {
			return err
		}
		var stored VoteStore
		if err := types.Cbor.Unmarshal(last, &stored); err != nil {
			return fmt.Errorf("deserializing vote info: %w", err)
		}
		same = stored.VoteType == voteType && bytes.Equal(stored.VoteMsg, recorded) && bytes.Equal(msg, recorded)
		return nil
	})
	return same, err
}

// ErrCorruptVote is a retained last vote that is present and does not decode. It is a state this store read and refused, not an I/O error.
var ErrCorruptVote = errors.New("the retained last vote cannot be decoded")

// ErrNoLastVote is ReadLastVote of a store that never wrote one: nothing retained, which is not an error of the store.
var ErrNoLastVote = errors.New("no last vote recorded")

func (db BoltDB) ReadLastVote() (msg any, err error) {
	return msg, db.signingDB().View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketVotes)
		if b == nil {
			return fmt.Errorf("%w: %w", ErrNoLastVote, errNoVoteBucket)
		}

		voteInfo := VoteStore{}
		if k, v := b.Cursor().Seek(keyVote); bytes.Equal(k, keyVote) {
			if err := types.Cbor.Unmarshal(v, &voteInfo); err != nil {
				return fmt.Errorf("%w: %w", ErrCorruptVote, err)
			}
		} else {
			return nil
		}

		switch voteInfo.VoteType {
		case VoteMsg:
			msg = &abdrc.VoteMsg{}
		case TimeoutVoteMsg:
			msg = &abdrc.TimeoutMsg{}
		default:
			return fmt.Errorf("%w: unsupported vote kind %d", ErrCorruptVote, voteInfo.VoteType)
		}
		if err := types.Cbor.Unmarshal(voteInfo.VoteMsg, msg); err != nil {
			return fmt.Errorf("%w: %w (%T)", ErrCorruptVote, err, msg)
		}
		return nil
	})
}

var errNoSafetyBucket = errors.New("safety module bucket not found")

// SafetySnapshot is the persisted safety frontier read from one database view.
// It is a storage snapshot only; it does not certify global freshness or authority.
// Vote and recovery serialization remain separate concerns for the callers.
type SafetySnapshot struct {
	HighestQCRound    uint64
	HighestVotedRound uint64
}

// ReadSafetySnapshot returns both persisted safety rounds from one coherent read
// transaction. It returns an error for any unavailable or malformed field rather
// than substituting a genesis value.
func (db BoltDB) ReadSafetySnapshot() (snapshot SafetySnapshot, err error) {
	if db.db == nil {
		return snapshot, errors.New("database is uninitialized")
	}

	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return errNoSafetyBucket
		}

		highestQC, err := readUint64(b, keyHighestQc)
		if err != nil {
			return fmt.Errorf("reading highest QC round: %w", err)
		}
		highestVoted, err := readUint64(b, keyHighestVoted)
		if err != nil {
			return fmt.Errorf("reading highest voted round: %w", err)
		}
		snapshot = SafetySnapshot{
			HighestQCRound:    highestQC,
			HighestVotedRound: highestVoted,
		}
		return nil
	})
	if err != nil {
		return SafetySnapshot{}, err
	}
	return snapshot, nil
}

func (db BoltDB) GetHighestVotedRound() (uint64, error) {
	snapshot, err := db.ReadSafetySnapshot()
	return snapshot.HighestVotedRound, err
}

func (db BoltDB) SetHighestVotedRound(round uint64) error {
	return db.updateSigning(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return errNoSafetyBucket
		}
		hVR, err := readUint64(b, keyHighestVoted)
		if err != nil {
			return err
		}
		if err := db.keepRoundTC(b, round, hVR); err != nil {
			return err
		}
		return writeUint64(b, keyHighestVoted, max(round, hVR))
	})
}

func (db BoltDB) GetHighestQcRound() (uint64, error) {
	snapshot, err := db.ReadSafetySnapshot()
	return snapshot.HighestQCRound, err
}

func (db BoltDB) SetHighestQcRound(qcRound, votedRound uint64) error {
	err := db.updateSigning(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return errNoSafetyBucket
		}
		hQC, err := readUint64(b, keyHighestQc)
		if err != nil {
			return err
		}
		hVR, err := readUint64(b, keyHighestVoted)
		if err != nil {
			return err
		}
		if err := db.keepVoteBlocks(tx, votedRound); err != nil {
			return err
		}
		if err := db.keepRoundTC(b, votedRound, hVR); err != nil {
			return err
		}
		/* should we return error when attempting to set earlier round? ie
		if hQC < qcRound {
			return fmt.Errorf("attempt to reset QC round back - stored %d, proposed new %d", hQC, qcRound)
		}*/

		if err = writeUint64(b, keyHighestQc, max(qcRound, hQC)); err != nil {
			return err
		}
		return writeUint64(b, keyHighestVoted, max(votedRound, hVR))
	})
	if err == nil {
		db.voteBlocks.release()
	}
	return err
}

// InstallEpochAnchorSafety crosses one epoch at a time. An old or skipped
// anchor cannot lower the lock or clear votes and timeouts.
func (db BoltDB) InstallEpochAnchorSafety(a *rctypes.EpochAnchor) error {
	if err := a.IsValid(); err != nil {
		return err
	}
	if err := db.updateRootBoundary(func(tx *bbolt.Tx, _ metadataBucket) error { return installEpochAnchorSafetyTx(tx, a) }); err != nil {
		return err
	}
	return db.applySigningEpoch(a)
}

func installEpochAnchorSafetyTx(tx *bbolt.Tx, a *rctypes.EpochAnchor) error {
	if err := a.IsValid(); err != nil {
		return err
	}
	installed, err := readEpochAnchorTx(tx)
	if err != nil {
		return err
	}
	if sameEpochAnchor(installed, a) {
		return nil
	}
	if installed != nil && (installed.Epoch == ^uint64(0) || a.Epoch != installed.Epoch+1 || a.Slot <= installed.Slot) {
		return rctypes.ErrEpochAnchor
	}
	encoded, err := types.Cbor.Marshal(a)
	if err != nil {
		return err
	}
	safety := tx.Bucket(bucketSafety)
	if err := safety.Put(keyEpochAnchor, encoded); err != nil {
		return err
	}
	if err := writeUint64(safety, keyHighestVoted, a.Slot); err != nil {
		return err
	}
	if err := writeUint64(safety, keyHighestQc, a.Slot); err != nil {
		return err
	}
	if err := safety.Delete(keyRoundTC); err != nil {
		return err
	}
	if err := tx.Bucket(bucketVotes).Delete(keyVote); err != nil {
		return err
	}
	for _, name := range [][]byte{bucketVoteBlocks, bucketVoteWitnesses} {
		if tx.Bucket(name) != nil {
			if err := tx.DeleteBucket(name); err != nil {
				return err
			}
		}
	}
	if certs := tx.Bucket(bucketCertificates); certs != nil {
		return certs.Delete(keyTimeoutCert)
	}
	return nil
}

// InstallEpochAnchorRoot atomically persists the successor root and its safety
// record so restart sees either the prior epoch or the complete anchor. owed,
// when set, is what the install passes over: it is owed to the observer in the
// same transaction (see AnchorOwed).
func (db BoltDB) InstallEpochAnchorRoot(block *ExecutedBlock, a *rctypes.EpochAnchor, owed *AnchorOwed) error {
	if err := db.installEpochAnchorRootWithFault(block, a, owed, nil); err != nil {
		return err
	}
	return db.applySigningEpoch(a)
}

func (db BoltDB) installEpochAnchorRootWithFault(block *ExecutedBlock, a *rctypes.EpochAnchor, owed *AnchorOwed, afterWrite func(string) error) error {
	if block == nil || block.BlockData == nil || a == nil || a.IsValid() != nil ||
		!isEpochAnchorRoot(block) || block.BlockData.Round != a.Slot || block.BlockData.Epoch != a.Epoch ||
		!bytes.Equal(block.BlockData.Anchor.GenesisID, a.GenesisID) || !bytes.Equal(block.BlockData.Anchor.StateRoot, a.StateRoot) {
		return rctypes.ErrEpochAnchor
	}
	data, err := types.Cbor.Marshal(block)
	if err != nil {
		return fmt.Errorf("serializing epoch anchor root: %w", err)
	}
	key := binary.BigEndian.AppendUint64(make([]byte, 0, 8), block.GetRound())
	anchorData, err := types.Cbor.Marshal(a)
	if err != nil {
		return err
	}
	step := func(name string) error {
		if afterWrite == nil {
			return nil
		}
		return afterWrite(name)
	}
	return db.updateRootBoundary(func(tx *bbolt.Tx, meta metadataBucket) error {
		if err := retainQualityPairs(meta, block); err != nil {
			return err
		}
		blocks := tx.Bucket(bucketBlocks)
		safety := tx.Bucket(bucketSafety)
		votes := tx.Bucket(bucketVotes)
		certificates := tx.Bucket(bucketCertificates)
		if blocks == nil || safety == nil || votes == nil || certificates == nil {
			return errNoSafetyBucket
		}
		installed := safety.Get(keyEpochAnchor)
		advance := installed == nil
		if installed != nil {
			var prior rctypes.EpochAnchor
			if err := types.Cbor.Unmarshal(installed, &prior); err != nil {
				return err
			}
			if !sameEpochAnchor(&prior, a) {
				if prior.Epoch == ^uint64(0) || a.Epoch != prior.Epoch+1 || a.Slot <= prior.Slot {
					return rctypes.ErrEpochAnchor
				}
				advance = true
			}
		}
		if err := blocks.Put(key, data); err != nil {
			return err
		}
		if err := step("root-put"); err != nil {
			return err
		}
		var oldKeys [][]byte
		cursor := blocks.Cursor()
		for k, _ := cursor.First(); k != nil; k, _ = cursor.Next() {
			if !bytes.Equal(k, key) {
				oldKeys = append(oldKeys, bytes.Clone(k))
			}
		}
		for i, oldKey := range oldKeys {
			if err := blocks.Delete(oldKey); err != nil {
				return err
			}
			if err := step(fmt.Sprintf("old-block-delete-%d", i)); err != nil {
				return err
			}
		}
		if advance {
			if err := safety.Put(keyEpochAnchor, anchorData); err != nil {
				return err
			}
			if err := step("safety-anchor"); err != nil {
				return err
			}
			if err := writeUint64(safety, keyHighestVoted, a.Slot); err != nil {
				return err
			}
			if err := step("highest-voted"); err != nil {
				return err
			}
			if err := writeUint64(safety, keyHighestQc, a.Slot); err != nil {
				return err
			}
			if err := step("highest-qc"); err != nil {
				return err
			}
			if err := votes.Delete(keyVote); err != nil {
				return err
			}
			if err := step("vote-delete"); err != nil {
				return err
			}
			if err := certificates.Delete(keyTimeoutCert); err != nil {
				return err
			}
			if err := step("timeout-delete"); err != nil {
				return err
			}
		}
		return oweAnchorTx(tx, meta, owed, installed == nil, a.Epoch)
	})
}

func sameEpochAnchor(a, b *rctypes.EpochAnchor) bool {
	return a != nil && b != nil && a.Epoch == b.Epoch && a.Slot == b.Slot &&
		bytes.Equal(a.GenesisID, b.GenesisID) && bytes.Equal(a.StateRoot, b.StateRoot)
}

func (db BoltDB) ReadEpochAnchorSafety() (a *rctypes.EpochAnchor, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		a, err = readEpochAnchorTx(tx)
		return err
	})
	return a, err
}

func readEpochAnchorTx(tx *bbolt.Tx) (*rctypes.EpochAnchor, error) {
	bucket := tx.Bucket(bucketSafety)
	if bucket == nil {
		return nil, errNoSafetyBucket
	}
	var a *rctypes.EpochAnchor
	if data := bucket.Get(keyEpochAnchor); data != nil {
		if err := types.Cbor.Unmarshal(data, &a); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (db BoltDB) getVersion() (ver uint64, _ error) {
	return ver, db.db.View(func(tx *bbolt.Tx) (err error) {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return errors.New("metadata bucket not found")
		}
		ver, err = readUint64(b, keyDbVersion)
		return err
	})
}

func setVersion(tx *bbolt.Tx, version uint64) error {
	b := tx.Bucket(bucketMetadata)
	if b == nil {
		return errors.New("metadata bucket not found")
	}
	return writeDBVersion(b, version)
}

func writeDBVersion(b metadataBucket, version uint64) error {
	if b.Get(keySigningStore) != nil {
		version |= splitSigningVersionBit
	}
	if b.Get(keyChainID) != nil {
		version |= splitChainVersionBit
	}
	return writeUint64(b, keyDbVersion, version)
}

func readUint64(b metadataBucket, key []byte) (uint64, error) {
	v := b.Get(key)
	if v == nil {
		return 0, fmt.Errorf("key %x not found", key)
	}
	if len(v) != 8 {
		return 0, fmt.Errorf("expected value of the %x to be 8 bytes, got %d", key, len(v))
	}
	return binary.BigEndian.Uint64(v), nil
}

func writeUint64(b metadataBucket, key []byte, value uint64) error {
	return b.Put(key, binary.BigEndian.AppendUint64(nil, value))
}

// NetworkProfile is the root network profile this store was started under, or found=false for a store that never recorded one (a store of
// a root that ran before the profile was pinned, or one that holds nothing yet).
func (db BoltDB) NetworkProfile() (profile uint64, found bool, _ error) {
	return profile, found, db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return errors.New("metadata bucket not found")
		}
		if b.Get(keyNetworkProf) == nil {
			return nil
		}
		v, err := readUint64(b, keyNetworkProf)
		profile, found = v, err == nil
		return err
	})
}

// SetNetworkProfile records the profile of a store that holds no blocks yet; once recorded it is never changed.
func (db BoltDB) SetNetworkProfile(profile uint64) error {
	return db.updateBoundaryValue(bucketMetadata, keyNetworkProf, func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return errors.New("metadata bucket not found")
		}
		if b.Get(keyNetworkProf) != nil {
			if v, err := readUint64(b, keyNetworkProf); err != nil || v != profile {
				return ErrNetworkProfile
			}
			return nil
		}
		return writeUint64(b, keyNetworkProf, profile)
	})
}

// StoreHandoffVRCandidate retains the canonical candidate v6 of an admitted Freeze v5 by its successor body id. Rewriting different bytes
// under the same body id is refused.
func (db BoltDB) StoreHandoffVRCandidate(id, candidate []byte) error {
	if len(id) != 32 || len(candidate) == 0 || len(candidate) > 1<<20 {
		return ErrHandoffRecord
	}
	return db.updateBoundaryValue(bucketMetadata, handoffMetadataKey(keyHandoffVRCandidate, id), func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		key := handoffMetadataKey(keyHandoffVRCandidate, id)
		if existing := b.Get(key); existing != nil && !bytes.Equal(existing, candidate) {
			return ErrHandoffRecord
		}
		return b.Put(key, candidate)
	})
}

// HandoffVRCandidate is the retained candidate v6 of a successor body, nil when none is retained.
func (db BoltDB) HandoffVRCandidate(id []byte) ([]byte, error) {
	if len(id) != 32 {
		return nil, ErrHandoffRecord
	}
	var data []byte
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return ErrHandoffRecord
		}
		data = bytes.Clone(b.Get(handoffMetadataKey(keyHandoffVRCandidate, id)))
		return nil
	})
	return data, err
}

// OpenBoltStorageReadOnly opens an existing offline root database for inspection.
// It never initializes the schema or takes a writer lock.
func OpenBoltStorageReadOnly(file string) (BoltDB, error) {
	return OpenBoltStorageReadOnlyContext(context.Background(), file)
}

// OpenBoltStorageReadOnlyContext limits lock acquisition by the scan deadline.
func OpenBoltStorageReadOnlyContext(ctx context.Context, file string) (BoltDB, error) {
	if err := ctx.Err(); err != nil {
		return BoltDB{}, err
	}
	wait := 3 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(deadline))
		if wait <= 0 {
			return BoltDB{}, context.DeadlineExceeded
		}
	}
	db, version, err := openBoltMainReadOnly(file, wait)
	if err != nil {
		return BoltDB{}, err
	}
	if err := ctx.Err(); err != nil {
		_ = db.Close()
		return BoltDB{}, err
	}
	if err := db.openSigning(version, true, wait); err != nil {
		return BoltDB{}, errors.Join(err, db.Close())
	}
	if err := db.openChain(version, true, wait); err != nil {
		return BoltDB{}, errors.Join(err, db.Close())
	}
	return db, nil
}

func openBoltMainReadOnly(file string, wait time.Duration) (BoltDB, uint64, error) {
	raw, err := bbolt.Open(file, 0400, &bbolt.Options{ReadOnly: true, Timeout: wait, OpenFile: openWithSigningExtent})
	if err != nil {
		return BoltDB{}, 0, err
	}
	db := BoltDB{db: raw, lastTC: &lastTCMemo{}}
	version, err := db.getVersion()
	if err != nil || !supportedDBVersion(version&^rootVersionBits) {
		_ = raw.Close()
		return BoltDB{}, 0, errors.Join(fmt.Errorf("unsupported root database version %d", version), err)
	}
	return db, version, nil
}

// DecodeHandoffCheckpoint decodes the bytes returned by HandoffCheckpoint.
// The caller authenticates its commit and state root before using it.
func DecodeHandoffCheckpoint(raw []byte) (*abdrc.CommittedBlock, error) {
	var cp canonicalCheckpoint
	if err := types.Cbor.Unmarshal(raw, &cp); err != nil {
		return nil, err
	}
	return cp.Block, nil
}
