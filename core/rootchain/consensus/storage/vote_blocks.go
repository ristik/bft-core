package storage

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sync"

	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// bucketVoteBlocks, in the signing database, holds the blocks this root voted for since its last synced head, by round, together with their
// ancestors above that head. A vote and its block are written in one transaction, so a vote never leaves without them. A voted block carries
// the certificate of its parent, which is the certificate of the lock the vote takes. The rows are a source for recovery and no authority: a
// start verifies and executes them as it does a reply of another root.
var bucketVoteBlocks = []byte("vote-blocks")

// maxUnsyncedRounds bounds the distance between the committed head and the synced one, and with it the voted blocks a root keeps and
// replays. A chain that retains control cuts syncs its head earlier, for its pending history.
const maxUnsyncedRounds = 1024

// Without commits the synced head stays where it is and the voted blocks pile up, so their number and their size (as encoded) have a limit too.
// At the limit the rows go that neither the vote's block nor the lock descends from. If that is not enough, the rows stay as they are and
// later votes keep nothing until the next commit, which syncs its head: the path to the lock is of use only as a whole. A lock taken
// meanwhile depends, after an unclean stop, on the other roots. No vote waits for any of this.
const (
	maxVoteRows  = 2 * maxUnsyncedRounds
	maxVoteBytes = 2 * maxVoteBlock
	maxVoteBlock = abdrc.MaxProposalFrame // no accepted block is larger
)

// VoteBranch lists a block and its ancestors. A store that keeps nothing for a vote does not call it.
type VoteBranch func(synced uint64, limit int) ([]*rctypes.BlockData, error)

// VoteBlockStore keeps the blocks of a root's votes with its signing records.
type VoteBlockStore interface {
	// StageVoteBlocks takes from branch the block about to be voted for and its ancestors above the synced head, newest first and at most limit
	// of them. The write that records the vote for that round writes those it lacks. Nothing is written until then. lock is the root's lock
	// before the vote, that of its signer journal included.
	StageVoteBlocks(branch VoteBranch, lock uint64, log *slog.Logger) error
	// VoteBlocks returns the kept blocks of the epoch that can be read, by round.
	VoteBlocks(epoch uint64) (map[uint64]*rctypes.BlockData, error)
	// SyncedRound is the round of the committed head an unclean stop leaves. Of a store that syncs every write it is above every round.
	SyncedRound() (uint64, error)
}

// packVoteBlock compresses the row: every validator's certification request repeats the input record and the node identifiers, so a busy block
// shrinks to little more than its signatures. The size of the block comes first: it is what the limits count and what reading it may take.
func packVoteBlock(block *rctypes.BlockData) ([]byte, error) {
	data, err := types.Cbor.Marshal(block)
	if err != nil {
		return nil, err
	}
	out := bytes.NewBuffer(binary.BigEndian.AppendUint32(nil, uint32(len(data))))
	w, err := flate.NewWriter(out, flate.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	err = w.Close()
	return out.Bytes(), err
}

func voteBlockSize(row []byte) int {
	if len(row) < 4 {
		return 0
	}
	return int(binary.BigEndian.Uint32(row))
}

// unpackVoteBlock is the block of the row, nil if the row cannot be read or holds another round's or epoch's block: such a row is a missing one.
func unpackVoteBlock(key, row []byte, epoch uint64) *rctypes.BlockData {
	size := voteBlockSize(row)
	if size == 0 || size > maxVoteBlock {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(row[4:])), int64(size)+1))
	if err != nil || len(data) != size {
		return nil
	}
	var block rctypes.BlockData
	if types.Cbor.Unmarshal(data, &block) != nil || block.Epoch != epoch || !bytes.Equal(key, voteBlockKey(block.Round)) {
		return nil
	}
	return &block
}

func voteBlockKey(round uint64) []byte { return binary.BigEndian.AppendUint64(nil, round) }

type stagedVoteBlocks struct {
	mu                sync.Mutex
	maxRows, maxBytes int
	branch            []*rctypes.BlockData
	synced, lock      uint64
	log               *slog.Logger
	full              bool   // the limit is reached
	fullAt            uint64 // with this synced head
}

func newStagedVoteBlocks() *stagedVoteBlocks {
	return &stagedVoteBlocks{maxRows: maxVoteRows, maxBytes: maxVoteBytes}
}

func (v *stagedVoteBlocks) isFull(synced uint64) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.full && v.fullAt == synced
}

func (v *stagedVoteBlocks) setFull(round uint64, rows, size int) {
	v.full, v.fullAt = true, v.synced
	v.log.Warn("the blocks since the last synced head exceed what is kept with the votes: until the next commit a lock depends on the other roots after an unclean stop",
		"round", round, "synced", v.synced, "blocks", rows, "bytes", size)
}

// release drops the staged branch after the write that kept it.
func (v *stagedVoteBlocks) release() {
	if v != nil {
		v.mu.Lock()
		defer v.mu.Unlock()
		v.branch = nil
	}
}

// newEpoch forgets the old epoch's limit: the new anchor can have the round of the old synced head.
func (v *stagedVoteBlocks) newEpoch() {
	if v != nil {
		v.mu.Lock()
		defer v.mu.Unlock()
		v.branch, v.full = nil, false
	}
}

func (db BoltDB) StageVoteBlocks(branch VoteBranch, lock uint64, log *slog.Logger) error {
	v := db.voteBlocks
	v.release()
	if db.boundary == nil {
		return nil // every write is synced
	}
	synced, err := db.SyncedRound()
	if err != nil {
		return fmt.Errorf("reading the synced head: %w", err)
	}
	if v.isFull(synced) {
		return nil
	}
	blocks, err := branch(synced, v.maxRows+1)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.branch, v.full, v.synced, v.lock, v.log = blocks, false, synced, lock, log
	return nil
}

func (db BoltDB) SyncedRound() (round uint64, err error) {
	if db.boundary == nil {
		return math.MaxUint64, nil
	}
	err = db.boundary.View(func(tx *bbolt.Tx) error {
		round, err = firstBlockRound(tx)
		return err
	})
	return round, err
}

// firstBlockRound is the round of the committed head: a commit removes everything before it. It is zero for an empty store.
func firstBlockRound(tx *bbolt.Tx) (uint64, error) {
	b := tx.Bucket(bucketBlocks)
	if b == nil {
		return 0, errNoBlocksBucket
	}
	key, _ := b.Cursor().First()
	if key == nil {
		return 0, nil
	}
	if len(key) != 8 {
		return 0, errors.New("root block key is not a round")
	}
	return binary.BigEndian.Uint64(key), nil
}

// keepVoteBlocks is the part of the transaction of the vote for round that keeps its blocks.
func (db BoltDB) keepVoteBlocks(tx *bbolt.Tx, round uint64) error {
	v := db.voteBlocks
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.branch) == 0 || v.branch[0].GetRound() != round {
		return nil
	}
	if len(v.branch) > v.maxRows {
		v.setFull(round, len(v.branch), 0)
		return nil
	}
	b, err := tx.CreateBucketIfNotExists(bucketVoteBlocks)
	if err != nil {
		return fmt.Errorf("creating bucket for voted blocks: %w", err)
	}
	removed, err := deleteVoteRows(b, func(key []byte) bool { return bytes.Compare(key, voteBlockKey(v.synced)) <= 0 })
	if err != nil {
		return err
	}
	add := map[uint64][]byte{}
	rows, size := voteRowsSize(b)
	added := 0
	for _, block := range v.branch {
		row, err := packVoteBlock(block)
		if err != nil {
			return fmt.Errorf("serializing voted block %d: %w", block.GetRound(), err)
		}
		old := b.Get(voteBlockKey(block.GetRound()))
		if bytes.Equal(old, row) {
			break // an earlier vote kept this block and everything below it
		}
		if old == nil {
			rows++
		}
		size += voteBlockSize(row) - voteBlockSize(old)
		add[block.GetRound()] = row
		if added += voteBlockSize(row); added > v.maxBytes {
			break // too much, whatever else goes
		}
	}
	if rows > v.maxRows || size > v.maxBytes {
		needed := neededVoteRows(b, v.branch, max(v.lock, v.branch[0].GetParentRound()), v.synced)
		before, bytesBefore := voteRowsSize(b)
		dropped, err := deleteVoteRows(b, func(key []byte) bool { return len(key) != 8 || !needed[binary.BigEndian.Uint64(key)] })
		if err != nil {
			return err
		}
		removed = removed || dropped
		after, bytesAfter := voteRowsSize(b)
		rows, size = rows-before+after, size-bytesBefore+bytesAfter
		if rows > v.maxRows || size > v.maxBytes {
			v.setFull(round, rows, size)
			return pruneVoteWitnesses(tx, v.branch[0].Epoch, removed)
		}
	}
	for round, row := range add {
		key := voteBlockKey(round)
		removed = removed || b.Get(key) != nil
		if err := b.Put(key, row); err != nil {
			return fmt.Errorf("keeping voted block %d: %w", round, err)
		}
	}
	if err := db.keepVoteWitnesses(tx, v.branch, add); err != nil {
		return err
	}
	return pruneVoteWitnesses(tx, v.branch[0].Epoch, removed)
}

// neededVoteRows are the rounds of the branch and of the path from the lock down to it or to the synced head. A vote can be for a block that
// does not descend from the lock, when a timeout certificate allows it.
func neededVoteRows(b *bbolt.Bucket, branch []*rctypes.BlockData, lock, synced uint64) map[uint64]bool {
	needed := map[uint64]bool{}
	for _, block := range branch {
		needed[block.GetRound()] = true
	}
	for r := lock; r > synced && !needed[r]; {
		block := unpackVoteBlock(voteBlockKey(r), b.Get(voteBlockKey(r)), branch[0].Epoch)
		if block == nil || block.GetParentRound() >= r {
			break
		}
		needed[r] = true
		r = block.GetParentRound()
	}
	return needed
}

func deleteVoteRows(b *bbolt.Bucket, drop func(key []byte) bool) (bool, error) {
	var keys [][]byte
	c := b.Cursor()
	for k, _ := c.First(); k != nil; k, _ = c.Next() {
		if drop(k) {
			keys = append(keys, bytes.Clone(k))
		}
	}
	for _, key := range keys {
		if err := b.Delete(key); err != nil {
			return false, fmt.Errorf("dropping a voted block: %w", err)
		}
	}
	return len(keys) != 0, nil
}

func voteRowsSize(b *bbolt.Bucket) (rows, size int) {
	c := b.Cursor()
	for k, row := c.First(); k != nil; k, row = c.Next() {
		rows, size = rows+1, size+voteBlockSize(row)
	}
	return rows, size
}

func (db BoltDB) VoteBlocks(epoch uint64) (map[uint64]*rctypes.BlockData, error) {
	blocks := map[uint64]*rctypes.BlockData{}
	err := db.signingDB().View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketVoteBlocks)
		if b == nil {
			return nil
		}
		if rows, size := voteRowsSize(b); rows > maxVoteRows || size > maxVoteBytes {
			return fmt.Errorf("%d kept blocks of %d bytes are more than a root writes", rows, size)
		}
		return b.ForEach(func(key, row []byte) error {
			if block := unpackVoteBlock(key, row, epoch); block != nil {
				blocks[block.Round] = block
			}
			return nil
		})
	})
	return blocks, err
}

// StageVote hands the store the block about to be voted for with its ancestors down to the synced head. lock is the root's lock.
func (x *BlockStore) StageVote(block *rctypes.BlockData, lock uint64) error {
	store, ok := x.storage.(VoteBlockStore)
	if !ok {
		return nil
	}
	return store.StageVoteBlocks(func(synced uint64, limit int) ([]*rctypes.BlockData, error) {
		return x.tree().voteBranch(block, synced, limit)
	}, lock, x.log)
}

// voteBranch is block and its ancestors above the synced head, newest first and at most limit of them: the uncommitted ones and those committed since that head.
func (bt *BlockTree) voteBranch(block *rctypes.BlockData, synced uint64, limit int) ([]*rctypes.BlockData, error) {
	bt.m.RLock()
	defer bt.m.RUnlock()
	branch := []*rctypes.BlockData{block}
	for r := block.GetParentRound(); r != bt.root.data.GetRound() && len(branch) < limit; {
		n, ok := bt.roundToNode[r]
		if !ok {
			return nil, fmt.Errorf("voted block %d: ancestor of round %d not found", block.GetRound(), r)
		}
		branch = append(branch, n.data.BlockData)
		r = n.data.GetParentRound()
	}
	for i := len(bt.unsynced) - 1; i >= 0 && bt.unsynced[i].GetRound() > synced && len(branch) < limit; i-- {
		branch = append(branch, bt.unsynced[i])
	}
	return branch, nil
}

// noteUnsynced remembers the bodies of newly committed blocks (newest first) until the synced head has passed them. It requires bt.m.
func (bt *BlockTree) noteUnsynced(path []*ExecutedBlock, synced uint64) {
	for i := len(path) - 1; i >= 0; i-- {
		bt.unsynced = append(bt.unsynced, path[i].BlockData)
	}
	keep := 0
	for keep < len(bt.unsynced) && bt.unsynced[keep].GetRound() <= synced {
		keep++
	}
	bt.unsynced = append([]*rctypes.BlockData(nil), bt.unsynced[keep:]...)
}

// syncedRound is the round of the synced head. A store that keeps no voted blocks needs no bodies: everything counts as synced.
func (bt *BlockTree) syncedRound() (uint64, error) {
	if store, ok := bt.blocksDB.(VoteBlockStore); ok {
		return store.SyncedRound()
	}
	return math.MaxUint64, nil
}

// VotedState is this root's own committed head with the kept blocks that lead from it to target, in the form of another root's reply.
func (x *BlockStore) VotedState(blocks map[uint64]*rctypes.BlockData, target uint64) (*abdrc.StateMsg, error) {
	state, err := x.GetState()
	if err != nil {
		return nil, err
	}
	head := state.CommittedHead.GetRound()
	var path []*rctypes.BlockData
	for r := target; r != head; {
		b := blocks[r]
		if b == nil || b.GetParentRound() < head || b.GetParentRound() >= r {
			return nil, fmt.Errorf("%w: the kept blocks do not lead from round %d to round %d", abdrc.ErrRecoveryState, head, target)
		}
		path = append(path, b)
		r = b.GetParentRound()
	}
	return &abdrc.StateMsg{CommittedHead: state.CommittedHead, Pending: sortedPending(path)}, nil
}
