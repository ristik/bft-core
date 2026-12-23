package storage

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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

// VoteBlockStore keeps the blocks of a root's votes with its signing records.
type VoteBlockStore interface {
	// StageVoteBlocks names the block about to be voted for and its ancestors, newest first. The write that records the vote for that round
	// writes those it lacks. Nothing is written until then.
	StageVoteBlocks(branch []*rctypes.BlockData)
	// VoteBlocks returns the kept blocks that can be read, by round.
	VoteBlocks() (map[uint64]*rctypes.BlockData, error)
	// SyncedRound is the round of the committed head an unclean stop leaves.
	SyncedRound() (uint64, error)
}

// maxVoteBlock bounds what a damaged row can expand to. It is far above what a proposal can carry over the network.
const maxVoteBlock = 64 << 20

// packVoteBlock compresses the row: every validator's certification request repeats the input record and the node identifiers, so a busy block
// shrinks to little more than its signatures.
func packVoteBlock(block *rctypes.BlockData) ([]byte, error) {
	data, err := types.Cbor.Marshal(block)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w, err := flate.NewWriter(&out, flate.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	err = w.Close()
	return out.Bytes(), err
}

func unpackVoteBlock(row []byte) (*rctypes.BlockData, error) {
	data, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(row)), maxVoteBlock))
	if err != nil {
		return nil, err
	}
	var block rctypes.BlockData
	if err := types.Cbor.Unmarshal(data, &block); err != nil {
		return nil, err
	}
	return &block, nil
}

type stagedVoteBlocks struct {
	mu     sync.Mutex
	branch []*rctypes.BlockData
}

func (db BoltDB) StageVoteBlocks(branch []*rctypes.BlockData) {
	if db.voteBlocks == nil || db.boundary == nil {
		return // one synced database holds the blocks already
	}
	db.voteBlocks.mu.Lock()
	defer db.voteBlocks.mu.Unlock()
	db.voteBlocks.branch = branch
}

func (db BoltDB) SyncedRound() (round uint64, err error) {
	store := db.db
	if db.boundary != nil {
		store = db.boundary
	}
	err = store.View(func(tx *bbolt.Tx) error {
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

// voteBlocksWriter returns the part of a vote's transaction that keeps its blocks. The synced head is read before that transaction starts: if
// the head moves on meanwhile, only some more rows stay until the next vote.
func (db BoltDB) voteBlocksWriter(round uint64) (func(*bbolt.Tx) error, error) {
	none := func(*bbolt.Tx) error { return nil }
	if db.voteBlocks == nil || db.boundary == nil {
		return none, nil
	}
	db.voteBlocks.mu.Lock()
	branch := db.voteBlocks.branch
	db.voteBlocks.mu.Unlock()
	if len(branch) == 0 || branch[0].GetRound() != round {
		return none, nil
	}
	synced, err := db.SyncedRound()
	if err != nil {
		return nil, fmt.Errorf("reading the synced head: %w", err)
	}
	return func(tx *bbolt.Tx) error { return putVoteBlocks(tx, branch, synced) }, nil
}

func putVoteBlocks(tx *bbolt.Tx, branch []*rctypes.BlockData, synced uint64) error {
	b, err := tx.CreateBucketIfNotExists(bucketVoteBlocks)
	if err != nil {
		return fmt.Errorf("creating bucket for voted blocks: %w", err)
	}
	c := b.Cursor()
	for k, _ := c.First(); k != nil && bytes.Compare(k, binary.BigEndian.AppendUint64(nil, synced)) <= 0; k, _ = c.First() {
		if err := c.Delete(); err != nil {
			return fmt.Errorf("dropping a voted block below the synced head: %w", err)
		}
	}
	for _, block := range branch {
		if block.GetRound() <= synced {
			break
		}
		data, err := packVoteBlock(block)
		if err != nil {
			return fmt.Errorf("serializing voted block %d: %w", block.GetRound(), err)
		}
		key := binary.BigEndian.AppendUint64(nil, block.GetRound())
		if bytes.Equal(b.Get(key), data) {
			break // an earlier vote kept this block and everything below it
		}
		if err := b.Put(key, data); err != nil {
			return fmt.Errorf("keeping voted block %d: %w", block.GetRound(), err)
		}
	}
	return nil
}

func (db BoltDB) VoteBlocks() (map[uint64]*rctypes.BlockData, error) {
	blocks := map[uint64]*rctypes.BlockData{}
	err := db.signingDB().View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketVoteBlocks)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			// A row that cannot be read is a missing one. The path decides whether it is needed.
			if block, err := unpackVoteBlock(v); err == nil {
				blocks[block.Round] = block
			}
			return nil
		})
	})
	return blocks, err
}

// StageVote hands the store the block about to be voted for with its ancestors down to the synced head.
func (x *BlockStore) StageVote(block *rctypes.BlockData) error {
	store, ok := x.storage.(VoteBlockStore)
	if !ok {
		return nil
	}
	branch, err := x.tree().voteBranch(block)
	if err != nil {
		return err
	}
	store.StageVoteBlocks(branch)
	return nil
}

// voteBranch is block and its ancestors, newest first: the uncommitted ones, the committed head and the blocks committed since the synced head.
func (bt *BlockTree) voteBranch(block *rctypes.BlockData) ([]*rctypes.BlockData, error) {
	bt.m.RLock()
	defer bt.m.RUnlock()
	branch := []*rctypes.BlockData{block}
	for r := block.GetParentRound(); r != bt.root.data.GetRound(); {
		n, ok := bt.roundToNode[r]
		if !ok {
			return nil, fmt.Errorf("voted block %d: ancestor of round %d not found", block.GetRound(), r)
		}
		branch = append(branch, n.data.BlockData)
		r = n.data.GetParentRound()
	}
	for i := len(bt.unsynced) - 1; i >= 0; i-- {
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
