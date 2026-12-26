package storage

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rcnet "github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	abdrc "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

type (
	// tree node creates a tree of consecutive blocks
	node struct {
		data  *ExecutedBlock
		child []*node // child nodes
	}

	BlockTree struct {
		root         *node
		roundToNode  map[uint64]*node
		highQc       *abdrc.QuorumCert
		unsynced     []*abdrc.BlockData // committed since the synced head, oldest first (noteUnsynced)
		blocksDB     PersistentStore
		cuts         cutRing                                     // control cuts of recent commits, for the shards' authenticated record feed
		log          *slog.Logger                                // optional: set by the BlockStore that owns the tree
		observed     *atomic.Pointer[basetypes.PartitionShardID] // the BlockStore's observed EVM shard: its certified blocks are queued at every commit (nil: none)
		writes       sync.Mutex                                  // serializes tree changes across persistence
		m            sync.RWMutex
		committed    atomic.Pointer[committedSnapshot]
		statusHighQC atomic.Pointer[abdrc.QuorumCert]
	}
)

// A published snapshot captures the root and its message at one successful commit.
type committedSnapshot struct {
	root  *ExecutedBlock
	state *rcnet.StateMsg
	err   error
}

var (
	ErrCommitFailed         = errors.New("commit failed")
	ErrPersistenceUncertain = errors.New("block tree persistence uncertain")
)

type persistenceUncertainError struct{ err error }

func (e persistenceUncertainError) Error() string   { return e.err.Error() }
func (e persistenceUncertainError) Unwrap() []error { return []error{e.err, ErrPersistenceUncertain} }

// PersistenceUncertain marks the failure of a write that was started: whether it is on disk isn't known.
func PersistenceUncertain(err error) error { return persistenceUncertainError{err: err} }

func newNode(b *ExecutedBlock) *node {
	return &node{data: b, child: make([]*node, 0, 2)}
}

func (l *node) addChild(child *node) {
	l.child = append(l.child, child)
}

func (l *node) removeChild(child *node) {
	for i, n := range l.child {
		if n == child {
			l.child = slices.Delete(l.child, i, i+1)
			break
		}
	}
}

/*
NewBlockTreeWithRootBlock creates BlockTree with given block as root node.

Intended use-case is for recovery - acquire latest committed block and build on that state.
*/
func NewBlockTreeWithRootBlock(block *ExecutedBlock, bDB PersistentStore) (*BlockTree, error) {
	return newBlockTreeWithRootBlock(block, bDB, nil)
}

// newBlockTreeWithRootBlockAt writes the root and, when below is set, the replay position it implies in the same transaction: a commit cannot
// leave the head durable without the fact that it was reached over rounds this store never executed.
func newBlockTreeWithRootBlockAt(block *ExecutedBlock, bDB PersistentStore, obs []ObservationInput, below uint64) (*BlockTree, error) {
	if below != 0 {
		// The head and the position it implies are one commit, whether or not the head carries observations. A store that cannot write both
		// together is refused rather than allowed to leave the head durable alone.
		switch {
		case len(obs) == 0:
			if err := bDB.WriteRootReplay(block, below); err != nil {
				return nil, fmt.Errorf("block write failed: %w", err)
			}
		default:
			committer, ok := bDB.(BlockReplayCommitter)
			if !ok {
				return nil, refusedBeforeWrite{ErrNoAtomicReplayCommit}
			}
			if err := committer.CommitBlockReplay(block, below, obs); err != nil {
				return nil, fmt.Errorf("block write failed: %w", err)
			}
		}
		return newBlockTree(block, bDB), nil
	}
	return newBlockTreeWithRootBlock(block, bDB, obs)
}

func newBlockTreeWithRootBlock(block *ExecutedBlock, bDB PersistentStore, obs []ObservationInput) (*BlockTree, error) {
	var err error
	if len(obs) == 0 {
		err = bDB.WriteBlock(block, true)
	} else if committer, ok := bDB.(BlockReplayCommitter); ok {
		err = committer.CommitBlockReplay(block, 0, obs)
	} else if committer, ok := bDB.(BlockCommitter); ok {
		err = committer.CommitBlock(block, nil, nil, obs)
	} else {
		return nil, refusedBeforeWrite{ErrNoAtomicObservationCommit}
	}
	if err != nil {
		return nil, fmt.Errorf("block write failed: %w", err)
	}
	return newBlockTree(block, bDB), nil
}

func newBlockTree(block *ExecutedBlock, bDB PersistentStore) *BlockTree {
	rootNode := newNode(block)

	bt := &BlockTree{
		roundToNode: map[uint64]*node{rootNode.data.GetRound(): rootNode},
		root:        rootNode,
		highQc:      block.CommitQc,
		blocksDB:    bDB,
	}
	bt.publishCommitted()
	bt.statusHighQC.Store(bt.highQc)
	return bt
}

// BlockReplayCommitter commits a root block together with the replay position, in one transaction.
type BlockReplayCommitter interface {
	CommitBlockReplay(block *ExecutedBlock, below uint64, obs []ObservationInput) error
}

// HandoffReplayCommitter preserves the checkpoint and replay position with a recovered H root.
type HandoffReplayCommitter interface {
	CommitBlockReplayWithHandoffCheckpoint(block *ExecutedBlock, below uint64, obs []ObservationInput, checkpoint []byte) error
}

// ErrNoAtomicReplayCommit refuses a store that cannot commit a root and its replay position together: a head must never outlive the fact that
// it was reached over rounds the store did not execute.
var ErrNoAtomicReplayCommit = errors.New("store cannot commit the replay position with the root block")

func initBlock(block *ExecutedBlock, orchestration Orchestration) error {
	// init SI data which is not persisted
	configRound := block.GetRound()
	if block.ShardState.Control != nil && block.ShardState.Control.Phase == "committed" {
		configRound = block.ShardState.Control.OrderedRound
	}
	shardConfs, err := orchestration.ShardConfigs(configRound)
	if err != nil {
		return fmt.Errorf("loading shard configurations for round %d: %w", block.GetRound(), err)
	}
	for k, si := range block.ShardState.States {
		pdr, ok := shardConfs[k]
		if !ok {
			return fmt.Errorf("block has a shard %s but orchestration doesn't have such shard for round %d", k, block.GetRound())
		}
		// Every shard's applied configuration is authenticated state: the configuration derived from committed history (genesis plus
		// handoffs) at the block's execution round must be the one the block stored, or a retired, edited, unrecovered or
		// unswitched set would be loaded into the trust base. A lost or stale derived index, an edited genesis file or a store of
		// another execution rule stops the root instead of silently loading other keys.
		if err := si.checkAppliedConfiguration(pdr, crypto.SHA256); err != nil {
			return fmt.Errorf("%w: shard %s of round %d: %w", ErrAssignmentHistory, k, block.GetRound(), err)
		}
		// The context is bound to the configuration hash this site has authenticated: the stored hash, equal to the history's (above).
		committed := si.ShardConfHash
		if err = si.resetTrustBase(pdr, crypto.SHA256, committed); err != nil {
			return fmt.Errorf("init shard trustbase (%s): %w", k, err)
		}
		if err = si.restoreEVMOrder(pdr, orchestration); err != nil {
			return fmt.Errorf("init EVM leader order (%s): %w", k, err)
		}
	}
	return validateQualityState(block.ShardState, block.BlockData, shardConfs, orchestration)
}

func NewBlockTree(bDB PersistentStore, orchestration Orchestration, genesis GenesisPins, networkProfile ...uint64) (*BlockTree, error) {
	profile, err := profileVersion(networkProfile)
	if err != nil {
		return nil, err
	}
	if bDB == nil {
		return nil, fmt.Errorf("block tree init failed, database is nil")
	}
	blocks, err := bDB.LoadBlocks()
	if err != nil {
		return nil, fmt.Errorf("root DB read error: %w", err)
	}
	if len(blocks) == 0 {
		// must be system bootstrap - init tree with genesis block
		genesisBlock, err := NewGenesisBlock(orchestration.NetworkID(), crypto.SHA256, genesis, profile)
		if err != nil {
			return nil, fmt.Errorf("creating genesis block for empty DB: %w", err)
		}
		return NewBlockTreeWithRootBlock(genesisBlock, bDB)
	}
	// blocks are sorted in descending order, first one with commit QC is the root
	rootIdx := slices.IndexFunc(blocks, func(b *ExecutedBlock) bool {
		return b.CommitQc != nil || isEpochAnchorRoot(b)
	})
	if rootIdx == -1 {
		return nil, errors.New("root block not found")
	}
	rootNode := newNode(blocks[rootIdx])
	for _, block := range blocks {
		if err := checkStoredRoot(block, profile); err != nil {
			return nil, err
		}
	}
	if err = initBlock(rootNode.data, orchestration); err != nil {
		return nil, fmt.Errorf("init root block: %w", err)
	}
	hQC := rootNode.data.CommitQc
	treeNodes := map[uint64]*node{rootNode.data.GetRound(): rootNode}
	orphans := map[uint64]struct{}{}
	for i := rootIdx - 1; i >= 0; i-- {
		block := blocks[i]
		parent, found := treeNodes[block.GetParentRound()]
		if !found {
			// Blocks older than the root are deleted from the DB when new root is stored but pruned branch
			// might contain blocks of later rounds too - these have lost their parent and can't be used.
			if _, orphan := orphans[block.GetParentRound()]; orphan || block.GetParentRound() < rootNode.data.GetRound() {
				orphans[block.GetRound()] = struct{}{}
				continue
			}
			// if parent round does not exist then reject, parent must be recovered
			return nil, fmt.Errorf("cannot add block for round %d, parent block %d not found", block.GetRound(), block.GetParentRound())
		}
		// init ShardInfo data which is not persisted
		if err = initBlock(block, orchestration); err != nil {
			return nil, fmt.Errorf("init child block: %w", err)
		}
		if profile == ProfileHandoff {
			if block.BlockData.Epoch != parent.data.BlockData.Epoch {
				return nil, ErrNetworkProfile
			}
			if err := checkStoredSuffix(parent.data, block); err != nil {
				return nil, err
			}
		}
		// append block and add a child to parent
		n := newNode(block)
		treeNodes[block.BlockData.Round] = n
		parent.addChild(n)
		if n.data.BlockData.Qc.GetRound() > hQC.GetRound() {
			hQC = n.data.BlockData.Qc
		}
		// QC of the block itself, the block might not have a child yet. Only a QC which doesn't commit:
		// a commit QC is restored as the commit QC of the root once the commit is stored, until then
		// (the node stopped between InsertQc and Commit) it must stay processable to do the commit
		if qc := n.data.Qc; qc.GetRound() > hQC.GetRound() && qc.LedgerCommitInfo.RootChainRoundNumber == 0 {
			hQC = qc
		}
	}

	// persisted pending blocks may hold LastCR copies older than the persisted root's
	propagateLastCR(rootNode)
	bt := &BlockTree{
		roundToNode: treeNodes,
		root:        rootNode,
		highQc:      hQC,
		blocksDB:    bDB,
	}
	bt.publishCommitted()
	bt.statusHighQC.Store(hQC)
	return bt, nil
}

func isEpochAnchorRoot(b *ExecutedBlock) bool {
	return b != nil && b.BlockData != nil && b.BlockData.Anchor != nil && b.BlockData.Round == b.BlockData.Anchor.Slot
}

func (bt *BlockTree) InsertQc(qc *abdrc.QuorumCert) error {
	bt.writes.Lock()
	defer bt.writes.Unlock()
	// find block, if it does not exist, return error we need to recover missing info
	b, err := bt.FindBlock(qc.GetRound())
	if err != nil {
		return fmt.Errorf("find block: %w", err)
	}
	// the QC must certify this very block: before the QC is attached, the block is written, the high QC raised
	// or a commit attempted, check every field of the block the QC authenticates (not only the state root)
	if err = CheckQcOfBlock(qc, b); err != nil {
		return fmt.Errorf("qc does not certify the local block of round %d: %w", qc.GetRound(), err)
	}

	// Keep the live block and high QC readable while the staged block persists.
	staged := *b
	staged.Qc = qc
	if err = bt.blocksDB.WriteBlock(&staged, false); err != nil {
		return fmt.Errorf("failed to persist block for round %d: %w", b.BlockData.Round, err)
	}
	bt.m.Lock()
	defer bt.m.Unlock()
	b.Qc = qc
	if qc.GetRound() >= bt.highQc.GetRound() {
		bt.highQc = qc
		bt.statusHighQC.Store(qc)
	}
	return nil
}

// RetainedQCs lists every certificate the tree holds: the high QC and those of the root and of every uncommitted block (each verified when
// it was added).
func (bt *BlockTree) RetainedQCs() []*abdrc.QuorumCert {
	bt.m.Lock()
	defer bt.m.Unlock()
	qcs := []*abdrc.QuorumCert{bt.highQc}
	for _, b := range append([]*ExecutedBlock{bt.root.data}, bt.allUncommittedNodes()...) {
		if b == nil {
			continue
		}
		qcs = append(qcs, b.Qc, b.CommitQc)
		if b.BlockData != nil {
			qcs = append(qcs, b.BlockData.Qc)
		}
	}
	return slices.DeleteFunc(qcs, func(qc *abdrc.QuorumCert) bool { return qc == nil })
}

func (bt *BlockTree) HighQc() *abdrc.QuorumCert {
	bt.m.Lock()
	defer bt.m.Unlock()
	return bt.highQc
}

// Add adds new leaf to the block tree
func (bt *BlockTree) Add(block *ExecutedBlock) error {
	bt.writes.Lock()
	defer bt.writes.Unlock()
	round, parentRound := block.GetRound(), block.GetParentRound()
	bt.m.RLock()
	_, exists := bt.roundToNode[round]
	parent, found := bt.roundToNode[parentRound]
	bt.m.RUnlock()
	// every round can exist only once
	// reject a block if this round has already been added
	if exists {
		return fmt.Errorf("block for round %d already exists", round)
	}
	// if parent round does not exist then reject, parent must be recovered
	if !found {
		return fmt.Errorf("cannot add block for round %d, parent block %d not found", round, parentRound)
	}
	if err := bt.blocksDB.WriteBlock(block, false); err != nil {
		return PersistenceUncertain(err)
	}

	bt.m.Lock()
	defer bt.m.Unlock()
	block.witnesses = nil
	n := newNode(block)
	parent.addChild(n)
	bt.roundToNode[round] = n
	return nil
}

// findPathToRoot finds bath from node with round to root node
// returns nil in case of failure, when a node is not found
// otherwise it will return list of data stored in the path nodes, excluding the root data itself, so if
// the root node is previous node then the list is empty
// CommitPath is the blocks a commit QC commits, oldest first: every uncommitted block between the root and the block the QC commits,
// that block last. Empty when nothing new would be committed.
func (bt *BlockTree) CommitPath(commitQc *abdrc.QuorumCert) []*ExecutedBlock {
	bt.m.RLock()
	defer bt.m.RUnlock()
	path := bt.findPathToRoot(commitQc.GetParentRound())
	out := make([]*ExecutedBlock, 0, len(path))
	for i := len(path) - 1; i >= 0; i-- {
		out = append(out, path[i])
	}
	return out
}

func (bt *BlockTree) findPathToRoot(round uint64) []*ExecutedBlock {
	n, f := bt.roundToNode[round]
	if !f {
		return nil
	}
	// if the node is root
	if n == bt.root {
		return []*ExecutedBlock{}
	}
	// find path
	path := make([]*ExecutedBlock, 0, 2)
	for {
		if parent, found := bt.roundToNode[n.data.GetParentRound()]; found {
			path = append(path, n.data)
			// if parent is root then break out of loop
			if parent == bt.root {
				break
			}
			n = parent
			continue
		}
		// node not found, should never happen, this is not a tree data structure then
		return nil
	}
	return path
}

/*
Branch returns the uncommitted blocks of the branch which ends with the block of the "round", ie
the blocks on the path from that block (included) to the root block (not included).
Returns nil when there is no block for the round in the tree.
*/
func (bt *BlockTree) Branch(round uint64) []*ExecutedBlock {
	bt.m.Lock()
	defer bt.m.Unlock()

	return bt.findPathToRoot(round)
}

func (bt *BlockTree) allUncommittedNodes() []*ExecutedBlock {
	blocks := make([]*ExecutedBlock, 0, 2)
	// start from root children
	var blocksToCheck []*node
	blocksToCheck = append(blocksToCheck, bt.root.child...)
	for len(blocksToCheck) > 0 {
		var n *node
		// pop last node from blocks to check
		n, blocksToCheck = blocksToCheck[len(blocksToCheck)-1], blocksToCheck[:len(blocksToCheck)-1]
		// append it's child nodes to check for root
		blocksToCheck = append(blocksToCheck, n.child...)
		// if this node was not the new root then append to pruned blocks
		blocks = append(blocks, n.data)
	}
	return blocks
}

// findBlocksToPrune will return all blocks that can be removed from previous root to new root
// - In a normal case there is only one block, the previous root that will be pruned
// - In case of timeouts there can be more than one, the blocks in between old root and new
// are committed by the same QC.
/*
For example:
	B5--> B6--> B7
	       ╰--> B8--> B9
a call findBlocksToPrune(newRootRound = 9) results in a rounds, 5,6,7,8 all pruned new root node is 9
a call findBlocksToPrune(newRootRound = 8) results in a rounds, 5,6,7 pruned new root node is 8 and tree B8->B9
*/
func (bt *BlockTree) findBlocksToPrune(newRootRound uint64) ([]uint64, error) {
	prunedBlocks := make([]uint64, 0, 2)
	// nothing to be pruned
	if newRootRound == bt.root.data.GetRound() {
		return prunedBlocks, nil
	}
	blocksToCheck := []*node{bt.root}
	newRootFound := false
	for len(blocksToCheck) > 0 {
		var n *node
		// pop last node from blocks to check
		n, blocksToCheck = blocksToCheck[len(blocksToCheck)-1], blocksToCheck[:len(blocksToCheck)-1]
		for _, child := range n.child {
			if child.data.GetRound() == newRootRound {
				newRootFound = true
				continue
			}
			// append new node to check for root
			blocksToCheck = append(blocksToCheck, child)
		}
		// if this node was not the new root then append to pruned blocks
		prunedBlocks = append(prunedBlocks, n.data.GetRound())
	}
	if !newRootFound {
		return nil, fmt.Errorf("new root round %v not found", newRootRound)
	}
	return prunedBlocks, nil
}

func (bt *BlockTree) Root() *ExecutedBlock {
	bt.m.Lock()
	defer bt.m.Unlock()
	return bt.root.data
}

func (bt *BlockTree) FindBlock(round uint64) (*ExecutedBlock, error) {
	bt.m.Lock()
	defer bt.m.Unlock()

	if b, found := bt.roundToNode[round]; found {
		return b.data, nil
	}
	return nil, fmt.Errorf("block for round %v not found", round)
}

/*
Commit commits block for round and prunes all preceding blocks from the tree,
the committed block becomes the new root of the tree.
It returns new certificates generated by the block (ie only for those shards
which did have change in progress).
*/
func (bt *BlockTree) Commit(commitQc *abdrc.QuorumCert, logs ...*slog.Logger) ([]*certification.CertificationResponse, error) {
	return bt.commit(commitQc, false, logs...)
}

type pendingTreeCommit struct {
	node    *node
	block   *ExecutedBlock
	old     *ExecutedBlock
	prune   []uint64
	path    []*ExecutedBlock // the blocks it commits, newest first
	certs   []*certification.CertificationResponse
	records []rootrecords.Record
	obs     []ObservationInput
	freezes []FreezeEvidenceRef
}

func (bt *BlockTree) commit(commitQc *abdrc.QuorumCert, quorumReadiness bool, logs ...*slog.Logger) ([]*certification.CertificationResponse, error) {
	bt.writes.Lock()
	defer bt.writes.Unlock()

	pending, err := bt.prepareCommit(commitQc, quorumReadiness, loggerOr(logs, bt.log))
	if err != nil {
		return nil, err
	}
	// Readers can use the previous committed state while persistence waits.
	// Tree writers cannot change the path or its certificates until publish.
	if err := bt.persistCommit(pending); err != nil {
		return nil, PersistenceUncertain(err)
	}
	synced, err := bt.syncedRound()
	if err != nil {
		return nil, PersistenceUncertain(err)
	}

	bt.m.Lock()
	defer bt.m.Unlock()
	for _, round := range pending.prune {
		delete(bt.roundToNode, round)
	}
	// CommitPath and FindBlock may already have handed out this block.
	// Publish only the fields staged for the commit, keeping the block and
	// its shard entries live for existing holders.
	block := pending.node.data
	block.CommitQc = pending.block.CommitQc
	for key, shard := range block.ShardState.States {
		shard.LastCR = pending.block.ShardState.States[key].LastCR
	}
	bt.root = pending.node
	bt.noteUnsynced(pending.path, synced)
	propagateLastCR(pending.node)
	bt.publishCommitted()
	return pending.certs, nil
}

func (bt *BlockTree) prepareCommit(commitQc *abdrc.QuorumCert, quorumReadiness bool, log *slog.Logger) (pendingTreeCommit, error) {
	bt.m.Lock()
	defer bt.m.Unlock()

	var pending pendingTreeCommit
	commitRound := commitQc.GetParentRound()
	commitNode, found := bt.roundToNode[commitRound]
	if !found {
		return pending, errors.Join(ErrCommitFailed, fmt.Errorf("block for round %v not found", commitRound))
	}
	if a := commitNode.data.BlockData.Anchor; a != nil && commitNode.data.BlockData.Round == a.Slot {
		return pending, errors.Join(ErrCommitFailed, fmt.Errorf("epoch anchor is not a commit subject"))
	}
	pending.node, pending.old = commitNode, bt.root.data
	// Certificate generation changes LastCR. Stage those changes on a copy
	// so no reader sees the next commit before the persistence barrier.
	block := *commitNode.data
	block.ShardState.States = maps.Clone(block.ShardState.States)
	for k, si := range block.ShardState.States {
		copy := *si
		if parent := pending.old.ShardState.States[k]; parent != nil {
			copy.LastCR = parent.LastCR
		}
		block.ShardState.States[k] = &copy
	}
	path := bt.findPathToRoot(commitRound)
	for _, cb := range path {
		if quorumReadiness {
			ref, ok, err := freezeEvidenceRef(cb)
			if err != nil {
				return pending, PersistenceUncertain(err)
			}
			if ok {
				pending.freezes = append(pending.freezes, ref)
			}
		}
	}
	prune, err := bt.findBlocksToPrune(commitRound)
	if err != nil {
		return pending, PersistenceUncertain(fmt.Errorf("finding blocks to prune on round %d: %w", commitRound, err))
	}
	certified, ok := bt.roundToNode[commitQc.GetRound()]
	if !ok {
		return pending, errors.Join(ErrCommitFailed, fmt.Errorf("the certified block of round %d not found", commitQc.GetRound()))
	}
	certs, err := certifyCommit(pending.old, path, &block, certified.data, commitQc, log)
	if err != nil {
		return pending, PersistenceUncertain(fmt.Errorf("generating certificates for round %d: %w", block.GetRound(), err))
	}
	for _, cr := range certs {
		if shard := block.ShardState.States[basetypes.PartitionShardID{PartitionID: cr.Partition, ShardID: cr.Shard.Key()}]; shard != nil {
			shard.LastCR = cr
		}
	}
	block.CommitQc = commitQc
	if len(path) != 0 {
		path[0] = &block
	}
	var observed *basetypes.PartitionShardID
	if bt.observed != nil {
		observed = bt.observed.Load()
	}
	pending.block, pending.prune, pending.path, pending.certs = &block, prune, path, certs
	pending.records, pending.obs = committedRecords(path), observationsOf(path, observed, certified.data)
	return pending, nil
}

// checkLowerCommit reports why a certificate below the highest one cannot commit its parent, before anything is changed. The caller has
// compared the certificate with its own block; the seal must name exactly the parent of that block. The commit must not remove the block of
// the highest certificate, or of the lock, if that is above the certificate: they contradict each other then, which takes more faulty weight
// than the protocol tolerates. A block this root does not hold is no obstacle.
func (bt *BlockTree) checkLowerCommit(qc *abdrc.QuorumCert, lock uint64) error {
	bt.m.Lock()
	defer bt.m.Unlock()
	round, seal := qc.GetCommitRound(), qc.LedgerCommitInfo
	n := bt.roundToNode[round]
	if n == nil || qc.GetParentRound() != round || qc.GetRound() != round+1 || seal.Epoch != n.data.BlockData.Epoch ||
		seal.Timestamp != n.data.BlockData.Timestamp || !bytes.Equal(seal.Hash, n.data.RootHash) {
		return fmt.Errorf("the seal of round %d is not of the parent", round)
	}
	prune, err := bt.findBlocksToPrune(round)
	for _, higher := range []uint64{bt.highQc.GetRound(), lock} {
		if higher > qc.GetRound() && slices.Contains(prune, higher) {
			return fmt.Errorf("the commit would remove the block of the higher certificate of round %d", higher)
		}
	}
	return err
}

// certifyCommit is the certificates a commit of block makes due. path lists the blocks it commits, newest first; certified is block's child,
// whose certificate commitQc is.
//
// A block's commit certifies exactly the shards that are pending in the child (ShardStates.pendingIn): their reference becomes the block's
// seal in the next block, so every shard is given the seal its next request is judged against. The certificates the path itself carries can
// show commits this root has not made: one it skipped because it already held a higher certificate of another branch. Those come first, with
// the seal the chain has for them. A shard certified more than once in one commit gets its newest certificate only.
//
// The closing blocks of an epoch repeat the final block's entries: once a block with the committed handoff has been certified, nothing is
// issued again.
func certifyCommit(old *ExecutedBlock, path []*ExecutedBlock, block, certified *ExecutedBlock, commitQc *abdrc.QuorumCert, log *slog.Logger) ([]*certification.CertificationResponse, error) {
	last := old.ShardState.Control
	due := map[basetypes.PartitionShardID]*certification.CertificationResponse{}
	certify := func(b, child *ExecutedBlock, qc *abdrc.QuorumCert) error {
		c := b.ShardState.Control
		if last != nil && c != nil && last.Phase == "committed" && c.Phase == "committed" && last.Epoch == c.Epoch {
			return nil
		}
		last = c
		crs, err := b.certificates(qc, b.ShardState.pendingIn(child.BlockData.Qc), log)
		if err != nil {
			return err
		}
		for _, cr := range crs {
			due[basetypes.PartitionShardID{PartitionID: cr.Partition, ShardID: cr.Shard.Key()}] = cr
		}
		return nil
	}
	byRound := make(map[uint64]*ExecutedBlock, len(path))
	for _, b := range path {
		byRound[b.GetRound()] = b
	}
	carriers := slices.Clone(path)
	slices.Reverse(carriers)
	for _, carrier := range append(carriers, certified) {
		qc := carrier.BlockData.Qc
		b, child := byRound[qc.GetCommitRound()], byRound[qc.GetRound()]
		if b == nil || child == nil {
			continue // it commits nothing, or a block that was committed before
		}
		if err := certify(b, child, qc); err != nil {
			return nil, err
		}
	}
	if err := certify(block, certified, commitQc); err != nil {
		return nil, err
	}
	certs := slices.Collect(maps.Values(due))
	slices.SortFunc(certs, func(a, b *certification.CertificationResponse) int {
		return cmp.Or(cmp.Compare(a.Partition, b.Partition), strings.Compare(a.Shard.Key(), b.Shard.Key()))
	})
	return certs, nil
}

// persistCommit stores the committed block with its records and cut. A store that can commit atomically does; one that cannot gets the
// same three writes in the order that a crash repeats idempotently (records, cut, then the block that makes the commit visible).
func (bt *BlockTree) persistCommit(pending pendingTreeCommit) error {
	block, recs, obs, freezes := pending.block, pending.records, pending.obs, pending.freezes
	cut, err := cutEntryOf(block)
	if err != nil {
		return err
	}
	if len(recs) > 0 {
		if _, ok := bt.blocksDB.(RecordStore); !ok {
			return ErrNoRecordStore
		}
	}
	if cut != nil {
		if _, ok := bt.blocksDB.(CutStore); !ok {
			return ErrNoCutStore
		}
	}
	epoch, checkpoint, err := bt.prepareHandoffCheckpoint(pending.old, block)
	if err != nil {
		return err
	}
	if committer, ok := bt.blocksDB.(HandoffCommitter); ok && checkpoint != nil {
		if err := committer.CommitBlockWithHandoffCheckpoint(block, recs, cut, obs, freezes, checkpoint); err != nil {
			return err
		}
	} else if err := bt.persistCommitWithSeparateCheckpoint(block, recs, cut, obs, freezes, epoch, checkpoint); err != nil {
		return err
	}
	if cut != nil {
		bt.cuts.put(cut.Key, ControlCut{Control: cut.Cut.Control, Path: cut.Cut.Path})
	}
	return nil
}

// Stores without the atomic handoff capability retain the checkpoint before publishing the root, in the original order.
func (bt *BlockTree) persistCommitWithSeparateCheckpoint(block *ExecutedBlock, recs []rootrecords.Record, cut *CutEntry, obs []ObservationInput, freezes []FreezeEvidenceRef, epoch uint64, checkpoint []byte) error {
	if checkpoint != nil {
		if err := bt.blocksDB.(handoffCheckpointStore).StoreHandoffCheckpoint(epoch, checkpoint); err != nil {
			return err
		}
	}
	if len(freezes) > 0 {
		committer, ok := bt.blocksDB.(FreezeCommitter)
		if !ok {
			return fmt.Errorf("%w: atomic Freeze finality storage is unavailable", ErrHandoffRecord)
		}
		if err := committer.CommitBlockWithFreezes(block, recs, cut, obs, freezes); err != nil {
			return err
		}
	} else if committer, ok := bt.blocksDB.(BlockCommitter); ok {
		if err := committer.CommitBlock(block, recs, cut, obs); err != nil {
			return err
		}
	} else {
		if len(obs) > 0 {
			return ErrNoAtomicObservationCommit
		}
		if len(recs) > 0 {
			if err := bt.blocksDB.(RecordStore).AppendRecords(recs); err != nil {
				return err
			}
		}
		if cut != nil {
			if err := bt.blocksDB.(CutStore).PutCut(*cut); err != nil {
				return err
			}
		}
		if err := bt.blocksDB.WriteBlock(block, true); err != nil {
			return err
		}
	}
	return nil
}

// propagateLastCR carries the committed root's latest certification responses (the UC and technical record as one pair) into the
// matching shard entry of every surviving descendant. nextBlock copies a ShardInfo together with its then-current LastCR, so a
// descendant executed before a commit would otherwise keep the pair of the previous commit and, once committed itself, send it to the
// shard again. No decision about a block reads it (ShardInfo.Reference). Only LastCR is replaced, by reference to the (immutable) response; LastCR is not an input to the
// unicity tree, so no state root or block identity of a descendant changes. A shard the root does not have gets nothing fabricated;
// abandoned siblings and archived checkpoints are not descendants and are not touched.
func propagateLastCR(root *node) {
	committed := root.data.ShardState.States
	var walk func(n *node)
	walk = func(n *node) {
		for _, c := range n.child {
			for key, si := range c.data.ShardState.States {
				if parent, ok := committed[key]; ok && parent.LastCR != nil {
					si.LastCR = parent.LastCR
				}
			}
			walk(c)
		}
	}
	walk(root)
}

// CurrentState returns the last published committed state without waiting for a tree operation.
// The message and its nested block and certificate data are read-only.
func (bt *BlockTree) CurrentState() (*rcnet.StateMsg, error) {
	if snap := bt.committed.Load(); snap != nil {
		return snap.state, snap.err
	}
	return nil, errors.New("no committed state published")
}

// recoveryState builds a live state response, including blocks added since the last commit.
func (bt *BlockTree) recoveryState() (*rcnet.StateMsg, error) {
	bt.m.RLock()
	defer bt.m.RUnlock()
	return bt.stateLocked()
}

// recoverySiblingRoom is what the uncertified blocks nobody asked for may take of a recovery answer.
const recoverySiblingRoom = 2 << 20

// recoveryAnswer is recoveryState without the oldest blocks nobody needs. While rounds end in timeouts the tree gets one more block per round,
// each with the shards' requests again, and a full state would soon be over every limit. The answer always holds every certified block and the
// block of round, for which the root that asks has a certificate, perhaps the only one. If this root has no such uncertified block, the newest
// block takes its place. The other blocks follow, the newest first, as long as they fit into recoverySiblingRoom. Each comes with its ancestors.
func (bt *BlockTree) recoveryAnswer(round uint64) (*rcnet.StateMsg, error) {
	bt.m.RLock()
	defer bt.m.RUnlock()
	state, err := bt.stateLocked()
	if err != nil {
		return nil, err
	}
	keep := make(map[uint64]struct{}, len(state.Pending))
	// add keeps the block of a round with its ancestors, unless they need more than room
	add := func(round uint64, room int) (size int, ok bool) {
		var added []uint64
		for _, b := range bt.findPathToRoot(round) {
			if _, found := keep[b.GetRound()]; !found {
				added = append(added, b.GetRound())
				size += approximateSize(b.BlockData)
			}
		}
		if size > room {
			return 0, false
		}
		for _, r := range added {
			keep[r] = struct{}{}
		}
		return size, true
	}
	var open []uint64
	for _, b := range bt.allUncommittedNodes() {
		if b.Qc != nil {
			add(b.GetRound(), math.MaxInt)
		} else {
			open = append(open, b.GetRound())
		}
	}
	if len(open) > 0 {
		if !slices.Contains(open, round) {
			round = slices.Max(open)
		}
		add(round, math.MaxInt)
	}
	slices.Sort(open)
	room := recoverySiblingRoom
	for _, r := range slices.Backward(open) {
		size, ok := add(r, room)
		if !ok {
			break
		}
		room -= size
	}
	state.Pending = slices.DeleteFunc(state.Pending, func(b *abdrc.BlockData) bool {
		_, found := keep[b.GetRound()]
		return !found
	})
	return state, nil
}

// approximateSize is about the encoded size of a block, without encoding it.
func approximateSize(b *abdrc.BlockData) int {
	const fixed, perSignature, perRequest, perControl = 2 << 10, 300, 1 << 10, 14 << 10
	size := fixed
	if b.Qc != nil {
		size += perSignature * len(b.Qc.Signatures)
	}
	if b.Payload == nil {
		return size
	}
	for _, shard := range b.Payload.Requests {
		for _, r := range shard.Requests {
			size += perRequest + len(r.ZkProof)
		}
	}
	for _, r := range b.Payload.HandoffRecords {
		size += len(r)
	}
	return size + perControl*len(b.Payload.PosControls)
}

// publishCommitted is called before the tree becomes visible or while holding bt.m, after persistence.
func (bt *BlockTree) publishCommitted() {
	msg, err := bt.stateLocked()
	bt.committed.Store(&committedSnapshot{root: bt.root.data, state: msg, err: err})
}

// stateLocked requires bt.m once the tree has been published.
func (bt *BlockTree) stateLocked() (*rcnet.StateMsg, error) {
	pendingBlocks := bt.allUncommittedNodes()
	pending := make([]*abdrc.BlockData, len(pendingBlocks))
	for i, b := range pendingBlocks {
		pending[i] = b.BlockData
	}

	committedBlock := bt.root.data
	var anchor *abdrc.EpochAnchor
	if isEpochAnchorRoot(committedBlock) {
		anchor = committedBlock.BlockData.Anchor
	}
	si, err := toRecoveryShardInfo(committedBlock)
	if err != nil {
		return nil, fmt.Errorf("building recovery info of the root block: %w", err)
	}
	return &rcnet.StateMsg{
		CommittedHead: &rcnet.CommittedBlock{
			ShardInfo: si,
			Block:     committedBlock.BlockData,
			Qc:        committedBlock.Qc,
			CommitQc:  committedBlock.CommitQc,
			Control:   committedBlock.ShardState.Control,
			Leader:    committedBlock.ShardState.Leader,
			Anchor:    anchor,
		},
		Pending: pending,
	}, nil
}

// handoffCheckpointStore is the optional durable store of canonical handoff checkpoints.
type handoffCheckpointStore interface {
	StoreHandoffCheckpoint(epoch uint64, data []byte) error
	HandoffCheckpoint(epoch uint64) ([]byte, error)
}

// canonicalCheckpoint is the persisted form: the committed block that carries the handoff record (with its commit certificate, shard
// entries, control state) and the path of its control leaf. The record is decoded from the control state, never stored twice.
type canonicalCheckpoint struct {
	_     struct{} `cbor:",toarray"`
	Block *rcnet.CommittedBlock
	Path  *basetypes.UnicityTreeCertificate
}

// ErrCorruptCommittedRecord is a committed handoff record that is present in the committed phase and does not decode, or is not a commit. It is the
// root's own committed bytes that are wrong, which is not the same state as an epoch it has not committed yet (#1611): the one is evidence of a
// damaged store, the other an absence a peer can make good.
var ErrCorruptCommittedRecord = errors.New("the committed handoff record cannot be decoded")

// committedRecord is the handoff commit record of a block's control state, when the block's control state is the committed phase.
func committedRecord(block *ExecutedBlock) (handoffstate.OrderedHandoffRecord, bool) {
	record, ok, _ := committedRecordOf(block)
	return record, ok
}

// committedRecordOf is committedRecord with the state it found: ok is false and err is nil while the block is not in the committed phase, and err is
// ErrCorruptCommittedRecord when the phase is committed and its record does not decode as the commit it must be.
func committedRecordOf(block *ExecutedBlock) (record handoffstate.OrderedHandoffRecord, ok bool, err error) {
	if block == nil || block.ShardState.Control == nil || block.ShardState.Control.Phase != "committed" {
		return handoffstate.OrderedHandoffRecord{}, false, nil
	}
	record, decodeErr := decodeOrderedRecord(block.ShardState.Control.RecordBytes)
	if decodeErr != nil {
		return handoffstate.OrderedHandoffRecord{}, false, fmt.Errorf("%w: %w", ErrCorruptCommittedRecord, decodeErr)
	}
	if record.Kind != "commit" {
		return handoffstate.OrderedHandoffRecord{}, false, fmt.Errorf("%w: the committed phase carries a %q record", ErrCorruptCommittedRecord, record.Kind)
	}
	return record, true, nil
}

// prepareHandoffCheckpoint encodes the checkpoint only on the first commit of this handoff.
func (bt *BlockTree) prepareHandoffCheckpoint(old, next *ExecutedBlock) (uint64, []byte, error) {
	record, ok := committedRecord(next)
	if !ok {
		return 0, nil, nil
	}
	if prior, committed := committedRecord(old); committed && prior.Epoch == record.Epoch && bytes.Equal(old.ShardState.Control.RecordBytes, next.ShardState.Control.RecordBytes) {
		return 0, nil, nil // the record was committed by an earlier block: that one is the checkpoint
	}
	store, ok := bt.blocksDB.(handoffCheckpointStore)
	if !ok {
		// A store that cannot retain it (tests) serves the current root instead; on a root that must serve it later this is a defect, so
		// it is not silent (P85 run 22: a wrapper hid the capability and no root held the checkpoint).
		if bt.log != nil {
			bt.log.Warn("the block store retains no handoff checkpoint: the handoff into the next epoch will be served from whatever root is current", "epoch", record.Epoch+1)
		}
		return 0, nil, nil
	}
	head, path, err := checkpointOf(next)
	if err != nil {
		return 0, nil, err
	}
	raw, err := basetypes.Cbor.Marshal(canonicalCheckpoint{Block: head, Path: path})
	if err != nil {
		return 0, nil, fmt.Errorf("encoding the handoff checkpoint: %w", err)
	}
	bt.compareWithStoredCheckpoint(record.Epoch+1, store, raw)
	return record.Epoch + 1, raw, nil
}

// compareWithStoredCheckpoint looks at a checkpoint that is about to be stored again. The store keeps the first copy and a second store is a
// no-op (a replayed commit can carry another valid signature subset of the same certificate, and refusing it would fail a commit over bytes
// that mean the same thing), so a copy that differs only in signatures is expected and silent. One that differs in anything else means this
// root captured two different checkpoints for one handoff, which must not happen: it is logged at ERROR, not refused, because refusing in
// the middle of a commit would stall the root over a copy that is never served.
func (bt *BlockTree) compareWithStoredCheckpoint(epoch uint64, store handoffCheckpointStore, incoming []byte) {
	stored, err := store.HandoffCheckpoint(epoch)
	if err != nil || len(stored) == 0 || bytes.Equal(stored, incoming) {
		return
	}
	log := bt.log
	if log == nil {
		log = slog.Default()
	}
	was, errWas := checkpointIdentity(stored)
	now, errNow := checkpointIdentity(incoming)
	if errWas == nil && errNow == nil && was == now {
		return
	}
	log.Error("HANDOFF CHECKPOINT MISMATCH: this root already holds a canonical checkpoint for the handoff whose content differs from the one just re-captured, beyond signatures; keeping the stored one (equivocation, corruption or a bug)",
		"epoch", epoch, "storedIdentity", fmt.Sprintf("%x", was), "recapturedIdentity", fmt.Sprintf("%x", now), "storedDecodeError", errWas, "recapturedDecodeError", errNow)
}

// checkpointIdentity is the hash of a stored checkpoint with every signature removed: two checkpoints of one handoff that carry different
// signature subsets of the same certificates have the same identity.
func checkpointIdentity(raw []byte) ([32]byte, error) {
	var c canonicalCheckpoint
	if err := basetypes.Cbor.Unmarshal(raw, &c); err != nil || c.Block == nil {
		return [32]byte{}, fmt.Errorf("decoding a handoff checkpoint: %w", errors.Join(ErrHandoffRecord, err))
	}
	stripQC := func(qc *abdrc.QuorumCert) {
		if qc == nil {
			return
		}
		qc.Signatures, qc.SealSignatures = nil, nil
		if qc.LedgerCommitInfo != nil {
			qc.LedgerCommitInfo.Signatures = nil
		}
	}
	if c.Block.Block != nil {
		stripQC(c.Block.Block.Qc)
	}
	stripQC(c.Block.Qc)
	stripQC(c.Block.CommitQc)
	for i := range c.Block.ShardInfo {
		if uc := c.Block.ShardInfo[i].UC; uc != nil && uc.UnicitySeal != nil {
			uc.UnicitySeal.Signatures = nil
		}
	}
	stripped, err := basetypes.Cbor.Marshal(c)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(stripped), nil
}

// checkpointOf is the committed block as a handoff checkpoint, with a path for its control leaf.
func checkpointOf(root *ExecutedBlock) (*rcnet.CommittedBlock, *basetypes.UnicityTreeCertificate, error) {
	if root == nil || root.CommitQc == nil {
		return nil, nil, ErrHandoffRecord
	}
	if _, ok := committedRecord(root); !ok {
		return nil, nil, ErrHandoffRecord
	}
	tree, _, err := root.ShardState.UnicityTree(crypto.SHA256)
	if err != nil {
		return nil, nil, err
	}
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	if err != nil {
		return nil, nil, err
	}
	shards, err := toRecoveryShardInfo(root)
	if err != nil {
		return nil, nil, err
	}
	return &rcnet.CommittedBlock{Block: root.BlockData, ShardInfo: shards, Qc: root.Qc,
		CommitQc: root.CommitQc, Control: root.ShardState.Control, Leader: root.ShardState.Leader}, path, nil
}

// CommittedHandoff is the handoff record the committed root holds in its committed phase, with the root's round; ok is false while the
// root holds no committed record. It reads only the root's own control state, never the retained checkpoint: it is what tells the
// manager that its own committed chain has ended its epoch (#1086), not the evidence of the activation.
func (bt *BlockTree) CommittedHandoff() (record handoffstate.OrderedHandoffRecord, round uint64, ok bool) {
	bt.m.Lock()
	defer bt.m.Unlock()
	record, ok = committedRecord(bt.root.data)
	return record, bt.root.data.GetRound(), ok
}

// HandoffCheckpoint serves the durable checkpoint captured by the commit that carried the handoff record.
// Capture the record and its bytes together, so a concurrent commit cannot change the identity used to check the stored checkpoint.
func (bt *BlockTree) HandoffCheckpoint() (*rcnet.CommittedBlock, *basetypes.UnicityTreeCertificate, handoffstate.OrderedHandoffRecord, error) {
	bt.m.RLock()
	root := bt.root.data
	record, ok, err := committedRecordOf(root)
	if err != nil {
		bt.m.RUnlock()
		return nil, nil, handoffstate.OrderedHandoffRecord{}, err
	}
	if !ok {
		bt.m.RUnlock()
		return nil, nil, handoffstate.OrderedHandoffRecord{}, ErrNoHandoffCheckpoint
	}
	if store, ok := bt.blocksDB.(handoffCheckpointStore); ok {
		recordBytes := bytes.Clone(root.ShardState.Control.RecordBytes)
		bt.m.RUnlock()
		raw, err := store.HandoffCheckpoint(record.Epoch + 1)
		if err != nil {
			return nil, nil, handoffstate.OrderedHandoffRecord{}, err
		}
		if len(raw) != 0 {
			var stored canonicalCheckpoint
			if err := basetypes.Cbor.Unmarshal(raw, &stored); err != nil || stored.Block == nil || stored.Path == nil || stored.Block.Control == nil ||
				stored.Block.CommitQc == nil {
				return nil, nil, handoffstate.OrderedHandoffRecord{}, ErrHandoffRecord
			}
			if !bytes.Equal(stored.Block.Control.RecordBytes, recordBytes) {
				return nil, nil, handoffstate.OrderedHandoffRecord{}, ErrHandoffRecord
			}
			return stored.Block, stored.Path, record, nil
		}
		return nil, nil, handoffstate.OrderedHandoffRecord{}, fmt.Errorf("%w: this root holds no canonical checkpoint for the handoff into epoch %d", ErrNoHandoffCheckpoint, record.Epoch+1)
	}
	// In-memory stores without checkpoint retention still build the fallback from the live root.
	defer bt.m.RUnlock()
	head, path, err := checkpointOf(root)
	if err != nil {
		return nil, nil, handoffstate.OrderedHandoffRecord{}, err
	}
	return head, path, record, nil
}

// toRecoveryShardInfo lists the block's shard entries in canonical order (partition, then shard): the entries come from a map, and an
// order that depends on its iteration makes two honest roots serve different bytes for the same state. The root hash does not depend on
// the order (it is built from the entries by partition and shard).
func toRecoveryShardInfo(block *ExecutedBlock) ([]rcnet.ShardInfo, error) {
	si := make([]rcnet.ShardInfo, len(block.ShardState.States))
	idx := 0
	for _, v := range block.ShardState.States {
		si[idx].Partition = v.PartitionID
		si[idx].Shard = v.ShardID
		si[idx].T2Timeout = v.T2Timeout
		si[idx].RootHash = v.RootHash
		si[idx].PrevEpochStat = v.PrevEpochStat
		si[idx].Stat = v.Stat
		si[idx].PrevEpochFees = v.PrevEpochFees
		si[idx].Fees = maps.Clone(v.Fees)
		si[idx].IR = v.IR
		si[idx].IRTR = v.TR
		si[idx].AssignmentStart = v.AssignmentStart
		si[idx].ShardConfHash = v.ShardConfHash
		reference := v.Reference
		si[idx].Reference = &reference
		if v.LastCR != nil {
			si[idx].UC = &v.LastCR.UC
			si[idx].TR = &v.LastCR.Technical
			si[idx].LastQualityPair = bytes.Clone(v.LastCR.QualityPair)
		}

		idx++
	}
	slices.SortFunc(si, func(a, b rcnet.ShardInfo) int {
		if a.Partition != b.Partition {
			return cmp.Compare(a.Partition, b.Partition)
		}
		return strings.Compare(string(a.Shard.Key()), string(b.Shard.Key()))
	})
	return si, nil
}

// committedRecords are the records the blocks of a commit path projected, oldest block first (the path lists the newest block first).
func committedRecords(path []*ExecutedBlock) []rootrecords.Record {
	var recs []rootrecords.Record
	for i := len(path) - 1; i >= 0; i-- {
		recs = append(recs, path[i].ShardState.Records...)
	}
	return recs
}

// loggerOr is the first logger given, else the fallback, else the default one.
func loggerOr(logs []*slog.Logger, fallback *slog.Logger) *slog.Logger {
	for _, l := range logs {
		if l != nil {
			return l
		}
	}
	if fallback != nil {
		return fallback
	}
	return slog.Default()
}
