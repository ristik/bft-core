package b1ref

import (
	"errors"
	"maps"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Block-hash history of the registry (docs/design/nb2-fresh-seals-block-history.md section 3): an append-only Merkle tree of depth
// 32 whose leaf i is the hash of EVM block i, kept as a frontier of 32 words and a count, and one stored root and count per
// installed epoch.
const (
	HistoryDepth     = 32
	MaxHistoryLeaves = 1<<HistoryDepth - 1
)

// Reverts of open. The first two are the history's own.
var (
	ErrZeroParentHash = errors.New("b1ref: ZeroParentHash()")
	ErrHistoryFull    = errors.New("b1ref: HistoryFull()")
	ErrOpenPhase      = errors.New("b1ref: open follows a block that was not finalized")
	ErrHistoryWord    = errors.New("b1ref: impossible history word")
)

func HistoryCountSlot() [32]byte            { return FixedSlot("history.count") }
func HistoryBranchSlot(h uint64) [32]byte   { return derivedSlot("history.branch", h) }
func HistoryEpochSlot(e, f uint64) [32]byte { return derivedSlot("history.epoch", e, f) }

func historyNode(left, right [32]byte) [32]byte {
	return [32]byte(ethcrypto.Keccak256Hash(left[:], right[:]))
}

// historyEmpty is Z[0..31]: Z[0] is the empty leaf, 32 zero bytes, and Z[h+1] = Kec(Z[h] || Z[h]).
var historyEmpty = func() (z [HistoryDepth][32]byte) {
	for h := 1; h < HistoryDepth; h++ {
		z[h] = historyNode(z[h-1], z[h-1])
	}
	return
}()

func (w Words) put(slot, v [32]byte) {
	if v == ([32]byte{}) {
		delete(w, slot)
		return
	}
	w[slot] = v
}

func historyCount(w Words) (uint64, error) {
	c, ok := u64(w[HistoryCountSlot()])
	if !ok || c > MaxHistoryLeaves {
		return 0, ErrHistoryWord
	}
	return c, nil
}

// HistoryAppend appends the next leaf. It writes one branch word and the count.
func HistoryAppend(w Words, leaf [32]byte) error {
	if leaf == ([32]byte{}) {
		return ErrZeroParentHash
	}
	c, err := historyCount(w)
	if err != nil {
		return err
	}
	if c >= MaxHistoryLeaves {
		return ErrHistoryFull
	}
	node := leaf
	for h := uint64(0); h < HistoryDepth; h++ {
		if c>>h&1 == 0 {
			w.put(HistoryBranchSlot(h), node)
			break
		}
		node = historyNode(w[HistoryBranchSlot(h)], node)
	}
	w.put(HistoryCountSlot(), word(c+1))
	return nil
}

// HistoryRoot is the root over the leaves appended so far, and their count.
func HistoryRoot(w Words) (node [32]byte, c uint64, err error) {
	if c, err = historyCount(w); err != nil {
		return
	}
	for h := uint64(0); h < HistoryDepth; h++ {
		if c>>h&1 == 1 {
			node = historyNode(w[HistoryBranchSlot(h)], node)
		} else {
			node = historyNode(node, historyEmpty[h])
		}
	}
	return
}

// HistoryContains reports whether leaf i of the tree with this root and count is x.
func HistoryContains(root [32]byte, count, i uint64, x [32]byte, siblings *[HistoryDepth][32]byte) bool {
	if i >= count {
		return false
	}
	node := x
	for h := range siblings {
		if i>>h&1 == 1 {
			node = historyNode(siblings[h], node)
		} else {
			node = historyNode(node, siblings[h])
		}
	}
	return node == root
}

// HistoryOf is the view historyOf: the record of an epoch, count zero when there is none.
func HistoryOf(st State, epoch uint64) (root [32]byte, count uint64, err error) {
	if root, err = st.Word(HistoryEpochSlot(epoch, 0)); err != nil {
		return root, 0, errors.Join(ErrHost, err)
	}
	w, err := st.Word(HistoryEpochSlot(epoch, 1))
	if err != nil {
		return root, 0, errors.Join(ErrHost, err)
	}
	count, ok := u64(w)
	if !ok {
		return root, 0, ErrHistoryWord
	}
	return root, count, nil
}

// BlockInHistory is the view blockInHistory: HistoryContains over the record of an epoch.
func BlockInHistory(st State, epoch, number uint64, blockHash [32]byte, siblings *[HistoryDepth][32]byte) (bool, error) {
	root, count, err := HistoryOf(st, epoch)
	if err != nil {
		return false, err
	}
	return HistoryContains(root, count, number, blockHash, siblings), nil
}

// Open is the registry's open step as far as the history goes: the phase check, the append, then the existing checks and effects,
// which the caller supplies and which return the epochs they installed, and last the epoch records. The caller and
// initialization checks come before it. On any error w is unchanged.
func Open(w Words, parentHash [32]byte, existing func(Words) (installed []uint64, err error)) error {
	if phase, ok := u64(w[FixedSlot("phase")]); !ok || phase != 2 {
		return ErrOpenPhase
	}
	next := maps.Clone(w)
	if err := HistoryAppend(next, parentHash); err != nil {
		return err
	}
	installed, err := existing(next)
	if err != nil {
		return err
	}
	if len(installed) != 0 {
		root, count, err := HistoryRoot(next)
		if err != nil {
			return err
		}
		for _, e := range installed {
			next.put(HistoryEpochSlot(e, 0), root)
			next.put(HistoryEpochSlot(e, 1), word(count))
		}
	}
	clear(w)
	maps.Copy(w, next)
	return nil
}

// CheckHistoryCount is the executing client's check after open: the count is the parent's block number plus one.
func CheckHistoryCount(w Words, parentNumber uint64) error {
	c, err := historyCount(w)
	if err != nil || c != parentNumber+1 {
		return ErrHistoryWord
	}
	return nil
}
