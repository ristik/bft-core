package b1gen

import (
	"fmt"
	"sort"
	"strconv"
)

// The block-hash history of the registry (docs/design/nb2-fresh-seals-block-history.md section 3). Every expected value here comes
// from the whole tree over all leaves: a node is computed from the leaves below it, a frontier word from the subtree it stands
// for. The append loop and the frontier root of the specification are not used.

// HistoryFormat identifies the layout.
const HistoryFormat = "nb2-fresh-history/tree-v1"

const (
	historyDepth = 32
	historyMax   = 1<<historyDepth - 1
)

// HistoryRecord is one stored epoch record.
type HistoryRecord struct {
	Epoch uint64 `json:"epoch"`
	Root  string `json:"root"`
	Count uint64 `json:"count"`
}

// HistoryOpen is one block's open and the state after it.
type HistoryOpen struct {
	Block      uint64     `json:"block"`
	ParentHash string     `json:"parentHash"`
	Installs   []uint64   `json:"installs"` // epochs the block's B1 update installs
	Count      uint64     `json:"count"`
	Root       string     `json:"root"`  // the tree's root after the append
	Words      []SlotWord `json:"words"` // every nonzero history word after open, sorted by slot
}

// HistoryChain is a chain from its genesis state, in which no history word is set.
type HistoryChain struct {
	ID           string          `json:"id"`
	Description  string          `json:"description"`
	GenesisEpoch uint64          `json:"genesisEpoch"`
	Opens        []HistoryOpen   `json:"opens"`
	Records      []HistoryRecord `json:"records"` // after the last block
}

// HistorySize is the state of a tree with the leaves 0 to count-1 of the leaf rule.
type HistorySize struct {
	Count uint64     `json:"count"`
	Root  string     `json:"root"`
	Words []SlotWord `json:"words"`
}

// HistoryAppendCase is one append on a given state, or its revert.
type HistoryAppendCase struct {
	ID          string     `json:"id"`
	Description string     `json:"description"`
	Phase       uint64     `json:"phase"`
	StaleRound  bool       `json:"staleRound,omitempty"` // the call also breaks an existing check, the shard round not being ahead
	Pre         []SlotWord `json:"pre"`
	ParentHash  string     `json:"parentHash"`
	Revert      string     `json:"revert,omitempty"` // "ZeroParentHash()", "HistoryFull()", or "phase" and "round" for the existing checks
	Selector    string     `json:"selector,omitempty"`
	Root        string     `json:"root,omitempty"`
	Post        []SlotWord `json:"post"` // equal to pre after a revert
}

// HistoryProof is one call of blockInHistory against the given records.
type HistoryProof struct {
	ID          string          `json:"id"`
	Description string          `json:"description"`
	Records     []HistoryRecord `json:"records"`
	Epoch       uint64          `json:"epoch"`
	Number      uint64          `json:"number"`
	BlockHash   string          `json:"blockHash"`
	Siblings    []string        `json:"siblings"`
	Call        string          `json:"call"` // ABI calldata
	Valid       bool            `json:"valid"`
	Output      string          `json:"output"`
}

// HistoryView is one call of historyOf.
type HistoryView struct {
	ID      string          `json:"id"`
	Records []HistoryRecord `json:"records"`
	Epoch   uint64          `json:"epoch"`
	Call    string          `json:"call"`
	Output  string          `json:"output"`
}

// HistorySlots are the storage keys.
type HistorySlots struct {
	Count  string             `json:"count"`
	Branch []string           `json:"branch"`
	Epoch  []HistoryEpochSlot `json:"epoch"`
}

type HistoryEpochSlot struct {
	Epoch uint64 `json:"epoch"`
	Root  string `json:"root"`
	Count string `json:"count"`
}

// HistoryManifest is the tree file of the corpus.
type HistoryManifest struct {
	Format     string              `json:"format"`
	Registry   string              `json:"registry"`
	Notes      []string            `json:"notes"`
	LeafDomain string              `json:"leafDomain"`
	Slots      HistorySlots        `json:"slots"`
	Empty      []string            `json:"empty"` // Z[0..32]: Z[32] is the root of the empty tree
	Chains     []HistoryChain      `json:"chains"`
	Sizes      []HistorySize       `json:"sizes"`
	Appends    []HistoryAppendCase `json:"appends"`
	Proofs     []HistoryProof      `json:"proofs"`
	Views      []HistoryView       `json:"views"`
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

func node(l, r [32]byte) [32]byte { return keccak(l[:], r[:]) }

// historyTree is a tree of n leaves. full, when set, returns the root of a subtree whose leaves all exist.
type historyTree struct {
	n    uint64
	leaf func(i uint64) [32]byte
	full func(h int) [32]byte
	memo map[[2]uint64][32]byte
}

func emptyNode(h int) (z [32]byte) {
	for ; h > 0; h-- {
		z = node(z, z)
	}
	return
}

// at is the node at height h whose leftmost leaf is i<<h.
func (t *historyTree) at(h int, i uint64) [32]byte {
	start, size := i<<h, uint64(1)<<h
	switch {
	case start >= t.n:
		return emptyNode(h)
	case t.full != nil && start+size <= t.n:
		return t.full(h)
	case h == 0:
		return t.leaf(i)
	}
	k := [2]uint64{uint64(h), i}
	if v, ok := t.memo[k]; ok {
		return v
	}
	v := node(t.at(h-1, 2*i), t.at(h-1, 2*i+1))
	if t.memo == nil {
		t.memo = map[[2]uint64][32]byte{}
	}
	t.memo[k] = v
	return v
}

func (t *historyTree) root() [32]byte { return t.at(historyDepth, 0) }

func (t *historyTree) siblings(i uint64) (s [][32]byte) {
	for h := 0; h < historyDepth; h++ {
		s = append(s, t.at(h, i>>h^1))
	}
	return
}

// frontier is every branch word the appends of leaves 0 to n-1 leave behind. Leaf c writes height h when h is the lowest zero bit
// of c, and the word is the complete subtree of height h that ends with leaf c; the last such leaf stands.
func (t *historyTree) frontier() map[int][32]byte {
	out := map[int][32]byte{}
	for h := 0; h < historyDepth; h++ {
		step, first := uint64(1)<<(h+1), uint64(1)<<h-1 // the leaves that write height h: first, first+step, ...
		if t.n <= first {
			continue
		}
		c := first + (t.n-1-first)/step*step
		out[h] = t.at(h, c>>h)
	}
	return out
}

func historyWords(t *historyTree, records []HistoryRecord) []SlotWord {
	words := map[[32]byte][32]byte{}
	if t.n != 0 {
		words[fixedSlot("history.count")] = w64(t.n)
	}
	for h, v := range t.frontier() {
		words[derived("history.branch", uint64(h))] = v
	}
	for _, r := range records {
		words[derived("history.epoch", r.Epoch, 0)] = h32(r.Root)
		words[derived("history.epoch", r.Epoch, 1)] = w64(r.Count)
	}
	out := []SlotWord{}
	for s, v := range words {
		out = append(out, SlotWord{Slot: hex32(s), Value: hex32(v)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

var leafDomain = keccak([]byte("nb2-fresh-history-v1/leaf"))

// ruleLeaf is leaf i of the leaf rule: Kec(leafDomain || uint256(i)).
func ruleLeaf(i uint64) [32]byte { return keccak(leafDomain[:], u256(i)) }

func blockInHistoryCall(epoch, number uint64, hash [32]byte, sibs [][32]byte) []byte {
	sel := keccak([]byte("blockInHistory(uint64,uint64,bytes32,bytes32[32])"))
	out := cat(sel[:4], u256(epoch), u256(number), hash[:])
	for _, s := range sibs {
		out = append(out, s[:]...)
	}
	return out
}

func boolWord(v bool) string {
	if v {
		return hx(u256(1))
	}
	return hx(u256(0))
}

// BuildHistory generates the tree file.
func BuildHistory() *HistoryManifest {
	m := &HistoryManifest{Format: HistoryFormat, Registry: "ff00000000000000000000000000000000000002", LeafDomain: hex32(leafDomain),
		Notes: []string{
			"Leaf rule: leaf i, the hash of block i, is keccak256(leafDomain || uint256(i)), in chains, sizes and proofs. The appends say otherwise where they differ.",
			"Block b runs one open with parentHash = leaf b-1. Words are the history words only, every nonzero one, sorted by slot.",
			"An installed epoch is recorded after the append of its own block, so its record covers every block before that one.",
			"siblings[h] is the sibling at height h. Call and output are ABI bytes.",
		}}
	m.Slots.Count = hex32(fixedSlot("history.count"))
	for h := uint64(0); h < historyDepth; h++ {
		m.Slots.Branch = append(m.Slots.Branch, hex32(derived("history.branch", h)))
	}
	for _, e := range []uint64{0, 1, 2, 7, 1 << 32, 1<<64 - 1} {
		m.Slots.Epoch = append(m.Slots.Epoch, HistoryEpochSlot{e, hex32(derived("history.epoch", e, 0)), hex32(derived("history.epoch", e, 1))})
	}
	for h := 0; h <= historyDepth; h++ {
		m.Empty = append(m.Empty, hex32(emptyNode(h)))
	}
	tree := func(n uint64) *historyTree { return &historyTree{n: n, leaf: ruleLeaf} }

	chain := func(id, desc string, genesisEpoch, blocks uint64, installs map[uint64][]uint64) []HistoryRecord {
		c := HistoryChain{ID: id, Description: desc, GenesisEpoch: genesisEpoch, Records: []HistoryRecord{}}
		for b := uint64(1); b <= blocks; b++ {
			t := tree(b) // after block b the leaves are blocks 0 to b-1
			for _, e := range installs[b] {
				c.Records = append(c.Records, HistoryRecord{Epoch: e, Root: hex32(t.root()), Count: b})
			}
			in := installs[b]
			if in == nil {
				in = []uint64{}
			}
			c.Opens = append(c.Opens, HistoryOpen{Block: b, ParentHash: hex32(ruleLeaf(b - 1)), Installs: in, Count: b, Root: hex32(t.root()),
				Words: historyWords(t, c.Records)})
		}
		m.Chains = append(m.Chains, c)
		return c.Records
	}
	first := chain("first-blocks", "blocks 1 to 3 of a chain; block 3 installs the first epoch after genesis", 1, 3, map[uint64][]uint64{3: {2}})
	early := chain("first-block-installs", "block 1 installs an epoch: its record covers the genesis block only", 0, 2, map[uint64][]uint64{1: {1}})
	two := chain("two-installs", "block 5 installs two epochs, block 9 a third, two quiet blocks follow", 0, 11, map[uint64][]uint64{5: {1, 2}, 9: {3}})

	for _, k := range []uint64{1, 2, 3, 4, 5, 8, 12} {
		for _, n := range []uint64{1<<k - 1, 1 << k, 1<<k + 1} {
			if len(m.Sizes) > 0 && m.Sizes[len(m.Sizes)-1].Count >= n {
				continue
			}
			t := tree(n)
			m.Sizes = append(m.Sizes, HistorySize{Count: n, Root: hex32(t.root()), Words: historyWords(t, nil)})
		}
	}

	// ---- proofs ----
	proof := func(id, desc string, records []HistoryRecord, epoch, number uint64, hash [32]byte, sibs [][32]byte, valid bool) {
		p := HistoryProof{ID: id, Description: desc, Records: records, Epoch: epoch, Number: number, BlockHash: hex32(hash), Valid: valid,
			Call: hx(blockInHistoryCall(epoch, number, hash, sibs)), Output: boolWord(valid)}
		for _, s := range sibs {
			p.Siblings = append(p.Siblings, hex32(s))
		}
		m.Proofs = append(m.Proofs, p)
	}
	for i := uint64(0); i < 3; i++ {
		proof(fmt.Sprintf("first-blocks.block-%d", i), "one of the first blocks of a chain", first, 2, i, ruleLeaf(i), tree(3).siblings(i), true)
	}
	proof("first-blocks.block-3", "the installing block itself isn't covered", first, 2, 3, ruleLeaf(3), tree(4).siblings(3), false)
	proof("first-block-installs.block-0", "the genesis block under a record of one leaf", early, 1, 0, ruleLeaf(0), tree(1).siblings(0), true)
	proof("first-block-installs.block-1", "block 1 under the record it wrote", early, 1, 1, ruleLeaf(1), tree(2).siblings(1), false)
	for e := uint64(1); e <= 2; e++ {
		proof(fmt.Sprintf("two-installs.epoch-%d.last", e), "the last covered block under each of the two records of block 5", two, e, 4, ruleLeaf(4), tree(5).siblings(4), true)
	}
	proof("two-installs.epoch-3.first", "the first block under the later record", two, 3, 0, ruleLeaf(0), tree(9).siblings(0), true)
	proof("two-installs.epoch-3.last", "the parent of the installing block: the record is taken after the append", two, 3, 8, ruleLeaf(8), tree(9).siblings(8), true)
	proof("two-installs.epoch-3.middle", "a block both records cover", two, 3, 2, ruleLeaf(2), tree(9).siblings(2), true)
	proof("neg.other-record", "a path of the later record under the earlier one", two, 2, 2, ruleLeaf(2), tree(9).siblings(2), false)
	proof("neg.other-record.number", "a block only the later record covers, under the earlier one", two, 2, 7, ruleLeaf(7), tree(9).siblings(7), false)
	proof("neg.live-root", "a path of the live tree after the record", two, 3, 2, ruleLeaf(2), tree(11).siblings(2), false)
	proof("neg.no-record", "an epoch that isn't installed", two, 4, 2, ruleLeaf(2), tree(9).siblings(2), false)
	proof("neg.genesis-epoch", "the genesis epoch has no record", two, 0, 2, ruleLeaf(2), tree(9).siblings(2), false)
	proof("neg.empty-tree", "no record: the zero leaf and the empty siblings, whose fold isn't zero", []HistoryRecord{}, 0, 0, [32]byte{}, tree(0).siblings(0), false)
	proof("neg.number-at-count", "the empty leaf at the count folds to the stored root and is refused by the count", two, 3, 9, [32]byte{}, tree(9).siblings(9), false)
	proof("neg.empty-leaf-beyond", "an empty leaf far beyond the count also folds to the root", two, 3, 1<<31, [32]byte{}, tree(9).siblings(1<<31), false)
	proof("neg.number-plus-2^32", "the path bits of block 2 with a number above 32 bits", two, 3, 1<<32+2, ruleLeaf(2), tree(9).siblings(2), false)
	proof("neg.number-max", "the largest number", two, 3, 1<<64-1, ruleLeaf(2), tree(9).siblings(2), false)
	proof("neg.number", "the right hash and path with the next number", two, 3, 3, ruleLeaf(2), tree(9).siblings(2), false)
	proof("neg.hash", "another block's hash", two, 3, 2, ruleLeaf(3), tree(9).siblings(2), false)
	proof("neg.zero-hash", "a zero hash at a covered number", two, 3, 2, [32]byte{}, tree(9).siblings(2), false)
	for _, h := range []int{0, 1, 31} {
		s := tree(9).siblings(2)
		s[h] = flip32(s[h])
		proof(fmt.Sprintf("neg.sibling-%d", h), "one bit of one sibling changed", two, 3, 2, ruleLeaf(2), s, false)
	}
	rev := tree(9).siblings(2)
	for i := 0; i < historyDepth/2; i++ {
		rev[i], rev[31-i] = rev[31-i], rev[i]
	}
	proof("neg.siblings-reversed", "siblings given from the root down", two, 3, 2, ruleLeaf(2), rev, false)
	for _, k := range []uint64{4, 8, 12} {
		for _, n := range []uint64{1<<k - 1, 1 << k, 1<<k + 1} {
			t := tree(n)
			rec := []HistoryRecord{{Epoch: 6, Root: hex32(t.root()), Count: n}}
			proof(fmt.Sprintf("size-%d.first", n), "the first covered block", rec, 6, 0, ruleLeaf(0), t.siblings(0), true)
			proof(fmt.Sprintf("size-%d.last", n), "the last covered block", rec, 6, n-1, ruleLeaf(n-1), t.siblings(n-1), true)
			proof(fmt.Sprintf("size-%d.next", n), "the first block that isn't covered, with its own later path", rec, 6, n, ruleLeaf(n), tree(n+1).siblings(n), false)
		}
	}

	// ---- appends on a given state ----
	uniform := keccak([]byte("nb2-fresh-history-v1/uniform-leaf"))
	same := func(n uint64) *historyTree { // every leaf equal, so a complete subtree has one value per height
		return &historyTree{n: n, leaf: func(uint64) [32]byte { return uniform }, full: func(h int) [32]byte {
			v := uniform
			for ; h > 0; h-- {
				v = node(v, v)
			}
			return v
		}}
	}
	appendOK := func(id, desc string, n uint64) {
		m.Appends = append(m.Appends, HistoryAppendCase{ID: id, Description: desc, Phase: 2, Pre: historyWords(same(n), nil), ParentHash: hex32(uniform),
			Root: hex32(same(n + 1).root()), Post: historyWords(same(n+1), nil)})
	}
	appendOK("append.at-0", "the first append of a chain", 0)
	for _, k := range []uint64{16, 31} {
		appendOK(fmt.Sprintf("append.at-2^%d-1", k), "every leaf is the same hash; the append folds every height below", 1<<k-1)
		appendOK(fmt.Sprintf("append.at-2^%d", k), "every leaf is the same hash; the append writes height 0", 1<<k)
	}
	appendOK("append.last", "the append that fills the tree to its limit of 2^32-1 leaves", historyMax-1)
	revert := func(id, desc string, t *historyTree, phase uint64, stale bool, hash [32]byte, why string) {
		pre := historyWords(t, nil)
		c := HistoryAppendCase{ID: id, Description: desc, Phase: phase, StaleRound: stale, Pre: pre, ParentHash: hex32(hash), Revert: why, Post: pre}
		if why == "ZeroParentHash()" || why == "HistoryFull()" {
			s := keccak([]byte(why))
			c.Selector = hx(s[:4])
		}
		m.Appends = append(m.Appends, c)
	}
	revert("revert.zero.genesis", "a zero parent hash in block 1", tree(0), 2, false, [32]byte{}, "ZeroParentHash()")
	revert("revert.zero", "a zero parent hash later", tree(5), 2, false, [32]byte{}, "ZeroParentHash()")
	revert("revert.full", "the tree holds 2^32-1 leaves", same(historyMax), 2, false, uniform, "HistoryFull()")
	revert("revert.zero-and-full", "both: the zero hash is checked first", same(historyMax), 2, false, [32]byte{}, "ZeroParentHash()")
	revert("revert.phase", "the previous block wasn't finalized", tree(5), 1, false, ruleLeaf(5), "phase")
	revert("revert.phase-and-zero", "the phase is checked before the append", tree(5), 1, false, [32]byte{}, "phase")
	revert("revert.stale-round", "a later check fails: the append is undone", tree(5), 2, true, ruleLeaf(5), "round")
	revert("revert.zero-and-stale-round", "the append comes before the round check", tree(5), 2, true, [32]byte{}, "ZeroParentHash()")

	view := func(id string, records []HistoryRecord, epoch uint64) {
		sel := keccak([]byte("historyOf(uint64)"))
		v := HistoryView{ID: id, Records: records, Epoch: epoch, Call: hx(cat(sel[:4], u256(epoch))), Output: hx(make([]byte, 64))}
		for _, r := range records {
			if r.Epoch == epoch {
				root := h32(r.Root)
				v.Output = hx(cat(root[:], u256(r.Count)))
			}
		}
		m.Views = append(m.Views, v)
	}
	view("history-of.first", two, 1)
	view("history-of.second", two, 2)
	view("history-of.later", two, 3)
	view("history-of.genesis-epoch", two, 0)
	view("history-of.not-installed", two, 4)
	return m
}

// HistoryTree is the block-hash tree over blocks 0 to n-1 for the bridge's corpus: its root, and the siblings of a block.
func HistoryTree(n uint64, leaf func(uint64) [32]byte) (root [32]byte, siblings func(i uint64) [][32]byte) {
	t := &historyTree{n: n, leaf: leaf}
	return t.root(), t.siblings
}

// HistoryRecordWords are the storage words of one epoch record, root then count.
func HistoryRecordWords(epoch uint64, root [32]byte, count uint64) [2]SlotWord {
	return [2]SlotWord{{hex32(derived("history.epoch", epoch, 0)), hex32(root)}, {hex32(derived("history.epoch", epoch, 1)), hex32(w64(count))}}
}
