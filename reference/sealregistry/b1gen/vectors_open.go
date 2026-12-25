package b1gen

// Golden calldata of the registry's open with parentHash as its last parameter
// (docs/design/nb2-fresh-seals-block-history.md section 3.3), written word by word here.

// OpenFormat identifies the layout.
const OpenFormat = "nb2-fresh-history/open-v1"

// OpenSignature is the full signature.
const OpenSignature = "open(uint64,uint64,uint64,uint64,bytes32,bytes32,bytes32,bytes32,uint64,uint64,uint64,bytes32,bool,bytes32,bytes32,uint64," +
	"bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,(uint64,uint64,bytes32,uint64,uint64,bytes32,uint64,bytes32,bytes32)," +
	"(uint64,bool,uint64,(uint64,uint64,bytes32,bytes32,uint64,bool,uint64,uint64,bytes32,(uint64,bytes32[4],bytes32[2],uint64)[])[]),bytes32)"

// OpenCall is one privileged call and the history after it.
type OpenCall struct {
	Block      uint64       `json:"block"`
	Round      uint64       `json:"round"` // the shard round n, which may skip
	RootEpoch  uint64       `json:"rootEpoch"`
	RootRound  uint64       `json:"rootRound"`
	ParentHash string       `json:"parentHash"`
	NewEntries []EpochWords `json:"newEntries"`
	Calldata   string       `json:"calldata"`
	Revert     string       `json:"revert,omitempty"`
	Count      uint64       `json:"count"`
	Root       string       `json:"root"`
	History    []SlotWord   `json:"history"` // every nonzero history word after the call
}

// OpenManifest is the calldata file.
type OpenManifest struct {
	Format    string     `json:"format"`
	Signature string     `json:"signature"`
	Selector  string     `json:"selector"`
	Registry  string     `json:"registry"`
	Caller    string     `json:"caller"`
	Notes     []string   `json:"notes"`
	Genesis   []SlotWord `json:"genesis"`
	Opens     []OpenCall `json:"opens"`
	// ClientChecks are the executing client's check after open: history.count is the parent's block number plus one.
	ClientChecks []ClientCheck `json:"clientChecks"`
}

// ClientCheck is one state after open as the client reads it.
type ClientCheck struct {
	ID           string `json:"id"`
	ParentNumber uint64 `json:"parentNumber"`
	Count        uint64 `json:"count"`
	BlockValid   bool   `json:"blockValid"`
}

func entryCalldata(e EpochWords) []byte {
	id, act, cfg := h32(e.BodyID), h32(e.ActivationCommitID), h32(e.SigningConfigHash)
	hasEnd := uint64(0)
	if e.HasEnd {
		hasEnd = 1
	}
	out := cat(u256(e.Epoch), u256(e.BodyKind), id[:], act[:], u256(e.Start), u256(hasEnd), u256(e.End), u256(e.SigningScheme), cfg[:],
		u256(10*32), u256(uint64(len(e.Members)))) // ten head words, then the members, each eight static words
	for _, m := range e.Members {
		var w [6][32]byte
		for i, b := range []byte(m.NodeID) {
			w[i/32][i%32] = b
		}
		key := keyBytes(m.Key)
		copy(w[4][:], key[:32])
		w[5][0] = key[32]
		out = append(out, u256(uint64(len(m.NodeID)))...)
		for _, x := range w {
			out = append(out, x[:]...)
		}
		out = append(out, u256(m.Weight)...)
	}
	return out
}

// updateCalldata is the tail of the B1 update: prior tip, the old tip's end when entries follow, and the entries.
func updateCalldata(prior uint64, entries []EpochWords) []byte {
	hasEnd, end := uint64(0), uint64(0)
	if len(entries) != 0 {
		hasEnd, end = 1, entries[0].Start
	}
	out := cat(u256(prior), u256(hasEnd), u256(end), u256(4*32), u256(uint64(len(entries))))
	var offsets, bodies []byte
	for _, e := range entries {
		offsets = append(offsets, u256(uint64(32*len(entries)+len(bodies)))...)
		bodies = append(bodies, entryCalldata(e)...)
	}
	return cat(out, offsets, bodies)
}

// BuildOpen generates the calldata file. Blocks 1, 2 and 4 are quiet, block 3 installs epoch 2, block 5 installs epochs 3 and 4 in
// one acknowledgement.
func BuildOpen(seed string) *OpenManifest {
	sel := keccak([]byte(OpenSignature))
	m := &OpenManifest{Format: OpenFormat, Signature: OpenSignature, Selector: hx(sel[:4]), Registry: "ff00000000000000000000000000000000000002",
		Caller: "ff00000000000000000000000000000000000001", Notes: []string{
			"Genesis is every nonzero registry word open reads; no history word is among them. The operational words of the root-record log aren't, since open doesn't read them.",
			"Between two calls set the phase word to 2, which is what finalize does. A call with `revert` changes nothing.",
			"History is the history words only. The other effects of open are those of the registry contract.",
			"The head is 34 words: the update's offset is 34*32 = 0x440 and parentHash is word 33.",
		}}
	d := newDRBG(seed, "open")
	h := func() []byte { return d.bytes32() }
	var vals []validator
	for _, id := range []string{"node00", "node01", "a-node-id-longer-than-one-storage-word"} {
		vals = append(vals, makeValidator(seed, id))
	}
	f := &fixture{seed: seed + "/open", network: 3}
	start := map[uint64]uint64{1: 1, 2: 100, 3: 200, 4: 300, 5: 0}
	entry := func(e uint64, set []validator) EpochWords {
		w := f.epochWords(authorityOf(3, e, 2, newDRBG(seed, "open-body/"+itoa(e)).hash(), set), e, start[e], start[e+1], e == 1)
		w.SigningScheme = 2
		return w
	}
	g1 := entry(1, vals[:2])
	g1.End, g1.HasEnd = 0, false
	gc, conf := h(), h()
	p := PreState{Network: 3, Phase: 2, GenesisCommitment: hx(gc), ProfileHash: hx(h()), GenesisEpoch: 1, ImportedTip: 1, Epochs: []EpochWords{g1}}
	set := func(name string, v []byte) { p.override(fixedSlot(name), h32(hx(v))) }
	set("config.shardConfHash", conf)
	set("assignment.rootEpoch", u256(1))
	set("assignment.activeConfHash", conf)
	p.render()
	m.Genesis = p.Storage

	n, rootEpoch, shardEpoch, active, blocks := uint64(0), uint64(1), uint64(0), conf, uint64(0)
	var records []HistoryRecord
	call := func(round, rootRound uint64, entries []EpochWords, parent [32]byte, revert string) {
		hash := func(name string) []byte {
			x := keccak([]byte("nb2-fresh-history-v1/open/" + name + "/" + itoa(round)))
			return x[:]
		}
		zero := make([]byte, 32)
		newRoot, newShard, newActive, count := rootEpoch, shardEpoch, active, uint64(0)
		transition, projection := make([]byte, 6*32), make([]byte, 9*32)
		if k := uint64(len(entries)); k != 0 {
			newRoot, count = rootEpoch+k, 1
			span, commitment := uint64(0), zero
			if k > 1 { // a jump over superseded epochs moves the shard epoch with it and names the span
				newShard, newActive, span, commitment = shardEpoch+k, hash("activeConf"), k, hash("span")
			}
			transition = cat(hash("body"), hash("genesis"), hash("frozen"), hash("commit"), hash("frozenParent"), hash("successorTR"))
			fields := cat(u256(rootEpoch), u256(shardEpoch), active, u256(newRoot), u256(newShard), newActive, u256(span), commitment)
			domain := keccak([]byte("unicity.seal-registry.v2/assignment-ack-projection"))
			ph := keccak(domain[:], fields)
			projection = cat(fields, ph[:])
		}
		data := cat(sel[:4], u256(round), u256(rootRound), u256(newRoot), u256(genesisTime+rootRound), hash("treeRoot"), hash("origin"), hash("tr"), conf,
			u256(n), u256(shardEpoch), u256(newShard), hash("state"), u256(1), hash("block"), hash("input"), u256(count), transition, newActive,
			projection, u256(34*32), parent[:], updateCalldata(rootEpoch, entries))
		if entries == nil {
			entries = []EpochWords{}
		}
		c := OpenCall{Block: blocks + 1, Round: round, RootEpoch: newRoot, RootRound: rootRound, ParentHash: hex32(parent), NewEntries: entries,
			Calldata: hx(data), Revert: revert}
		if revert == "" {
			blocks++
			n, rootEpoch, shardEpoch, active = round, newRoot, newShard, newActive
			t := &historyTree{n: blocks, leaf: ruleLeaf}
			for _, e := range entries {
				records = append(records, HistoryRecord{Epoch: e.Epoch, Root: hex32(t.root()), Count: blocks})
			}
		}
		t := &historyTree{n: blocks, leaf: ruleLeaf}
		c.Count, c.Root, c.History = blocks, hex32(t.root()), historyWords(t, records)
		m.Opens = append(m.Opens, c)
	}
	call(1, 5, nil, [32]byte{}, "ZeroParentHash()")
	call(1, 5, nil, ruleLeaf(0), "")
	call(2, 7, nil, ruleLeaf(1), "")
	e2 := entry(2, vals)
	e2.End, e2.HasEnd = 0, false
	call(4, 110, []EpochWords{e2}, ruleLeaf(2), "")
	call(5, 111, nil, ruleLeaf(3), "")
	e3, e4 := entry(3, vals[1:]), entry(4, vals)
	e4.End, e4.HasEnd = 0, false
	call(9, 350, []EpochWords{e3, e4}, [32]byte{}, "ZeroParentHash()")
	call(9, 350, []EpochWords{e3, e4}, ruleLeaf(4), "")
	call(10, 351, nil, ruleLeaf(5), "")
	m.ClientChecks = []ClientCheck{{"first-block", 0, 1, true}, {"later-block", 5, 6, true}, {"no-append", 0, 0, false},
		{"one-append-missing", 5, 5, false}, {"one-append-too-many", 5, 7, false}, {"count-is-the-shard-round", 5, 10, false}}
	return m
}
