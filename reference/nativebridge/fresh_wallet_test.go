package nb2ref

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/reference/sealregistry/b1gen"
)

// Families of wallet.json: section 5 of the specification.

type freshSlotProof struct {
	Slot  string   `json:"slot"`
	Proof []string `json:"proof"`
}

// freshStateProof is an epoch record of the registry proven to a wallet, in the parts of eth_getProof.
type freshStateProof struct {
	ID          string           `json:"id"`
	Description string           `json:"description"`
	Tip         uint64           `json:"tip"` // the wallet's own tip
	Epoch       uint64           `json:"epoch"`
	Certificate string           `json:"certificate"`
	Header      string           `json:"header"`
	Account     []string         `json:"accountProof"`
	Storage     []freshSlotProof `json:"storageProof"`
	Root        string           `json:"root,omitempty"`
	Count       uint64           `json:"count,omitempty"`
	Reason      string           `json:"reason,omitempty"` // set when the wallet refuses
}

type freshReceive struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Tip         uint64 `json:"tip"`
	StateProof  string `json:"stateProof,omitempty"` // proven first
	AdvanceTo   uint64 `json:"advanceTo,omitempty"`  // then the wallet's history grows to this tip
	Evidence    string `json:"evidence"`
	Holding     string `json:"holding,omitempty"` // owner33 || state32 || tokenID32 || amount32
	Reason      string `json:"reason,omitempty"`
}

// freshOutcome is a return at one imported tip, and what the wallet does before sending it.
type freshOutcome struct {
	Tip     uint64 `json:"tip"`
	Reason  string `json:"reason,omitempty"` // set when the contract reverts with BadStep()
	Wait    bool   `json:"wait"`             // for the import of the newest seal's epoch
	Replace []int  `json:"replace"`          // proofs to replace before a return, in evidence order
	Stale   []int  `json:"stale"`            // proofs to replace before handing a token over, with this tip as the wallet's own
}

type freshReturn struct {
	ID          string         `json:"id"`
	Description string         `json:"description"`
	History     string         `json:"history"`
	SealEpochs  []uint64       `json:"sealEpochs"`
	Evidence    string         `json:"evidence"`
	Verdict     string         `json:"verdict"`
	Outcomes    []freshOutcome `json:"outcomes"`
}

type freshReplacement struct {
	ID          string         `json:"id"`
	Description string         `json:"description"`
	History     string         `json:"history"`
	Tip         uint64         `json:"tip"`
	Shards      []string       `json:"shards"` // the partition's shard IDs, encoded
	Owner       []int          `json:"owner"`  // the shard of each proof, in evidence order
	Requests    []ProofRequest `json:"requests"`
	Seals       int            `json:"seals"` // different seals in the new evidence
	Before      string         `json:"before"`
	After       string         `json:"after"`
	Verdict     string         `json:"verdict"`
}

type freshWalletFile struct {
	freshState
	RegistryRuntime string             `json:"registryRuntimeHash"`
	StateProofs     []*freshStateProof `json:"stateProofs"`
	Receives        []freshReceive     `json:"receives"`
	Returns         []freshReturn      `json:"returns"`
	Replacements    []freshReplacement `json:"replacements"`
}

func hexList(list [][]byte) []string {
	out := []string{}
	for _, b := range list {
		out = append(out, hx(b))
	}
	return out
}

func buildFreshWallet(t *testing.T) *freshWalletFile {
	t.Helper()
	code := []byte{0x60, 0x0b, 0x60, 0x00, 0xf3}
	runtime := expectedKeccak(code)
	out := &freshWalletFile{RegistryRuntime: hx(runtime[:]), freshState: freshState{Format: "nb2-fresh-history/wallet-v1", Notes: append(slices.Clone(freshStateNotes),
		"In stateProofs and receives, tip is the tip of the wallet's own verified history, and the wallet knows no epoch record but the proven one.",
		"In returns and replacements, tip is the EVM's imported tip.")}}

	f := newFreshFixture(t, "wallet", false)
	receipt := ReceiptOpts{Type: 2, TxIndex: 3, FillerLogs: 2}
	d := f.deposit(1, 1, receipt)

	// Epoch records under certified EVM state. The state is that of tip 5 and its records, so later headers may carry it.
	record := func(e uint64) [2]b1gen.SlotWord {
		return b1gen.HistoryRecordWords(e, f.tree(e).root, freshBlocks*(e-1))
	}
	word := func(s string) [32]byte { return [32]byte(mustHex(s)) }
	words := f.registryWords(4)
	for _, e := range []uint64{2, 3, 4} {
		for _, w := range record(e) {
			words[word(w.Slot)] = word(w.Value)
		}
	}
	slots := func(e uint64) [][32]byte { r := record(e); return [][32]byte{word(r[0].Slot), word(r[1].Slot)} }
	prove := func(id, description string, tip, epoch uint64, p *StateProof, reason string) {
		c := &freshStateProof{ID: "state." + id, Description: description, Tip: tip, Epoch: epoch, Certificate: hx(p.UC), Header: hx(p.Header),
			Account: hexList(p.Account), Reason: reason}
		for _, s := range p.Storage {
			c.Storage = append(c.Storage, freshSlotProof{hx(s.Slot[:]), hexList(s.Nodes)})
		}
		if reason == "" {
			root := f.tree(epoch).root
			c.Root, c.Count = hx(root[:]), freshBlocks*(epoch-1)
		}
		out.StateProofs = append(out.StateProofs, c)
	}
	good := f.stateProof(4, words, code, slots(3)...)
	prove("record", "the record of epoch 3 under a certificate of the wallet's tip", 4, 3, good, "")
	prove("record.previous", "the same while the wallet's tip is one further", 5, 3, good, "")
	prove("record.stale", "the certificate is two epochs behind the wallet's tip", 6, 3, good, "stale epoch")
	prove("record.tip-6", "the same record under a certificate of epoch 6", 6, 3, f.stateProof(6, words, code, slots(3)...), "")
	prove("record.ahead", "the certificate's epoch isn't in the wallet's history yet", 3, 3, good, "future epoch")
	prove("other-code", "a registry account with another runtime code", 4, 3, f.stateProof(4, words, []byte{0x00}, slots(3)...), "runtime code")
	prove("other-epoch", "a proof of the words of epoch 2, given for epoch 3", 4, 3, f.stateProof(4, words, code, slots(2)...), "state proof")
	altered := func(change func(p *StateProof)) *StateProof {
		p := *good
		p.Account, p.Storage = slices.Clone(good.Account), slices.Clone(good.Storage)
		change(&p)
		return &p
	}
	prove("wrong-key", "the count's path under the root's key, and the other way round", 4, 3, altered(func(p *StateProof) {
		p.Storage[0].Nodes, p.Storage[1].Nodes = p.Storage[1].Nodes, p.Storage[0].Nodes
	}), "state proof")
	otherWords := f.registryWords(4)
	for _, w := range record(3) {
		otherWords[word(w.Slot)] = word(w.Value)
	}
	foreign := f.stateProof(4, otherWords, code, slots(3)...)
	prove("other-storage-root", "storage paths of another state", 4, 3, altered(func(p *StateProof) { p.Storage = foreign.Storage }), "state proof")
	prove("other-state-root", "an account path of another state", 4, 3, altered(func(p *StateProof) { p.Account = foreign.Account }), "state proof")
	prove("other-header", "a header the certificate doesn't cover", 4, 3, altered(func(p *StateProof) { p.Header = foreign.Header }), "header")
	prove("node", "an altered last node", 4, 3, altered(func(p *StateProof) {
		nodes := slices.Clone(p.Storage[1].Nodes)
		last := bytes.Clone(nodes[len(nodes)-1])
		last[len(last)-1] ^= 1
		nodes[len(nodes)-1] = last
		p.Storage[1].Nodes = nodes
	}), "state proof")
	long := altered(func(p *StateProof) { p.Account = append(slices.Clone(p.Account), make([][]byte, 66)...) })
	for i := range long.Account {
		if long.Account[i] == nil {
			long.Account[i] = []byte{0x80}
		}
	}
	prove("too-many-nodes", "an account path of more than 65 nodes", 4, 3, long, "size")

	// Receiving a token that was split twice.
	held := f.lineage(d.draft, 2, true)
	names := []string{"root-mint", "transfer", "split", "child-mint", "child-transfer", "child-split", "grandchild-mint", "grandchild-transfer"}
	require.Len(t, held.proofs, len(names))
	w := f.witness(3, d.number)
	receive := func(id, description string, tip, advance uint64, proof string, l *freshLineage, allocation []byte, reason string) {
		evidence, records := l.encode(allocation)
		c := freshReceive{ID: "receive." + id, Description: description, Tip: tip, AdvanceTo: advance, StateProof: proof, Evidence: hx(evidence), Reason: reason}
		if reason == "" {
			// The model takes a level's last transfer for a burn, so the holder's own transfer is applied here.
			s, event := newExpectedLineage(f.v, evidence).packet(t, records[:len(records)-1])
			require.Equal(t, FlatProgressEvent, event.Kind)
			tx := records[len(records)-1].token.Transfers[0]
			s.State, s.Owner = expectedResult(t, s.State, tx.Mask), [33]byte(tx.Recipient.Params)
			c.Holding = hx(cat(s.Owner[:], s.State[:], s.TokenID[:], s.Amount[:]))
		}
		out.Receives = append(out.Receives, c)
	}
	receive("replaced", "nested splits with every seal of the tip, the deposit by path", 4, 0, "state.record", held.seal(4), w, "")
	receive("replaced.previous", "every seal of the epoch before", 4, 0, "state.record", held.seal(3), w, "")
	receive("replaced.certificate", "every seal of epoch 2, the deposit by its certificate of epoch 1, tip 2", 2, 0, "", held.seal(2), nil, "")
	for i, name := range names {
		epochs := slices.Repeat([]uint64{4}, len(names))
		epochs[i] = 2
		receive("stale."+name, "one seal two epochs behind: "+name, 4, 0, "state.record", held.seal(epochs...), w, "stale epoch")
	}
	receive("stale.deposit-certificate", "the deposit by a certificate three epochs behind", 4, 0, "state.record", held.seal(4), nil, "stale epoch")
	receive("no-record", "by path, without a proof of the record", 4, 0, "", held.seal(4), w, "not in history")
	receive("unknown-epoch", "a seal of an epoch the wallet's history doesn't have", 4, 0, "state.record", held.seal(4, 4, 4, 4, 4, 4, 4, 5), w, "future epoch")
	receive("advanced-by-one", "the history grows by one epoch after the record was proven", 4, 5, "state.record", held.seal(5), w, "")
	receive("advanced-by-two", "the history grows by two epochs: the seals are new, but the record has to be proven again", 4, 6, "state.record", held.seal(6), w, "not in history")
	receive("advanced-by-two.seals", "the wallet at tip 6 with the record proven again: the old seals don't count", 6, 0, "state.record.tip-6", held.seal(4), w, "stale epoch")
	receive("advanced-by-two.again", "the same with new seals", 6, 0, "state.record.tip-6", held.seal(6), w, "")

	// Returns around a switch.
	line := f.lineage(f.draft(d, CBytes(d.proof.UC)), 1, false)
	w2 := f.witness(2, d.number)
	allSix := []int{0, 1, 2, 3, 4, 5}
	none := []int{}
	ret := func(id, description string, epochs []uint64, outcomes ...freshOutcome) {
		evidence, records := line.seal(epochs...).encode(w2)
		_, event := newExpectedLineage(f.v, evidence).packet(t, records)
		out.Returns = append(out.Returns, freshReturn{"return." + id, description, f.name, epochs, hx(evidence), hx(expectedVerdictWire(event.Verdict)), outcomes})
	}
	ret("current", "every proof of epoch 4: waits for the import, survives one switch, reverts after the next", []uint64{4, 4, 4, 4, 4, 4},
		freshOutcome{3, "future epoch", true, none, none},
		freshOutcome{4, "", false, none, none},
		freshOutcome{5, "", false, allSix, none},
		freshOutcome{6, "stale epoch", false, allSix, allSix})
	ret("one-previous", "one proof of epoch 3: goes through at tip 4 and reverts at the next switch", []uint64{4, 4, 3, 4, 4, 4},
		freshOutcome{3, "future epoch", true, []int{2}, none},
		freshOutcome{4, "", false, []int{2}, none},
		freshOutcome{5, "stale epoch", false, allSix, []int{2}})
	ret("advance-by-two", "proofs of epochs 2 and 3 at tip 3; one block then installs the epochs 4 and 5, and none of them counts", []uint64{2, 3, 2, 3, 2, 3},
		freshOutcome{3, "", false, []int{0, 2, 4}, none},
		freshOutcome{5, "stale epoch", false, allSix, allSix})

	// Replacing the proofs of a return in partitions of one, eight and nine shards.
	wide := f.lineage(f.draft(d, CBytes(d.proof.UC)), 3, false)
	for _, n := range []int{1, 8, 9} {
		shards := fixtureShards(n)
		c := freshReplacement{ID: fmt.Sprintf("replace.%d-shards", n), History: f.name, Tip: 5}
		c.Description = "one root round for all shards, as the partition view gives it"
		if n > 8 {
			c.Description = "no view: one root round per shard"
		}
		for _, s := range shards {
			c.Shards = append(c.Shards, hx(s.Bytes()))
		}
		used := map[int][]int{}
		for i, p := range wide.proofs {
			s := shardOf(t, shards, proofLeaf(p).SID)
			c.Owner = append(c.Owner, s)
			used[s] = append(used[s], i)
		}
		for s := range n {
			if used[s] != nil {
				c.Requests = append(c.Requests, ProofRequest{s, used[s]})
			}
		}
		c.Seals = 1
		if n > 8 {
			c.Seals = len(used)
			require.Greater(t, len(used), 4)
		}
		before, oldRecords := wide.sealShards(shards, 3, n <= 8).encode(w2)
		after, records := wide.sealShards(shards, 5, n <= 8).encode(w2)
		_, oldEvent := newExpectedLineage(f.v, before).packet(t, oldRecords)
		_, event := newExpectedLineage(f.v, after).packet(t, records)
		require.Equal(t, expectedVerdictWire(oldEvent.Verdict), expectedVerdictWire(event.Verdict))
		c.Before, c.After, c.Verdict = hx(before), hx(after), hx(expectedVerdictWire(event.Verdict))
		out.Replacements = append(out.Replacements, c)
	}
	out.add(f)
	return out
}
