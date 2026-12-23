package main

import (
	"bytes"
	"fmt"
	"math/big"
	"sort"

	"github.com/ethereum/go-ethereum/core/rawdb"
	et "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/triedb"
	nb "github.com/unicitynetwork/bft-core/reference/nativebridge"
)

func genesis() hash { return ke(raw(ke(txt("UNICITY_NB2_ARCHIVE_GENESIS"))), d[:], num(64, 2)) }

// Return the authenticated head, a gap proof (when absent) and sorted log data.
func segment(j uint64, before, eta hash, paid bool) (hash, []byte, []byte) {
	ids := make([][]byte, 64)
	for i := range ids {
		ids[i] = raw(sha(txt("background"), be(j), size(i)))
	}
	if paid {
		ids[0] = eta[:]
	}
	sort.Slice(ids, func(i, k int) bool { return bytes.Compare(ids[i], ids[k]) < 0 })
	i := (sort.Search(64, func(i int) bool { return bytes.Compare(ids[i], eta[:]) >= 0 }) + 63) % 64
	proof := join([]byte{byte(i)}, ids[i], ids[(i+1)%64])
	nodes := make([]hash, 64)
	for k := range nodes {
		nodes[k] = ke([]byte{0}, ids[k], ids[(k+1)%64])
	}
	for len(nodes) > 1 {
		proof = append(proof, nodes[i^1][:]...)
		for k := range len(nodes) / 2 {
			nodes[k] = ke([]byte{1}, nodes[2*k][:], nodes[2*k+1][:])
		}
		i /= 2
		nodes = nodes[:len(nodes)/2]
	}
	after := ke(raw(ke(txt("UNICITY_NB2_ARCHIVE_STEP"))), d[:], be(j), before[:], nodes[0][:])
	if paid {
		proof = nil
	} else if root, ok := nb.GapRoot(64, eta, proof); !ok || root != nodes[0] {
		panic("gap mismatch")
	}
	return after, proof, join(ids...)
}

type proofList []string

func (p *proofList) Put(_, v []byte) error { *p = append(*p, "0x"+x(v)); return nil }
func (p *proofList) Delete([]byte) error   { panic("unexpected deletion") }
func newTrie() *trie.Trie                  { return trie.NewEmpty(triedb.NewDatabase(rawdb.NewMemoryDatabase(), nil)) }
func insert(t *trie.Trie, k, v []byte) {
	if err := t.Update(raw(ke(k)), v); err != nil {
		panic(err)
	}
}
func proof(t *trie.Trie, k []byte) proofList {
	var p proofList
	if err := t.Prove(raw(ke(k)), &p); err != nil {
		panic(err)
	}
	return p
}
func rlpBytes(v any) []byte    { return must(rlp.EncodeToBytes(v)) }
func quantity(v []byte) string { return fmt.Sprintf("0x%x", new(big.Int).SetBytes(v)) }
func slotProof(dep deposit) {
	store, accounts := newTrie(), newTrie()
	insert(store, dep.slot[:], rlpBytes(bytes.TrimLeft(dep.opening[:], "\x00")))
	insert(store, word(0), rlpBytes(bytes.TrimLeft(accounting(1, 0, 0, 100), "\x00")))
	insert(store, word(1), rlpBytes(bytes.TrimLeft(raw(genesis()), "\x00")))
	code := ke(txt("fixture vault"))
	insert(accounts, vault[:], rlpBytes([]any{uint64(1), uint64(100), store.Hash(), code}))
	block := must(nb.NewBlock(42, nil))
	var header et.Header
	if err := rlp.DecodeBytes(block.Header, &header); err != nil {
		panic(err)
	}
	header.Root = accounts.Hash()
	block.Root = header.Root
	block.Header = rlpBytes(&header)
	uc := must(w.EVM.CertifyBlock(block, 42, 0, w.Roots[2], nb.SealOpts{Network: 3, Epoch: 3, RootRound: 2042}, nil, nil))
	must(w.Trust.VerifyEVMUC(uc, w.Cfg))
	blockRef := doc{"blockHash": "0x" + h(ke(block.Header)), "requireCanonical": true}
	account := "0x" + x(vault[:])
	slot := "0x" + h(dep.slot)
	params := []any{account, []string{slot}, blockRef, doc{"depositNonce": "0x1"}}
	storage := doc{"key": slot, "value": quantity(dep.opening[:]), "proof": proof(store, dep.slot[:])}
	response := doc{"address": account, "balance": "0x64", "nonce": "0x1", "codeHash": "0x" + h(code), "storageHash": store.Hash().Hex(), "accountProof": proof(accounts, vault[:]), "storageProof": []doc{storage}}
	write("receive", doc{"method": "eth_getProof", "params": params, "forward": params[:3], "result": response, "headerRLP": x(block.Header), "uc": x(uc), "stateRoot": h(block.Root)})
}

func direct(e []byte, v verdict, gap []byte) []byte {
	history := []byte{}
	if gap != nil {
		history = join(raw(genesis()), gap)
	}
	return join(selector("redeem(bytes,bytes32,uint64,bytes)"), word(128), v.eta[:], word(0), word(uint64(128+len(dyn(e)))), dyn(e), dyn(history))
}
func (s scenario) export(full bool) verdict {
	p := s.certify(3)
	evidence, ends := s.encode(p, false)
	held, _ := s.encode(p, true)
	put(s.name+"/return.bin", evidence)
	put(s.name+"/held.bin", held)
	v := s.issue()
	head, gap, ids := segment(0, genesis(), v.eta, false)
	var ops []doc
	for i, op := range s.operations() {
		ops = append(ops, doc{"name": op.name, "end": ends[i], "sid": h(op.sid), "state": h(op.state), "tx": x(op.tx), "txHash": h(op.cd.TxHash), "cd": x(op.cd.Bytes()), "time": op.t, "leaf": h(nb.LeafValue(op.cd.TxHash, op.t))})
	}
	write(s.name+"/expected", doc{"operations": ops, "verdict": x(v.data), "eta": h(v.eta), "value": v.amount, "gap": x(gap), "head": h(head), "sortedIds": x(ids)})
	if full {
		put(s.name+"/direct.bin", direct(evidence, v, nil))
		put(s.name+"/direct-gap.bin", direct(evidence, v, gap))
		write(s.name+"/trace", s.trace(evidence, ends, p, v, caller, 3, s.name))
	}
	return v
}
