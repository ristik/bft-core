package main

import (
	"bytes"
	"fmt"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	nb "github.com/unicitynetwork/bft-core/reference/nativebridge"
	"math/big"
	"math/bits"
)

type source struct {
	name       string
	tx         []byte
	cd         nb.Certification
	sid, state hash
	owner      []byte
	t          uint64
}
type level struct {
	id             hash
	amount         uint64
	allocation     []byte
	link, manifest hash
	ops            []*source
}

var alice = nb.KeyFromSeed("1702/alice")
var bob = nb.KeyFromSeed("1702/bob")
var deadline = nb.Deadline{Set: true, At: nb.SealTime + 5}

func key(k *secp.PrivateKey) nb.Predicate {
	return nb.SignaturePredicate(k.PubKey().SerializeCompressed())
}
func value(v uint64) []byte { return nb.ValueData(w.Cfg.Aid, new(big.Int).SetUint64(v)) }
func signed(label string, tx []byte, k *secp.PrivateKey, prior, mask hash, to nb.Predicate) *source {
	digest := sha(tx)
	cd := nb.Certification{Source: key(k), SourceHash: prior, TxHash: digest, Deadline: deadline, Unlock: nb.SignUnlock(k, prior, digest)}
	if err := nb.VerifyUnlock(k.PubKey(), prior, digest, cd.Unlock); err != nil {
		panic(err)
	}
	sid := sha(c(cd.Source.Bytes(), b(prior[:])))
	state := sha(c(b(join([]byte{0, 0}, prior[:])), b(mask[:])))
	return &source{label, tx, cd, sid, state, to.Params, nb.SealTime}
}
func mint(label string, salt hash, amount uint64, reason, allocation []byte) *level {
	id := sha(c(b(salt[:]), u(3)))
	tx := nb.MintTx{Network: 3, Recipient: key(alice), Salt: salt, Type: w.Cfg.Ty, Justification: reason, Data: value(amount), Deadline: deadline}
	initial := sha(c(b(id[:]), b(raw(sha(txt("TOKENID"))))))
	op := signed(label, tx.Bytes(), must(nb.MinterKey(id)), initial, id, tx.Recipient)
	return &level{id: id, amount: amount, allocation: allocation, ops: []*source{op}}
}
func (l *level) spend(label string, k *secp.PrivateKey, to nb.Predicate, data []byte) *source {
	mask := sha(txt(label))
	tx := nb.TransferTx{Recipient: to, Mask: mask, Data: data, Deadline: deadline}
	op := signed(label, tx.Bytes(), k, l.ops[len(l.ops)-1].state, mask, to)
	l.ops = append(l.ops, op)
	return op
}
func (l *level) burn(label string, k *secp.PrivateKey) {
	r := tag(39052, c(u(1), b(d[:]), b(w.Cfg.Asset[:]), b(recipient[:]), nb.CAmount(new(big.Int).SetUint64(l.amount)), u(0)))
	l.spend(label, k, nb.BurnPredicate(sha(r)), r)
}
func (l *level) split(label string, left uint64) (*level, *level) {
	amounts := []uint64{left, l.amount - left}
	var ids, salts, leaves [2]hash
	for i, v := range amounts {
		salts[i] = sha(txt(label), []byte{byte(i)})
		ids[i] = sha(c(b(salts[i][:]), u(3)))
		output := sha(c(b(txt("UNICITY_NB2_11_OUTPUT")), b(l.id[:]), u(3), b(key(alice).Bytes()), b(salts[i][:]), b(ids[i][:]), b(w.Cfg.Ty[:]), b(value(v)), nb.CDeadline(deadline)))
		leaves[i] = sha([]byte{16}, ids[i][:], output[:], word(v))
	}
	j := 0
	if bytes.Compare(ids[0][:], ids[1][:]) > 0 {
		j = 1
	}
	depth := 0
	for i := range 32 {
		n := bits.LeadingZeros8(ids[0][i] ^ ids[1][i])
		depth += n
		if n < 8 {
			break
		}
	}
	root := sha([]byte{17, byte(depth)}, leaves[j][:], word(amounts[j]), leaves[1-j][:], word(amounts[1-j]))
	manifest := tag(39046, c(b(root[:])))
	op := l.spend(label, alice, nb.BurnPredicate(sha(manifest)), manifest)
	link := sha(txt("UNICITY/NB2/1.1/PARENT"), d[:], l.id[:], op.sid[:], op.cd.TxHash[:], root[:], word(l.amount))
	l.link = link
	l.manifest = root
	reason := tag(39044, c(u(2), b(link[:])))
	child := func(i int) *level {
		proof := c(c(u(uint64(depth)), b(leaves[1-i][:]), nb.CAmount(new(big.Int).SetUint64(amounts[1-i]))))
		return mint(fmt.Sprintf("%s-mint%d", label, i), salts[i], amounts[i], reason, proof)
	}
	return child(0), child(1)
}

type deposit struct {
	n                   uint64
	salt, slot, opening hash
	reason              []byte
}

func funding(n, intent uint64) deposit {
	r := nb.DepositIntentSecret(w.WalletKey, d, intent)
	rho := nb.Rho(d, r)
	slot := ke(word(n), word(6))
	pre := join(word(100), rho[:], key(alice).Bytes())
	opening := ke(pre)
	salt := nb.DepositSalt(d, n, r)
	reason := tag(39051, c(u(2), b(d[:]), u(n), b(r[:])))
	id := sha(c(b(salt[:]), u(3)))
	write(fmt.Sprintf("deposits/%d", n), doc{"nonce": fmt.Sprint(n), "intent": intent, "walletKey": h(w.WalletKey), "r": h(r), "rho": h(rho), "input": x(pre), "slot": h(slot), "word": h(opening), "salt": h(salt), "id": h(id), "J": x(reason), "calldata": x(join(selector("deposit(bytes,bytes32)"), word(64), rho[:], dyn(key(alice).Bytes())))})
	return deposit{n, salt, slot, opening, reason}
}
func (dep deposit) root() *level { return mint("root", dep.salt, 100, dep.reason, nil) }

type scenario struct {
	name   string
	dep    deposit
	levels []*level
	family []*source
}

func (s scenario) operations() []*source {
	var ops []*source
	for _, l := range s.levels {
		ops = append(ops, l.ops...)
	}
	return ops
}
func (s scenario) certify(epoch uint64) []nb.InclusionProof {
	var leaves []nb.Leaf
	all := s.family
	if len(all) == 0 {
		all = s.operations()
	}
	for _, op := range all {
		leaves = append(leaves, nb.Leaf{SID: op.sid, Value: sha(c(b(op.cd.TxHash[:]), u(op.t)))})
	}
	opts := nb.SealOpts{Network: 3, Epoch: epoch, RootRound: 1000*(epoch-1) + 40}
	proofs := must(w.Agg.Certify(leaves, nb.CertOpts{IRTime: nb.SealTime + 10, Seal: &opts, Committee: w.Roots[epoch-1]}))
	// Reuse the existing certificate checker for the single empty shard in these fixtures.
	certCfg := *w.Cfg
	certCfg.EVMPartition = certCfg.AggregatorPartition
	must(w.Trust.VerifyEVMUC(proofs[0].UC, &certCfg))
	lookup := map[*source]nb.InclusionProof{}
	for i, op := range all {
		proofs[i].CD = op.cd
		proofs[i].T = op.t
		lookup[op] = proofs[i]
	}
	var selected []nb.InclusionProof
	for _, op := range s.operations() {
		selected = append(selected, lookup[op])
	}
	return selected
}
func (s scenario) encode(proofs []nb.InclusionProof, held bool) ([]byte, []int) {
	evidence := join(txt("NB2L"), wire, size(len(s.levels)))
	var ends []int
	idx := 0
	for i, l := range s.levels {
		count := len(l.ops) - 1
		if held && i == len(s.levels)-1 {
			count--
		}
		evidence = append(evidence, join(blob(l.allocation), blob(l.ops[0].tx), blob(proofs[idx].Bytes()), size(count))...)
		ends = append(ends, len(evidence))
		idx++
		for j := 1; j <= count; j++ {
			evidence = append(evidence, blob(c(l.ops[j].tx, proofs[idx].Bytes()))...)
			ends = append(ends, len(evidence))
			idx++
		}
	}
	return evidence, ends
}

type verdict struct {
	eta    hash
	amount uint64
	data   []byte
}

func (s scenario) issue() verdict {
	l := s.levels[len(s.levels)-1]
	burn := l.ops[len(l.ops)-1]
	id := sha(c(b(txt("UNICITY_NB2_BURN")), b(burn.sid[:]), b(burn.cd.TxHash[:])))
	eta := sha(c(b(txt("UNICITY_NB2_REDEMPTION")), b(d[:]), b(id[:])))
	intact := uint64(0)
	if len(s.levels) == 1 {
		intact = 1
	}
	return verdict{eta, l.amount, join(d[:], eta[:], word(0), w.Cfg.Asset[:], pad(recipient), word(l.amount), word(s.dep.n), s.dep.opening[:], word(intact))}
}
