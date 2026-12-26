package nb2ref

import (
	"encoding/binary"
	"errors"
	"slices"

	"github.com/unicitynetwork/bft-core/reference/sealregistry"
)

// Wallet rules of bridge protocol 11 (docs/design/nb2-fresh-seals-block-history.md section 5).

var (
	ErrRootAllocation = errors.New("nb2 fresh: the root allocation is neither empty nor a history witness")
	ErrBlockHistory   = errors.New("nb2 fresh: block not in the registry's history")
	ErrStateProof     = errors.New("nb2 fresh: account or storage proof does not verify")
	ErrStateCode      = errors.New("nb2 fresh: account has another runtime code hash")
)

// Bounds of the wallet's account and storage proofs. A path under a hashed 32-byte key has at most 64 nibbles, so 65 nodes, and
// its largest node is a branch of 17 fields.
const (
	MaxStateProofNodes = 65
	MaxStateNodeBytes  = 1024
	MaxViewShards      = 8 // shards of a partition that one partition view covers
)

// RegistryAddress is 0xff...02, the seal registry's account.
var RegistryAddress = [20]byte{0: 0xff, 19: 0x02}

// StateProof is an account of the EVM and some of its storage words under a certified header, the parts of an eth_getProof answer.
type StateProof struct {
	UC, Header []byte
	Account    [][]byte
	Storage    []SlotProof
}

type SlotProof struct {
	Slot  [32]byte
	Nodes [][]byte
}

// FreshWallet is a wallet's own authority: its verified trust-base history up to its tip T, as registry words, and the epoch
// records it has proven. It accepts by the rules of the contracts, with T in place of the imported tip.
type FreshWallet struct {
	*FlatVerifier
	registryCode [32]byte
	history      b1ref.Words
	records      map[uint64]walletRecord
}

type walletRecord struct {
	root, count [32]byte
	sealEpoch   uint64 // of the certificate the record was proven under
}

// NewFreshWallet takes the history as the words the registry would hold after importing it.
func NewFreshWallet(gamma []byte, deployment FlatDeployment, history b1ref.Words, pins b1ref.Pins, registryCode [32]byte) (*FreshWallet, error) {
	v, err := NewFreshVerifier(gamma, deployment, FlatAuthority{Registry: history, Pins: pins})
	if err != nil {
		return nil, err
	}
	w := &FreshWallet{FlatVerifier: v, registryCode: registryCode, records: map[uint64]walletRecord{}}
	return w, w.Advance(history)
}

// Advance takes a longer verified history. A record proven under a certificate that is now older than the previous epoch is
// dropped and has to be proven again.
func (w *FreshWallet) Advance(history b1ref.Words) error {
	tip, err := wordU64(history[b1ref.FixedSlot("b1.importedTipEpoch")])
	if err != nil {
		return err
	}
	w.history = history
	for epoch, r := range w.records {
		if r.sealEpoch+1 < tip {
			delete(w.records, epoch)
		}
	}
	w.view()
	return nil
}

func (w *FreshWallet) view() {
	words := make(b1ref.Words, len(w.history)+2*len(w.records))
	for k, v := range w.history {
		words[k] = v
	}
	for epoch, r := range w.records {
		words[b1ref.HistoryEpochSlot(epoch, 0)], words[b1ref.HistoryEpochSlot(epoch, 1)] = r.root, r.count
	}
	w.authority.Registry = words
}

func wordU64(v [32]byte) (uint64, error) {
	if !zeroFlat(v[:24]) {
		return 0, ErrStateProof
	}
	return binary.BigEndian.Uint64(v[24:]), nil
}

// ProveState returns the storage words of an account with the given runtime code hash, under an EVM certificate of epoch T or
// T-1, and that epoch.
func (w *FreshWallet) ProveState(p *StateProof, address [20]byte, code [32]byte) (words [][32]byte, sealEpoch uint64, err error) {
	if len(p.UC) > MaxEVMUCBytes || len(p.Header) > MaxHeaderBytes {
		return nil, 0, ErrInputTooLarge
	}
	for _, path := range append([][][]byte{p.Account}, slotPaths(p.Storage)...) {
		if len(path) > MaxStateProofNodes || slices.ContainsFunc(path, func(n []byte) bool { return len(n) > MaxStateNodeBytes }) {
			return nil, 0, ErrInputTooLarge
		}
	}
	claim, uc, err := w.claim(p.UC, w.cfg.EVMPartition, w.cfg.EVMShard)
	if err != nil {
		return nil, 0, err
	}
	if err := w.authority.verify([]flatClaim{claim}, true); err != nil {
		return nil, 0, err
	}
	header, err := bindHeader(p.Header, uc)
	if err != nil {
		return nil, 0, err
	}
	key := HE(address[:])
	leaf, err := mptVerify([32]byte(header.Root), key[:], p.Account)
	if err != nil {
		return nil, 0, errors.Join(ErrStateProof, err)
	}
	account, err := rlpDecode(leaf)
	if err != nil || !account.list || len(account.kids) != 4 || account.kids[2].list || len(account.kids[2].str) != 32 ||
		account.kids[3].list || len(account.kids[3].str) != 32 {
		return nil, 0, errors.Join(ErrStateProof, err)
	}
	if [32]byte(account.kids[3].str) != code {
		return nil, 0, ErrStateCode
	}
	for _, s := range p.Storage {
		key := HE(s.Slot[:])
		leaf, err := mptVerify([32]byte(account.kids[2].str), key[:], s.Nodes)
		if err != nil {
			return nil, 0, errors.Join(ErrStateProof, err)
		}
		it, err := rlpDecode(leaf)
		if err != nil {
			return nil, 0, errors.Join(ErrStateProof, err)
		}
		v, ok := it.uintBytes()
		if !ok || len(v) == 0 {
			return nil, 0, ErrStateProof
		}
		var word [32]byte
		copy(word[32-len(v):], v)
		words = append(words, word)
	}
	return words, uc.UnicitySeal.Epoch, nil
}

func slotPaths(s []SlotProof) (out [][][]byte) {
	for _, p := range s {
		out = append(out, p.Nodes)
	}
	return out
}

// ProveRecord proves the registry's record of an epoch, root and count, and keeps it for receipts by path.
func (w *FreshWallet) ProveRecord(epoch uint64, p *StateProof) error {
	if len(p.Storage) != 2 || p.Storage[0].Slot != b1ref.HistoryEpochSlot(epoch, 0) || p.Storage[1].Slot != b1ref.HistoryEpochSlot(epoch, 1) {
		return ErrStateProof
	}
	words, sealEpoch, err := w.ProveState(p, RegistryAddress, w.registryCode)
	if err != nil {
		return err
	}
	if count, err := wordU64(words[1]); err != nil || count > b1ref.MaxHistoryLeaves {
		return errors.Join(ErrStateProof, err)
	}
	w.records[epoch] = walletRecord{words[0], words[1], sealEpoch}
	w.view()
	return nil
}

// ReturnPlan is what a wallet does before it sends a return.
type ReturnPlan struct {
	Replace []int // seals to replace by ones of the target epoch, as positions in the given list
	Wait    bool  // the EVM hasn't imported the target epoch yet
}

// PlanReturn takes the EVM's imported tip and the epoch of every seal the return is judged by: the aggregator proofs at every
// level, and the deposit's certificate when it isn't proven by path. The target is the tip, or the newest seal's epoch if the EVM
// is behind it. Only a return whose seals are all of the tip's epoch survives the next switch.
func PlanReturn(importedTip uint64, seals []uint64) (p ReturnPlan) {
	target := max(importedTip, slices.Max(seals))
	p.Wait = target > importedTip
	for i, e := range seals {
		if e < target {
			p.Replace = append(p.Replace, i)
		}
	}
	return p
}

// StaleSeals lists the seals older than the window of tip T, which a wallet replaces before it hands a token over.
func StaleSeals(tip uint64, seals []uint64) (stale []int) {
	for i, e := range seals {
		if e+1 < tip {
			stale = append(stale, i)
		}
	}
	return stale
}

// ProofRequest asks one shard for the replacement of the listed proofs.
type ProofRequest struct {
	Shard  int   `json:"shard"`
	Proofs []int `json:"proofs"`
}

// PlanRequests groups proofs by the shard that holds each: one batch request per touched shard. With up to eight shards in the
// partition, all answers are under one seal, else each shard's are under a seal of its own.
func PlanRequests(shards int, owner []int) (requests []ProofRequest, oneSeal bool) {
	for s := range shards {
		r := ProofRequest{Shard: s}
		for i, o := range owner {
			if o == s {
				r.Proofs = append(r.Proofs, i)
			}
		}
		if r.Proofs != nil {
			requests = append(requests, r)
		}
	}
	return requests, shards <= MaxViewShards
}

// ReplaceProofs rebuilds evidence of protocol 11 with other certificates. replace gets every certified transaction in evidence
// order and returns an inclusion proof whose path and certificate are taken over, or nil to keep the old one. The certified data,
// the reference time and every signed byte stay. A witness replaces the root allocation.
func ReplaceProofs(evidence []byte, witness *HistoryWitness, replace func(i int, old *InclusionProof) *InclusionProof) ([]byte, error) {
	r := flatRecordReader{read: func(pos uint64, n int) ([]byte, error) {
		if pos > uint64(len(evidence)) || uint64(n) > uint64(len(evidence))-pos {
			return nil, ErrTruncated
		}
		return evidence[pos : pos+uint64(n)], nil
	}}
	levels, err := r.prelude(true)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(evidence[:flatPreludeBytes])
	i := 0
	swap := func(p *InclusionProof) []byte {
		if n := replace(i, p); n != nil {
			p.Bitmap, p.Siblings, p.UC = n.Bitmap, n.Siblings, n.UC
		}
		i++
		return p.Bytes()
	}
	for level := range levels {
		var alloc []byte
		if level == 0 {
			alloc, err = r.rootAllocation(freshAnyAllocation)
		} else {
			alloc, err = r.blob(FlatMaxAllocation)
		}
		if err != nil {
			return nil, err
		}
		if level == 0 && witness != nil {
			alloc = witness.Bytes()
		}
		tx, err := r.blob(FlatMaxRootMint)
		if err != nil {
			return nil, err
		}
		proof, err := r.blob(FlatMaxPair - 8)
		if err != nil {
			return nil, err
		}
		it, err := scanNative(proof)
		if err != nil {
			return nil, err
		}
		p, err := decodeProof(it, proof)
		if err != nil {
			return nil, err
		}
		count, err := r.take(8)
		if err != nil {
			return nil, err
		}
		out = append(flatBlob(flatBlob(flatBlob(out, alloc), tx), swap(p)), count...)
		for range binary.BigEndian.Uint64(count) {
			data, err := r.blob(FlatMaxPair)
			if err != nil {
				return nil, err
			}
			pair, err := scanNative(data)
			if err != nil {
				return nil, err
			}
			if err := pair.array(2); err != nil {
				return nil, err
			}
			p, err := decodeProof(&pair.kids[1], data)
			if err != nil {
				return nil, err
			}
			out = flatBlob(out, CArr(pair.kids[0].raw(data), swap(p)))
		}
	}
	if r.pos != uint64(len(evidence)) {
		return nil, ErrTrailing
	}
	return out, nil
}
