package main

import (
	"fmt"
	nb "github.com/unicitynetwork/bft-core/reference/nativebridge"
	"github.com/unicitynetwork/bft-go-base/types"
	"math/big"
)

// Build sparse siblings from complete fixture sets, bottom up.
type sparse map[hash]hash

func (set sparse) path(label string, key hash) (hash, []byte) {
	defaults := zero
	layer := set
	bitmap := new(big.Int)
	var siblings []byte
	for i := 0; i < 256; i++ {
		bit := byte(1 << (i % 8))
		pos := 31 - i/8
		other := key
		other[pos] ^= bit
		if sibling, ok := layer[other]; ok {
			bitmap.SetBit(bitmap, i, 1)
			siblings = append(siblings, sibling[:]...)
		}
		parents := sparse{}
		for k := range layer {
			k[pos] &= ^bit
			if _, done := parents[k]; done {
				continue
			}
			r := k
			r[pos] |= bit
			lo, ok := layer[k]
			if !ok {
				lo = defaults
			}
			hi, ok := layer[r]
			if !ok {
				hi = defaults
			}
			parents[k] = commit(label, lo[:], hi[:])
		}
		defaults = commit(label, defaults[:], defaults[:])
		key[pos] &= ^bit
		layer = parents
	}
	root, ok := layer[zero]
	if !ok {
		root = defaults
	}
	return root, join(bitmap.FillBytes(make([]byte, 32)), siblings)
}

func claim(ucBytes []byte) (hash, hash) {
	var uc types.UnicityCertificate
	if err := types.Cbor.Unmarshal(ucBytes, &uc); err != nil {
		panic(err)
	}
	ir := must(uc.InputRecord.Bytes())
	seal := must(types.Cbor.Marshal(uc.UnicitySeal))
	shard := uc.ShardTreeCertificate.Shard.Bytes()
	prefix := join(num(11, 4), num(uint64(len(shard)), 2), shard)
	encoded := join(prefix, uc.ShardConfHash, uc.InputRecord.Hash, raw(sha(ir)), blob(ucBytes))
	return commit("CLAIM_KEY", raw(sha(seal)), prefix), commit("CLAIM_VALUE", raw(sha(encoded)))
}

// Hash and expose the path for every page, including paths for multi-page operations.
func pages(evidence []byte) (hash, [][]byte) {
	var records [][]byte
	var layer []hash
	for start := 0; start < len(evidence); start += 4096 {
		chunk := evidence[start:min(start+4096, len(evidence))]
		index := size(len(layer))
		records = append(records, join(index, chunk))
		layer = append(layer, commit("PAGE", size(len(evidence)), index, num(uint64(len(chunk)), 2), chunk))
	}
	for len(layer)&(len(layer)-1) != 0 {
		layer = append(layer, commit("PAD"))
	}
	for height := 0; len(layer) > 1; height++ {
		for i := range records {
			records[i] = append(records[i], layer[(i>>height)^1][:]...)
		}
		for i := range len(layer) / 2 {
			layer[i] = commit("PAGE_NODE", layer[2*i][:], layer[2*i+1][:])
		}
		layer = layer[:len(layer)/2]
	}
	return layer[0], records
}

func session(header []byte, who addr) hash {
	return commit("SESSION", wire, be(31337), gen[:], d[:], vault[:], recovery[:], recoveryHash[:], pins[:], who[:], header[2:])
}
func digest(s hash, kind byte, opening []byte) hash {
	return commit("CHECKPOINT", s[:], []byte{kind}, opening)
}
func checkpoint(who addr) hash { return ke(pad(who), word(0)) }
func cold(header []byte, kind byte, opening []byte, proofs ...[]byte) []byte {
	start := []byte{}
	if kind == 1 && len(proofs) > 0 {
		start = raw(genesis())
	}
	return join(header, []byte{kind}, opening, num(uint64(len(proofs)), 2), start, join(proofs...))
}

// One operation per packet makes every intermediate opening observable.
func (s scenario) trace(evidence []byte, ends []int, proofs []nb.InclusionProof, v verdict, who addr, epoch uint64, dir string) doc {
	root, records := pages(evidence)
	header := join(wire, size(len(evidence)), root[:], be(epoch))
	sid := session(header, who)
	info := doc{"header": x(header), "session": h(sid), "caller": x(who[:]), "slot": h(checkpoint(who)), "pageRoot": h(root)}
	var steps []doc
	seen, claims := sparse{}, sparse{}
	prior := zero
	predecessor := []byte{0}
	index, start := 0, 0
	for levelIndex, l := range s.levels {
		for j, op := range l.ops {
			_, path := seen.path("SID_NODE", op.sid)
			seen[op.sid] = commit("SID", op.sid[:])
			key, val := claim(proofs[index].UC)
			_, branch := claims.path("CLAIM_NODE", key)
			mode := []byte{0, 0}
			if _, ok := claims[key]; ok {
				mode = join([]byte{0, 1}, val[:])
			}
			claims[key] = commit("CLAIM", key[:], val[:])
			end := ends[index]
			subset := records[start/4096 : (end-1)/4096+1]
			opcode := byte(3)
			if j == 0 {
				opcode = 1
				if levelIndex > 0 {
					opcode = 2
				}
			}
			packet := join(header, predecessor, []byte{byte(len(subset))}, join(subset...), []byte{1, opcode}, path, mode, branch)
			seq := size(index + 1)
			kind := byte(0)
			var opening []byte
			if end == len(evidence) {
				kind = 1
				opening = join(seq, v.data)
			} else {
				sr, _ := seen.path("SID_NODE", zero)
				cr, _ := claims.path("CLAIM_NODE", zero)
				levels := len(s.levels) - levelIndex
				remain := len(l.ops) - 1 - j
				phase := byte(3)
				owner, state, link, manifest := op.owner, op.state, zero, zero
				if remain == 0 {
					phase = 2
					levels--
					owner = make([]byte, 33)
					state = zero
					link = l.link
					manifest = l.manifest
				}
				intact := byte(0)
				if len(s.levels) == 1 {
					intact = 1
				}
				opening = join([]byte{phase}, seq, size(end), size(levels), size(remain), sr[:], cr[:], owner, state[:], l.id[:], word(l.amount), link[:], manifest[:], be(s.dep.n), s.dep.opening[:], []byte{intact})
				if len(opening) != 331 {
					panic("progress width")
				}
			}
			next := digest(sid, kind, opening)
			name := fmt.Sprintf("%s/run-%02d.bin", dir, index+1)
			put(name, call("run(bytes)", packet))
			if dir == "unseen" && end == len(evidence) {
				if start < 4096 {
					panic("expected unseen page")
				}
				info["steps"] = steps
				info["rejection"] = doc{"calldata": name, "prior": h(prior), "next": h(prior), "error": "EpochWindow", "from": start, "end": end}
				return info
			}
			steps = append(steps, doc{"op": op.name, "calldata": name, "prior": h(prior), "kind": kind, "opening": x(opening), "next": h(next), "from": start, "end": end, "claimKey": h(key), "claimValue": h(val)})
			predecessor = join([]byte{1}, opening)
			prior = next
			index++
			start = end
		}
	}
	info["steps"] = steps
	complete := predecessor[1:]
	put(dir+"/settle.bin", call("redeemRecovered(bytes)", cold(header, 1, complete)))
	head, gap, _ := segment(0, genesis(), v.eta, false)
	put(dir+"/advance.bin", call("advanceGaps(bytes)", cold(header, 1, complete, gap)))
	updated := join(size(index+1), v.data, be(1), head[:])
	info["gapOpening"] = x(updated)
	info["gapDigest"] = h(digest(sid, 2, updated))
	put(dir+"/gap-settle.bin", call("redeemRecovered(bytes)", cold(header, 2, updated)))
	return info
}
