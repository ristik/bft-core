// Checkpoint evidence assembly for the package stage vr-exactk-recover (deploy/testnet/vr_exactk.py).
//
// It rebuilds, independently of `ubft`, the inputs of `ubft trust-base checkpoint-export` for one root handoff from what a root serves
// (the activation bundle of `ubft q3 proof-envelope`, the shard configurations of `ubft q3 shard-conf`) and the UTB history, and it reads the
// recovery candidate out of the bundles. Nothing here is consensus and nothing is written outside --out. Subcommands:
//
//	split          --bundle FILE --out DIR                 the entries of a UTB history bundle, e01.cbor, e02.cbor, ...
//	shard-config   --epoch E --raw DIR                    the frozen EVM shard's configuration query (JSON)
//	build          --epoch E --raw DIR --entries DIR --out DIR --rpc URL
//	               the descriptor, body, commit proof, shard configuration, input record, paths, header and entry of epoch E's handoff;
//	               it refuses when the descriptor from the library or from the independent CBOR writer differs from the entry's StateHash,
//	               when the rebuilt handoff root differs from the commit QC's ledger hash, or when the header does not hash to the block
//	recovery-facts --epoch E --raw DIR --plan FILE         what the recovery of epoch E and the primary it supersedes committed (JSON)
//
// RAW holds proof-envelope-<epoch>.cbor and shard-conf-<epoch>.json as the stage fetched them.
package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"

	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	proof "github.com/unicitynetwork/bft-core/core/epoch/proof"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FATAL: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error, what string) {
	if err != nil {
		die("%s: %v", what, err)
	}
}

// head, cu, cb and ct are a minimal deterministic CBOR writer, independent of checkpoint.Descriptor.Encode.
func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		b := []byte{major<<5 | 25, 0, 0}
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b
	case n < 1<<32:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b
	}
	b := []byte{major<<5 | 27, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint64(b[1:], n)
	return b
}
func cu(n uint64) []byte { return head(0, n) }
func cb(b []byte) []byte { return append(head(2, uint64(len(b))), b...) }
func ct(s string) []byte { return append(head(3, uint64(len(s))), s...) }

func main() {
	if len(os.Args) < 2 {
		die("usage: checkpoint-evidence split|shard-config|build|recovery-facts ...")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "split":
		fs := flag.NewFlagSet("split", flag.ExitOnError)
		bundle, out := fs.String("bundle", "", "the UTB history bundle"), fs.String("out", "", "the directory of entries")
		_ = fs.Parse(args)
		split(*bundle, *out)
	case "shard-config":
		fs := flag.NewFlagSet("shard-config", flag.ExitOnError)
		epoch, raw := fs.Uint64("epoch", 0, "the root epoch the handoff activates"), fs.String("raw", "", "")
		_ = fs.Parse(args)
		bundle, _, _, _, _ := readBundle(*raw, *epoch)
		query, err := frozenEVMShardConfig(bundle.Snapshot)
		must(err, "locate the frozen EVM shard configuration")
		must(json.NewEncoder(os.Stdout).Encode(query), "write shard configuration query")
	case "build":
		fs := flag.NewFlagSet("build", flag.ExitOnError)
		epoch := fs.Uint64("epoch", 0, "the root epoch the handoff activates")
		raw, entries, out, rpc := fs.String("raw", "", ""), fs.String("entries", "", ""), fs.String("out", "", ""), fs.String("rpc", "", "the public execution JSON-RPC URL")
		_ = fs.Parse(args)
		build(*epoch, *raw, *entries, *out, *rpc)
	case "recovery-facts":
		fs := flag.NewFlagSet("recovery-facts", flag.ExitOnError)
		epoch := fs.Uint64("epoch", 0, "the root epoch the recovery activates")
		raw, plan, entries := fs.String("raw", "", ""), fs.String("plan", "", "the recovery plan the root returned (JSON)"), fs.String("entries", "", "the verified UTB history entries (split)")
		_ = fs.Parse(args)
		facts(*epoch, *raw, *plan, *entries)
	default:
		die("unknown subcommand %q", os.Args[1])
	}
}

type shardConfigQuery struct {
	Partition types.PartitionID `json:"partition"`
	Shard     string            `json:"shard"`
	Epoch     uint64            `json:"epoch"`
}

func frozenEVMShardConfig(snapshot *abdrc.CommittedBlock) (shardConfigQuery, error) {
	// This package's EVM partition is 8 and it has one unsplit shard. The
	// current technical record names its applied configuration's epoch. The
	// input record can still name the last acknowledged shard epoch.
	var evm types.PartitionID = 8
	if snapshot != nil {
		for i := range snapshot.ShardInfo {
			shard := &snapshot.ShardInfo[i]
			if shard.Partition == evm && shard.Shard.Length() == 0 && shard.TR != nil {
				id, err := shard.Shard.MarshalText()
				return shardConfigQuery{Partition: shard.Partition, Shard: string(id), Epoch: shard.TR.Epoch}, err
			}
		}
	}
	return shardConfigQuery{}, fmt.Errorf("partition %d has no unsplit shard with a technical record in the snapshot", evm)
}

func readEntries(dir string) []*types.RootTrustBaseV2 {
	var out []*types.RootTrustBaseV2
	for i := 1; ; i++ {
		raw, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("e%02d.cbor", i)))
		if err != nil {
			break
		}
		e, err := types.DecodeRootTrustBaseV2(raw)
		must(err, "decode entry")
		out = append(out, e)
	}
	return out
}

func split(bundle, out string) {
	raw, err := os.ReadFile(bundle)
	must(err, "read bundle")
	b, err := types.DecodeTrustBaseBundle(raw, types.TrustBaseLimits{MaxBytes: len(raw), MaxEntries: len(raw)/16 + 1})
	must(err, "decode bundle")
	must(os.MkdirAll(out, 0o755), "mkdir")
	for i, e := range b.Entries {
		enc, err := types.Cbor.Marshal(e)
		must(err, "encode")
		id, err := e.EntryID()
		must(err, "entry id")
		must(os.WriteFile(filepath.Join(out, fmt.Sprintf("e%02d.cbor", i+1)), enc, 0o644), "write")
		fmt.Printf("entry epoch=%d file=e%02d.cbor bytes=%d entryId=0x%x epochStart=%d members=%d\n", e.Epoch, i+1, len(enc), id, e.EpochStart, len(e.RootNodes))
	}
}

func rpc(url, method string, params ...any) json.RawMessage {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	must(err, "rpc request")
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	must(err, "rpc request")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	must(err, "rpc "+method)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	must(err, "rpc read "+method)
	var r struct {
		Result json.RawMessage
		Error  *struct{ Message string }
	}
	must(json.Unmarshal(data, &r), "rpc decode "+method)
	if r.Error != nil {
		die("rpc %s: %s", method, r.Error.Message)
	}
	return r.Result
}

// readBundle also returns the body's change-record hash, which the UTB entry of the epoch must carry as its own.
func readBundle(raw string, epoch uint64) (proof.Bundle, handoff.OldCommitProof, []byte, []byte, []byte) {
	data, err := os.ReadFile(filepath.Join(raw, fmt.Sprintf("proof-envelope-%d.cbor", epoch)))
	must(err, "bundle of epoch")
	bundle, env, err := proof.DecodeBundle(data)
	must(err, "DecodeBundle")
	link := env.Links[len(env.Links)-1]
	if link.Body.Epoch != epoch {
		die("the last link of the bundle names epoch %d, not %d", link.Body.Epoch, epoch)
	}
	var cp handoff.OldCommitProof
	must(types.Cbor.Unmarshal(link.Proof, &cp), "commit proof")
	// the candidate preimage is the one this handoff committed: its digest, in the context of the record's network, predecessor and attempt and of the
	// body's earliest activation, is the body's change-record hash (as proof.AuthenticateCandidate checks it), and the link carries the same bytes
	digest := sha256.Sum256(bundle.Candidate)
	want := handoffstate.D4CandidateContextHash(cp.Record.Network, cp.Record.PredecessorBodyID, cp.Record.Attempt, digest[:], link.Body.EarliestActivation)
	if len(bundle.Candidate) == 0 || !bytes.Equal(want, link.Body.ChangeRecordHash) {
		die("epoch %d: the bundle's candidate is not the one the body's change record binds", epoch)
	}
	if !bytes.Equal(link.Preimage, bundle.Candidate) {
		die("epoch %d: the bundle's candidate differs from the preimage of its link", epoch)
	}
	return bundle, cp, link.Body.Encode(), link.Proof, link.Body.ChangeRecordHash
}

func build(epoch uint64, raw, entriesDir, out, gateway string) {
	entries := readEntries(entriesDir)
	if int(epoch) > len(entries) || epoch < 2 {
		die("epoch %d is not in a history of %d entries", epoch, len(entries))
	}
	prev, succ := entries[epoch-2], entries[epoch-1]
	if prev.Epoch != epoch-1 || succ.Epoch != epoch {
		die("entry epochs %d %d", prev.Epoch, succ.Epoch)
	}
	bundle, cp, body, proofRaw, changeHash := readBundle(raw, epoch)
	if !bytes.Equal(changeHash, succ.ChangeRecordHash) {
		die("epoch %d: the body's change-record hash is not the UTB entry's", epoch)
	}
	rec := cp.Record
	snap := bundle.Snapshot
	fmt.Printf("epoch %d: record network=%d epoch=%d ordered=%d activation=%d snapshot block epoch=%d round=%d shardInfos=%d\n", epoch, rec.Network, rec.Epoch, rec.OrderedRound, rec.ActivationRound, snap.Block.Epoch, snap.Block.Round, len(snap.ShardInfo))

	var leaf *abdrc.ShardInfo
	var conf types.PartitionDescriptionRecord
	var confRaw []byte
	confs, err := filepath.Glob(filepath.Join(raw, "shard-conf-*.json"))
	must(err, "glob")
	for i := range snap.ShardInfo {
		l := &snap.ShardInfo[i]
		for _, f := range confs {
			r, err := os.ReadFile(f)
			if err != nil || len(r) == 0 {
				continue
			}
			var c types.PartitionDescriptionRecord
			if json.Unmarshal(r, &c) != nil {
				continue
			}
			h, err := c.Hash(crypto.SHA256)
			must(err, "conf hash")
			if c.PartitionTypeID == checkpoint.EVMPartitionType && l.Partition == c.PartitionID && l.Shard.Equal(c.ShardID) && bytes.Equal(h, l.ShardConfHash) {
				cbr, err := types.Cbor.Marshal(&c)
				must(err, "conf cbor")
				leaf, conf, confRaw = l, c, cbr
				fmt.Printf("  shard conf: %s partition=%d type=%d hash=%x\n", filepath.Base(f), c.PartitionID, c.PartitionTypeID, h)
			}
		}
	}
	if leaf == nil {
		// Name what was compared: a boundary whose frozen shard carries a configuration the operator did not supply is a missing input,
		// not a mismatch, and the hashes say which one to fetch.
		var have []string
		for _, f := range confs {
			r, err := os.ReadFile(f)
			if err != nil || len(r) == 0 {
				continue
			}
			var c types.PartitionDescriptionRecord
			if json.Unmarshal(r, &c) != nil {
				continue
			}
			h, err := c.Hash(crypto.SHA256)
			must(err, "conf hash")
			have = append(have, fmt.Sprintf("%s: partition=%d type=%d shard=%x hash=%x", filepath.Base(f), c.PartitionID, c.PartitionTypeID, c.ShardID.Key(), h))
		}
		var want []string
		for _, l := range snap.ShardInfo {
			want = append(want, fmt.Sprintf("partition=%d shard=%x confHash=%x", l.Partition, l.Shard.Key(), l.ShardConfHash))
		}
		die("no EVM leaf of the snapshot has a fetched shard configuration with its hash (frozen parent %x); leaves: %v; supplied: %v",
			cp.Control.FrozenParent, want, have)
	}
	ir := leaf.IR
	trHash, err := leaf.IRTR.Hash()
	must(err, "tr hash")
	fmt.Printf("  leaf IR: shardRound=%d ts=%d blockHash=%x state=%x trHash=%x; record.SuccessorTRHash=%x equal=%v\n", ir.RoundNumber, ir.Timestamp, ir.BlockHash, ir.Hash, trHash, rec.SuccessorTRHash, bytes.Equal(trHash, rec.SuccessorTRHash))

	groups := map[types.PartitionID][]abdrc.ShardInfo{}
	for _, e := range snap.ShardInfo {
		groups[e.Partition] = append(groups[e.Partition], e)
	}
	leaves := []*types.UnicityTreeData{{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: snap.Control.Digest()}}
	references := make([]rctypes.ShardReferenceEntry, 0, len(snap.ShardInfo))
	for _, e := range snap.ShardInfo {
		if e.Reference == nil {
			die("the snapshot's leaf of partition %d shard %x has no reference", e.Partition, e.Shard.Key())
		}
		references = append(references, rctypes.ShardReferenceEntry{Partition: e.Partition, Shard: e.Shard, Reference: *e.Reference})
	}
	reserved, err := rctypes.ReservedLeaf(snap.Leader, references)
	must(err, "reserved leaf")
	leaves = append(leaves, reserved)
	var starts []evmorder.Start
	for _, e := range snap.ShardInfo {
		if e.AssignmentStart != 0 {
			starts = append(starts, evmorder.Start{Partition: e.Partition, Shard: e.Shard, Epoch: e.IRTR.Epoch, Round: e.AssignmentStart})
		}
	}
	digest, err := evmorder.Commitment(starts)
	must(err, "EVM assignment starts")
	if digest != nil {
		leaves = append(leaves, &types.UnicityTreeData{Partition: rctypes.EVMOrderPartition, ShardTreeRoot: digest})
	}
	partitions := make([]types.PartitionID, 0, len(groups))
	for p := range groups {
		partitions = append(partitions, p)
	}
	sort.Slice(partitions, func(i, j int) bool { return partitions[i] < partitions[j] })
	shardTrees := map[types.PartitionID]types.ShardTree{}
	for _, p := range partitions {
		var scheme types.ShardingScheme
		var in []types.ShardTreeInput
		for _, e := range groups[p] {
			if e.Shard.Length() != 0 {
				scheme = append(scheme, e.Shard)
			}
			th, err := e.IRTR.Hash()
			must(err, "tr hash")
			in = append(in, types.ShardTreeInput{Shard: e.Shard, IR: e.IR, TRHash: th, ShardConfHash: e.ShardConfHash})
		}
		st, err := types.CreateShardTree(scheme, in, crypto.SHA256)
		must(err, "shard tree")
		shardTrees[p] = st
		leaves = append(leaves, &types.UnicityTreeData{Partition: p, ShardTreeRoot: st.RootHash()})
	}
	utree, err := types.NewUnicityTree(crypto.SHA256, leaves)
	must(err, "unicity tree")
	root := utree.RootHash()
	qcRoot := cp.CommitQC.LedgerCommitInfo.Hash
	fmt.Printf("  rebuilt handoff root=%x, commit QC ledger hash=%x equal=%v\n", root, qcRoot, bytes.Equal(root, qcRoot))
	if !bytes.Equal(root, qcRoot) {
		die("the rebuilt handoff root differs from the commit QC's ledger hash")
	}
	shardPath, err := shardTrees[leaf.Partition].Certificate(leaf.Shard)
	must(err, "shard path")
	unicityPath, err := utree.Certificate(leaf.Partition)
	must(err, "unicity path")

	blockHash := hexutil.Encode(ir.BlockHash)
	var blk map[string]json.RawMessage
	must(json.Unmarshal(rpc(gateway, "eth_getBlockByHash", blockHash, false), &blk), "block")
	var hdr ethtypes.Header
	jb, err := json.Marshal(blk)
	must(err, "block json")
	must(json.Unmarshal(jb, &hdr), "header json")
	hraw, err := rlp.EncodeToBytes(&hdr)
	must(err, "rlp")
	fmt.Printf("  frozen block %s number=%d header rlp=%d bytes keccak=%x equal=%v\n", blockHash, hdr.Number, len(hraw), ethcrypto.Keccak256(hraw), bytes.Equal(ethcrypto.Keccak256(hraw), ir.BlockHash))
	if !bytes.Equal(ethcrypto.Keccak256(hraw), ir.BlockHash) {
		die("the header does not hash to the frozen block")
	}

	prevID, err := prev.EntryID()
	must(err, "previous entry id")
	d, err := checkpoint.New(prevID, rec, root, leaf.Partition, leaf.Shard, leaf.ShardConfHash, ir)
	must(err, "checkpoint.New")
	draw, err := d.Encode()
	must(err, "encode descriptor")
	dh, err := d.Hash()
	must(err, "descriptor hash")
	cfh, err := conf.Hash(crypto.SHA256)
	must(err, "conf hash")
	hand := head(4, 17)
	for _, x := range [][]byte{ct("UNICITY_UTB_CHECKPOINT"), cu(1), cu(uint64(rec.Network)), cb(prevID[:]), cu(rec.Epoch), cu(rec.Epoch + 1), cu(rec.OrderedRound), cu(succ.EpochStart),
		cb(rec.ID()), cb(qcRoot), cu(uint64(leaf.Partition)), cb(leaf.Shard.Bytes()), cb(cfh), cu(ir.RoundNumber), cb(ir.BlockHash), cb(ir.Hash), cu(ir.Timestamp)} {
		hand = append(hand, x...)
	}
	hh := sha256.Sum256(hand)
	entryField := []byte(succ.StateHash)
	libOK, handOK := bytes.Equal(dh[:], entryField), bytes.Equal(hh[:], entryField)
	fmt.Printf("  descriptor: library %d bytes hash=%x; independent writer %d bytes hash=%x; entry StateHash=%x\n", len(draw), dh, len(hand), hh, entryField)
	fmt.Printf("  DERIVATION epoch=%d library==entry:%v independent==entry:%v independent==library(bytes):%v\n", epoch, libOK, handOK, bytes.Equal(hand, draw))
	if !libOK || !handOK || !bytes.Equal(hand, draw) {
		die("the descriptor does not derive the entry's StateHash")
	}

	must(os.MkdirAll(out, 0o755), "mkdir")
	w := func(name string, v []byte) { must(os.WriteFile(filepath.Join(out, name), v, 0o644), name) }
	enc := func(v any) []byte {
		b, err := types.Cbor.Marshal(v)
		must(err, "cbor")
		return b
	}
	w("descriptor.cbor", draw)
	w("body.cbor", body)
	w("commit-proof.cbor", proofRaw)
	w("shard-conf.cbor", confRaw)
	w("input-record.cbor", enc(ir))
	w("shard-path.cbor", enc(shardPath))
	w("unicity-path.cbor", enc(unicityPath))
	w("header.rlp", hraw)
	w("entry.cbor", enc(succ))
	w("tr-hash.txt", []byte("0x"+hex.EncodeToString(trHash)+"\n"))
}

// candidateOf decodes the committed candidate preimage of a bundle: a standing candidate (the primary of the standing profile) or a plain one.
func candidateOf(raw []byte) (assignment.Candidate, bool) {
	if s, err := assignment.DecodeStandingCandidate(raw); err == nil {
		return s.Candidate, true
	}
	c, err := assignment.DecodeCandidate(raw)
	must(err, "decode candidate")
	return c, false
}

func identityFacts(ids []assignment.Identity) map[string]any {
	digest, err := assignment.IdentitiesDigest(ids)
	must(err, "identities digest")
	roots := make([]string, 0, len(ids))
	for _, i := range ids {
		roots = append(roots, i.RootNodeID)
	}
	sort.Strings(roots)
	return map[string]any{"digest": hexutil.Encode(digest[:]), "rootNodeIds": roots, "count": len(ids)}
}

func facts(epoch uint64, raw, planFile, entriesDir string) {
	if epoch < 3 {
		die("the recovery activates root epoch 3 or later (the primary it supersedes is the epoch before)")
	}
	recBundle, _, _, _, recHash := readBundle(raw, epoch)
	primBundle, primProof, _, _, primHash := readBundle(raw, epoch-1)
	// both candidates are bound to the verified UTB entries of their epochs (the entry carries the body's change-record hash)
	entries := readEntries(entriesDir)
	if int(epoch) > len(entries) {
		die("the history of %d entries does not reach epoch %d", len(entries), epoch)
	}
	if !bytes.Equal(entries[epoch-1].ChangeRecordHash, recHash) || !bytes.Equal(entries[epoch-2].ChangeRecordHash, primHash) {
		die("a candidate's change-record hash is not its UTB entry's")
	}
	rc, rStanding := candidateOf(recBundle.Candidate)
	pc, pStanding := candidateOf(primBundle.Candidate)
	out := map[string]any{"epoch": epoch, "candidatesBoundToEntries": true, "recovery": map[string]any{
		"kind": rc.Kind, "isRecoveryKind": rc.Kind == assignment.KindRecovery, "standing": rStanding, "pops": len(rc.PoPs), "changes": len(rc.Changes),
		"identities": identityFacts(rc.Identities), "replacedAssignmentBytes": len(rc.ReplacedAssignment),
	}}
	rec := out["recovery"].(map[string]any)
	if rc.Supersedes != nil {
		rec["supersededH"] = hexutil.Encode(rc.Supersedes.SupersededH)
		rec["supersessionChainLen"] = rc.Supersedes.ChainLen
	}
	digest := sha256.Sum256(recBundle.Candidate)
	rec["candidateSha256"] = hexutil.Encode(digest[:])
	primary := map[string]any{"epoch": epoch - 1, "isPrimaryKind": pc.Kind == assignment.KindPrimary, "standing": pStanding, "hRecordId": hexutil.Encode(primProof.Record.ID())}
	if pc.Authorization != nil {
		primary["authorizationK"] = identityFacts(pc.Authorization.K)
	}
	out["primary"] = primary
	if planFile != "" {
		data, err := os.ReadFile(planFile)
		must(err, "read plan")
		var plan abdrc.HandoffApprovalMsg
		must(json.Unmarshal(data, &plan), "decode plan")
		ps := sha256.Sum256(plan.CandidatePreimage)
		out["plan"] = map[string]any{"receiptsBytes": len(plan.Receipts), "primaryPopsBytes": len(plan.PrimaryPoPs), "candidateSha256": hexutil.Encode(ps[:]),
			"candidateMatchesBundle": bytes.Equal(plan.CandidatePreimage, recBundle.Candidate)}
	}
	enc, err := json.MarshalIndent(out, "", " ")
	must(err, "json")
	fmt.Println(string(enc))
}
