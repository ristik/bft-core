package nb2ref

// Signed fixtures of bridge protocol 11. Expected values come from the recipe: the lineage model of flat_expect_test.go, the
// block-hash tree of b1gen, and outcomes written down with each case. Nothing here calls the verifier.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/core/rawdb"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/reference/sealregistry"
	"github.com/unicitynetwork/bft-core/reference/sealregistry/b1gen"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	freshTips   = 6  // root epochs of the fixture chain
	freshBlocks = 40 // EVM blocks per root epoch: epoch e has the blocks 40(e-1) to 40e-1, and its record covers the ones before
)

var freshPins = b1ref.Pins{GenesisCommitment: HU([]byte("fixture/11/b1-genesis")), ProfileHash: HU([]byte("fixture/11/b1-profile"))}

func freshStart(epoch uint64) uint64 { return max(1, RotationRound*(epoch-1)) }

// freshFixture is one chain of six root epochs with its own blocks.
type freshFixture struct {
	t       *testing.T
	name    string
	context string
	w       *World
	v       *FlatVerifier        // for its configuration, domain and deployment only
	blocks  map[uint64][32]byte  // the hashes of the blocks that carry receipts
	next    map[uint64]uint64    // next free block by epoch
	frozen  uint64               // blocks below this are covered by a tree that was used
	trees   map[uint64]freshTree // by the epoch of the record
}

type freshTree struct {
	root     [32]byte
	siblings func(uint64) [][32]byte
}

// freshERC20Profile is the profile hash in the configuration of the published nb2-fresh-history-v1 vectors. It is the one of wire
// version 0x0101.
// No verifier interprets it, and the contracts and the wallet hold byte-identical copies of the vectors.
var freshERC20Profile = [32]byte(mustHex("f05dd5c3563165d73c1cf91a5af79ec7afcaa77edc90061c6e7666bf53a8b0b6"))

func newFreshFixture(t *testing.T, name string, erc20 bool) *freshFixture {
	t.Helper()
	f := &freshFixture{t: t, name: name, context: "native", blocks: map[uint64][32]byte{}, next: map[uint64]uint64{}, trees: map[uint64]freshTree{}}
	if erc20 {
		f.context = "erc20"
		world, err := NewWorld(64, 16, 2)
		require.NoError(t, err)
		cfg := *world.Cfg
		token, generation, pins := Recipient20("erc20-a"), HU([]byte("erc20-generation")), HU([]byte("erc20-pins"))
		cfg.SemanticProfileHash = freshERC20Profile
		cfg.ERC20 = &ERC20Config{token, generation, pins}
		cfg.Asset, cfg.Ty, cfg.Aid = ERC20AssetIDs(cfg.ChainID, token, cfg.ExecutionGenesis)
		cfg.Vault = Recipient20("erc20-vault")
		f.w, f.v, _ = flatFixtureVerifierFor(t, FlatConfigBytes(&cfg), FlatDeployment{
			Salt: generation, Pins: pins, Runtime: HE([]byte("erc20-recovery-runtime")), Recovery: Recipient20("erc20-recovery")})
	} else {
		f.w, f.v, _ = flatFixtureVerifier(t)
	}
	for e := uint64(len(f.w.Entries)) + 1; e <= freshTips; e++ {
		next, err := NewCommittee(fmt.Sprintf("root-%d", e), 3)
		require.NoError(t, err)
		entry, err := f.w.Roots[e-2].Successor(f.w.Entries[e-2], next, freshStart(e))
		require.NoError(t, err)
		f.w.Roots, f.w.Entries = append(f.w.Roots, next), append(f.w.Entries, entry)
	}
	return f
}

// registryWords are the registry's words with the given imported tip, without the history.
func (f *freshFixture) registryWords(tip uint64) b1ref.Words {
	f.t.Helper()
	var epochs []b1state.Entry
	for i, entry := range f.w.Entries[:tip] {
		id, err := entry.EntryID()
		require.NoError(f.t, err)
		e := b1state.Entry{Epoch: entry.Epoch, BodyKind: 1, BodyID: id, Start: entry.EpochStart, SigningScheme: 1,
			SigningConfigHash: HU([]byte("fixture/signing-config"))}
		if i != 0 {
			e.BodyKind, e.ActivationCommitID = 2, HU([]byte("fixture/activation"))
		}
		if entry.Epoch < tip {
			end := f.w.Entries[i+1].EpochStart
			e.End = &end
		}
		for _, m := range entry.RootNodes {
			e.Members = append(e.Members, b1state.Member{NodeID: m.NodeID, Key: [33]byte(m.SigKey), Weight: m.Stake})
		}
		require.NoError(f.t, e.Validate())
		epochs = append(epochs, e)
	}
	return b1ref.Model{GenesisCommitment: freshPins.GenesisCommitment, ProfileHash: freshPins.ProfileHash, Phase: 2, Network: f.w.Cfg.Network,
		GenesisEpoch: 1, ImportedTip: tip, OriginReady: true, Origin: 1, RootRound: 10_000, Epochs: epochs}.Words()
}

func (f *freshFixture) opts(epoch uint64, o ReceiptOpts) ReceiptOpts {
	o.Rotated = epoch > 1
	o.Seal = &SealOpts{Network: DevNetwork, Epoch: epoch, RootRound: freshStart(epoch) + DevRootRound}
	o.Committee = f.w.Roots[epoch-1]
	return o
}

// receipt puts log into the next block of an epoch and certifies the block with a seal of that epoch.
func (f *freshFixture) receipt(log RawLog, epoch uint64, o ReceiptOpts) (*DepositProof, uint64) {
	f.t.Helper()
	n := freshBlocks*(epoch-1) + 9 + f.next[epoch]
	f.next[epoch]++
	require.Less(f.t, n, freshBlocks*epoch)
	require.GreaterOrEqual(f.t, n, f.frozen, "a used tree already covers block %d", n)
	f.w.nextBlock = n
	p, err := f.w.ReceiptProof(log, f.opts(epoch, o))
	require.NoError(f.t, err)
	f.blocks[n] = expectedKeccak(p.Header)
	return p, n
}

// tree is the block-hash tree an epoch's record holds.
func (f *freshFixture) tree(epoch uint64) freshTree {
	if tr, ok := f.trees[epoch]; ok {
		return tr
	}
	count := freshBlocks * (epoch - 1)
	f.frozen = max(f.frozen, count)
	root, siblings := b1gen.HistoryTree(count, func(i uint64) [32]byte {
		if h, ok := f.blocks[i]; ok {
			return h
		}
		return expectedKeccak([]byte("fixture/block"), binary.BigEndian.AppendUint64(nil, i))
	})
	f.trees[epoch] = freshTree{root, siblings}
	return f.trees[epoch]
}

// witness is u64(epoch) || siblings for a block, against the record of an epoch.
func (f *freshFixture) witness(epoch, number uint64) []byte {
	out := binary.BigEndian.AppendUint64(nil, epoch)
	for _, s := range f.tree(epoch).siblings(number) {
		out = append(out, s[:]...)
	}
	require.Len(f.t, out, 1032)
	return out
}

// receiptContainer is a receipt proof container of any version and authority field.
func receiptContainer(version uint64, authority []byte, p *DepositProof) []byte {
	nodes := make([][]byte, len(p.Nodes))
	for i, n := range p.Nodes {
		nodes[i] = CBytes(n)
	}
	return CArr(CUint(version), authority, CBytes(p.Header), CUint(p.TxIndex), CUint(p.LogIndex), CArr(nodes...))
}

func (f *freshFixture) byPath(p *DepositProof, epoch, number uint64) []byte {
	return receiptContainer(2, CBytes(f.witness(epoch, number)), p)
}

// freshDeposit is a deposit into the vault and the unsigned root token it funds.
type freshDeposit struct {
	draft  *Draft
	proof  *DepositProof
	number uint64
	n      uint64
	r      [32]byte
	rho    [32]byte
}

func (f *freshFixture) deposit(n uint64, epoch uint64, o ReceiptOpts) *freshDeposit {
	f.t.Helper()
	key := Key("fresh-root")
	r := DepositIntentSecret(f.w.WalletKey, f.v.domain, n)
	rho := Rho(f.v.domain, r)
	log := RawLog{Address: f.w.Cfg.Vault, Topics: depositLogTopics(f.w.Cfg, n), Data: DepositedData(f.v.domain, big.NewInt(100), rho, FirstOwner(key))}
	p, number := f.receipt(log, epoch, o)
	d := &freshDeposit{proof: p, number: number, n: n, r: r, rho: rho}
	d.draft = f.draft(d, CBytes(p.UC))
	return d
}

// draft is the root token with a given encoding of the deposit proof's certificate field.
func (f *freshFixture) draft(d *freshDeposit, certificate []byte) *Draft {
	key := Key("fresh-root")
	j := CTag(39051, CArr(CUint(1), CBytes(f.v.domain[:]), CUint(d.n), CBytes(d.r[:]), receiptContainer(1, certificate, d.proof)))
	return &Draft{Mint: MintTx{Network: f.w.Cfg.Network, Recipient: sigPred(key), Salt: DepositSalt(f.v.domain, d.n, d.r), Type: f.w.Cfg.Ty,
		Justification: j, Data: ValueData(f.w.Cfg.Aid, big.NewInt(100))}, Owners: []*secp256k1.PrivateKey{key}}
}

// freshLineage is a finished lineage: every level transfers once, then splits, returns or holds.
type freshLineage struct {
	f      *freshFixture
	levels []flatFixtureLevel
	proofs []*InclusionProof // in evidence order
}

func (f *freshFixture) lineage(d *Draft, splits int, held bool) *freshLineage {
	f.t.Helper()
	fresh := *d // the same root token starts several lineages
	fresh.Transfers, fresh.Owners, fresh.Cert = nil, slices.Clone(d.Owners), nil
	d = &fresh
	l := &freshLineage{f: f}
	var allocation []byte
	for level := 0; ; level++ {
		key := Key(fmt.Sprintf("fresh-owner-%d", level))
		d.Transfer(sigPred(key), key)
		if level == splits {
			break
		}
		parent, kids, paths := flatFixtureSplit(f.t, f.w, f.v, d, int64(99-level), 1)
		l.levels = append(l.levels, flatFixtureLevel{allocation, parent})
		d, allocation = kids[0], paths[0]
	}
	var last *Token
	if held {
		var err error
		last, err = f.w.Finalize(d)
		require.NoError(f.t, err)
	} else {
		last = flatFixtureReturn(f.t, f.w, f.v, d, 7)
	}
	l.levels = append(l.levels, flatFixtureLevel{allocation, last})
	l.collect()
	return l
}

func (l *freshLineage) collect() {
	l.proofs = nil
	for _, level := range l.levels {
		l.proofs = append(append(l.proofs, &level.token.MintProof), ptrs(level.token.Proofs)...)
	}
}

// clone lets a case alter certificates without touching the others.
func (l *freshLineage) clone() *freshLineage {
	out := &freshLineage{f: l.f, levels: slices.Clone(l.levels)}
	for i := range out.levels {
		tok := *out.levels[i].token
		tok.Proofs = slices.Clone(tok.Proofs)
		out.levels[i].token = &tok
	}
	out.collect()
	return out
}

func proofLeaf(p *InclusionProof) Leaf {
	return Leaf{StateID(p.CD.Source, p.CD.SourceHash), LeafValue(p.CD.TxHash, p.T)}
}

// seal gives the lineage certificates of the listed epochs: one for all, or one per certified transaction.
func (l *freshLineage) seal(epochs ...uint64) *freshLineage {
	l.f.t.Helper()
	out := l.clone()
	for i, p := range out.proofs {
		e := epochs[0]
		if len(epochs) > 1 {
			e = epochs[i]
		}
		got, err := l.f.w.Agg.Certify([]Leaf{proofLeaf(p)}, CertOpts{IRTime: DevTime + 10_000, Committee: l.f.w.Roots[e-1],
			Seal: &SealOpts{Network: DevNetwork, Epoch: e, RootRound: freshStart(e) + 100 + uint64(i)}})
		require.NoError(l.f.t, err)
		p.Bitmap, p.Siblings, p.UC = got[0].Bitmap, got[0].Siblings, got[0].UC
	}
	return out
}

func (l *freshLineage) encode(allocation []byte) ([]byte, []flatSourceFixture) {
	l.f.t.Helper()
	levels := slices.Clone(l.levels)
	levels[0].allocation = allocation
	return flatFixtureEncodeVersion(l.f.t, levels, 0x0102)
}

func (f *freshFixture) evidence(raw []byte) *FlatEvidence {
	e, err := NewFreshEvidence(raw)
	require.NoError(f.t, err)
	return e
}

func topicsWire(log RawLog) []byte {
	return bytes.Join([][]byte{log.Topics[0][:], log.Topics[1][:]}, nil)
}

// expectRun is the outcome of the given operations on a model.
func expectRun(t *testing.T, call *freshCall, model *expectedLineage, records []flatSourceFixture) (*FlatState, FlatEvent) {
	t.Helper()
	state, event := model.packet(t, records)
	log := expectedLog(event, model.runtimeAddress)
	call.Topics, call.Data = hex.EncodeToString(topicsWire(log)), hex.EncodeToString(log.Data)
	if state != nil {
		call.NewState = hex.EncodeToString(expectedStateWire(*state))
	}
	return state, event
}

// operationsOffset is where a packet's first operation starts, behind the pages and the operation count.
func operationsOffset(p FlatRunPacket) int {
	n := 42 + 1
	if p.Prior != nil {
		n += FlatStateBytes + 4 + len(p.Receipt)
	}
	n++
	for _, page := range p.Pages {
		n += 8 + len(page.Data) + 32*len(page.Siblings)
	}
	return n + 1
}

// rewrite alters a packet's bytes and frames them again.
func rewrite(t *testing.T, entry FlatEntry, calldata []byte, change func([]byte) []byte) []byte {
	t.Helper()
	raw, err := entry.DecodeCalldata(calldata)
	require.NoError(t, err)
	out, err := entry.Calldata(change(bytes.Clone(raw)))
	require.NoError(t, err)
	return out
}

// ---- EVM state ---------------------------------------------------------------------------------------------------------

type fixtureAccount struct {
	Nonce   uint64
	Balance *big.Int
	Root    [32]byte
	Code    []byte
}

func fixtureTrie(t *testing.T, leaves map[[32]byte][]byte) *trie.Trie {
	t.Helper()
	tr := trie.NewEmpty(triedb.NewDatabase(rawdb.NewMemoryDatabase(), nil))
	for k, v := range leaves {
		key := expectedKeccak(k[:])
		if k == ([32]byte{}) {
			continue
		}
		require.NoError(t, tr.Update(key[:], v))
	}
	return tr
}

func triePath(t *testing.T, tr *trie.Trie, key [32]byte) [][]byte {
	t.Helper()
	var nodes nodeList
	require.NoError(t, tr.Prove(key[:], &nodes))
	return nodes
}

// stateProof proves slots of the registry account with the given words and code, in the state of the epoch's next block.
func (f *freshFixture) stateProof(epoch uint64, words b1ref.Words, code []byte, slots ...[32]byte) *StateProof {
	f.t.Helper()
	leaves := map[[32]byte][]byte{}
	for k, v := range words {
		enc, err := rlp.EncodeToBytes(bytes.TrimLeft(v[:], "\x00"))
		require.NoError(f.t, err)
		if v != ([32]byte{}) {
			leaves[k] = enc
		}
	}
	storage := fixtureTrie(f.t, leaves)
	accounts := trie.NewEmpty(triedb.NewDatabase(rawdb.NewMemoryDatabase(), nil))
	put := func(address [20]byte, a fixtureAccount) [32]byte {
		hash := expectedKeccak(a.Code)
		enc, err := rlp.EncodeToBytes([]any{a.Nonce, a.Balance, a.Root[:], hash[:]})
		require.NoError(f.t, err)
		key := expectedKeccak(address[:])
		require.NoError(f.t, accounts.Update(key[:], enc))
		return key
	}
	key := put([20]byte{0: 0xff, 19: 0x02}, fixtureAccount{1, new(big.Int), storage.Hash(), code})
	for i := range 40 {
		put(Recipient20(fmt.Sprintf("state-account-%d", i)), fixtureAccount{uint64(i), big.NewInt(int64(i) * 1000), gethtypes.EmptyRootHash, nil})
	}
	n := freshBlocks*(epoch-1) + 9 + f.next[epoch]
	f.next[epoch]++
	b, err := NewBlock(n, [][]byte{(&RawReceipt{Type: 2, Status: []byte{1}, Gas: 21_000}).Encode()})
	require.NoError(f.t, err)
	var h gethtypes.Header
	require.NoError(f.t, rlp.DecodeBytes(b.Header, &h))
	h.Root = accounts.Hash()
	b.Root = h.Root
	b.Header, err = rlp.EncodeToBytes(&h)
	require.NoError(f.t, err)
	require.GreaterOrEqual(f.t, n, f.frozen)
	f.blocks[n] = expectedKeccak(b.Header)
	o := f.opts(epoch, ReceiptOpts{})
	uc, err := f.w.EVM.CertifyBlock(b, n, 1, o.Committee, *o.Seal, nil, nil)
	require.NoError(f.t, err)
	p := &StateProof{UC: uc, Header: b.Header, Account: triePath(f.t, accounts, key)}
	for _, s := range slots {
		p.Storage = append(p.Storage, SlotProof{s, triePath(f.t, storage, expectedKeccak(s[:]))})
	}
	return p
}

// ---- partitions with many shards ---------------------------------------------------------------------------------------

// fixtureShards is a complete sharding with n leaves, the first ones split deepest.
func fixtureShards(n int) []types.ShardID {
	shards := []types.ShardID{{}}
	for len(shards) < n {
		l, r := shards[0].Split()
		shards = append(shards[1:], l, r)
	}
	slices.SortFunc(shards, func(a, b types.ShardID) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
	return shards
}

func shardOf(t *testing.T, shards []types.ShardID, sid [32]byte) int {
	t.Helper()
	i := slices.IndexFunc(shards, func(s types.ShardID) bool { return s.Comparator()(sid[:]) })
	require.GreaterOrEqual(t, i, 0)
	return i
}

// sealShards certifies the lineage in a partition of n shards: one root round for all of them with a view, else a round per shard.
func (l *freshLineage) sealShards(shards []types.ShardID, epoch uint64, view bool) *freshLineage {
	f, t := l.f, l.f.t
	t.Helper()
	out := l.clone()
	groups := make([][]kv, len(shards))
	for _, p := range out.proofs {
		leaf := proofLeaf(p)
		s := shardOf(t, shards, leaf.SID)
		groups[s] = append(groups[s], kv{leaf.SID, leaf.Value})
	}
	for i := uint64(0); slices.ContainsFunc(groups, func(g []kv) bool { return len(g) < 3 }); i++ {
		key := HU([]byte("fresh/shard-filler"), flatU64(i))
		s := shardOf(t, shards, key)
		groups[s] = append(groups[s], kv{key, HU(key[:])})
	}
	round := func(offset uint64) (roots []*rnode, inputs []ShardInput, seal SealOpts) {
		seal = SealOpts{Network: DevNetwork, Epoch: epoch, RootRound: freshStart(epoch) + 200 + offset}
		for s, g := range groups {
			slices.SortFunc(g, func(a, b kv) int { return bytes.Compare(a.key[:], b.key[:]) })
			roots = append(roots, rsmtBuild(g))
			inputs = append(inputs, ShardInput{PDR: FixturePDR(DevNetwork, DevAggPartition, shards[s], 0, fmt.Sprintf("agg-%d", s)),
				IR: &types.InputRecord{Version: 1, RoundNumber: seal.RootRound, PreviousHash: sl(HU([]byte("agg-previous-state"))), Hash: sl(roots[s].hash),
					SummaryValue: []byte{}, Timestamp: DevTime + 10_000 + offset, BlockHash: sl(HU([]byte("agg-block")))}})
		}
		return
	}
	for _, p := range out.proofs {
		sid := proofLeaf(p).SID
		s := shardOf(t, shards, sid)
		offset := uint64(0)
		if !view {
			offset = uint64(s)
		}
		roots, inputs, seal := round(offset)
		uc, err := f.w.Roots[epoch-1].CertifyShards(seal, inputs, s, nil)
		require.NoError(t, err)
		p.UC = uc
		p.Bitmap, p.Siblings = roots[s].proof(sid)
	}
	return out
}
