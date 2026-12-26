package nb2ref

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/reference/sealregistry/b1gen"
)

// Families of lineage.json: the age of every seal of a lineage, and the deposit receipt by certificate and by path.

// freshCall is one contract call and what it does.
type freshCall struct {
	Calldata string `json:"calldata"`
	Topics   string `json:"topics,omitempty"`   // both topics of the one log
	Data     string `json:"data,omitempty"`     // its data
	NewState string `json:"newState,omitempty"` // the 290-byte state behind a Progress event
	Refusal  string `json:"refusal,omitempty"`  // the error, without the parentheses
	Reason   string `json:"reason,omitempty"`   // what is wrong, for the reader and the reference's check
}

type freshCase struct {
	ID          string     `json:"id"`
	Description string     `json:"description"`
	Context     string     `json:"context"`
	Tip         uint64     `json:"tip"`
	History     string     `json:"history"`
	Evidence    string     `json:"evidence"`
	Verdict     string     `json:"verdict,omitempty"` // the six words of the ordinary verifier
	Refusal     string     `json:"refusal,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	Run         *freshCall `json:"run,omitempty"` // the whole lineage as one packet
}

type freshContext struct {
	ID              string `json:"id"`
	Gamma           string `json:"gamma"`
	Domain          string `json:"domain"`
	GenerationSalt  string `json:"generationSalt"`
	Pins            string `json:"pins"`
	Recovery        string `json:"recovery"`
	RecoveryRuntime string `json:"recoveryRuntimeHash"`
	Vault           string `json:"vault"`
}

type freshRegistry struct {
	Tip   uint64           `json:"tip"`
	Words []b1gen.SlotWord `json:"words"`
}

// freshRecord is one epoch record of the history and its two words.
type freshRecord struct {
	Epoch uint64            `json:"epoch"`
	Root  string            `json:"root"`
	Count uint64            `json:"count"`
	Words [2]b1gen.SlotWord `json:"words"`
}

type freshHistory struct {
	ID      string        `json:"id"`
	Records []freshRecord `json:"records"`
}

// freshState is what the cases of a file run against.
type freshState struct {
	Format            string          `json:"format"`
	Notes             []string        `json:"notes"`
	GenesisCommitment string          `json:"registryGenesisCommitment"`
	ProfileHash       string          `json:"registryProfileHash"`
	Contexts          []freshContext  `json:"contexts"`
	Registries        []freshRegistry `json:"registries"`
	Histories         []freshHistory  `json:"histories"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func (s *freshState) add(f *freshFixture) {
	if !slices.ContainsFunc(s.Contexts, func(c freshContext) bool { return c.ID == f.context }) {
		d := f.v.deployment
		s.Contexts = append(s.Contexts, freshContext{ID: f.context, Gamma: hx(f.w.Gamma), Domain: hx(expectedDomain(f)), GenerationSalt: hx(d.Salt[:]),
			Pins: hx(d.Pins[:]), Recovery: hx(d.Recovery[:]), RecoveryRuntime: hx(d.Runtime[:]), Vault: hx(f.w.Cfg.Vault[:])})
	}
	if s.Registries == nil {
		s.GenesisCommitment, s.ProfileHash = hx(freshPins.GenesisCommitment[:]), hx(freshPins.ProfileHash[:])
		for tip := uint64(2); tip <= freshTips; tip++ {
			r := freshRegistry{Tip: tip}
			for k, v := range f.registryWords(tip) {
				if v != ([32]byte{}) {
					r.Words = append(r.Words, b1gen.SlotWord{Slot: hx(k[:]), Value: hx(v[:])})
				}
			}
			slices.SortFunc(r.Words, func(a, b b1gen.SlotWord) int { return bytes.Compare([]byte(a.Slot), []byte(b.Slot)) })
			s.Registries = append(s.Registries, r)
		}
	}
	h := freshHistory{ID: f.name}
	for e := uint64(2); e <= freshTips; e++ {
		root, count := f.tree(e).root, uint64(freshBlocks*(e-1))
		h.Records = append(h.Records, freshRecord{e, hx(root[:]), count, b1gen.HistoryRecordWords(e, root, count)})
	}
	s.Histories = append(s.Histories, h)
}

func expectedDomain(f *freshFixture) []byte {
	d := newExpectedLineage(f.v, make([]byte, 14)).domain
	return d[:]
}

var freshStateNotes = []string{
	"Hex has no 0x prefix. Every signature is real; root committees, shards and blocks are deterministic fixtures.",
	"The registry of a case holds the words of the registry with the case's tip, and of the case's history the records of the epochs up to that tip.",
	"The history covers blocks from 0. Epoch e has the blocks 40(e-1) to 40e-1, and its record covers every block before them.",
	"refusal is the contract's error. reason says what is wrong; the contract doesn't report it.",
}

type freshLineageFile struct {
	freshState
	Cases []freshCase `json:"cases"`
}

// lineageBuilder adds cases on one fixture.
type lineageBuilder struct {
	f   *freshFixture
	out *freshLineageFile
}

// add writes a case: the verdict comes from the lineage model unless the case names a reason to refuse. noRun leaves out the packet,
// for evidence no packet can be framed for.
func (b lineageBuilder) add(id, description string, tip uint64, l *freshLineage, allocation []byte, reason string) {
	evidence, records := l.encode(allocation)
	b.addRaw(id, description, tip, evidence, records, reason)
}

func (b lineageBuilder) addRaw(id, description string, tip uint64, evidence []byte, records []flatSourceFixture, reason string) {
	f := b.f
	f.t.Helper()
	c := freshCase{ID: id, Description: description, Context: f.context, Tip: tip, History: f.name, Evidence: hx(evidence), Run: &freshCall{}}
	packet, err := newFlatFixtureWallet(f.evidence(evidence)).packet(f.t, nil, nil, records).Calldata()
	require.NoError(f.t, err)
	c.Run.Calldata = hx(packet)
	if reason != "" {
		c.Refusal, c.Reason, c.Run.Refusal, c.Run.Reason = "BadStep", reason, "BadStep", reason
	} else {
		_, event := expectRun(f.t, c.Run, newExpectedLineage(f.v, evidence), records)
		require.Equal(f.t, FlatCompleteEvent, event.Kind)
		c.Verdict = hx(expectedVerdictWire(event.Verdict))
	}
	b.out.Cases = append(b.out.Cases, c)
}

func buildFreshLineages(t *testing.T) *freshLineageFile {
	t.Helper()
	out := &freshLineageFile{freshState: freshState{Format: "nb2-fresh-history/lineage-v1", Notes: append(slices.Clone(freshStateNotes),
		"evidence is the input of the ordinary verifier and verdict its six words. run is the same lineage as one packet of the recovery contract, starting a session.",
		"With an empty root allocation the packet uses opcode 1 and two claim openings, else opcode 4 and one.")}}
	names := []string{"root-mint", "transfer", "split-parent", "child-mint", "child-transfer", "burn"}

	// The age of each seal.
	f := newFreshFixture(t, "age", false)
	b := lineageBuilder{f, out}
	d := f.deposit(1, 1, ReceiptOpts{Type: 2, TxIndex: 3, FillerLogs: 2})
	l := f.lineage(d.draft, 1, false)
	require.Len(t, l.proofs, len(names))
	w := f.witness(2, d.number)
	b.add("age.all-current", "every seal of the imported tip", 4, l.seal(4), w, "")
	b.add("age.all-previous", "every seal of the epoch before", 4, l.seal(3), w, "")
	b.add("age.mixed", "seals of both epochs", 4, l.seal(4, 3, 4, 3, 4, 3), w, "")
	for i, name := range names {
		epochs := []uint64{4, 4, 4, 4, 4, 4}
		epochs[i] = 2
		b.add("age.old."+name, "one seal two epochs behind the tip: "+name, 4, l.seal(epochs...), w, "stale epoch")
	}
	b.add("age.old.accepted-earlier", "the burn of epoch 2 and the other seals of epoch 3, while the tip is 3", 3, l.seal(3, 3, 3, 3, 3, 2), w, "")
	b.add("age.future", "one seal of an epoch that isn't imported", 4, l.seal(4, 4, 4, 4, 4, 5), w, "future epoch")
	b.add("age.after-switch", "every seal two epochs behind after the next switch", 5, l.seal(3), w, "stale epoch")
	b.add("deposit.old-certificate", "no witness, and the deposit's certificate is of epoch 1", 4, l.seal(4), nil, "stale epoch")
	v11, records := l.seal(4).encode(w)
	v11[5] = 1
	b.addRaw("version.evidence-0101", "evidence of the earlier version", 4, v11, records, "evidence version")
	out.add(f)

	// The deposit by certificate and by path.
	f = newFreshFixture(t, "deposit", false)
	b = lineageBuilder{f, out}
	receipt := ReceiptOpts{Type: 2, TxIndex: 3, FillerLogs: 2}
	d = f.deposit(1, 1, receipt)
	previous := f.deposit(2, 2, receipt)
	other := f.deposit(3, 1, receipt)
	last := f.deposit(4, 1, receipt)
	badHeader := receipt
	badHeader.MutHeader = func(raw []byte) []byte {
		var h gethtypes.Header
		require.NoError(t, rlp.DecodeBytes(raw, &h))
		h.Extra = make([]byte, 33)
		out, err := rlp.EncodeToBytes(&h)
		require.NoError(t, err)
		return out
	}
	longExtra := f.deposit(5, 1, badHeader)
	failed := receipt
	failed.MutReceipt = func(r *RawReceipt) { r.Status = nil }
	failedReceipt := f.deposit(6, 1, failed)
	foreign := receipt
	foreign.MutLog = func(l *RawLog) { l.Address[0] ^= 1 }
	foreignLog := f.deposit(7, 1, foreign)

	// The usual immediate return: one deposit, one mint, one return, all of the current epoch.
	immediate := func(epoch uint64) *freshLineage {
		draft := *previous.draft
		draft.Owners = slices.Clone(draft.Owners)
		l := &freshLineage{f: f, levels: []flatFixtureLevel{{nil, flatFixtureReturn(t, f.w, f.v, &draft, 7)}}}
		l.collect()
		return l.seal(epoch)
	}
	b.add("immediate.certificate", "deposit, mint and return, every seal of the current epoch, by certificate", 2, immediate(2), nil, "")
	b.add("immediate.path", "the same deposit one epoch later, by path", 3, immediate(3), f.witness(3, previous.number), "")

	line := func(d *freshDeposit, epoch uint64) *freshLineage { return f.lineage(d.draft, 0, false).seal(epoch) }
	b.add("deposit.certificate.previous", "tip 2, a deposit certified in epoch 1, no witness", 2, line(d, 2), nil, "")
	b.add("deposit.path.previous", "the same deposit by path", 2, line(d, 2), f.witness(2, d.number), "")
	b.add("deposit.path.old", "tip 5, a deposit of epoch 1 by the record of epoch 2", 5, line(d, 5), f.witness(2, d.number), "")
	b.add("deposit.path.old.later-record", "the same by the record of the tip", 5, line(d, 5), f.witness(5, d.number), "")
	b.add("deposit.path.old.epoch-2", "a deposit of epoch 2 by the record of epoch 3", 5, line(previous, 5), f.witness(3, previous.number), "")

	// A header that isn't in the history, for a block number that is: another block 9 with a deposit of its own.
	forged := *last
	raw := forged.proof.Header
	var h gethtypes.Header
	require.NoError(t, rlp.DecodeBytes(raw, &h))
	h.TxHash = common.Hash(expectedKeccak([]byte("another block")))
	forgedProof := *forged.proof
	forged.proof = &forgedProof
	var err error
	forgedProof.Header, err = rlp.EncodeToBytes(&h)
	require.NoError(t, err)
	forged.draft = f.draft(&forged, CBytes(forged.proof.UC))
	b.add("deposit.path.forged-header", "a well-formed header with a covered block number that is not that block's", 4, line(&forged, 4), f.witness(2, forged.number), "not in history")

	good := line(d, 4)
	flip := func(w []byte, at int) []byte {
		w = bytes.Clone(w)
		w[at] ^= 1
		return w
	}
	w = f.witness(3, d.number)
	b.add("deposit.path.sibling-0", "the lowest sibling altered", 4, good, flip(w, 8), "not in history")
	b.add("deposit.path.sibling-31", "the highest sibling altered", 4, good, flip(w, 8+31*32), "not in history")
	b.add("deposit.path.wrong-epoch", "the siblings of record 2 with epoch 3", 4, good, append(flatU64(3), f.witness(2, d.number)[8:]...), "not in history")
	b.add("deposit.path.no-record", "the genesis epoch has no record", 4, good, append(flatU64(1), w[8:]...), "not in history")
	b.add("deposit.path.future-record", "the record of an epoch that isn't imported", 4, good, f.witness(5, d.number), "not in history")
	b.add("deposit.path.wrong-number", "the siblings of another block", 4, good, f.witness(3, other.number), "not in history")
	b.add("deposit.path.uncovered", "a deposit of epoch 2 against the record of epoch 2, which doesn't cover its block", 4, line(previous, 4),
		append(flatU64(2), f.witness(3, previous.number)[8:]...), "not in history")
	b.add("deposit.path.header-rule", "a block of the history whose header breaks the header rules (33 extra bytes)", 4, line(longExtra, 4),
		f.witness(3, longExtra.number), "header")
	b.add("deposit.path.failed-receipt", "a receipt with status 0", 4, line(failedReceipt, 4), f.witness(3, failedReceipt.number), "receipt status")
	b.add("deposit.path.emitter", "a log of another address", 4, line(foreignLog, 4), f.witness(3, foreignLog.number), "emitter")
	badNode := *d
	nodeProof := *d.proof
	nodeProof.Nodes = slices.Clone(nodeProof.Nodes)
	nodeProof.Nodes[0] = flip(nodeProof.Nodes[0], len(nodeProof.Nodes[0])-1)
	badNode.proof = &nodeProof
	badNode.draft = f.draft(&badNode, CBytes(nodeProof.UC))
	b.add("deposit.path.receipt-node", "an altered node of the receipt path", 4, line(&badNode, 4), w, "receipt path")

	// The certificate field by path: a byte string within the bound, whatever it holds.
	certificate := func(encoded []byte) *freshLineage {
		c := *d
		c.draft = f.draft(d, encoded)
		return line(&c, 4)
	}
	b.add("deposit.path.certificate.empty", "an empty certificate field", 4, certificate(CBytes(nil)), w, "")
	b.add("deposit.path.certificate.garbage", "a certificate field that isn't CBOR", 4, certificate(CBytes(bytes.Repeat([]byte{0xff}, 40))), w, "")
	b.add("deposit.path.certificate.max", "a certificate field of 16,384 bytes", 4, certificate(CBytes(make([]byte, 16384))), w, "")
	b.add("deposit.path.certificate.too-long", "a certificate field of 16,385 bytes", 4, certificate(CBytes(make([]byte, 16385))), w, "size")
	b.add("deposit.path.certificate.not-bytes", "an integer for the certificate field", 4, certificate(CUint(0)), w, "shape")

	// The root allocation has 0 or 1,032 bytes.
	for _, n := range []int{1, 1031, 1033, 1064} {
		alloc := append(bytes.Clone(w), make([]byte, 64)...)[:n]
		b.add("deposit.allocation."+big.NewInt(int64(n)).String(), "a root allocation of another length", 4, good, alloc, "size")
	}
	out.add(f)

	// The same rules for the ERC20 verifier.
	f = newFreshFixture(t, "erc20", true)
	b = lineageBuilder{f, out}
	d = f.deposit(1, 1, receipt)
	l = f.lineage(d.draft, 1, false)
	b.add("erc20.certificate", "tip 2, by certificate", 2, l.seal(2), nil, "")
	b.add("erc20.path", "tip 5, by path", 5, l.seal(5), f.witness(3, d.number), "")
	b.add("erc20.old-seal", "the split two epochs behind the tip", 5, l.seal(5, 5, 3, 5, 5, 5), f.witness(3, d.number), "stale epoch")
	b.add("erc20.old-certificate", "an old deposit without a witness", 5, l.seal(5), nil, "stale epoch")
	b.add("erc20.sibling", "an altered sibling", 5, l.seal(5), flip(f.witness(3, d.number), 8), "not in history")
	out.add(f)
	return out
}
