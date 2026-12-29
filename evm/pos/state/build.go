package evmstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// SlotProof is one storage slot of an account at a block: its 32-byte value and the root-to-leaf proof nodes.
type SlotProof struct {
	Value  [32]byte
	Proofs [][]byte
}

// ProofSource serves eth_getProof-shaped answers for one fixed block (the frozen parent P): the account proof nodes of addr and the
// proof of each requested slot. Nothing it returns is trusted: the witness it feeds is verified against the certified state root.
type ProofSource interface {
	Proof(ctx context.Context, addr [20]byte, slots [][32]byte) (account [][]byte, slotProofs []SlotProof, err error)
}

// ClientDeadline bounds one eth_getProof call.
const ClientDeadline = 10 * time.Second

// ErrBuild reports a source that could not supply what the witness needs.
var ErrBuild = errors.New("evmstate: cannot build the witness")

// recordingReader reads one account's slots through the source and remembers each, so the witness lists exactly what the verifier reads.
type recordingReader struct {
	ctx     context.Context
	src     ProofSource
	addr    [20]byte
	account [][]byte
	slots   map[[32]byte]SlotProof
}

func (r *recordingReader) word(slot [32]byte) ([32]byte, error) {
	if p, ok := r.slots[slot]; ok {
		return p.Value, nil
	}
	account, proofs, err := r.src.Proof(r.ctx, r.addr, [][32]byte{slot})
	if err != nil || len(proofs) != 1 {
		return [32]byte{}, errors.Join(ErrBuild, err, fmt.Errorf("slot %x of %x: %d proofs", slot, r.addr, len(proofs)))
	}
	r.account = account
	r.slots[slot] = proofs[0]
	return proofs[0].Value, nil
}

// dryReader answers every slot with the zero word and lists what was asked, in order.
type dryReader struct{ slots [][32]byte }

func (d *dryReader) word(slot [32]byte) ([32]byte, error) {
	d.slots = append(d.slots, slot)
	return [32]byte{}, nil
}

// fetch reads the slots in one call and remembers them; the slots already known are not asked for again.
func (r *recordingReader) fetch(slots [][32]byte) error {
	var want [][32]byte
	for _, s := range slots {
		if _, ok := r.slots[s]; !ok {
			want = append(want, s)
		}
	}
	if len(want) == 0 {
		return nil
	}
	account, proofs, err := r.src.Proof(r.ctx, r.addr, want)
	if err != nil || len(proofs) != len(want) {
		return errors.Join(ErrBuild, err, fmt.Errorf("%d slots of %x: %d proofs", len(want), r.addr, len(proofs)))
	}
	r.account = account
	for i, s := range want {
		r.slots[s] = proofs[i]
	}
	return nil
}

// BuildPrimaryWitness collects the witness evmassign.VerifyPrimary's authority reads for a result: the Election and custody accounts at
// the source's block, with exactly the slots the verifier consumes. The slots custody is read at depend on the session the election
// names, so they are discovered by running the same reader the verifier runs.
func BuildPrimaryWitness(ctx context.Context, src ProofSource, pins Pins, resultID [32]byte) ([]byte, error) {
	election := &recordingReader{ctx: ctx, src: src, addr: pins.Election, slots: map[[32]byte]SlotProof{}}
	custody := &recordingReader{ctx: ctx, src: src, addr: pins.Custody, slots: map[[32]byte]SlotProof{}}
	var f assignment.PrimaryFacts
	if err := readPrimary(election, custody, pins, resultID, &f); err != nil {
		return nil, err
	}
	return encodeAccounts(election, custody)
}

// BuildRetirementWitness collects the witness Authority.VerifyRetirement reads for (id, generation): the custody and registry accounts at the
// source's block, with exactly the slots the verifier consumes, the deployment bindings the verifier checks first included. It also returns
// the facts the witness proves, so a caller can tell an eligible generation from one that is not (yet) retirable before it offers anything.
// Nothing the source answers is trusted: the witness is only as good as the verification against the certified state root.
func BuildRetirementWitness(ctx context.Context, src ProofSource, pins Pins, id, generation uint64) ([]byte, storage.RetirementFacts, error) {
	var f storage.RetirementFacts
	custody := &recordingReader{ctx: ctx, src: src, addr: pins.Custody, slots: map[[32]byte]SlotProof{}}
	registry := &recordingReader{ctx: ctx, src: src, addr: pins.Registry, slots: map[[32]byte]SlotProof{}}
	// the verifier reads custody.network and custody.roots first (accounts)
	bindings := [][32]byte{baseSlot(custodyNetwork), baseSlot(custodyRoots)}
	// One call per account for every slot that does not depend on another: a dry run of the reader against empty words lists them (the lot
	// slots depend on the lot count and are read afterwards, one by one).
	dryC, dryR := &dryReader{}, &dryReader{}
	var ignored storage.RetirementFacts
	if err := readRetirement(dryC, dryR, id, generation, &ignored); err == nil {
		if err := custody.fetch(append(append([][32]byte(nil), bindings...), dryC.slots...)); err != nil {
			return nil, f, err
		}
		if err := registry.fetch(dryR.slots); err != nil {
			return nil, f, err
		}
	}
	for _, slot := range bindings {
		if _, err := custody.word(slot); err != nil {
			return nil, f, err
		}
	}
	if err := readRetirement(custody, registry, id, generation, &f); err != nil {
		return nil, f, err
	}
	raw, err := encodeAccounts(custody, registry)
	return raw, f, err
}

// BuildRejectWitness collects the witness Authority.VerifyReject reads for a result: the Election, custody and registry accounts at the
// source's block, with exactly the slots the verifier consumes. It also returns the facts the witness proves, so a caller can tell a
// rejectable result from one that is not (yet) before it offers anything. Nothing the source answers is trusted: the witness is only as
// good as the verification against the certified state root.
func BuildRejectWitness(ctx context.Context, src ProofSource, pins Pins, resultID [32]byte) ([]byte, storage.RejectFacts, error) {
	var f storage.RejectFacts
	if pins.Election == ([20]byte{}) {
		return nil, f, fmt.Errorf("%w: no election is pinned", ErrBuild)
	}
	election := &recordingReader{ctx: ctx, src: src, addr: pins.Election, slots: map[[32]byte]SlotProof{}}
	custody := &recordingReader{ctx: ctx, src: src, addr: pins.Custody, slots: map[[32]byte]SlotProof{}}
	registry := &recordingReader{ctx: ctx, src: src, addr: pins.Registry, slots: map[[32]byte]SlotProof{}}
	// One call per account for every slot that does not depend on another (custody's assignment slot depends on the session and is read
	// afterwards).
	result := mapSlot(baseSlot(electionResults), resultID[:])
	session := mapSlot(baseSlot(custodySessions), resultID[:])
	for _, b := range []struct {
		r     *recordingReader
		slots [][32]byte
	}{
		{election, [][32]byte{baseSlot(electionNetwork), baseSlot(electionCustody), baseSlot(electionRoots), baseSlot(electionOpenResult),
			slotWord(result, resultStateWord), slotWord(result, resultPredecessor), slotWord(result, resultAssignment),
			slotWord(mapSlot(baseSlot(electionPublications), resultID[:]), pubFlags)}},
		{custody, [][32]byte{baseSlot(custodyNetwork), baseSlot(custodyRoots), slotWord(session, sessionStateSlot),
			slotWord(session, sessionAssignmentSlot), slotWord(session, sessionIncumbentSlot), baseSlot(custodyLastAckedAssignment)}},
		{registry, [][32]byte{registryKey("records.progress")}},
	} {
		if err := b.r.fetch(b.slots); err != nil {
			return nil, f, err
		}
	}
	if err := readReject(election, custody, registry, pins, resultID, &f); err != nil {
		return nil, f, err
	}
	raw, err := encodeAccounts(election, custody, registry)
	return raw, f, err
}

// OpenResult reads Election's open result (zero when none) from the source at its block. It is a discovery hint only: a rejection's
// witness proves the open result against the certified state root.
func OpenResult(ctx context.Context, src ProofSource, pins Pins) ([32]byte, error) {
	if pins.Election == ([20]byte{}) {
		return [32]byte{}, fmt.Errorf("%w: no election is pinned", ErrBuild)
	}
	r := &recordingReader{ctx: ctx, src: src, addr: pins.Election, slots: map[[32]byte]SlotProof{}}
	return r.word(baseSlot(electionOpenResult))
}

// encodeAccounts is the canonical witness of the recorded accounts: ascending by address, each with its slots ascending.
func encodeAccounts(readers ...*recordingReader) ([]byte, error) {
	var accounts []accountProof
	for _, r := range readers {
		ap := accountProof{Addr: bytes.Clone(r.addr[:]), Proofs: r.account}
		var slots [][32]byte
		for s := range r.slots {
			slots = append(slots, s)
		}
		sort.Slice(slots, func(i, j int) bool { return bytes.Compare(slots[i][:], slots[j][:]) < 0 })
		for _, s := range slots {
			p := r.slots[s]
			ap.Slots = append(ap.Slots, slotProof{Slot: bytes.Clone(s[:]), Value: bytes.Clone(p.Value[:]), Proofs: p.Proofs})
		}
		accounts = append(accounts, ap)
	}
	sort.Slice(accounts, func(i, j int) bool { return bytes.Compare(accounts[i].Addr, accounts[j].Addr) < 0 })
	return Witness{Accounts: accounts}.Encode()
}

// RPCBlockVisibility answers whether an execution client exposes the block header. The proof read can still fail while the state is imported.
// A client answers none for a block it has not imported yet, which is the ordinary case for the
// certified EVM block of a shard (it reaches the client 3.7-8.6 s after its own timestamp, ristik/bft-core#1606), and null for one it
// never had; both are "not visible", and the caller retries rather than calling the read a failed witness.
func RPCBlockVisibility(client interface {
	CallContext(ctx context.Context, result any, method string, args ...any) error
}) func(ctx context.Context, blockHash [32]byte) (bool, error) {
	return func(ctx context.Context, blockHash [32]byte) (bool, error) {
		ctx, cancel := context.WithTimeout(ctx, ClientDeadline)
		defer cancel()
		var block json.RawMessage
		if err := client.CallContext(ctx, &block, "eth_getBlockByHash", hexutil.Encode(blockHash[:]), false); err != nil {
			return false, err
		}
		return len(block) != 0 && string(block) != "null", nil
	}
}

// Caller is a client of the execution client's JSON-RPC.
type Caller interface {
	CallContext(ctx context.Context, result any, method string, args ...any) error
}

// RPCProofSource is a ProofSource over an execution client's eth_getProof at one block hash.
type RPCProofSource struct {
	Client    Caller
	BlockHash [32]byte
	// RetryMissingBlock keeps a background proof read pinned to the same block until it is queryable or the read's budget ends.
	RetryMissingBlock bool
}

// ErrProofBlockUnavailable means eth_getProof reported the pinned block missing until the read ended.
var ErrProofBlockUnavailable = errors.New("the certified EVM block is not yet available for proofs")

// proofVisibilityPoll is short because a checkpoint-started root cannot vote on a newly certified block before its execution client serves it.
const proofVisibilityPoll = 50 * time.Millisecond

// diagnose reports what this read's own client says about the block the proof is pinned to and how far behind it is. A failed proof
// read is either "not yet" (the certified block is not imported/executed here yet: it appears seconds later and a retry is right) or
// "never" (this client will not serve it), and the two need different answers. The certified EVM block of a shard reaches a
// validator's execution client seconds after the root certified it, so a read pinned to the freshest certified block loses that race
// (ristik/bft-core#1606).
func (s RPCProofSource) diagnose(ctx context.Context, addr [20]byte, slots int) string {
	parts := []string{fmt.Sprintf("account %x, %d slots, block %x", addr, slots, s.BlockHash)}
	if err := ctx.Err(); err != nil {
		// the read's own budget is what makes a witness fail: the diagnosis must not outlive the caller that asked for it, so it reports
		// that it could not ask instead of spending another deadline (ristik/bft-core#1612)
		return strings.Join(append(parts, "no diagnosis: the read's budget is spent: "+err.Error()), "; ")
	}
	dctx, cancel := context.WithTimeout(ctx, ClientDeadline)
	defer cancel()
	var head string
	if err := s.Client.CallContext(dctx, &head, "eth_blockNumber"); err != nil {
		parts = append(parts, "head unavailable: "+err.Error())
	} else {
		parts = append(parts, "head "+head)
	}
	if s.BlockHash == ([32]byte{}) {
		return strings.Join(parts, "; ")
	}
	var block json.RawMessage
	switch err := s.Client.CallContext(dctx, &block, "eth_getBlockByHash", hexutil.Encode(s.BlockHash[:]), false); {
	case err != nil && missingBlock(err):
		parts = append(parts, "block absent: "+err.Error())
	case err != nil:
		// a timeout or a transport error is not the client saying "I do not have it": absence is only what the client itself states
		parts = append(parts, "block unknown: "+err.Error())
	case len(block) == 0 || string(block) == "null":
		parts = append(parts, "block absent: the client answers null")
	default:
		parts = append(parts, "block present")
	}
	return strings.Join(parts, "; ")
}

// missingBlock reports an execution client's own answer that it does not know a block: reth's -32001 "block not found", and the same
// statement in the error data of another client. Anything else (a deadline, a refused connection) leaves the block unknown.
func missingBlock(err error) bool {
	var code interface{ ErrorCode() int } = nil
	if errors.As(err, &code) && code.ErrorCode() == -32001 {
		return true
	}
	var data interface{ ErrorData() any } = nil
	if errors.As(err, &data) {
		if raw, err := json.Marshal(data.ErrorData()); err == nil && bytes.Contains(bytes.ToLower(raw), []byte("block not found")) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(err.Error()), "block not found")
}

// rpcNumber is a hex number of at most 256 bits with leading zeros allowed: eth_getProof answers keys and values as hex quantities ("0x0",
// odd lengths allowed) or as zero-padded 32-byte words, depending on the client (the one the lane runs answers the padded words for the 32-byte
// keys it is asked for), and hexutil.Big refuses the padded form.
type rpcNumber big.Int

func (n *rpcNumber) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.Join(ErrBuild, err)
	}
	if len(s) < 3 || s[:2] != "0x" || len(s) > 2+64 {
		return fmt.Errorf("%w: %q is not a hex number of at most 256 bits", ErrBuild, s)
	}
	// big.Int.SetString(.., 16) would also take a sign: only hex digits are numbers here
	for _, c := range s[2:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return fmt.Errorf("%w: %q is not hex", ErrBuild, s)
		}
	}
	if _, ok := (*big.Int)(n).SetString(s[2:], 16); !ok {
		return fmt.Errorf("%w: %q is not hex", ErrBuild, s)
	}
	return nil
}

type rpcSlot struct {
	Key   rpcNumber       `json:"key"`
	Value rpcNumber       `json:"value"`
	Proof []hexutil.Bytes `json:"proof"`
}

type rpcProof struct {
	AccountProof []hexutil.Bytes `json:"accountProof"`
	StorageProof []rpcSlot       `json:"storageProof"`
}

// Proof implements ProofSource.
func (s RPCProofSource) Proof(ctx context.Context, addr [20]byte, slots [][32]byte) ([][]byte, []SlotProof, error) {
	keys := make([]string, len(slots))
	for i := range slots {
		keys[i] = hexutil.Encode(slots[i][:])
	}
	ctx, cancel := context.WithTimeout(ctx, ClientDeadline)
	defer cancel()
	address, at := hexutil.Encode(addr[:]), map[string]string{"blockHash": hexutil.Encode(s.BlockHash[:])}
	var out rpcProof
	for {
		out = rpcProof{}
		err := s.Client.CallContext(ctx, &out, "eth_getProof", address, keys, at)
		if err == nil {
			break
		}
		if !s.RetryMissingBlock || !missingBlock(err) {
			return nil, nil, errors.Join(ErrBuild, err, errors.New(s.diagnose(ctx, addr, len(slots))))
		}
		timer := time.NewTimer(proofVisibilityPoll)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
		if ctx.Err() != nil {
			return nil, nil, errors.Join(ErrBuild, ErrProofBlockUnavailable, err, ctx.Err(), errors.New(s.diagnose(ctx, addr, len(slots))))
		}
	}
	if len(out.StorageProof) != len(slots) {
		return nil, nil, fmt.Errorf("%w: %d storage proofs for %d slots (%s)", ErrBuild, len(out.StorageProof), len(slots), s.diagnose(ctx, addr, len(slots)))
	}
	account := make([][]byte, len(out.AccountProof))
	for i, n := range out.AccountProof {
		account[i] = n
	}
	proofs := make([]SlotProof, len(slots))
	for i, sp := range out.StorageProof {
		key, value := (*big.Int)(&sp.Key), (*big.Int)(&sp.Value)
		if value.BitLen() > 256 || key.Cmp(new(big.Int).SetBytes(slots[i][:])) != 0 {
			return nil, nil, fmt.Errorf("%w: storage proof %d answers another slot", ErrBuild, i)
		}
		value.FillBytes(proofs[i].Value[:])
		for _, n := range sp.Proof {
			proofs[i].Proofs = append(proofs[i].Proofs, n)
		}
	}
	return account, proofs, nil
}
