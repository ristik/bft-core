package evmstate

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/rpc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// MaxCustodyKeys bounds the per-key facts one custody proof covers. The committed source state is the enumeration (its retired generations
// and resolved results), so the bound is a refusal to build an unbounded witness, not a limit of the reconciliation: a state with more
// keys than this is reported as missing rather than proven from a partial witness.
const MaxCustodyKeys = 4096

// VerifyCustody proves from one certified state root what the custody contract holds for the keys a committed source state names: its
// consumed record cursor, and for every retired generation its exposure chain and live-exposure count, and for every resolved Election
// result whether its session is still open. The witness carries only custody's account; the registry is not part of a cursor proof, which is
// what makes this readable on a deployment whose custody is not the SealRegistry. Every key must be covered: an inclusion proof establishes
// only the keys it carries.
func (a Authority) VerifyCustody(raw []byte, stateRoot [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	var f storage.CustodyFacts
	custody, _, err := a.accounts(raw, stateRoot, false)
	if err != nil {
		return f, err
	}
	if err := readCustody(custody, want, &f); err != nil {
		return f, err
	}
	if err := custody.unused(); err != nil {
		return f, err
	}
	return f, nil
}

// readCustody reads the keys of want. Every slot read is remembered by the reader, so a builder lists exactly what the verifier consumes.
func readCustody(custody reader, want storage.CustodyObligations, out *storage.CustodyFacts) error {
	if want.Keys() > MaxCustodyKeys {
		return fmt.Errorf("%w: %d custody keys are more than the %d one proof may cover", ErrProof, want.Keys(), MaxCustodyKeys)
	}
	cursor, err := custody.word(baseSlot(custodyRecordCursor))
	if err != nil {
		return err
	}
	if new(big.Int).SetBytes(cursor[:]).BitLen() > 64 {
		return fmt.Errorf("%w: custody's record cursor is not a uint64", ErrProof)
	}
	out.RecordCursor = new(big.Int).SetBytes(cursor[:]).Uint64()
	// The P85 custody account commits the consumed count and the last assignment it acknowledged, and no record tip: a generation whose
	// state carries records cannot complete its custody duty against it until the contract commits one. It keys assignments by election
	// result, so a committed handoff named only by its successor body id has no assignment record to prove here either: the pending list
	// stays empty and the duty reports the reservation as unproven by name instead of asserting one from the acknowledged pointer.
	out.Layout = storage.CustodyLayoutP85
	out.Retired = make([]storage.CustodyRetirement, 0, len(want.Retired))
	for _, key := range want.Retired {
		live, err := custody.word(nested(custodyLiveExposures, key.ID, key.Generation))
		if err != nil {
			return err
		}
		ref, err := custody.word(nested(custodyExposureChain, key.ID, key.Generation))
		if err != nil {
			return err
		}
		out.Retired = append(out.Retired, storage.CustodyRetirement{CustodyKey: key, Retired: true, RefDigest: ref,
			LiveExposures: fieldUint(live, 0, 4)})
	}
	out.Results = make([]storage.CustodyResult, 0, len(want.Results))
	for _, id := range want.Results {
		state, err := custody.word(slotWord(mapSlot(baseSlot(custodySessions), id[:]), sessionStateSlot))
		if err != nil {
			return err
		}
		out.Results = append(out.Results, storage.CustodyResult{ResultID: id, SessionOpen: fieldUint(state, 0, 1) == sessionOpen})
	}
	return nil
}

// BuildCustodyWitness collects the witness Authority.VerifyCustody reads for the keys of want: custody's account at the source's block,
// with exactly the slots the verifier consumes. It also returns the facts the witness proves, so a caller can tell complete from incomplete
// before it supplies anything. Nothing the source answers is trusted: the witness is only as good as the verification against the certified
// state root.
func BuildCustodyWitness(ctx context.Context, src ProofSource, pins Pins, want storage.CustodyObligations) ([]byte, storage.CustodyFacts, error) {
	var f storage.CustodyFacts
	custody := &recordingReader{ctx: ctx, src: src, addr: pins.Custody, slots: map[[32]byte]SlotProof{}}
	// the verifier reads custody.network first (accounts); the record cursor and the key slots do not depend on another read, so a dry run
	// against empty words lists them all in one go.
	var ignored storage.CustodyFacts
	dry := &dryReader{}
	if err := readCustody(dry, want, &ignored); err != nil {
		return nil, f, errors.Join(ErrBuild, err)
	}
	slots := append([][32]byte{baseSlot(custodyNetwork)}, dry.slots...)
	if err := custody.fetch(slots); err != nil {
		return nil, f, err
	}
	if err := readCustody(custody, want, &f); err != nil {
		return nil, f, err
	}
	raw, err := encodeAccounts(custody)
	return raw, f, err
}

// RPCCustodyProver is the certified-state reader a checkpoint follower installs: it collects custody's witness at the exact EVM block the
// committed head certified (eth_getProof at that block's hash) and verifies every proof against the head's certified state root. It is the
// only thing that can make a custody duty complete: neither the operator nor a peer can assert a cursor.
type RPCCustodyProver struct {
	Client *rpc.Client
	Pins   Pins
}

// ProveCustody implements consensus.CustodyProver.
func (p RPCCustodyProver) ProveCustody(ctx context.Context, stateRoot, blockHash [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	ctx, cancel := context.WithTimeout(ctx, ClientDeadline)
	defer cancel()
	raw, _, err := BuildCustodyWitness(ctx, RPCProofSource{Client: p.Client, BlockHash: blockHash}, p.Pins, want)
	if err != nil {
		return storage.CustodyFacts{}, err
	}
	f, err := Authority{Pins: p.Pins}.VerifyCustody(raw, stateRoot, want)
	if err != nil {
		return storage.CustodyFacts{}, err
	}
	f.Present, f.StateRoot, f.BlockHash = true, stateRoot, blockHash
	return f, nil
}
