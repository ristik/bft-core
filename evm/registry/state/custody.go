package vrstate

import (
	"context"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/rpc"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	evmstate "github.com/unicitynetwork/bft-core/evm/pos/state"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// A validator-registry generation keeps its record log on the SealRegistry, not on a P85 custody contract: the consumed cursor is the
// sealed record count and a retirement is the record's v2 dedup key under the holder. The reconciliation reads those, and only those,
// from the certified EVM state; the exposure digests stay in the record log, which the records duty authenticates separately.

// readCustody reads the SealRegistry's cursor and the retirement markers of the keys the committed state names. Every slot read is
// recorded by the reader, so a builder lists exactly what the verifier consumes.
func readCustody(seal evmstate.SlotReader, want storage.CustodyObligations, out *storage.CustodyFacts) error {
	if want.Keys() > evmstate.MaxCustodyKeys {
		return fmt.Errorf("%w: %d custody keys are more than the %d one proof may cover", ErrState, want.Keys(), evmstate.MaxCustodyKeys)
	}
	w, err := seal.Word(SealRecordCount)
	if err != nil {
		return err
	}
	if out.RecordCursor, err = uintWord(w, "records.count"); err != nil {
		return err
	}
	// The sealed prefix's identity: the cursor is a length, and the obligations the log carries are only proved applied when the position
	// is bound to the record the state commits. The pinned SealRegistry layout lists records.tip, so the proof can carry it.
	tip, err := seal.Word(SealRecordTip)
	if err != nil {
		return err
	}
	out.RecordTip = [32]byte(tip)
	// The SealRegistry commits the sealed count, the tip of the sealed prefix and the log's target/progress. It keeps no per-handoff
	// reservation marker and no per-epoch closure marker, so a state carrying one of those obligations stays missing by name (the pending
	// and awaiting lists stay empty rather than asserting a proof the layout does not carry).
	out.Layout = storage.CustodyLayoutRegistry
	out.Retired = make([]storage.CustodyRetirement, 0, len(want.Retired))
	for _, key := range want.Retired {
		dedup, err := seal.Word(vrschema.RetirementV2Key(key.Holder, key.ID, key.Generation))
		if err != nil {
			return err
		}
		out.Retired = append(out.Retired, storage.CustodyRetirement{CustodyKey: key, Retired: dedup != (vrword.Word{})})
	}
	return nil
}

// verifyCustodyAccounts checks the deployment bindings the custody reader relies on: the VR account is the pinned one of the deployment's
// network, and the SealRegistry is the pinned one.
func verifyCustodyAccounts(accs []evmstate.ProvenAccount, pins Pins) (seal evmstate.SlotReader, err error) {
	if len(accs) != 2 {
		return nil, fmt.Errorf("%w: %d accounts, want VR and the SealRegistry", ErrState, len(accs))
	}
	if err := checkCode(accs[0], pins.RegistryCode, "VR"); err != nil {
		return nil, err
	}
	if err := checkNetwork(Reader{accs[0]}, pins); err != nil {
		return nil, err
	}
	if err := checkCode(accs[1], pins.SealRegistryCode, "SealRegistry"); err != nil {
		return nil, err
	}
	return accs[1], nil
}

// VerifyCustody proves from one certified state root what the SealRegistry holds for the keys a committed source state names: the sealed
// record count and, for every retired generation, whether its record is on chain.
func (a Authority) VerifyCustody(raw []byte, stateRoot [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	var f storage.CustodyFacts
	accs, err := evmstate.VerifyAccounts(raw, stateRoot, a.Pins.Registry, a.Pins.SealRegistry)
	if err != nil {
		return f, err
	}
	seal, err := verifyCustodyAccounts(accs, a.Pins)
	if err != nil {
		return f, err
	}
	if err := readCustody(seal, want, &f); err != nil {
		return f, err
	}
	if err := errors.Join(accs[0].Unused(), accs[1].Unused()); err != nil {
		return f, err
	}
	return f, nil
}

// BuildCustodyWitness collects the witness VerifyCustody reads at the source's block: the VR and SealRegistry accounts, with exactly the
// slots the verifier consumes. Nothing the source answers is trusted: the witness is only as good as the verification against the certified
// state root.
func BuildCustodyWitness(ctx context.Context, src evmstate.ProofSource, pins Pins, want storage.CustodyObligations) ([]byte, storage.CustodyFacts, error) {
	var f storage.CustodyFacts
	raw, err := evmstate.BuildAccounts(ctx, src, [][20]byte{pins.Registry, pins.SealRegistry}, func(a []evmstate.SlotReader) error {
		var err error
		f, err = custodyFacts(a[0], a[1], pins, want)
		return err
	})
	return raw, f, err
}

// custodyFacts reads the facts from the (dry or real) accounts of one builder pass.
func custodyFacts(vr, seal evmstate.SlotReader, pins Pins, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	var f storage.CustodyFacts
	if err := checkNetwork(Reader{vr}, pins); err != nil {
		return f, err
	}
	return f, readCustody(seal, want, &f)
}

// RPCCustodyProver is the certified-state reader a checkpoint follower of a validator-registry deployment installs: it collects the
// witness at the exact EVM block the committed head certified (eth_getProof at that block's hash) and verifies every proof against the
// head's certified state root.
type RPCCustodyProver struct {
	Client *rpc.Client
	Pins   Pins
}

// ProveCustody implements consensus.CustodyProver.
func (p RPCCustodyProver) ProveCustody(ctx context.Context, stateRoot, blockHash [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	ctx, cancel := context.WithTimeout(ctx, evmstate.ClientDeadline)
	defer cancel()
	raw, _, err := BuildCustodyWitness(ctx, evmstate.RPCProofSource{Client: p.Client, BlockHash: blockHash}, p.Pins, want)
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
