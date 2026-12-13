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
// from the certified EVM state, along with the VR and StakeCustody reservation of any pending handoff.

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

// VerifyCustody authenticates the SealRegistry prefix and the staged VR reservation at the certified EVM state root.
func (a Authority) VerifyCustody(raw []byte, stateRoot [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	var facts storage.CustodyFacts
	accounts, err := evmstate.VerifyWitness(raw, stateRoot)
	if err != nil {
		return facts, err
	}
	var vr, seal, custody *evmstate.ProvenAccount
	for i := range accounts {
		account := &accounts[i]
		switch account.Address {
		case a.Pins.Registry:
			vr = account
		case a.Pins.SealRegistry:
			seal = account
		default:
			if custody != nil {
				return facts, fmt.Errorf("%w: unexpected custody witness accounts", ErrState)
			}
			custody = account
		}
	}
	if vr == nil || seal == nil {
		return facts, fmt.Errorf("%w: the custody witness lacks VR or SealRegistry", ErrState)
	}
	if err := errors.Join(checkCode(*vr, a.Pins.RegistryCode, "VR"), checkCode(*seal, a.Pins.SealRegistryCode, "SealRegistry")); err != nil {
		return facts, err
	}
	out, holder, err := readCustodyFacts(*vr, *seal, a.Pins, want, &facts)
	if err != nil {
		return facts, err
	}
	if holder.Holder != ([20]byte{}) {
		if custody == nil || custody.Address != holder.Holder {
			return facts, fmt.Errorf("%w: missing pinned custody holder", ErrState)
		}
		if err := checkCode(*custody, holder.CodeHash, "custody"); err != nil {
			return facts, err
		}
	} else if custody != nil {
		return facts, fmt.Errorf("%w: unexpected custody account", ErrState)
	}
	var reader evmstate.SlotReader
	if custody != nil {
		reader = *custody
	}
	if err := attestCustodyReservation(reader, holder, out, a.Pins, want, &facts); err != nil {
		return facts, err
	}
	for _, account := range accounts {
		if err := account.Unused(); err != nil {
			return storage.CustodyFacts{}, err
		}
	}
	return facts, nil
}

func readCustodyFacts(vr, seal evmstate.SlotReader, pins Pins, want storage.CustodyObligations, facts *storage.CustodyFacts,
) (vrschema.OutputRecord, vrschema.Holder, error) {
	r := Reader{vr}
	if err := checkNetwork(r, pins); err != nil {
		return vrschema.OutputRecord{}, vrschema.Holder{}, err
	}
	if err := readCustody(seal, want, facts); err != nil {
		return vrschema.OutputRecord{}, vrschema.Holder{}, err
	}
	return pendingReservation(r, want)
}

// BuildCustodyWitness collects the proofs consumed by VerifyCustody. The optional holder address comes from VR's state at the same block.
func BuildCustodyWitness(ctx context.Context, src evmstate.ProofSource, pins Pins, want storage.CustodyObligations) ([]byte, storage.CustodyFacts, error) {
	var facts storage.CustodyFacts
	var holderAddr [20]byte
	read := func(accounts []evmstate.SlotReader) error {
		out, holder, err := readCustodyFacts(accounts[0], accounts[1], pins, want, &facts)
		if err != nil {
			return err
		}
		if len(accounts) == 2 {
			holderAddr = holder.Holder
			if holderAddr != ([20]byte{}) {
				return nil
			}
			return attestCustodyReservation(nil, holder, out, pins, want, &facts)
		}
		if holderAddr != holder.Holder {
			return fmt.Errorf("%w: custody holder changed during witness construction", ErrState)
		}
		return attestCustodyReservation(accounts[2], holder, out, pins, want, &facts)
	}
	addrs := [][20]byte{pins.Registry, pins.SealRegistry}
	raw, err := evmstate.BuildAccounts(ctx, src, addrs, read)
	if err != nil || holderAddr == ([20]byte{}) {
		return raw, facts, err
	}
	raw, err = evmstate.BuildAccounts(ctx, src, append(addrs, holderAddr), read)
	return raw, facts, err
}

// ProveCustody serves facts from a block-specific proof source after authenticating the witness against the certified root.
func ProveCustody(ctx context.Context, src evmstate.ProofSource, pins Pins, stateRoot [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	raw, _, err := BuildCustodyWitness(ctx, src, pins, want)
	if err != nil {
		return storage.CustodyFacts{}, err
	}
	return (Authority{Pins: pins}).VerifyCustody(raw, stateRoot, want)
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
	f, err := ProveCustody(ctx, evmstate.RPCProofSource{Client: p.Client, BlockHash: blockHash}, p.Pins, stateRoot, want)
	if err != nil {
		return storage.CustodyFacts{}, err
	}
	f.Present, f.StateRoot, f.BlockHash = true, stateRoot, blockHash
	return f, nil
}
