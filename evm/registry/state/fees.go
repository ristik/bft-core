package vrstate

import (
	"context"
	"fmt"

	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// ReadFees verifies the five VR fee slots against the certified parent state and the genesis-pinned contract.
func ReadFees(ctx context.Context, src evmstate.ProofSource, registry [20]byte, code, stateRoot [32]byte) (vrschema.Fees, error) {
	return readRegistry(ctx, src, registry, code, stateRoot, Reader.Fees)
}

// ReadParameters verifies the two slots of the timing record in the same way. Version 0 means that the registry has no record.
func ReadParameters(ctx context.Context, src evmstate.ProofSource, registry [20]byte, code, stateRoot [32]byte) (vrschema.Parameters, error) {
	return readRegistry(ctx, src, registry, code, stateRoot, Reader.Parameters)
}

func readRegistry[T any](ctx context.Context, src evmstate.ProofSource, registry [20]byte, code, stateRoot [32]byte, read func(Reader) (T, error)) (T, error) {
	var none T
	witness, err := evmstate.BuildAccounts(ctx, src, [][20]byte{registry}, func(accounts []evmstate.SlotReader) error {
		_, err := read(Reader{W: accounts[0]})
		return err
	})
	if err != nil {
		return none, err
	}
	accounts, err := evmstate.VerifyAccounts(witness, stateRoot, registry)
	if err != nil {
		return none, err
	}
	account := accounts[0]
	if account.CodeHash() != code {
		return none, fmt.Errorf("%w: registry code hash of the proof", ErrState)
	}
	out, err := read(Reader{W: account})
	if err != nil {
		return none, err
	}
	return out, account.Unused()
}
