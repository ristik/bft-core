package engineapi

import (
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// ErrBuildLimits: a full block of this profile would not fit into the body a validator retains.
var ErrBuildLimits = errors.New("engineapi: the profile's blocks do not fit the retained body")

const (
	// bodyRestBytes is reserved in a body for everything but the transactions' hexadecimal digits and the companion's:
	// bodyFixedBytes for the header fields, the keys and the quality proof, the rest for each transaction's punctuation.
	bodyRestBytes  = 64 << 10
	bodyFixedBytes = 4 << 10
	// transactionFrameBytes is what JSON adds to a transaction's digits (0x, two quotes and a comma), minTransactionGas what a
	// transaction costs at least: together they bound the punctuation of a block by its gas.
	transactionFrameBytes = 5
	minTransactionGas     = 21_000
	// blockOverheadBytes is what a block needs besides one transaction: ureth's allowance for the header (1 KiB), the empty withdrawal
	// list and the transaction's length prefix, rounded up.
	blockOverheadBytes = 2 << 10
	// minTransactionBytes is the least a transaction must be allowed: native bridge v2's L_max (524,288 encoded bytes, the wallets'
	// pinned limit, deploy/testnet/bridge/nb2/release_nb2.py L_MAX).
	minTransactionBytes = 512 << 10
)

// BuildLimits are the two sizes the paired ureth is started with.
type BuildLimits struct {
	Block       uint64 // largest RLP length of a block it builds
	Transaction uint64 // largest encoded transaction its pool admits: one that fits into an otherwise empty block
}

// DeriveBuildLimits derives both sizes from the one a validator retains (shardnode.MaxBlockBytes), so that every block an honest leader
// builds can be retained by every validator. The body is JSON: transactions and companion are in hexadecimal and take twice their size.
// companionBytes is the profile's CompanionBytes, which bounds the update, the root input, the records, the transitions and both witnesses
// together (rootinput.DeriveV2 refuses more). ordinaryCapacity is the gas its transactions can use, which bounds their number.
func DeriveBuildLimits(companionBytes, ordinaryCapacity uint64) (BuildLimits, error) {
	const room = shardnode.MaxBlockBytes - bodyRestBytes
	if companionBytes > room/2 {
		return BuildLimits{}, fmt.Errorf("%w: companion of up to %d bytes", ErrBuildLimits, companionBytes)
	}
	if n := ordinaryCapacity / minTransactionGas; n > (bodyRestBytes-bodyFixedBytes)/transactionFrameBytes {
		return BuildLimits{}, fmt.Errorf("%w: %d gas admits %d transactions, more than the body has room to separate", ErrBuildLimits, ordinaryCapacity, n)
	}
	block := (room - 2*companionBytes) / 2
	if block < blockOverheadBytes+minTransactionBytes {
		return BuildLimits{}, fmt.Errorf("%w: companion of up to %d bytes leaves %d", ErrBuildLimits, companionBytes, block)
	}
	return BuildLimits{Block: block, Transaction: block - blockOverheadBytes}, nil
}
