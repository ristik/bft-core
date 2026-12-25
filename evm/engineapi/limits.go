package engineapi

import (
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// ErrBuildLimits: the profile's companion leaves no usable room for transactions.
var ErrBuildLimits = errors.New("engineapi: no room for transactions beside the companion")

const (
	// bodyRestBytes is reserved in a body for everything but the transactions' hexadecimal digits and the companion's: the header
	// fields and keys (under 1 KiB), the quality proof (under 2 KiB) and 5 characters of punctuation for each transaction. A
	// transaction costs at least 21,000 gas, so this is enough for an ordinary capacity of over 250,000,000 gas.
	bodyRestBytes = 64 << 10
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
// together (rootinput.DeriveV2 refuses more).
func DeriveBuildLimits(companionBytes uint64) (BuildLimits, error) {
	const room = shardnode.MaxBlockBytes - bodyRestBytes
	if companionBytes > room/2 {
		return BuildLimits{}, fmt.Errorf("%w: companion of up to %d bytes", ErrBuildLimits, companionBytes)
	}
	block := (room - 2*companionBytes) / 2
	if block < blockOverheadBytes+minTransactionBytes {
		return BuildLimits{}, fmt.Errorf("%w: companion of up to %d bytes leaves %d", ErrBuildLimits, companionBytes, block)
	}
	return BuildLimits{Block: block, Transaction: block - blockOverheadBytes}, nil
}
