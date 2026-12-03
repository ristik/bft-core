package cmd

import (
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func bridgeFixture(t *testing.T) (bridgereceipts.Table, bridgereceipts.Pins) {
	table, err := bridgereceipts.NewTable([]bridgereceipts.Emitter{
		{Address: [20]byte{19: 0xa1}, Role: bridgereceipts.NativeVault},
		{Address: [20]byte{19: 0xa2}, Role: bridgereceipts.NativeRecovery},
		{Address: [20]byte{19: 0xa3}, Role: bridgereceipts.Erc20Factory},
	})
	require.NoError(t, err)
	return table, bridgereceipts.Pins{ReleaseDigest: vrword.Word{0x55}, NotBeforeUcTime: 0, TableDigest: table.Digest()}
}

func tableAccount(table bridgereceipts.Table) vrAllocAccount {
	storage := map[string]string{}
	for k, w := range table.Storage() {
		storage[lowerHex(k[:])] = lowerHex(w[:])
	}
	return vrAllocAccount{Balance: "0x0", Code: "0xfe", Storage: storage}
}

// The genesis emitter table account is held to the pinned digest (ristik/bft-core#1355): code, balance, nonce and exactly its entries.
func TestTheBridgeEmitterTableIsHeldToItsDigest(t *testing.T) {
	table, pins := bridgeFixture(t)
	addr := common.Address(bridgereceipts.TableAddress)
	ok := map[common.Address]vrAllocAccount{addr: tableAccount(table)}
	require.NoError(t, vrCheckBridgeTable(pins, ok))
	for name, mutate := range map[string]func(a *vrAllocAccount){
		"code":    func(a *vrAllocAccount) { a.Code = "0x00" },
		"balance": func(a *vrAllocAccount) { a.Balance = "0x1" },
		"nonce":   func(a *vrAllocAccount) { a.Nonce = "0x1" },
		"extra slot": func(a *vrAllocAccount) {
			a.Storage[lowerHex(func() []byte { w := vrword.U64(9); return w[:] }())] = "0x01"
		},
		"entry": func(a *vrAllocAccount) { w := vrword.U64(1); a.Storage[lowerHex(w[:])] = "0x01" },
	} {
		acct := tableAccount(table)
		mutate(&acct)
		require.Error(t, vrCheckBridgeTable(pins, map[common.Address]vrAllocAccount{addr: acct}), name)
	}
	require.Error(t, vrCheckBridgeTable(pins, map[common.Address]vrAllocAccount{}), "no table")
	wrong := pins
	wrong.TableDigest = vrword.Word{9}
	require.Error(t, vrCheckBridgeTable(wrong, ok), "digest")
	ok[common.Address{19: 0xa3}] = vrAllocAccount{Code: "0xfe"}
	require.ErrorContains(t, vrCheckBridgeTable(pins, ok), "factory must be absent")
}

// VR's expected genesis storage gains exactly the latched entry, activationCount 1 and nextChangeId 2; every other field of the
// packed words is kept.
func TestTheBridgeRuleGenesisVRStorage(t *testing.T) {
	_, pins := bridgeFixture(t)
	V := vrschema.VRSlot
	want := vrStorage{}
	want.set(V(vrschema.SlotStatus), packed([3]uint64{1, 8, 1}))
	want.set(V(vrschema.SlotCounters), packed([3]uint64{0, 8, 1}, [3]uint64{8, 8, 4}))
	require.NoError(t, vrBridgeGenesisVR(pins, want))
	require.Equal(t, packed([3]uint64{1, 8, 1}, [3]uint64{17, 4, 1}), want[V(vrschema.SlotStatus)])
	require.Equal(t, packed([3]uint64{0, 8, 2}, [3]uint64{8, 8, 4}), want[V(vrschema.SlotCounters)])
	a, err := epochrules.DecodeActivation([epochrules.ActivationWords]vrword.Word{want[vrschema.ActivationSlot(0, 0)], want[vrschema.ActivationSlot(0, 1)],
		want[vrschema.ActivationSlot(0, 2)]})
	require.NoError(t, err)
	require.Equal(t, pins.Activation(), a)
	late := pins
	late.NotBeforeUcTime = ^uint64(0)
	require.Error(t, vrBridgeGenesisVR(late, vrStorage{}))
}

// The ureth vector takes the three bridge flags and types them as the client does.
func TestUrethArgumentsTakeTheBridgeFlags(t *testing.T) {
	_, pins := bridgeFixture(t)
	args, err := parseUrethArgs(strings.Join(pins.UrethFlags(), " "))
	require.NoError(t, err)
	require.NoError(t, args.typed())
	args["--unicity.bridge-emitter-digest"] = "0x12"
	require.Error(t, args.typed())
	// a generation without the rule refuses the flags
	v := vrFixtureInput(t)
	v.urethFlags += " --unicity.bridge-emitter-digest=0x" + strings.Repeat("11", 32)
	_, err = vrVerify(v)
	require.ErrorContains(t, err, "pins no bridge-receipt rule")
	// and a table account without the PDR tuple
	v = vrFixtureInput(t)
	table, _ := bridgeFixture(t)
	editGenesis(t, &v, func(g map[string]any) {
		acct := tableAccount(table)
		g["alloc"].(map[string]any)[common.Address(bridgereceipts.TableAddress).Hex()] = map[string]any{"balance": acct.Balance, "code": acct.Code, "storage": acct.Storage}
	})
	_, err = vrVerify(v)
	require.ErrorContains(t, err, "pins no bridge-receipt rule")
}
