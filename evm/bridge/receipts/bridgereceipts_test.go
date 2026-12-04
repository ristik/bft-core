package bridgereceipts

import (
	"encoding/hex"
	"slices"
	"testing"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func addr(b byte) (a [20]byte) {
	for i := range a {
		a[i] = b
	}
	return
}

// The digest and rule id are the ones ureth computes (crates/unicity/execution/src/bridge_receipts.rs, the cross-language vector).
func TestDigestVectorMatchesUreth(t *testing.T) {
	tb, err := NewTable([]Emitter{{addr(0xa2), NativeRecovery}, {addr(0xa1), NativeVault}, {addr(0xa3), Erc20Factory}})
	if err != nil {
		t.Fatal(err)
	}
	d := tb.Digest()
	if got := hex.EncodeToString(d[:]); got != "86fe3403a2430cb07d95dfec7a0ed21c4df9dc1140c41382f41813794e825d92" {
		t.Fatalf("digest %s", got)
	}
	id := RuleID()
	if got := hex.EncodeToString(id[:]); got != "2d85a60da0b677fda77ca9bb382151be671ebc1cded123ab901e7d64d0670b94" {
		t.Fatalf("rule id %s", got)
	}
	back, err := TableFromStorage(tb.Storage())
	if err != nil || !slices.Equal(back, tb) {
		t.Fatalf("round trip %v %v", back, err)
	}
}

func TestTableValidation(t *testing.T) {
	for name, entries := range map[string][]Emitter{
		"empty":             nil,
		"missing factory":   {{addr(1), NativeVault}, {addr(2), NativeRecovery}},
		"zero address":      {{[20]byte{}, NativeVault}, {addr(2), NativeRecovery}, {addr(3), Erc20Factory}},
		"table address":     {{TableAddress, NativeVault}, {addr(2), NativeRecovery}, {addr(3), Erc20Factory}},
		"child role":        {{addr(1), NativeVault}, {addr(2), NativeRecovery}, {addr(3), Erc20Vault}},
		"duplicate address": {{addr(1), NativeVault}, {addr(2), NativeRecovery}, {addr(1), Erc20Factory}},
		"duplicate role":    {{addr(1), NativeVault}, {addr(2), NativeVault}, {addr(3), Erc20Factory}},
	} {
		if _, err := NewTable(entries); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	tb, err := NewTable([]Emitter{{addr(1), NativeVault}, {addr(2), NativeRecovery}, {addr(3), Erc20Factory}})
	if err != nil {
		t.Fatal(err)
	}
	s := tb.Storage()
	s[vrword.U64(4)] = vrword.U64(1)
	if _, err := TableFromStorage(s); err == nil {
		t.Error("extra storage accepted")
	}
}

func TestChildRoleSlotVector(t *testing.T) {
	slot := ChildRoleSlot([20]byte{19: 1})
	if got := hex.EncodeToString(slot[:]); got != "ada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d" {
		t.Fatalf("factory slot %s", got)
	}
}

func TestParamsRoundTripAndGenesisEntry(t *testing.T) {
	p := Pins{ReleaseDigest: vrword.Word{1}, NotBeforeUcTime: 0, TableDigest: vrword.Word{2}}
	got, err := FromParams(p.Params())
	if err != nil || got == nil || *got != p {
		t.Fatalf("%v %v", got, err)
	}
	if none, err := FromParams(map[string]string{"chain_id": "3"}); none != nil || err != nil {
		t.Fatal("no params must be no rule")
	}
	partial := p.Params()
	delete(partial, ParamDigest)
	if _, err := FromParams(partial); err == nil {
		t.Fatal("partial tuple accepted")
	}
	a := p.Activation()
	if a.ChangeID != 1 || a.RootEpoch != 1 || a.State != epochrules.ActLatched || a.RuleID != RuleID() {
		t.Fatalf("%+v", a)
	}
	if p.CheckSchedule([]epochrules.Activation{a}) != nil || p.CheckSchedule(nil) == nil {
		t.Fatal("schedule check")
	}
	b := a
	b.ChangeID = 2
	if p.CheckSchedule([]epochrules.Activation{b}) == nil {
		t.Fatal("divergent change id accepted")
	}
	if (Pins{NotBeforeUcTime: 10}).CheckGenesis(9) == nil || (Pins{NotBeforeUcTime: 9}).CheckGenesis(9) != nil {
		t.Fatal("genesis UC time")
	}
}

// CREATE and CREATE2 derivations against known vectors (EIP-1014 example 1; the CREATE address of 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0
// at nonce 0 and 1, the classic go-ethereum crypto.CreateAddress test).
func TestAddressDerivation(t *testing.T) {
	var sender [20]byte
	b, _ := hex.DecodeString("6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0")
	copy(sender[:], b)
	for nonce, want := range []string{"cd234a471b72ba2f1ccf0a70fcaba648a5eecd8d", "343c43a37d37dff08ae8c4a11544c718abb4fcf8"} {
		got := CreateAddress(sender, uint64(nonce))
		if hex.EncodeToString(got[:]) != want {
			t.Errorf("nonce %d: %x", nonce, got)
		}
	}
	initHash := vrschema.Keccak([]byte{0x00})
	got := Create2Address([20]byte{}, vrword.Word{}, initHash)
	if hex.EncodeToString(got[:]) != "4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38" {
		t.Errorf("create2 %x", got)
	}
}
