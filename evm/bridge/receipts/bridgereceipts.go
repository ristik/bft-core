// Package bridgereceipts is the generation side of the bridge-receipt limit (https://github.com/ristik/bft-core/issues/1355):
// the execution rule that a successful ordinary transaction emitting a proof-bearing event from a pinned bridge emitter is valid only if
// its canonical receipt is at most 4,083 bytes. Ureth enforces it (reth-unicity-execution bridge_receipts); this package is what the
// generator, `ubft vr-genesis verify` and the roots share:
//
//   - the immutable genesis emitter table at 0xff..e1 (code 0xfe, storage: count at slot 0, then role<<160|address per entry), its
//     digest, and the CREATE/CREATE2 derivations the generator pins the emitters with;
//   - the rule's latched epoch-1 activation (activations[0], change id 1, nextChangeId 2) and its tuple in the coupled EVM shard
//     configuration (PartitionParams bridge_receipt_release, bridge_receipt_not_before, bridge_emitter_digest), the authenticated
//     generation profile both binaries check independently.
package bridgereceipts

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/unicitynetwork/bft-core/evm/registry/rules"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// RuleName is the rule (unicity.rule/bridge-receipt-limit-v1).
const RuleName = vrrules.BridgeReceiptRuleName

// MaxReceiptBytes is R, the limit on the canonical encoded receipt.
const MaxReceiptBytes = 4083

// MaxEmitters bounds the table.
const MaxEmitters = 32

// The PartitionParams of the coupled EVM shard configuration that pin the rule.
const (
	ParamRelease   = "bridge_receipt_release"
	ParamNotBefore = "bridge_receipt_not_before"
	ParamDigest    = "bridge_emitter_digest"
)

// TableDomain prefixes the table digest preimage.
const TableDomain = "unicity.bridge-emitters.v1"

// TableAddress is the genesis account holding the emitter table.
var TableAddress = [20]byte{0xff, 19: 0xe1}

// TableCode is the table account's runtime: a single INVALID opcode, so no call can write its storage.
var TableCode = []byte{0xfe}

// Role is what a pinned emitter is; the role fixes the events that trigger the limit.
type Role uint8

const (
	NativeVault    Role = 1
	NativeRecovery Role = 2
	Erc20Vault     Role = 3
	Erc20Recovery  Role = 4
	Erc20Factory   Role = 5
)

func (r Role) valid() bool     { return r >= NativeVault && r <= Erc20Factory }
func (r Role) singleton() bool { return r == NativeVault || r == NativeRecovery || r == Erc20Factory }

// RuleID is keccak256("unicity.rule/bridge-receipt-limit-v1").
func RuleID() vrschema.Word { return vrschema.RuleID(RuleName) }

var ErrProfile = errors.New("bridge-receipt profile")

// Emitter is one table entry.
type Emitter struct {
	Address [20]byte
	Role    Role
}

// Table is the emitter table, ascending by address.
type Table []Emitter

// NewTable sorts and validates entries: 1..32 entries, distinct nonzero addresses other than the table's, known roles, at most one
// native vault, native recovery and ERC20 factory.
func NewTable(entries []Emitter) (Table, error) {
	t := append(Table(nil), entries...)
	sort.Slice(t, func(i, j int) bool { return bytes.Compare(t[i].Address[:], t[j].Address[:]) < 0 })
	if len(t) == 0 || len(t) > MaxEmitters {
		return nil, fmt.Errorf("%w: %d emitters (1..%d)", ErrProfile, len(t), MaxEmitters)
	}
	seen := map[Role]bool{}
	for i, e := range t {
		if e.Address == ([20]byte{}) || e.Address == TableAddress || !e.Role.valid() {
			return nil, fmt.Errorf("%w: emitter %x with role %d", ErrProfile, e.Address, e.Role)
		}
		if i > 0 && t[i-1].Address == e.Address {
			return nil, fmt.Errorf("%w: duplicate emitter %x", ErrProfile, e.Address)
		}
		if e.Role.singleton() && seen[e.Role] {
			return nil, fmt.Errorf("%w: a second emitter with role %d", ErrProfile, e.Role)
		}
		seen[e.Role] = true
	}
	return t, nil
}

// Digest is keccak256(domain ‖ u8 count ‖ (address ‖ u8 role)*), as ureth computes it.
func (t Table) Digest() vrschema.Word {
	pre := []byte(TableDomain)
	pre = append(pre, byte(len(t)))
	for _, e := range t {
		pre = append(pre, e.Address[:]...)
		pre = append(pre, byte(e.Role))
	}
	return vrschema.Keccak(pre)
}

// Storage is the table account's storage: slot 0 the count, slot 1+i role<<160|address.
func (t Table) Storage() map[vrschema.Word]vrschema.Word {
	out := map[vrschema.Word]vrschema.Word{{}: vrschema.U64(uint64(len(t)))}
	for i, e := range t {
		var w vrschema.Word
		w[11] = byte(e.Role)
		copy(w[12:], e.Address[:])
		out[vrschema.U64(uint64(i+1))] = w
	}
	return out
}

// TableFromStorage decodes and validates a table account's complete nonzero storage.
func TableFromStorage(storage map[vrschema.Word]vrschema.Word) (Table, error) {
	nonzero := map[vrschema.Word]vrschema.Word{}
	for k, v := range storage {
		if v != (vrschema.Word{}) {
			nonzero[k] = v
		}
	}
	head := nonzero[vrschema.Word{}]
	count := new(big.Int).SetBytes(head[:])
	if !count.IsUint64() || count.Uint64() == 0 || count.Uint64() > MaxEmitters || len(nonzero) != int(count.Uint64())+1 {
		return nil, fmt.Errorf("%w: the table account's storage is not a count and its entries", ErrProfile)
	}
	var entries []Emitter
	for i := uint64(1); i <= count.Uint64(); i++ {
		w, ok := nonzero[vrschema.U64(i)]
		if !ok || !bytes.Equal(w[:11], make([]byte, 11)) {
			return nil, fmt.Errorf("%w: table entry %d", ErrProfile, i)
		}
		entries = append(entries, Emitter{Address: [20]byte(w[12:]), Role: Role(w[11])})
	}
	t, err := NewTable(entries)
	if err != nil {
		return nil, err
	}
	for i := range t {
		if t[i] != entries[i] {
			return nil, fmt.Errorf("%w: table entries are not ascending", ErrProfile)
		}
	}
	return t, nil
}

// Pins is the rule's tuple in the generation profile.
type Pins struct {
	ReleaseDigest   vrschema.Word
	NotBeforeUcTime uint64
	TableDigest     vrschema.Word
}

// Activation is the latched epoch-1 genesis entry with change id 1.
func (p Pins) Activation() vrschema.Activation {
	return vrschema.Activation{RuleID: RuleID(), ReleaseDigest: p.ReleaseDigest, RootEpoch: 1, NotBeforeUcTime: p.NotBeforeUcTime,
		State: vrschema.ActLatched, ChangeID: 1}
}

// Params is the PartitionParams form.
func (p Pins) Params() map[string]string {
	return map[string]string{ParamRelease: hexWord(p.ReleaseDigest), ParamNotBefore: strconv.FormatUint(p.NotBeforeUcTime, 10),
		ParamDigest: hexWord(p.TableDigest)}
}

// FromParams reads the tuple from PartitionParams: (nil, nil) when none of the three is present, an error when only some are or one is
// malformed.
func FromParams(params map[string]string) (*Pins, error) {
	r, okR := params[ParamRelease]
	n, okN := params[ParamNotBefore]
	d, okD := params[ParamDigest]
	if !okR && !okN && !okD {
		return nil, nil
	}
	if !okR || !okN || !okD {
		return nil, fmt.Errorf("%w: %s, %s and %s go together", ErrProfile, ParamRelease, ParamNotBefore, ParamDigest)
	}
	release, err1 := parseWord(r)
	digest, err2 := parseWord(d)
	notBefore, err3 := strconv.ParseUint(n, 10, 64)
	if err := errors.Join(err1, err2, err3); err != nil || release == (vrschema.Word{}) || digest == (vrschema.Word{}) {
		return nil, fmt.Errorf("%w: malformed tuple: %v", ErrProfile, err)
	}
	return &Pins{ReleaseDigest: release, NotBeforeUcTime: notBefore, TableDigest: digest}, nil
}

// UrethFlags are the paired ureth's flags for the tuple.
func (p Pins) UrethFlags() []string {
	return []string{"--unicity.bridge-receipt-release=" + hexWord(p.ReleaseDigest),
		"--unicity.bridge-receipt-not-before=" + strconv.FormatUint(p.NotBeforeUcTime, 10),
		"--unicity.bridge-emitter-digest=" + hexWord(p.TableDigest)}
}

// CheckGenesis checks the genesis activation: notBeforeUcTime at or before the genesis UC time.
func (p Pins) CheckGenesis(genesisUcTime uint64) error {
	if p.NotBeforeUcTime > genesisUcTime {
		return fmt.Errorf("%w: notBeforeUcTime %d is after the genesis UC time %d", ErrProfile, p.NotBeforeUcTime, genesisUcTime)
	}
	return nil
}

// CheckSchedule requires a schedule to start with the pinned genesis entry, as every root history and every VR state of the generation
// does (the entry is latched at genesis and the list is append-only). A root history may lead with root-only genesis entries (change id 0,
// which VR does not hold: the Freeze/Commit expiry opt-in, bft-core#1398); the pinned entry is then the first one after them, as it is VR's
// activations[0]. A VR schedule has no such entry, so for it this is schedule[0].
func (p Pins) CheckSchedule(schedule []vrschema.Activation) error {
	schedule = schedule[vrschema.GenesisActivations(schedule):]
	if len(schedule) == 0 || schedule[0] != p.Activation() {
		return fmt.Errorf("%w: the committed schedule does not start with the pinned genesis activation", ErrProfile)
	}
	return nil
}

// CreateAddress is the CREATE address of sender at nonce: keccak256(rlp([sender, nonce]))[12:].
func CreateAddress(sender [20]byte, nonce uint64) [20]byte {
	var n []byte
	switch {
	case nonce == 0:
		n = []byte{0x80}
	case nonce < 0x80:
		n = []byte{byte(nonce)}
	default:
		b := new(big.Int).SetUint64(nonce).Bytes()
		n = append([]byte{0x80 + byte(len(b))}, b...)
	}
	payload := append(append([]byte{0x94}, sender[:]...), n...)
	h := vrschema.Keccak(append([]byte{0xc0 + byte(len(payload))}, payload...))
	return [20]byte(h[12:])
}

// Create2Address is keccak256(0xff ‖ deployer ‖ salt ‖ initcodeHash)[12:].
func Create2Address(deployer [20]byte, salt, initcodeHash vrschema.Word) [20]byte {
	h := vrschema.Keccak([]byte{0xff}, deployer[:], salt[:], initcodeHash[:])
	return [20]byte(h[12:])
}

// Erc20Children are the vault and recovery the pinned factory creates for token: salts bytes32(uint256(token)) and
// keccak256(abi.encode(token)) (ERC20BridgeFactory._vaultSalt, _recoverySalt).
func Erc20Children(factory, token [20]byte, vaultInitcodeHash, recoveryInitcodeHash vrschema.Word) (vault, recovery [20]byte) {
	var salt vrschema.Word
	copy(salt[12:], token[:])
	return Create2Address(factory, salt, vaultInitcodeHash), Create2Address(factory, vrschema.Keccak(salt[:]), recoveryInitcodeHash)
}

func hexWord(w vrschema.Word) string { return fmt.Sprintf("0x%x", w[:]) }

func parseWord(s string) (vrschema.Word, error) {
	var w vrschema.Word
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	if len(s) != 64 {
		return w, fmt.Errorf("%q is not 32 bytes of hex", s)
	}
	for i := 0; i < 32; i++ {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return w, err
		}
		w[i] = byte(v)
	}
	return w, nil
}
