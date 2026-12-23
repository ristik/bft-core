// Fixture producer only. It never imports a bridge verifier implementation for the new protocol.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"

	nb "github.com/unicitynetwork/bft-core/reference/nativebridge"
)

type doc = map[string]any
type hash = [32]byte
type addr = [20]byte

var (
	out                                string
	files                              []string
	w                                  *nb.World
	d, pins, gen, recoveryHash         hash
	vault, recovery, caller, recipient addr
	zero                               hash
	wire                               = []byte{1, 3}
	b                                  = nb.CBytes
	c                                  = nb.CArr
	u                                  = nb.CUint
	tag                                = nb.CTag
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func join(p ...[]byte) []byte { return bytes.Join(p, nil) }
func txt(s string) []byte     { return []byte(s) }
func x(a []byte) string       { return hex.EncodeToString(a) }
func h(a hash) string         { return x(a[:]) }
func raw(a hash) []byte       { return a[:] }
func sha(p ...[]byte) hash    { return sha256.Sum256(join(p...)) }
func ke(p ...[]byte) hash     { return nb.HE(p...) }
func commit(label string, p ...[]byte) hash {
	return ke(raw(ke(txt("UNICITY/NB2/CONT/1.3/"+label))), join(p...))
}
func num(v uint64, n int) []byte     { return new(big.Int).SetUint64(v).FillBytes(make([]byte, n)) }
func word(v uint64) []byte           { return num(v, 32) }
func be(v uint64) []byte             { return num(v, 8) }
func size(n int) []byte              { return be(uint64(n)) }
func blob(v []byte) []byte           { return join(num(uint64(len(v)), 4), v) }
func address(n byte) addr            { return addr{19: n} }
func pad(a addr) []byte              { return join(make([]byte, 12), a[:]) }
func selector(s string) []byte       { return raw(ke(txt(s)))[:4] }
func dyn(v []byte) []byte            { return join(word(uint64(len(v))), v, make([]byte, (-len(v))&31)) }
func call(s string, v []byte) []byte { return join(selector(s), word(32), dyn(v)) }
func put(name string, v []byte) {
	path := filepath.Join(out, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, v, 0644); err != nil {
		panic(err)
	}
	files = append(files, name)
}
func write(name string, v any) {
	put(name+".json", append(must(json.MarshalIndent(v, "", "  ")), '\n'))
}
func main() {
	if len(os.Args) != 2 {
		panic("supply a new output directory")
	}
	out = os.Args[1]
	if err := os.Mkdir(out, 0755); err != nil {
		panic(err)
	}
	profile := must(os.ReadFile("testvectors/nb2-recent-v1/profile.json"))
	put("profile.json", profile)
	deployment(sha(profile))
	abi()
	vectors()
	sort.Strings(files)
	var list strings.Builder
	for _, f := range files {
		fmt.Fprintf(&list, "%x  %s\n", sha(must(os.ReadFile(filepath.Join(out, f)))), f)
	}
	put("MANIFEST", txt(list.String()))
}

func deployment(profile hash) {
	w = must(nb.NewWorld(64, 16, 1))
	for epoch := 3; epoch <= 5; epoch++ {
		next := must(nb.NewCommittee(fmt.Sprintf("root-%d", epoch), 3))
		w.Entries = append(w.Entries, must(w.Roots[epoch-2].Successor(w.Entries[epoch-2], next, uint64(epoch-1)*1000)))
		w.Roots = append(w.Roots, next)
	}
	bundle := must(nb.TrustBundle(w.Entries...))
	w.Trust = must(nb.LoadTrustInput(bundle, w.Cfg.RootGenesis))
	put("trust.cbor", bundle)
	vault = address(0xa1)
	recovery = address(0xa2)
	caller = address(0xa3)
	recipient = address(0xa4)
	cfg := w.Cfg
	cfg.Vault = vault
	cfg.Verifier = address(0xa5)
	cfg.SemanticProfileHash = profile
	cfg.VerifierCodeHash = ke(txt("fixture ordinary"))
	recoveryHash = ke(txt("fixture recovery"))
	// Γ(4) retains the native 19 fields and v1.1 asset derivations.
	cfg.Ty, cfg.Aid = nb.FlatAssetIDs(cfg)
	gamma := nb.FlatConfigBytes(cfg)
	prefix := join([]byte{0x93}, b(txt("UNICITY_NB2_CFG")))
	if !bytes.HasPrefix(gamma, append(prefix, 2)) {
		panic("unexpected legacy config")
	}
	gamma[len(prefix)] = 4
	put("gamma.cbor", gamma)
	d = sha(gamma)
	salt := sha(txt("fixture 1702"))
	gen = commit("GEN", salt[:], d[:])
	desc := []string{"cert", "member", "registry", "execution", "build", "primitive"}
	var hashes []byte
	for _, s := range desc {
		hashes = append(hashes, raw(sha(txt(s)))...)
	}
	release := commit("RELEASE", hashes)
	reg := addr{0: 0xff, 19: 2}
	cert := addr{18: 1}
	member := addr{18: 1, 19: 2}
	registry := commit("REGISTRY", raw(ke(txt("fixture registry"))), raw(sha(txt("registry"))))
	records := join(num(1, 2), cfg.Verifier[:], cfg.VerifierCodeHash[:], num(3, 2), cert[:], raw(sha(txt("cert"))), num(4, 2), member[:], raw(sha(txt("member"))), num(5, 2), reg[:], registry[:])
	pins = commit("PINS", release[:], num(4, 2), records)
	write("deployment", doc{"profileHash": h(profile), "D": h(d), "generationSalt": h(salt), "G": h(gen), "P": h(pins), "records": x(records), "descriptorsASCII": desc, "release": h(release), "vault": x(vault[:]), "vaultRuntimeHash": h(ke(txt("fixture vault"))), "recovery": x(recovery[:]), "recoveryRuntimeHash": h(recoveryHash), "caller": x(caller[:]), "recipient": x(recipient[:]), "rootGenesis": h(cfg.RootGenesis), "rootEpoch": 3, "sealSpacing": 11})
}
