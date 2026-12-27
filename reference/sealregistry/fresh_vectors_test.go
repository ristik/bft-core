package b1ref_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/reference/internal/corpus"
	"github.com/unicitynetwork/bft-core/reference/sealregistry"
	"github.com/unicitynetwork/bft-core/reference/sealregistry/b1gen"
)

const freshDir = "../../testvectors/nb2-fresh-history-v1"

// loadFresh reads one published file into out.
func loadFresh(t *testing.T, name string, out any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(freshDir, name))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, out))
}

// TestFreshHistoryRegistryFiles: the committed files are exactly what the generator writes. The generator doesn't use this package.
func TestFreshHistoryRegistryFiles(t *testing.T) {
	files := map[string][]byte{}
	for name, v := range map[string]any{
		"flag.json": b1gen.BuildFresh(b1gen.FreshSeed), "tree.json": b1gen.BuildHistory(), "open.json": b1gen.BuildOpen(b1gen.FreshSeed),
	} {
		data, err := json.MarshalIndent(v, "", " ")
		require.NoError(t, err)
		files[name] = append(data, '\n')
	}
	corpus.Compare(t, freshDir, files, *update)
}

// recorder notes every slot read.
type recorder struct {
	b1ref.State
	read map[[32]byte]bool
}

func (r recorder) Word(slot [32]byte) ([32]byte, error) {
	r.read[slot] = true
	return r.State.Word(slot)
}

func TestFreshHistoryFlag(t *testing.T) {
	var m b1gen.FreshManifest
	loadFresh(t, "flag.json", &m)
	require.Equal(t, b1gen.FreshFormat, m.Format)
	gas := map[string]uint64{}
	old, _ := loadGolden(t)
	earlier := map[string]b1gen.Vector{}
	for _, v := range old.Vectors {
		earlier[v.ID] = v
	}
	for _, v := range m.Vectors {
		gas[v.ID] = v.Expected.Gas
	}
	for _, v := range m.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			req, err := hex.DecodeString(v.Request)
			require.NoError(t, err)
			st, pins := state(t, v.PreState)
			rec := recorder{st, map[[32]byte]bool{}}
			counts := countWork(t)
			got, err := b1ref.CertWith(req, rec, pins, b1ref.WithFresh)
			want := sentinels[v.Expected.Sentinel]
			if v.Expected.Sentinel == "ErrEpochNotFresh" {
				want = b1ref.ErrEpochNotFresh
			}
			require.Equal(t, v.Expected.Sentinel == "", want == nil)
			switch v.Expected.Status {
			case "error":
				require.ErrorIs(t, err, want)
				require.ErrorIs(t, err, b1ref.ErrMalformed)
			case "registry":
				require.ErrorIs(t, err, want)
				require.ErrorIs(t, err, b1ref.ErrInfrastructure)
			default:
				require.NoError(t, err)
				require.Equal(t, *v.Expected.Valid, got.Valid, "%v", got.Why)
				if want != nil {
					require.ErrorIs(t, got.Why, want)
				}
				require.Equal(t, v.Expected.Gas, got.Gas)
				require.Equal(t, v.Expected.Output, hex.EncodeToString(b1ref.Output(got.Valid)))
				for kind, n := range v.Expected.Counters {
					require.Equal(t, n, counts[kind], kind)
				}
				// exactly the named epochs' entry words are read
				require.NotNil(t, v.LoadedEpochs)
				for e := uint64(0); e < 12; e++ {
					for f := uint64(0); f < 11; f++ {
						require.Equal(t, slices.Contains(*v.LoadedEpochs, e), rec.read[b1ref.EntrySlot(e, f)], "epoch %d field %d", e, f)
					}
				}
				for _, name := range b1ref.CommonSlots {
					require.True(t, rec.read[b1ref.FixedSlot(name)], name)
				}
				// the charge is reserved in full before any of it
				_, used, err := b1ref.RunWith(b1ref.OpCertBatch, req, st, pins, v.Expected.Gas-1, b1ref.WithFresh)
				require.ErrorIs(t, err, b1ref.ErrOutOfGas)
				require.Equal(t, v.Expected.Gas-1, used)
				out, used, err := b1ref.RunWith(b1ref.OpCertBatch, req, st, pins, v.Expected.Gas, b1ref.WithFresh)
				require.NoError(t, err)
				require.Equal(t, v.Expected.Gas, used)
				require.Equal(t, v.Expected.Output, hex.EncodeToString(out))
			}
			before, beforeErr := b1ref.Cert(req, st, pins)
			if req[1] != 0 {
				require.ErrorIs(t, beforeErr, b1ref.ErrFlags, "the relation without the flag refuses it, as before")
			} else {
				require.NoError(t, beforeErr)
				require.Equal(t, got.Valid, before.Valid)
				require.Equal(t, got.Gas, before.Gas)
			}
			if v.SameGasAs != "" {
				require.NotZero(t, gas[v.SameGasAs])
				require.Equal(t, gas[v.SameGasAs], v.Expected.Gas)
			}
			if v.Supersedes != "" {
				o := earlier[v.Supersedes]
				require.Equal(t, o.Request, v.Request)
				require.Equal(t, o.PreState, v.PreState)
				require.NotEqual(t, o.Expected.Status, v.Expected.Status)
			}
		})
	}
}

// TestFreshHistoryEarlierCorpus: a builtin that knows the flag gives every vector of the earlier corpus its result, except the one
// with flags 1.
func TestFreshHistoryEarlierCorpus(t *testing.T) {
	m, _ := loadGolden(t)
	for _, v := range m.Vectors {
		if v.Op != "CERT_BATCH_V2" || v.ID == "enc.header.flags" {
			continue
		}
		req, err := hex.DecodeString(v.Request)
		require.NoError(t, err)
		st, pins := state(t, v.PreState)
		a, errA := b1ref.Cert(req, st, pins)
		b, errB := b1ref.CertWith(req, st, pins, b1ref.WithFresh)
		require.Equal(t, a.Valid, b.Valid, v.ID)
		require.Equal(t, a.Gas, b.Gas, v.ID)
		require.Equal(t, errA, errB, v.ID)
		require.Equal(t, a.Why, b.Why, v.ID)
	}
}

func historyState(t *testing.T, words []b1gen.SlotWord, phase uint64) b1ref.Words {
	w := b1ref.Words{}
	for _, sw := range words {
		w[word32(t, sw.Slot)] = word32(t, sw.Value)
	}
	w[b1ref.FixedSlot("phase")] = [32]byte{31: byte(phase)}
	return w
}

func recordState(t *testing.T, records []b1gen.HistoryRecord) b1ref.Words {
	w := b1ref.Words{}
	for _, r := range records {
		w[b1ref.HistoryEpochSlot(r.Epoch, 0)] = word32(t, r.Root)
		w[b1ref.HistoryEpochSlot(r.Epoch, 1)] = b1state.Word(r.Count)
	}
	return w
}

func requireRoot(t *testing.T, w b1ref.Words, count uint64, root string) {
	t.Helper()
	r, c, err := b1ref.HistoryRoot(w)
	require.NoError(t, err)
	require.Equal(t, count, c)
	require.Equal(t, root, hex.EncodeToString(r[:]))
}

func TestFreshHistoryTree(t *testing.T) {
	var m b1gen.HistoryManifest
	loadFresh(t, "tree.json", &m)
	require.Equal(t, b1gen.HistoryFormat, m.Format)

	slot := func(want string, got [32]byte) { require.Equal(t, want, hex.EncodeToString(got[:])) }
	slot(m.Slots.Count, b1ref.HistoryCountSlot())
	require.Len(t, m.Slots.Branch, 32)
	for h, s := range m.Slots.Branch {
		slot(s, b1ref.HistoryBranchSlot(uint64(h)))
	}
	for _, e := range m.Slots.Epoch {
		slot(e.Root, b1ref.HistoryEpochSlot(e.Epoch, 0))
		slot(e.Count, b1ref.HistoryEpochSlot(e.Epoch, 1))
	}
	requireRoot(t, b1ref.Words{}, 0, m.Empty[32])

	leaf := func(i uint64) [32]byte {
		d, n := word32(t, m.LeafDomain), b1state.Word(i)
		return [32]byte(ethcrypto.Keccak256Hash(d[:], n[:]))
	}
	for _, c := range m.Chains {
		w := historyState(t, nil, 2)
		for i, o := range c.Opens {
			require.Equal(t, uint64(i+1), o.Block)
			require.Equal(t, leaf(o.Block-1), word32(t, o.ParentHash))
			require.NoError(t, b1ref.Open(w, word32(t, o.ParentHash), func(b1ref.Words) ([]uint64, error) { return o.Installs, nil }))
			require.Equal(t, historyState(t, o.Words, 2), w, "%s block %d", c.ID, o.Block)
			requireRoot(t, w, o.Count, o.Root)
			require.NoError(t, b1ref.CheckHistoryCount(w, o.Block-1))
		}
		for _, r := range c.Records {
			root, count, err := b1ref.HistoryOf(w, r.Epoch)
			require.NoError(t, err)
			slot(r.Root, root)
			require.Equal(t, r.Count, count)
		}
	}

	w, n := b1ref.Words{}, uint64(0)
	for _, s := range m.Sizes {
		for ; n < s.Count; n++ {
			require.NoError(t, b1ref.HistoryAppend(w, leaf(n)))
		}
		require.Len(t, w, len(s.Words))
		for _, sw := range s.Words {
			slot(sw.Value, w[word32(t, sw.Slot)])
		}
		requireRoot(t, w, s.Count, s.Root)
	}

	errStale := errors.New("shard round not ahead")
	for _, c := range m.Appends {
		w := historyState(t, c.Pre, c.Phase)
		err := b1ref.Open(w, word32(t, c.ParentHash), func(b1ref.Words) ([]uint64, error) {
			if c.StaleRound {
				return nil, errStale
			}
			return nil, nil
		})
		want := map[string]error{"": nil, "ZeroParentHash()": b1ref.ErrZeroParentHash, "HistoryFull()": b1ref.ErrHistoryFull, "phase": b1ref.ErrOpenPhase, "round": errStale}
		require.Contains(t, want, c.Revert)
		require.ErrorIs(t, err, want[c.Revert], c.ID)
		require.Equal(t, historyState(t, c.Post, c.Phase), w, c.ID)
		if c.Revert == "" {
			_, got, err := b1ref.HistoryRoot(w)
			require.NoError(t, err)
			requireRoot(t, w, got, c.Root)
		}
	}

	valid := 0
	for _, p := range m.Proofs {
		require.Len(t, p.Siblings, 32)
		var s [32][32]byte
		for i := range s {
			s[i] = word32(t, p.Siblings[i])
		}
		got, err := b1ref.BlockInHistory(recordState(t, p.Records), p.Epoch, p.Number, word32(t, p.BlockHash), &s)
		require.NoError(t, err)
		require.Equal(t, p.Valid, got, p.ID)
		require.Len(t, p.Call, 2*(4+35*32))
		if got {
			valid++
		}
	}
	require.Greater(t, valid, 20)
	for _, v := range m.Views {
		root, count, err := b1ref.HistoryOf(recordState(t, v.Records), v.Epoch)
		require.NoError(t, err)
		c := b1state.Word(count)
		require.Equal(t, v.Output, hex.EncodeToString(append(root[:], c[:]...)), v.ID)
	}
}

// TestFreshHistoryOpen decodes the golden calldata with go-ethereum's ABI package, from the pinned artifact's own description of
// open plus the new parameter, and runs the calls through the registry writer and the history.
func TestFreshHistoryOpen(t *testing.T) {
	var m b1gen.OpenManifest
	loadFresh(t, "open.json", &m)
	raw, err := os.ReadFile("../../evm/registry/artifact/seal-registry.json")
	require.NoError(t, err)
	var artifact struct {
		ABI []map[string]any `json:"abi"`
	}
	require.NoError(t, json.Unmarshal(raw, &artifact))
	var fn map[string]any
	for _, x := range artifact.ABI {
		if x["name"] == "open" {
			fn = x
		}
	}
	require.NotNil(t, fn)
	inputs := fn["inputs"].([]any)
	if last := inputs[len(inputs)-1].(map[string]any); last["name"] != "parentHash" {
		fn["inputs"] = append(inputs, map[string]any{"name": "parentHash", "type": "bytes32", "internalType": "bytes32"})
	}
	js, err := json.Marshal([]any{fn})
	require.NoError(t, err)
	parsed, err := abi.JSON(bytes.NewReader(js))
	require.NoError(t, err)
	method := parsed.Methods["open"]
	require.Equal(t, m.Signature, method.Sig)
	require.Equal(t, m.Selector, hex.EncodeToString(method.ID))

	w := historyState(t, m.Genesis, 2)
	require.Zero(t, w[b1ref.HistoryCountSlot()])
	history := func(w b1ref.Words) map[[32]byte][32]byte { // the words a call may have changed in the history
		out := map[[32]byte][32]byte{}
		slots := [][32]byte{b1ref.HistoryCountSlot()}
		for h := uint64(0); h < 32; h++ {
			slots = append(slots, b1ref.HistoryBranchSlot(h))
		}
		for e := uint64(0); e < 8; e++ {
			slots = append(slots, b1ref.HistoryEpochSlot(e, 0), b1ref.HistoryEpochSlot(e, 1))
		}
		for _, s := range slots {
			if v, ok := w[s]; ok {
				out[s] = v
			}
		}
		return out
	}
	var reg *b1state.Registry
	installed := 0
	for i, o := range m.Opens {
		data, err := hex.DecodeString(o.Calldata)
		require.NoError(t, err)
		require.Equal(t, method.ID, data[:4])
		args, err := method.Inputs.Unpack(data[4:])
		require.NoError(t, err)
		again, err := method.Inputs.Pack(args...)
		require.NoError(t, err)
		require.True(t, bytes.Equal(data[4:], again), "call %d isn't canonical ABI", i)
		require.Equal(t, o.Round, args[0])
		require.Equal(t, o.RootRound, args[1])
		require.Equal(t, o.RootEpoch, args[2])
		require.Equal(t, word32(t, o.ParentHash), args[len(args)-1])

		var u b1state.Update
		u.OriginEpoch, u.OriginRound = o.RootEpoch, o.RootRound
		for _, e := range o.NewEntries {
			ent := entryOf(t, e)
			if e.HasEnd {
				ent.End = &e.End
			}
			u.NewEntries = append(u.NewEntries, ent)
		}
		if reg == nil {
			g := b1state.Entry{Epoch: 1, BodyKind: 1, Start: 1, SigningScheme: 2, BodyID: w[b1ref.EntrySlot(1, 2)], SigningConfigHash: w[b1ref.EntrySlot(1, 8)]}
			g.Members = entryOf(t, m.Opens[len(m.Opens)-2].NewEntries[0]).Members // any valid set: the update doesn't read it
			reg, err = b1state.NewRegistry(g)
			require.NoError(t, err)
		}
		u.PriorTipEpoch = reg.Tip
		err = b1ref.Open(w, word32(t, o.ParentHash), func(next b1ref.Words) ([]uint64, error) {
			r, ch, err := reg.Apply(u, 2)
			if err != nil {
				return nil, err
			}
			reg = r
			for s, v := range ch.Final {
				next[s] = v
			}
			var epochs []uint64
			for _, e := range u.NewEntries {
				epochs = append(epochs, e.Epoch)
			}
			return epochs, nil
		})
		if o.Revert != "" {
			require.ErrorIs(t, err, b1ref.ErrZeroParentHash)
		} else {
			require.NoError(t, err)
			installed += len(o.NewEntries)
		}
		require.Equal(t, map[[32]byte][32]byte(func() b1ref.Words { h := historyState(t, o.History, 2); delete(h, b1ref.FixedSlot("phase")); return h }()), history(w), "call %d", i)
		requireRoot(t, w, o.Count, o.Root)
	}
	require.Equal(t, 3, installed)
	for _, c := range m.ClientChecks {
		w := b1ref.Words{b1ref.HistoryCountSlot(): b1state.Word(c.Count)}
		require.Equal(t, c.BlockValid, b1ref.CheckHistoryCount(w, c.ParentNumber) == nil, c.ID)
	}
}
