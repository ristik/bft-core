package rootrecords

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-go-base/types"
)

func backlog(t *testing.T, n int) *Projector {
	t.Helper()
	p := newProj(t)
	for i := 0; i < n; i++ {
		_, err := p.SessionClosed(label("result/" + string(rune('A'+i%26)) + string(rune('a'+i/26))))
		require.NoError(t, err)
	}
	return p
}

func TestImportRoundTripsCanonically(t *testing.T) {
	p := backlog(t, 3)
	imp, err := p.ImportBatch(0)
	require.NoError(t, err)
	enc, err := imp.Encode()
	require.NoError(t, err)
	got, err := DecodeImport(enc)
	require.NoError(t, err)
	require.Equal(t, imp, got)
	h, err := imp.Hash()
	require.NoError(t, err)
	again, _ := got.Hash()
	require.Equal(t, h, again)
}

func TestImportBatchIsTheNextPrefix(t *testing.T) {
	p := backlog(t, 40)
	first, err := p.ImportBatch(0)
	require.NoError(t, err)
	require.Len(t, first.Entries, 32)
	require.EqualValues(t, 40, first.TargetCount)
	rest, err := p.ImportBatch(32)
	require.NoError(t, err)
	require.Len(t, rest.Entries, 8)
	require.EqualValues(t, 32, rest.Entries[0].Record.Index)
	require.Equal(t, first.TargetTip, rest.TargetTip)
	done, err := p.ImportBatch(40)
	require.NoError(t, err)
	require.Empty(t, done.Entries, "caught up: the mandatory empty import")
	_, err = p.ImportBatch(41)
	require.ErrorIs(t, err, ErrImport)
	none, err := newProj(t).ImportBatch(0)
	require.NoError(t, err)
	require.Zero(t, none.TargetCount)
	require.Equal(t, [32]byte{}, none.TargetTip)
}

func TestImportBatchCarriesTheCurrentAnchors(t *testing.T) {
	p := backlog(t, 2)
	require.NoError(t, p.Tracker.Observe(1, 77))
	require.NoError(t, p.Import(origin(1, 20, 1_500)))
	imp, err := p.ImportBatch(0)
	require.NoError(t, err)
	require.EqualValues(t, 76, imp.Progress)
	require.EqualValues(t, 1_500, imp.UCTime)
	require.EqualValues(t, 1_000, imp.Entries[0].Record.UCTime, "a record keeps the anchor it was ordered at")
}

func TestImportEncodeRefusals(t *testing.T) {
	p := backlog(t, 34)
	base, _ := p.ImportBatch(0)
	cases := map[string]func(i *Import){
		"more than 32 entries":            func(i *Import) { i.Entries = append(i.Entries, i.Entries[0]) },
		"a zero target with a tip":        func(i *Import) { i.TargetCount, i.TargetTip, i.Entries = 0, [32]byte{1}, nil },
		"a closed epoch on a non-closure": func(i *Import) { i.Entries[0].ClosedEpoch = 1 },
		"a payload of the wrong width":    func(i *Import) { i.Entries[0].Record.Data = i.Entries[0].Record.Data[:31] },
		"an unknown kind":                 func(i *Import) { i.Entries[0].Record.Kind = Kind(9) },
	}
	for name, mutate := range cases {
		i := base
		i.Entries = append([]ImportEntry(nil), base.Entries...)
		mutate(&i)
		_, err := i.Encode()
		require.ErrorIs(t, err, ErrImport, name)
	}
}

func TestDecodeImportRefusals(t *testing.T) {
	p := backlog(t, 2)
	imp, _ := p.ImportBatch(0)
	enc, _ := imp.Encode()
	mk := func(v any) []byte { b, err := types.Cbor.Marshal(v); require.NoError(t, err); return b }
	entry := func(f ...any) any { return f }
	r := imp.Entries[0].Record
	good := []any{r.Index, r.ID[:], r.Predecessor[:], uint64(r.Kind), r.Progress, r.UCTime, r.Data, uint64(0)}
	hdr := []any{importDomain, imp.Progress, imp.UCTime, imp.TargetCount, imp.TargetTip[:]}
	cases := map[string][]byte{
		"trailing byte":  append(append([]byte(nil), enc...), 0),
		"truncated":      enc[:len(enc)-1],
		"empty":          nil,
		"another domain": mk(append([]any{"OTHER"}, append(hdr[1:], []any{good})...)),
		"five fields":    mk(append(hdr, nil)[:5]),
		"entry of seven": mk(append(append([]any(nil), hdr...), []any{good[:7]})),
		"entries a map":  mk(append(append([]any(nil), hdr...), map[string]any{})),
		"a short ID":     mk(append(append([]any(nil), hdr...), []any{entry(r.Index, []byte{1}, r.Predecessor[:], uint64(r.Kind), r.Progress, r.UCTime, r.Data, uint64(0))})),
		"a string for p": mk(append([]any{importDomain, "x"}, append(hdr[2:], []any{good})...)),
	}
	for name, data := range cases {
		_, err := DecodeImport(data)
		require.ErrorIs(t, err, ErrImport, name)
	}
}

// The decoder accepts only the exact canonical encoding of the value it reads: a non-shortest integer anywhere and an indefinite-length
// array are well-formed CBOR that decode to the same value, and both are refused.
func TestDecodeImportRefusesNonCanonicalCBOR(t *testing.T) {
	rec := Record{Index: 0, Kind: KindSessionClosed, Progress: 90, UCTime: 91, Data: make([]byte, 32)}
	rec.ID = RecordID(rec.Index, rec.Predecessor, rec.Kind, rec.Progress, rec.UCTime, rec.Data)
	imp := Import{Progress: 77, UCTime: 1000, TargetCount: 1, TargetTip: rec.ID, Entries: []ImportEntry{{Record: rec}}}
	enc, err := imp.Encode()
	require.NoError(t, err)
	_, err = DecodeImport(enc)
	require.NoError(t, err, "control: the canonical bytes decode")

	patch := func(old, replacement []byte) []byte {
		require.Equal(t, 1, bytes.Count(enc, old), "the patched integer occurs exactly once")
		return bytes.Replace(enc, old, replacement, 1)
	}
	cases := map[string][]byte{
		"a non-shortest p":                   patch([]byte{0x18, 77}, []byte{0x19, 0x00, 77}),
		"a non-shortest integer in an entry": patch([]byte{0x18, 90}, []byte{0x19, 0x00, 90}),
		"a non-shortest UC time in an entry": patch([]byte{0x18, 91}, []byte{0x1a, 0x00, 0x00, 0x00, 91}),
		"an indefinite-length outer array":   append(append([]byte{0x9f}, enc[1:]...), 0xff),
	}
	require.Equal(t, byte(0x86), enc[0], "the outer array has six elements")
	for name, data := range cases {
		_, err := DecodeImport(data)
		require.ErrorIs(t, err, ErrImport, name)
	}
}

func hx(b []byte) string { return "0x" + hex.EncodeToString(b) }

// import-vectors.json: the registry's importRootRecords calls the model owes, block by block, replayed by the contracts' tests.
const importVectorsPath = "testdata/import-vectors.json"

type importBlock struct {
	N           uint64        `json:"n"`
	Progress    uint64        `json:"progress"`
	UCTime      uint64        `json:"ucTime"`
	TargetCount uint64        `json:"targetCount"`
	TargetTip   string        `json:"targetTip"`
	Entries     []importEntry `json:"entries"`
	Companion   string        `json:"companion"`
	Hash        string        `json:"rootRecordsHash"`
}

type importEntry struct {
	vectorRecord
	ClosedEpoch uint64 `json:"closedEpoch"`
}

type importScenario struct {
	Name   string        `json:"name"`
	Blocks []importBlock `json:"blocks"`
}

func blockOf(t *testing.T, n uint64, imp Import) importBlock {
	t.Helper()
	enc, err := imp.Encode()
	require.NoError(t, err)
	h, err := imp.Hash()
	require.NoError(t, err)
	b := importBlock{N: n, Progress: imp.Progress, UCTime: imp.UCTime, TargetCount: imp.TargetCount, TargetTip: hx(imp.TargetTip[:]), Companion: hx(enc), Hash: hx(h[:])}
	for _, e := range imp.Entries {
		b.Entries = append(b.Entries, importEntry{toVector("", []Record{e.Record}).Records[0], e.ClosedEpoch})
	}
	return b
}

func buildImportVectors(t *testing.T) []importScenario {
	t.Helper()
	// a mixed log: a closure of epoch 1 and a retirement after a handoff, then a long backlog split over blocks
	p := newProj(t)
	_, err := p.Ack(label("result/J"), 100, 2, 101)
	require.NoError(t, err)
	require.NoError(t, p.Tracker.Observe(2, 151))
	require.NoError(t, p.Import(origin(1, 20, 1_200)))
	_, _, err = p.Close(ClosureKey{1, label("record/H"), 100}, Closure{label("assignment/genesis"), label("terminal-root"), label("exposure-digest"), label("key-history-digest")})
	require.NoError(t, err)
	_, err = p.Retire(1, 1, label("ref-digest"))
	require.NoError(t, err)
	first, err := p.ImportBatch(0)
	require.NoError(t, err)
	mixed := importScenario{Name: "mixed-kinds", Blocks: []importBlock{blockOf(t, 1, first)}}
	again, err := p.ImportBatch(3)
	require.NoError(t, err)
	mixed.Blocks = append(mixed.Blocks, blockOf(t, 2, again)) // caught up: the mandatory empty import

	long := backlog(t, 40)
	b1, err := long.ImportBatch(0)
	require.NoError(t, err)
	b2, err := long.ImportBatch(32)
	require.NoError(t, err)
	// a primary and its recovery acknowledged together: the only kind that fills all nine payload words
	rp := newProj(t)
	require.NoError(t, rp.Tracker.Observe(1, 50))
	_, err = rp.RecoveryAck(label("result/J"), label("assignment/K"), 100, 2, 101, 130, 3, 131, 3)
	require.NoError(t, err)
	rimp, err := rp.ImportBatch(0)
	require.NoError(t, err)
	return []importScenario{mixed, {Name: "backlog-40", Blocks: []importBlock{blockOf(t, 1, b1), blockOf(t, 2, b2)}}, {Name: "recovery-ack", Blocks: []importBlock{blockOf(t, 1, rimp)}},
		{Name: "registry-kinds", Blocks: []importBlock{blockOf(t, 1, registryKindsImport(t))}}}
}

// registryKindsImport is a validator-registry log projected by State (design section 4.3): a primary acknowledged (Ack + Boundary), the
// closure of the epoch it ended, a rejected result (OutputRejected + SessionClosed), a second handoff acknowledged (Ack + Boundary; the
// pointer switch to a native output), the closure of the epoch that ended, and a HolderRetirement: every kind 6 to 8 between the P85
// kinds, imported in one block.
func registryKindsImport(t *testing.T) Import {
	t.Helper()
	var recs []Record
	var closed []uint64
	keep := func(s State, rs []Record, err error) State {
		t.Helper()
		require.NoError(t, err)
		for range rs {
			closed = append(closed, 0)
		}
		recs = append(recs, rs...)
		return s
	}
	closure := func(s State, epoch, round, ts uint64, tag string) State {
		t.Helper()
		h, ok := s.HRoundAwaiting(epoch)
		require.True(t, ok)
		l := func(s string) []byte { w := label(s + tag); return w[:] }
		data := concat(l("assignment/"), word(h), l("record/H/"), l("terminal-root/"), l("exposure/"), l("key-history/"))
		next, r, err := s.Close(epoch, data, round, ts)
		require.NoError(t, err)
		recs, closed = append(recs, r), append(closed, epoch)
		return next
	}
	s := NewState(1, 1)
	s = mustCommit(t, s, 100, 2, 101, true)
	s = mustBlock(t, s, 2, 101)
	s = keep(s.AckBoundary(110, 1_000, label("result/J"), label("assignment/J"), 2, 0b01))
	s = closure(s, 1, 111, 1_001, "G")
	s = keep(s.RejectOutput(label("result/J2"), recordcodec.RejExpired, 0, 0b0101, 120, 1_010))
	s = mustCommit(t, s, 150, 3, 151, true)
	s = mustBlock(t, s, 3, 151)
	s = keep(s.AckBoundary(160, 1_020, label("result/native"), label("assignment/native"), 3, 0))
	s = closure(s, 2, 170, 1_030, "J")
	next, r, err := s.HolderRetire(0, 7, 1, label("ref-digest"), 0, 180, 1_040)
	require.NoError(t, err)
	recs, closed = append(recs, *r), append(closed, 0)
	require.NoError(t, Verify(recs))
	require.Equal(t, []Kind{KindAck, KindBoundary, KindClosure, KindOutputRejected, KindSessionClosed, KindAck, KindBoundary, KindClosure,
		KindHolderRetirement}, kinds(recs))
	imp := Import{Progress: next.LastProgress, UCTime: next.LastTime, TargetCount: next.Count, TargetTip: next.Tip}
	for i, rec := range recs {
		imp.Entries = append(imp.Entries, ImportEntry{Record: rec, ClosedEpoch: closed[i]})
	}
	return imp
}

func TestImportVectorsAreTheProjection(t *testing.T) {
	want, err := json.MarshalIndent(map[string]any{"format": "UNICITY_P85_RECORD_IMPORT/v1", "scenarios": buildImportVectors(t)}, "", "  ")
	require.NoError(t, err)
	want = append(want, '\n')
	if os.Getenv("ROOTRECORDS_UPDATE") == "1" {
		require.NoError(t, os.WriteFile(importVectorsPath, want, 0o644))
	}
	got, err := os.ReadFile(importVectorsPath)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "run with ROOTRECORDS_UPDATE=1 to regenerate")
}
