package nb2ref

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func flatRecordRefusal(t *testing.T, name string, data []byte, stage string, prior, retry []byte, custody *flatCustodyFixture) {
	t.Helper()
	dir := os.Getenv("NB2_FLAT_VECTOR_OUT")
	if dir == "" {
		return
	}
	dir = filepath.Join(dir, "refusals", name)
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "calldata.bin"), data, 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "stage.txt"), []byte(stage+"\n"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "last-usable-predecessor.cbor"), prior, 0644))
	require.Equal(t, len(prior) == 0, len(retry) == 0)
	if len(retry) != 0 {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "retry-calldata.bin"), retry, 0644))
	}
	if custody != nil {
		out, err := json.MarshalIndent(custody, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "custody-before.json"), append(out, '\n'), 0644))
	}
}

func TestFlatPacketRefusalOrderAndRetry(t *testing.T) {
	w, v, _ := flatFixtureVerifier(t)
	evidence, records := flatFixtureEncode(t, flatFixtureLineage(t, w, v, 6, 0, false))
	e := mustFlatEvidence(t, evidence)
	wallet := newFlatFixtureWallet(e)
	start := wallet.packet(t, nil, nil, records[:1])
	startBytes, err := start.Calldata()
	require.NoError(t, err)
	model := newExpectedLineage(v, evidence)
	frame, progress, event := flatFixtureFrame(t, w, v, model, start, startBytes, records[:1], ReceiptOpts{Type: 2})
	prior := frame.ResultReceipt
	resume := wallet.packet(t, progress, prior, records[1:])
	data, err := resume.Calldata()
	require.NoError(t, err)
	require.Greater(t, len(resume.Pages), 1)
	retry := data
	refuse := func(name string, data []byte, want error, stage string) {
		t.Helper()
		r, err := v.RunFlat(data)
		require.Nil(t, r, name)
		require.ErrorIs(t, err, want, name)
		flatRecordRefusal(t, name, data, stage, prior, retry, nil)
	}

	raw, err := FlatRun.DecodeCalldata(data)
	require.NoError(t, err)
	firstPage := 42 + 1 + FlatStateBytes + 4 + len(prior) + 1
	receiptAt := 42 + 1 + FlatStateBytes + 4
	badReceipt := func(b []byte) { b[receiptAt] ^= 0xff }

	mut := bytes.Clone(raw)
	badReceipt(mut)
	binary.BigEndian.PutUint64(mut[firstPage:], flatPageCount(e.Header().Length))
	wire, err := FlatRun.Calldata(mut)
	require.NoError(t, err)
	refuse("out-of-range-index-before-predecessor", wire, ErrFlatPacket, "BadPacket")
	wire, err = FlatRun.Calldata(mut[:firstPage+7])
	require.NoError(t, err)
	refuse("truncated-page-index", wire, ErrFlatPacket, "BadPacket")

	p := resume
	p.Pages = append([]FlatPage(nil), resume.Pages...)
	p.Pages[0], p.Pages[1] = p.Pages[1], p.Pages[0]
	wire, err = p.Calldata()
	require.NoError(t, err)
	refuse("unordered-pages", wire, ErrFlatPage, "BadPage")
	rawUnordered, err := FlatRun.DecodeCalldata(wire)
	require.NoError(t, err)
	rawUnordered = bytes.Clone(rawUnordered)
	badReceipt(rawUnordered)
	wire, err = FlatRun.Calldata(rawUnordered)
	require.NoError(t, err)
	refuse("bad-predecessor-before-page-order", wire, ErrFlatPredecessor, "BadPredecessor")
	wire, err = FlatRun.Calldata(append(rawUnordered, 0))
	require.NoError(t, err)
	refuse("bad-suffix-before-predecessor", wire, ErrFlatPacket, "BadPacket")

	p = resume
	p.Pages = resume.Pages[:len(resume.Pages)-1]
	wire, err = p.Calldata()
	require.NoError(t, err)
	refuse("missing-page", wire, ErrFlatPage, "BadPage")
	p = resume
	p.Operations = append([]FlatOperation(nil), resume.Operations...)
	p.Operations[len(p.Operations)-1].SID.Siblings = append([][32]byte(nil), p.Operations[len(p.Operations)-1].SID.Siblings...)
	p.Operations[len(p.Operations)-1].SID.Siblings[0][0] ^= 1
	wire, err = p.Calldata()
	require.NoError(t, err)
	refuse("last-sparse-opening-atomic", wire, ErrFlatStep, "BadStep")
	p = resume
	p.Operations = append(append([]FlatOperation(nil), resume.Operations...), resume.Operations[0])
	wire, err = p.Calldata()
	require.NoError(t, err)
	refuse("declared-op-after-complete", wire, ErrFlatStep, "BadStep")
	p = resume
	p.Operations = append([]FlatOperation(nil), resume.Operations...)
	p.Operations[0].Code = FlatChildMint
	wire, err = p.Calldata()
	require.NoError(t, err)
	refuse("wrong-known-opcode", wire, ErrFlatStep, "BadStep")

	h := FlatHeader{Length: 4097, Fresh: flatFresh}
	wire, err = FlatRun.Calldata(append(append(h.appendTo(nil), 0, 1), flatU64(2)...))
	require.NoError(t, err)
	_, err = v.RunFlat(wire)
	require.ErrorIs(t, err, ErrFlatPacket)
	flatRecordRefusal(t, "4097-padding-is-not-a-page", wire, "BadPacket", nil, nil, nil)

	badPredecessors := []struct {
		name   string
		change func(e *FlatEvent, o *ReceiptOpts)
	}{
		{"wrong-seq", func(e *FlatEvent, o *ReceiptOpts) { e.Seq++ }},
		{"wrong-state", func(e *FlatEvent, o *ReceiptOpts) { e.StateDigest[0] ^= 1 }},
		{"wrong-session", func(e *FlatEvent, o *ReceiptOpts) { e.Session[0] ^= 1 }},
		{"wrong-event-kind", func(e *FlatEvent, o *ReceiptOpts) {
			o.MutLog = func(log *RawLog) { log.Topics[0] = FlatCompleteEvent.Topic() }
		}},
		{"closed-epoch-upper-bound", func(e *FlatEvent, o *ReceiptOpts) {
			o.Seal = &SealOpts{Network: DevNetwork, Epoch: 1, RootRound: RotationRound}
		}},
		{"wrong-emitter", func(e *FlatEvent, o *ReceiptOpts) { o.MutLog = func(log *RawLog) { log.Address[0] ^= 1 } }},
		{"wrong-log-index", func(e *FlatEvent, o *ReceiptOpts) { o.MutProof = func(p *DepositProof) { p.LogIndex++ } }},
		{"bad-header", func(e *FlatEvent, o *ReceiptOpts) {
			o.MutProof = func(p *DepositProof) { p.Header[len(p.Header)-1] ^= 1 }
		}},
		{"bad-receipt-path", func(e *FlatEvent, o *ReceiptOpts) { o.MutProof = func(p *DepositProof) { p.Nodes[0][0] ^= 1 } }},
		{"failed-receipt", func(e *FlatEvent, o *ReceiptOpts) { o.MutReceipt = func(r *RawReceipt) { r.Status = nil } }},
	}
	for _, bad := range badPredecessors {
		out, opts := event, ReceiptOpts{Type: 2}
		bad.change(&out, &opts)
		p := resume
		p.Receipt = flatCertifiedEvent(t, w, v, out, opts)
		wire, err := p.Calldata()
		require.NoError(t, err)
		refuse(bad.name, wire, ErrFlatPredecessor, "BadPredecessor")
	}

	foreign := *v
	foreign.deployment.Salt[0] ^= 1
	out, err := foreign.RunFlat(data)
	require.Nil(t, out)
	require.ErrorIs(t, err, ErrFlatPredecessor)

	fresh := resume
	fresh.Receipt = flatCertifiedEvent(t, w, v, event, ReceiptOpts{Type: 2, Rotated: true, TxIndex: 2})
	wire, err = fresh.Calldata()
	require.NoError(t, err)
	a, err := v.RunFlat(wire)
	require.NoError(t, err)
	b, err := v.RunFlat(data)
	require.NoError(t, err)
	require.Equal(t, a.Event.Verdict.ABI(), b.Event.Verdict.ABI())
}

func TestFlatPageProofAndTransportBoundaries(t *testing.T) {
	for _, length := range []int{4095, 4096, 4097, 3*4096 + 1} {
		e := mustFlatEvidence(t, bytes.Repeat([]byte{1}, length))
		for i := range flatPageCount(e.Header().Length) {
			page, err := e.Page(i)
			require.NoError(t, err)
			require.True(t, page.verifies(e.Header()))
		}
	}
	max := FlatMaxCalldata - 68
	max -= max % 32
	wire, err := FlatRun.Calldata(make([]byte, max))
	require.NoError(t, err)
	require.LessOrEqual(t, len(wire), FlatMaxCalldata)
	_, err = FlatRun.DecodeCalldata(wire)
	require.NoError(t, err)
	_, err = FlatRun.Calldata(make([]byte, max+1))
	require.ErrorIs(t, err, ErrFlatPacket)
	wire, err = FlatRun.Calldata([]byte{1})
	require.NoError(t, err)
	wire[len(wire)-1] = 1
	_, err = FlatRun.DecodeCalldata(wire)
	require.ErrorIs(t, err, ErrFlatPacket)
	require.Equal(t, 52, flatPageDepth(math.MaxUint64))
	require.Equal(t, FlatPageBytes-1, flatPageLen(math.MaxUint64, flatPageCount(math.MaxUint64)-1))
	_, err = flatGapEnd(MaxSegment, 1)
	require.ErrorIs(t, err, ErrFlatStep)
	_, err = flatNextSeq(math.MaxUint64)
	require.ErrorIs(t, err, ErrFlatStep)
}

func TestFlatSparseConflictsAcrossCuts(t *testing.T) {
	key, a, b := [32]byte{1}, [32]byte{2}, [32]byte{3}
	first := flatPacketClaims{root: flatSparseDefaults[flatClaimTree][256], cache: map[[32]byte][32]byte{}}
	require.NoError(t, first.apply(flatClaim{key: key, value: a}, FlatClaimOpening{}))
	require.NoError(t, first.apply(flatClaim{key: key, value: a}, FlatClaimOpening{Reuse: true}))
	require.ErrorIs(t, first.apply(flatClaim{key: key, value: b}, FlatClaimOpening{Reuse: true}), ErrFlatStep)
	second := flatPacketClaims{root: first.root, cache: map[[32]byte][32]byte{}}
	require.ErrorIs(t, second.apply(flatClaim{key: key, value: b}, FlatClaimOpening{Present: true, Old: a}), ErrFlatStep)
	require.NoError(t, second.apply(flatClaim{key: key, value: a}, FlatClaimOpening{Present: true, Old: a}))
	require.Equal(t, first.root, second.root)
	require.Len(t, second.batch, 1, "persistent claims still require native verification")
	root := flatSparseDefaults[flatSIDTree][256]
	root, err := flatSIDTree.update(root, key, [32]byte{}, flatSIDLeaf(key), FlatSparseOpening{})
	require.NoError(t, err)
	_, err = flatSIDTree.update(root, key, [32]byte{}, flatSIDLeaf(key), FlatSparseOpening{})
	require.True(t, errors.Is(err, ErrFlatStep))

	full := FlatSparseOpening{Bitmap: [32]byte(bytes.Repeat([]byte{0xff}, 32))}
	root = [32]byte{}
	for i := range 256 {
		sibling := HU([]byte("full-sparse-fixture"), flatU16(uint16(i)))
		full.Siblings = append(full.Siblings, sibling)
		root = flatSIDTree.fold(i, key, root, sibling)
	}
	_, err = flatSIDTree.update(root, key, [32]byte{}, flatSIDLeaf(key), full)
	require.NoError(t, err)
	full.Siblings[0] = flatSparseDefaults[flatSIDTree][0]
	_, err = flatSIDTree.update(root, key, [32]byte{}, flatSIDLeaf(key), full)
	require.ErrorIs(t, err, ErrFlatStep)
}
