package nb2ref

import (
	"bytes"
	"math/big"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Families of recovery.json: sessions of run, their refusals, gaps and settlement.

type freshStep struct {
	Tip uint64 `json:"tip"`
	freshCall
}

type freshSession struct {
	ID          string      `json:"id"`
	Description string      `json:"description"`
	Context     string      `json:"context"`
	History     string      `json:"history"`
	Evidence    string      `json:"evidence"`
	Steps       []freshStep `json:"steps"`
	Verdict     string      `json:"verdict,omitempty"` // of a completed session
}

type freshRunCase struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Context     string `json:"context"`
	Tip         uint64 `json:"tip"`
	History     string `json:"history"`
	freshCall
}

// freshCustody is the vault's state and the two balances a payment moves.
type freshCustody struct {
	Deposits         uint64   `json:"deposits"`
	Segment          uint64   `json:"segment"`
	Population       uint64   `json:"population"`
	Liability        string   `json:"liability"`
	VaultBalance     string   `json:"vaultBalance"`
	RecipientBalance string   `json:"recipientBalance"`
	Head             string   `json:"head"`
	PreviousHead     string   `json:"previousHead"`
	Current          []string `json:"current"`
	Previous         []string `json:"previous"`
}

func custodyJSON(c flatCustodyFixture) *freshCustody {
	return &freshCustody{c.Deposits, c.Segment, c.Population, c.Liability, c.VaultBalance, c.RecipientBalance, c.Head, c.PreviousHead, c.Current, c.Previous}
}

// freshPaid is the Paid event.
type freshPaid struct {
	RedemptionID string `json:"redemptionId"`
	Recipient    string `json:"recipient"`
	Amount       string `json:"amount"`
}

type freshSettlement struct {
	freshRunCase
	Before *freshCustody `json:"before"`
	After  *freshCustody `json:"after,omitempty"` // absent after a refusal, which changes nothing
	Paid   *freshPaid    `json:"paid,omitempty"`
}

type freshRecoveryFile struct {
	freshState
	Sessions    []freshSession    `json:"sessions"`
	Runs        []freshRunCase    `json:"runs"`
	Advances    []freshRunCase    `json:"advances"`
	Settlements []freshSettlement `json:"settlements"`
}

// sessionBuilder cuts one lineage into packets.
type sessionBuilder struct {
	f        *freshFixture
	evidence []byte
	records  []flatSourceFixture
	wallet   *flatFixtureWallet
	model    *expectedLineage
	done     int
	state    *FlatState
	event    FlatEvent
	out      freshSession
}

func (f *freshFixture) session(id, description string, l *freshLineage, allocation []byte) *sessionBuilder {
	f.t.Helper()
	evidence, records := l.encode(allocation)
	return &sessionBuilder{f: f, evidence: evidence, records: records, wallet: newFlatFixtureWallet(f.evidence(evidence)), model: newExpectedLineage(f.v, evidence),
		out: freshSession{ID: id, Description: description, Context: f.context, History: f.name, Evidence: hx(evidence)}}
}

// packet is the next packet with n operations, behind the given predecessor receipt.
func (s *sessionBuilder) packet(n int, receipt []byte) FlatRunPacket {
	p := s.wallet.packet(s.f.t, s.state, receipt, s.records[s.done:s.done+n])
	s.done += n
	return p
}

func mustCalldata(t *testing.T, p FlatRunPacket) []byte {
	t.Helper()
	data, err := p.Calldata()
	require.NoError(t, err)
	return data
}

// step runs the next n operations at a tip and returns the packet.
func (s *sessionBuilder) step(tip uint64, n int, receipt []byte) FlatRunPacket {
	s.f.t.Helper()
	first := s.done
	p := s.packet(n, receipt)
	step := freshStep{Tip: tip}
	step.Calldata = hx(mustCalldata(s.f.t, p))
	s.state, s.event = expectRun(s.f.t, &step.freshCall, s.model, s.records[first:s.done])
	s.out.Steps = append(s.out.Steps, step)
	if s.event.Kind == FlatCompleteEvent {
		s.out.Verdict = hx(expectedVerdictWire(s.event.Verdict))
	}
	return p
}

// refused adds a step that changes nothing.
func (s *sessionBuilder) refused(tip uint64, data []byte, refusal, reason string) {
	s.out.Steps = append(s.out.Steps, freshStep{tip, freshCall{Calldata: hx(data), Refusal: refusal, Reason: reason}})
}

// receipt puts the session's last event into a block of an epoch.
func (s *sessionBuilder) receipt(epoch uint64) (*DepositProof, uint64) {
	return s.f.receipt(expectedLog(s.event, s.f.v.deployment.Recovery), epoch, ReceiptOpts{Type: 2, TxIndex: 1, FillerLogs: 1})
}

type placedReceipt struct {
	p *DepositProof
	n uint64
}

// receipts puts the events of the given cuts, all but the last one's, into blocks of an epoch before any packet is built.
func (s *sessionBuilder) receipts(epoch uint64, cuts ...int) (out []placedReceipt) {
	model := newExpectedLineage(s.f.v, s.evidence)
	first := 0
	for _, n := range cuts[:len(cuts)-1] {
		_, event := model.packet(s.f.t, s.records[first:first+n])
		first += n
		p, number := s.f.receipt(expectedLog(event, s.f.v.deployment.Recovery), epoch, ReceiptOpts{Type: 2, TxIndex: 1, FillerLogs: 1})
		out = append(out, placedReceipt{p, number})
	}
	return out
}

func certified(p *DepositProof) []byte { return receiptContainer(1, CBytes(p.UC), p) }

func buildFreshRecovery(t *testing.T) *freshRecoveryFile {
	t.Helper()
	out := &freshRecoveryFile{freshState: freshState{Format: "nb2-fresh-history/recovery-v1", Notes: append(slices.Clone(freshStateNotes),
		"A session's steps run in order, each with the registry of its own tip. A refused step changes nothing. The receipts inside the calldata are those of the events before.",
		"runs are single run calls, advances single advanceGaps calls, settlements single redeemRecovered calls on the given custody state.")}}
	flip := func(w []byte, at int) []byte {
		w = bytes.Clone(w)
		w[at] ^= 1
		return w
	}
	large := ReceiptOpts{Type: 2, TxIndex: 3, FillerLogs: 1, MutReceipt: func(r *RawReceipt) { r.Logs[0].Data = bytes.Repeat([]byte{0xa5}, 6000) }}

	// Sessions.
	f := newFreshFixture(t, "sessions", false)
	d := f.deposit(1, 1, large)
	l := f.lineage(d.draft, 1, false)
	w := f.witness(2, d.number)

	s := f.session("session.by-path", "one packet per operation; every predecessor receipt by path, at a tip where its certificate is too old", l.seal(5), w)
	one := f.session("session.one-switch", "a session that starts at tip 3 goes on after the switch to 4, once with each kind of receipt", l.seal(3), w)
	byPathReceipts, oneReceipts := s.receipts(3, 1, 1, 1, 1, 1, 1), one.receipts(3, 1, 1, 2, 2)
	s.step(5, 1, nil)
	for _, r := range byPathReceipts {
		s.step(5, 1, f.byPath(r.p, 4, r.n))
	}
	require.Nil(t, s.state)
	out.Sessions = append(out.Sessions, s.out)
	one.step(3, 1, nil)
	one.step(3, 1, certified(oneReceipts[0].p))
	one.step(4, 2, certified(oneReceipts[1].p))
	one.step(4, 2, f.byPath(oneReceipts[2].p, 4, oneReceipts[2].n))
	require.Nil(t, one.state)
	out.Sessions = append(out.Sessions, one.out)

	f2 := newFreshFixture(t, "two-switches", false)
	d2 := f2.deposit(1, 1, large)
	l2 := f2.lineage(d2.draft, 1, false)
	w2 := f2.witness(2, d2.number)
	two := f2.session("session.two-switches", "a session that starts at tip 3 can't go on at tip 5, whatever its receipt", l2.seal(3), w2)
	two.step(3, 2, nil)
	verdictOnly := f2.session("", "", l2.seal(3), w2)
	verdictOnly.step(3, 6, nil)
	pd, nd := two.receipt(3)
	next := two.packet(1, certified(pd))
	two.refused(5, mustCalldata(t, next), "BadPredecessor", "stale epoch")
	next.Receipt = f2.byPath(pd, 4, nd)
	two.refused(5, mustCalldata(t, next), "BadStep", "stale epoch")
	out.Sessions = append(out.Sessions, two.out)
	restart := f2.session("session.two-switches.restart", "the restarted session: new certificates, so another session, and the same redemption ID as the first evidence", l2.seal(5), w2)
	restart.step(5, 3, nil)
	pe, _ := restart.receipt(5)
	restart.step(5, 3, certified(pe))
	require.NotEqual(t, two.event.Session, restart.event.Session)
	require.Equal(t, verdictOnly.out.Verdict, restart.out.Verdict)
	out.Sessions = append(out.Sessions, restart.out)
	out.add(f2)

	// Refusals of the root mint. Tip 2, so the same deposit is good by certificate and by path.
	f3 := newFreshFixture(t, "refusals", false)
	d3 := f3.deposit(1, 1, large)
	l3 := f3.lineage(d3.draft, 1, false).seal(2)
	w3 := f3.witness(2, d3.number)
	run := func(id, description string, tip uint64, data []byte, refusal, reason string) *freshRunCase {
		out.Runs = append(out.Runs, freshRunCase{id, description, f3.context, tip, f3.name, freshCall{Calldata: hx(data), Refusal: refusal, Reason: reason}})
		return &out.Runs[len(out.Runs)-1]
	}
	start := func(allocation []byte) *sessionBuilder { return f3.session("", "", l3, allocation) }
	accepted := func(id, description string, allocation []byte) (FlatRunPacket, flatSourceFixture) {
		s := start(allocation)
		p := s.packet(1, nil)
		require.Greater(t, s.records[0].end, uint64(2*FlatPageBytes))
		require.Greater(t, len(p.Pages), 2)
		expectRun(t, &run(id, description, 2, mustCalldata(t, p), "", "").freshCall, s.model, s.records[:1])
		return p, s.records[0]
	}
	byCertificate, certRecord := accepted("root.certificate", "opcode 1 with two claim openings; the state's claim root has both claims", nil)
	byPath, pathRecord := accepted("root.path", "opcode 4 with one claim opening; the state's claim root has the mint's claim only", w3)
	require.Len(t, certRecord.claims, 2)
	require.Len(t, pathRecord.claims, 1)
	require.Equal(t, certRecord.claims[1], pathRecord.claims[0])

	// mismatched is the good packet with the other root opcode and that opcode's openings.
	mismatched := func(p FlatRunPacket, code FlatOpcode, claims []flatClaim) FlatRunPacket {
		scratch := newFlatFixtureWallet(f3.evidence(start(nil).evidence)) // claim openings on an empty map
		record := pathRecord
		record.code, record.claims = code, claims
		p.Operations = scratch.packet(t, nil, nil, []flatSourceFixture{record}).Operations
		return p
	}
	firstPage := func(p FlatRunPacket) FlatRunPacket {
		p.Pages = p.Pages[:1]
		return p
	}
	fourOnNone := mismatched(byCertificate, 4, pathRecord.claims)
	oneOnWitness := mismatched(byPath, 1, certRecord.claims)
	run("root.mismatch.4-without-witness", "opcode 4 on an empty root allocation", 2, mustCalldata(t, fourOnNone), "BadStep", "size")
	run("root.mismatch.1-with-witness", "opcode 1 on a root allocation of 1,032 bytes", 2, mustCalldata(t, oneOnWitness), "BadStep", "size")
	run("root.mismatch.4-without-witness.page-missing", "the same with only the first page", 2, mustCalldata(t, firstPage(fourOnNone)), "BadStep", "size")
	run("root.mismatch.1-with-witness.page-missing", "the same with only the first page", 2, mustCalldata(t, firstPage(oneOnWitness)), "BadStep", "size")
	run("root.path.page-missing", "a matching opcode with only the first page", 2, mustCalldata(t, firstPage(byPath)), "BadPage", "")
	run("root.certificate.page-missing", "a matching opcode with only the first page", 2, mustCalldata(t, firstPage(byCertificate)), "BadPage", "")
	for _, c := range []struct {
		id string
		n  int
	}{{"1031", 1031}, {"1033", 1033}, {"5000", 5000}, {"66000", 66000}} {
		for _, code := range []FlatOpcode{4, 1} {
			s := start(append(bytes.Clone(w3), make([]byte, 70000)...)[:c.n])
			p := s.packet(1, nil)
			suffix := ""
			if code == 1 {
				p, suffix = mismatched(p, 1, certRecord.claims), ".opcode-1"
			}
			run("root.length-"+c.id+suffix+".page-missing", "a root allocation of "+c.id+" bytes with only the first page", 2,
				mustCalldata(t, firstPage(p)), "BadStep", "size")
		}
	}
	setCode := func(p FlatRunPacket, code byte) []byte {
		return rewrite(t, FlatRun, mustCalldata(t, p), func(raw []byte) []byte { raw[operationsOffset(p)] = code; return raw })
	}
	run("opcode.0", "opcode 0", 2, setCode(byPath, 0), "BadPacket", "")
	run("opcode.5", "opcode 5", 2, setCode(byPath, 5), "BadPacket", "")
	run("opcode.4.two-openings", "opcode 4 with the two openings of opcode 1", 2, setCode(byCertificate, 4), "BadPacket", "")
	run("opcode.1.one-opening", "opcode 1 with the one opening of opcode 4", 2, setCode(byPath, 1), "BadPacket", "")
	run("packet.version-0101", "the packet version of the earlier protocol", 2,
		rewrite(t, FlatRun, mustCalldata(t, byPath), func(raw []byte) []byte { raw[1] = 1; return raw }), "BadPacket", "")

	// Opcode 4 outside phase 1: after the root mint in the same packet, at a transfer and at a child mint.
	s = start(w3)
	both := s.packet(2, nil)
	both.Operations[1].Code = 4
	run("opcode.4.second-operation", "opcode 4 again right after the root mint", 2, mustCalldata(t, both), "BadStep", "")
	s = start(w3)
	s.step(2, 1, nil)
	first := s.event
	p1, n1 := s.receipt(2)
	transfer := s.packet(1, certified(p1))
	s = start(w3)
	s.step(2, 3, nil)
	p2, _ := s.receipt(2)
	child := s.packet(1, certified(p2))
	require.Equal(t, FlatChildMint, child.Operations[0].Code)
	run("opcode.4.phase-3", "opcode 4 where a transfer is due", 2, setCode(transfer, 4), "BadStep", "")
	run("opcode.4.phase-2", "opcode 4 where a child mint is due", 2, setCode(child, 4), "BadStep", "")

	// Predecessor receipts.
	predecessor := func(id, description string, tip uint64, receipt []byte, refusal, reason string) {
		p := transfer
		p.Receipt = receipt
		run("predecessor."+id, description, tip, mustCalldata(t, p), refusal, reason)
	}
	good := f3.witness(3, n1)
	path := func(w []byte) []byte { return receiptContainer(2, CBytes(w), p1) }
	predecessor("sibling", "version 2 with an altered sibling", 3, path(flip(good, 8)), "BadPredecessor", "not in history")
	predecessor("epoch", "version 2 with another epoch", 3, path(append(flatU64(2), good[8:]...)), "BadPredecessor", "not in history")
	predecessor("number", "version 2 with the siblings of another block", 3, path(f3.witness(3, n1+1)), "BadPredecessor", "not in history")
	header := *p1
	header.Header = flip(p1.Header, len(p1.Header)-1)
	predecessor("header", "version 2 with an altered header", 3, receiptContainer(2, CBytes(good), &header), "BadPredecessor", "not in history")
	node := *p1
	node.Nodes = slices.Clone(p1.Nodes)
	node.Nodes[len(node.Nodes)-1] = flip(node.Nodes[len(node.Nodes)-1], 200)
	predecessor("node", "version 2 with an altered receipt node", 3, receiptContainer(2, CBytes(good), &node), "BadPredecessor", "receipt path")
	predecessor("witness-1031", "version 2 with a witness of 1,031 bytes", 3, path(good[:1031]), "BadPredecessor", "size")
	predecessor("witness-1033", "version 2 with a witness of 1,033 bytes", 3, path(append(bytes.Clone(good), 0)), "BadPredecessor", "size")
	predecessor("certificate-in-2", "version 2 with the certificate", 3, receiptContainer(2, CBytes(p1.UC), p1), "BadPredecessor", "size")
	predecessor("witness-in-1", "version 1 with the witness", 3, receiptContainer(1, CBytes(good), p1), "BadPredecessor", "")
	predecessor("version-3", "version 3", 3, receiptContainer(3, CBytes(good), p1), "BadPredecessor", "version")
	predecessor("old-certificate", "version 1 with a certificate two epochs behind", 4, certified(p1), "BadPredecessor", "stale epoch")
	otherEvent := first
	otherEvent.Seq++
	p3, n3 := f3.receipt(expectedLog(otherEvent, f3.v.deployment.Recovery), 3, ReceiptOpts{Type: 2})
	predecessor("other-event", "version 2, a covered block with an event of another sequence number", 4, f3.byPath(p3, 4, n3), "BadPredecessor", "")
	// The ones above fail for their receipt alone: with the good one the packet goes through.
	s = start(w3)
	s.step(2, 1, nil)
	p := transfer
	p.Receipt = path(good)
	s.packet(1, nil)
	expectRun(t, &run("predecessor.good", "version 2, the same packet with the good witness", 3, mustCalldata(t, p), "", "").freshCall, s.model, s.records[1:2])
	out.add(f3)

	// The largest root operation: framing and bounds with objects of the largest sizes, whose content is no mint.
	f4 := newFreshFixture(t, "limits", false)
	d4 := f4.deposit(1, 1, ReceiptOpts{Type: 2, TxIndex: 127, FillerLogs: 1, MutReceipt: func(r *RawReceipt) { r.Logs[0].Data = bytes.Repeat([]byte{0xa5}, 48_000) }})
	fill := 16384
	for {
		n := len(f4.draft(d4, CBytes(make([]byte, fill))).Mint.Justification)
		if n <= MaxJustificationBytes {
			require.Equal(t, MaxJustificationBytes, n)
			break
		}
		fill -= n - MaxJustificationBytes
	}
	d4.draft = f4.draft(d4, CBytes(make([]byte, fill)))
	l4 := f4.lineage(d4.draft, 0, false).seal(2)
	flatFixtureExpandRSMTAt(t, f4, l4.proofs[0], 256, 2)
	s = f4.session("limit.root-reason", "a root mint by path with a signed reason of 65,536 bytes and a proof with 256 siblings", l4, f4.witness(2, d4.number))
	big1 := s.step(2, 1, nil)
	require.LessOrEqual(t, len(big1.Pages), 28)
	p5, _ := s.receipt(2)
	s.step(2, 2, certified(p5))
	out.Sessions = append(out.Sessions, s.out)
	capped := cat([]byte("NB2L"), flatU16(0x0102), flatU64(1))
	capped = flatBlob(capped, f4.witness(2, d4.number))
	capped = flatBlob(capped, bytes.Repeat([]byte{0x11}, 66048))
	capped = flatBlob(capped, bytes.Repeat([]byte{0x22}, 40952))
	capped = append(capped, flatU64(1)...)
	require.Len(t, capped, 108066)
	limit := func(id, description string, evidence []byte, pages int, refusal, reason string) {
		record := s.records[0]
		record.end = uint64(len(evidence))
		p := newFlatFixtureWallet(f4.evidence(evidence)).packet(t, nil, nil, []flatSourceFixture{record})
		require.LessOrEqual(t, len(p.Pages), 28)
		p.Pages = p.Pages[:min(pages, len(p.Pages))]
		run(id, description, 2, mustCalldata(t, p), refusal, reason)
		out.Runs[len(out.Runs)-1].History = f4.name
	}
	limit("limit.root-operation", "108,066 bytes, every object of its largest length and all pages given; the mint is not one", capped, 28, "BadStep", "")
	limit("limit.root-operation.last-page-missing", "the same without the last page", capped, 26, "BadPage", "")
	over := bytes.Clone(capped)
	over[14+4+1032+3]++
	limit("limit.root-mint.too-long", "a mint length of 66,049 with only the first page", over, 1, "BadStep", "size")
	out.add(f4)

	// Gaps and settlement, for both assets.
	for _, erc20 := range []bool{false, true} {
		name := "settlement"
		if erc20 {
			name = "settlement-erc20"
		}
		f := newFreshFixture(t, name, erc20)
		d := f.deposit(1, 1, ReceiptOpts{Type: 2, TxIndex: 3, FillerLogs: 2})
		s := f.session(name+".session", "a whole session in one packet; the event the calls below start from", f.lineage(d.draft, 0, false).seal(3), f.witness(2, d.number))
		s.step(3, 3, nil)
		out.Sessions = append(out.Sessions, s.out)
		complete := s.event
		v := complete.Verdict
		eventHeader := s.wallet.evidence.Header()
		pc, nc := s.receipt(3)
		history := newFlatHistory(t, f.v.domain, v.Eta, f.v.cfg.K, v.MinSegment+3)
		start := v.MinSegment
		gap := FlatEvent{Kind: FlatGapEvent, Session: complete.Session, Seq: complete.Seq + 1, Verdict: v, NextSegment: start + 1, Head: history.heads[start+1]}
		s.event = gap
		pg, ng := s.receipt(3)
		gapCall := func(kind FlatEventKind, receipt []byte, proofs int) FlatGapPacket {
			p := FlatGapPacket{Header: eventHeader, Kind: kind, Receipt: receipt}
			if proofs > 0 {
				p.Proofs = history.proofs(start, proofs)
				p.StartHead = &history.heads[start]
			}
			return p
		}
		data := func(p FlatGapPacket, entry FlatEntry) []byte {
			d, err := p.Calldata(entry, f.v.cfg.K)
			require.NoError(t, err)
			return d
		}
		advance := func(id, description string, tip uint64, receipt []byte, refusal, reason string) {
			c := freshRunCase{name + ".advance." + id, description, f.context, tip, f.name, freshCall{Calldata: hx(data(gapCall(FlatCompleteEvent, receipt, 1), FlatAdvanceGaps)),
				Refusal: refusal, Reason: reason}}
			if refusal == "" {
				log := expectedLog(gap, f.v.deployment.Recovery)
				c.Topics, c.Data = hx(topicsWire(log)), hx(log.Data)
			}
			out.Advances = append(out.Advances, c)
		}
		completeWitness, gapWitness := f.witness(4, nc), f.witness(4, ng)
		altered := receiptContainer(2, CBytes(flip(completeWitness, 1031)), pc)
		advance("certificate", "the Complete receipt by certificate", 4, certified(pc), "", "")
		advance("path", "the Complete receipt by path, two epochs later", 5, receiptContainer(2, CBytes(completeWitness), pc), "", "")
		advance("old-certificate", "the Complete receipt by a certificate two epochs behind", 5, certified(pc), "BadPredecessor", "stale epoch")
		advance("sibling", "an altered sibling", 5, altered, "BadPredecessor", "not in history")

		vault, err := NewFlatVault(f.v, f.w.Env())
		require.NoError(t, err)
		require.NoError(t, vault.Deposit(big.NewInt(100), FirstOwner(Key("fresh-root")), d.rho))
		// The segment open now is start+1. It ends the gap receipt's chain, and one more proof brings the Complete receipt there.
		before := history.reach(t, vault, v, start+1, 0)
		after := expectedSettlement(before, v, int(f.v.cfg.K))
		settle := func(id, description string, tip uint64, p FlatGapPacket, refusal, reason string) {
			c := freshSettlement{freshRunCase: freshRunCase{name + ".redeem." + id, description, f.context, tip, f.name,
				freshCall{Calldata: hx(data(p, FlatRedeemRecovered)), Refusal: refusal, Reason: reason}}, Before: custodyJSON(before)}
			if refusal == "" {
				c.After = custodyJSON(after)
				c.Paid = &freshPaid{hx(v.Eta[:]), hx(v.Recipient[:]), v.Amount.String()}
			}
			out.Settlements = append(out.Settlements, c)
		}
		settle("complete.path", "the Complete receipt by path", 5, gapCall(FlatCompleteEvent, receiptContainer(2, CBytes(completeWitness), pc), 1), "", "")
		settle("gap.path", "the Gap receipt by path", 5, gapCall(FlatGapEvent, receiptContainer(2, CBytes(gapWitness), pg), 0), "", "")
		settle("gap.certificate", "the Gap receipt by certificate", 4, gapCall(FlatGapEvent, certified(pg), 0), "", "")
		settle("gap.old-certificate", "the Gap receipt by a certificate two epochs behind", 5, gapCall(FlatGapEvent, certified(pg), 0), "BadPredecessor", "stale epoch")
		settle("complete.sibling", "an altered sibling", 5, gapCall(FlatCompleteEvent, altered, 1), "BadPredecessor", "not in history")
		settle("gap.other-witness", "the Gap receipt with the witness of the other block", 5, gapCall(FlatGapEvent, receiptContainer(2, CBytes(completeWitness), pg), 0),
			"BadPredecessor", "not in history")
		out.add(f)
	}
	out.add(f)
	return out
}

// flatFixtureExpandRSMTAt gives a proof many siblings, under a seal of an epoch.
func flatFixtureExpandRSMTAt(t *testing.T, f *freshFixture, proof *InclusionProof, siblings int, epoch uint64) {
	t.Helper()
	own := proofLeaf(proof)
	leaves := []Leaf{own}
	for i := range siblings {
		sibling := own.SID
		sibling[i/8] ^= byte(0x80) >> uint(i%8)
		leaves = append(leaves, Leaf{SID: sibling, Value: HU(sibling[:])})
	}
	agg := *f.w.Agg
	pdr := *f.w.Agg.PDRs[0]
	pdr.ShardID = fixtureShards(1)[0]
	agg.PDRs = []*types.PartitionDescriptionRecord{&pdr}
	got, err := agg.Certify(leaves, CertOpts{IRTime: DevTime + 10_000, Committee: f.w.Roots[epoch-1],
		Seal: &SealOpts{Network: DevNetwork, Epoch: epoch, RootRound: freshStart(epoch) + 300}})
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(got[0].Siblings), siblings)
	proof.Bitmap, proof.Siblings, proof.UC = got[0].Bitmap, got[0].Siblings, got[0].UC
}
