package vrschema

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"math/big"
	"slices"
	"strings"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

func mustEnc(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

type vb struct {
	out []Vector
	err error
}

func (b *vb) add(name, op string, in, exp map[string]any) {
	b.out = append(b.out, Vector{Name: name, Op: op, Input: in, Expect: exp})
}

func (b *vb) fail(f string, a ...any) {
	if b.err == nil {
		b.err = fmt.Errorf(f, a...)
	}
}

// decodeCase records a module-return decoding vector after checking the reference agrees.
func (b *vb) decodeCase(op, name string, ret []byte, want CodecError, decode func([]byte) error) {
	got := Classify(decode(ret))
	if got != want {
		b.fail("%s/%s: decoder says %s, vector wants %s", op, name, got, want)
	}
	b.add(name, op, map[string]any{"returndata": Hexb(ret), "size": len(ret)}, map[string]any{"result": string(want)})
}

func mutate(b []byte, at int, v byte) []byte {
	c := append([]byte(nil), b...)
	c[at] = v
	return c
}

func genEncoding() ([]Vector, error) {
	b := &vb{}
	// --- namespaces and domains ---
	for _, id := range []string{VRNamespaceID, LiabilityNamespaceID, "example.main"} {
		b.add("erc7201 "+id, "domain.erc7201", map[string]any{"id": id}, map[string]any{"slot": Hexw(Erc7201(id))})
	}
	if Hexw(Erc7201("example.main")) != "0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500" {
		b.fail("erc7201 example.main")
	}
	if Hexw(LiabilityNS) != "0xb2905100cfe7c1af5dee2b1b6726fdfd755820e0f51ef675ed653be4f1102d00" {
		b.fail("liability namespace differs from the design constant")
	}
	for text, v := range domainTable() {
		b.add("domain "+text, "domain.keccak", map[string]any{"text": text}, map[string]any{"word": v})
	}
	for _, rule := range []string{"cancun-blob-fees", "vr-handoff-v2"} {
		b.add("ruleId "+rule, "domain.ruleId", map[string]any{"name": rule}, map[string]any{"ruleId": Hexw(RuleID(rule))})
	}

	// --- packed module returns ---
	rid := w("result-1")
	elect := func(name string, p PackedElect) {
		b.decodeCase("codec.elect", name, EncodeElect(p), CodecOK, func(r []byte) error { _, e := DecodeElect(r); return e })
	}
	elect("Disabled", PackedElect{Outcome: ElectDisabled})
	elect("NotDue", PackedElect{Outcome: ElectNotDue})
	elect("Reserved not ready", PackedElect{Outcome: ElectReserved, ResultID: rid})
	elect("Reserved ready", PackedElect{Outcome: ElectReserved, Ready: true, ResultID: rid})
	elect("NoCandidate", PackedElect{Outcome: ElectNoCandidate})
	good := EncodeElect(PackedElect{Outcome: ElectReserved, Ready: true, ResultID: rid})
	de := func(r []byte) error { _, e := DecodeElect(r); return e }
	b.decodeCase("codec.elect", "161 bytes oversize", append(append([]byte{}, good...), 0), CodecOversize, de)
	b.decodeCase("codec.elect", "192 bytes oversize", append(append([]byte{}, good...), make([]byte, 32)...), CodecOversize, de)
	b.decodeCase("codec.elect", "offset word 64", mutate(good, 31, 64), CodecEnvelope, de)
	b.decodeCase("codec.elect", "length word 64", mutate(good, 63, 64), CodecEnvelope, de)
	b.decodeCase("codec.elect", "not a whole word", good[:159], CodecEnvelope, de)
	b.decodeCase("codec.elect", "empty", nil, CodecEnvelope, de)
	b.decodeCase("codec.elect", "two content words", Envelope(good[64:128]), CodecLength, de)
	b.decodeCase("codec.elect", "outcome 4", mutate(good, 64+31, 4), CodecRange, de)
	b.decodeCase("codec.elect", "outcome high byte", mutate(good, 64, 1), CodecNarrow, de)
	b.decodeCase("codec.elect", "ready 2", mutate(good, 96+31, 2), CodecBool, de)
	b.decodeCase("codec.elect", "Reserved zero id", EncodeElect(PackedElect{Outcome: ElectReserved}), CodecZero, de)
	b.decodeCase("codec.elect", "NotDue with id", EncodeElect(PackedElect{Outcome: ElectNotDue, ResultID: rid}), CodecZero, de)
	b.decodeCase("codec.elect", "ready without reservation", EncodeElect(PackedElect{Outcome: ElectNotDue, Ready: true}), CodecRange, de)

	do := func(r []byte) error { _, e := DecodeOutputReturn(r); return e }
	hdr := OutputHeader{ResultID: rid, Predecessor: rootregistry.GenesisResult, Attempt: 7, SnapshotDigest: w("snapshot"), PolicyDigest: w("policy")}
	ready := func(n int) []byte {
		return EncodeOutput(PackedOutput{Status: StatusReady, Header: hdr, Members: fxMembers(n, rid)})
	}
	for _, n := range []int{1, 4, 16} {
		b.decodeCase("codec.output", fmt.Sprintf("Ready n=%d (%d bytes)", n, 64+32+192+320*n), ready(n), CodecOK, do)
	}
	b.decodeCase("codec.output", "Pending 96", EncodeOutput(PackedOutput{Status: StatusPending}), CodecOK, do)
	b.decodeCase("codec.output", "NotMine 96", EncodeOutput(PackedOutput{Status: StatusNotMine}), CodecOK, do)
	r16 := ready(16)
	b.decodeCase("codec.output", "5409 bytes refused", append(append([]byte{}, r16...), 0), CodecOversize, do)
	b.decodeCase("codec.output", "Ready n=17 oversize", ready(17), CodecOversize, do)
	b.decodeCase("codec.output", "Pending with a trailing word", Envelope(vrword.Encode(vrword.U64(1), vrword.Word{})), CodecLength, do)
	b.decodeCase("codec.output", "status 3 (NotReady) refused", EncodeOutput(PackedOutput{Status: StatusNotReady}), CodecRange, do)
	b.decodeCase("codec.output", "status 4", EncodeOutput(PackedOutput{Status: 4}), CodecRange, do)
	r2 := ready(2)
	b.decodeCase("codec.output", "header n=3 for 2 members", mutate(r2, 64+32*7-1, 3), CodecCount, do)
	b.decodeCase("codec.output", "header n=0", Envelope(append(vrword.Encode(vrword.U64(0)), vrword.Encode(hdr.ResultID, hdr.Predecessor, vrword.U64(7), hdr.SnapshotDigest, hdr.PolicyDigest, vrword.U64(0))...)), CodecCount, do)
	b.decodeCase("codec.output", "truncated member", Envelope(r2[64:len(r2)-32]), CodecLength, do)
	desc := fxMembers(2, rid)
	desc[0], desc[1] = desc[1], desc[0]
	b.decodeCase("codec.output", "descending ids", EncodeOutput(PackedOutput{Status: StatusReady, Header: hdr, Members: desc}), CodecOrder, do)
	dup := fxMembers(2, rid)
	dup[1].ID = 1
	b.decodeCase("codec.output", "duplicate ids", EncodeOutput(PackedOutput{Status: StatusReady, Header: hdr, Members: dup}), CodecOrder, do)
	b.decodeCase("codec.output", "payee high byte", mutate(r2, 64+224+8*32, 1), CodecNarrow, do)
	b.decodeCase("codec.output", "member id high byte", mutate(r2, 64+224, 1), CodecNarrow, do)
	b.decodeCase("codec.output", "attempt high byte", mutate(r2, 64+32*3, 1), CodecNarrow, do)

	da := func(r []byte) error { _, e := DecodeAdoption(r); return e }
	b.decodeCase("codec.adoption", "Ready", EncodeAdoption(StatusReady), CodecOK, da)
	b.decodeCase("codec.adoption", "NotReady", EncodeAdoption(StatusNotReady), CodecOK, da)
	b.decodeCase("codec.adoption", "Pending refused", EncodeAdoption(StatusPending), CodecRange, da)
	b.decodeCase("codec.adoption", "128 bytes oversize", Envelope(vrword.Encode(vrword.U64(0), vrword.Word{})), CodecOversize, da)
	b.decodeCase("codec.void", "empty", nil, CodecOK, func(r []byte) error { return DecodeVoid(r) })
	b.decodeCase("codec.void", "one word", make([]byte, 32), CodecOversize, func(r []byte) error { return DecodeVoid(r) })
	interval := vrword.Encode(vrword.U64(600), vrword.U64(1200))
	di := func(r []byte) error {
		_, e := DecodeMetadataWords(r, MetadataWords["maxElectionInterval"], []int{64, 64})
		return e
	}
	b.decodeCase("codec.metadata", "election interval two clocks", interval, CodecOK, di)
	b.decodeCase("codec.metadata", "election interval rounds only", interval[:32], CodecLength, di)
	b.decodeCase("codec.metadata", "election interval time above uint64", mutate(interval, 32, 1), CodecNarrow, di)
	gb := vrword.Encode(vrword.U64(1), vrword.U64(2), vrword.U64(3), vrword.U64(4), vrword.U64(5), vrword.U64(6), vrword.U64(7), vrword.U64(8))
	dg := func(r []byte) error {
		_, e := DecodeMetadataWords(r, 8, []int{64, 64, 64, 64, 64, 64, 64, 64})
		return e
	}
	b.decodeCase("codec.metadata", "gasBounds 256", gb, CodecOK, dg)
	b.decodeCase("codec.metadata", "gasBounds 288 above 32x8", append(append([]byte{}, gb...), make([]byte, 32)...), CodecOversize, dg)
	b.decodeCase("codec.metadata", "gasBounds 224", gb[:224], CodecLength, dg)
	b.decodeCase("codec.metadata", "gasBounds word above uint64", mutate(gb, 0, 1), CodecNarrow, dg)
	dc := func(r []byte) error { _, e := DecodeMetadataWords(r, 1, []int{32}); return e }
	b.decodeCase("codec.metadata", "capabilities uint32", vrword.Encode(vrword.U64(3)), CodecOK, dc)
	b.decodeCase("codec.metadata", "capabilities above uint32", vrword.Encode(vrword.U64(1<<32)), CodecNarrow, dc)

	// --- elect context and attach context ---
	ctx := Context{Origin: w("origin"), Progress: 1000, UCTime: 1_700_000_000, KnownRootEpoch: 4, LastAcked: rootregistry.GenesisResult,
		Limits: CommitteeLimits{4, 5, 7}, DueWork: 2, ForceRemoved: 0b100}
	ce := ctx.Encode()
	if back, err := DecodeContext(ce); err != nil || back != ctx {
		b.fail("context round trip: %v", err)
	}
	b.add("context", "codec.context", map[string]any{"origin": Hexw(ctx.Origin), "progress": ctx.Progress, "ucTime": ctx.UCTime,
		"knownRootEpoch": ctx.KnownRootEpoch, "lastAcked": Hexw(ctx.LastAcked), "nMin": 4, "nTarget": 5, "nMax": 7, "dueWork": 2, "forceRemoved": 4},
		map[string]any{"bytes": Hexb(ce), "limitsWord": Hexw(ctx.Limits.LimitsWord())})
	b.add("context limits word high byte", "codec.context", map[string]any{"bytes": Hexb(mutate(ce, 5*32+19, 1))}, map[string]any{"result": string(Classify(func() error { _, e := DecodeContext(mutate(ce, 5*32+19, 1)); return e }()))})
	ac := AttachContext{LastAcked: rootregistry.GenesisResult, KnownRootEpoch: 4, Progress: 1000, UCTime: 1_700_000_000, IdentityCount: 5, Namespace: ValidatorRegistry,
		PrevModule: fxModule, PrevTag: PoaModuleTag, HolderIndex: 0, Committee: fxMembers(4, rootregistry.GenesisResult), InitData: []byte("init-data-17-bytes")}
	ab, err := ac.Encode()
	if err != nil {
		b.fail("attach: %v", err)
	}
	if back, err := DecodeAttachContext(ab); err != nil || len(back.Committee) != 4 || string(back.InitData) != string(ac.InitData) {
		b.fail("attach round trip: %v", err)
	}
	b.add("attach context n=4", "codec.attach", map[string]any{"holderIndex": 0, "n": 4, "initData": Hexb(ac.InitData)}, map[string]any{"bytes": Hexb(ab), "size": len(ab)})
	for name, bad := range map[string][]byte{
		"initData padding nonzero": mutate(ab, len(ab)-1, 1),
		"holder index 8":           mutate(ab, 9*32+31, 8),
		"version 2":                mutate(ab, 31, 2),
		"n=0":                      mutate(ab, 10*32+31, 0),
	} {
		_, err := DecodeAttachContext(bad)
		if err == nil {
			b.fail("attach %s accepted", name)
		}
		b.add("attach context "+name, "codec.attach", map[string]any{"bytes": Hexb(bad)}, map[string]any{"result": string(Classify(err))})
	}

	// --- digests ---
	ms := fxMembers(3, rid)
	for i, m := range ms {
		b.add(fmt.Sprintf("member %d", i+1), "digest.member", memberJSON(m), map[string]any{"words": Hexb(m.Words()), "hash": Hexw(MemberHash(m))})
	}
	md, _ := MembersDigest(ms)
	b.add("membersDigest n=3", "digest.members", map[string]any{"memberHashes": []string{Hexw(MemberHash(ms[0])), Hexw(MemberHash(ms[1])), Hexw(MemberHash(ms[2]))}},
		map[string]any{"membersDigest": Hexw(md)})
	if _, err := MembersDigest([]Member{ms[1], ms[0]}); err == nil {
		b.fail("descending members accepted")
	}
	kd, _ := MembersDigest(fxMembers(4, rootregistry.GenesisResult))
	empty, _ := ChangesDigest(nil)
	b.add("changesDigest empty", "digest.changes", map[string]any{"changes": []any{}}, map[string]any{"changesDigest": Hexw(empty)})
	bc := []BoundChange{{ID: 3, Kind: rootregistry.KindCommitteeLimits, PayloadHash: PayloadHash(mustChange(rootregistry.KindCommitteeLimits, uint64(4), uint64(5), uint64(7)))},
		{ID: 5, Kind: rootregistry.KindForceRemove, PayloadHash: PayloadHash(mustChange(rootregistry.KindForceRemove, uint64(2)))},
		{ID: 9, Kind: rootregistry.KindScheduleActivation, PayloadHash: w("schedule-payload")}}
	cd, _ := ChangesDigest(bc)
	var cj []any
	for _, c := range bc {
		cj = append(cj, map[string]any{"id": c.ID, "kind": c.Kind, "payloadHash": Hexw(c.PayloadHash)})
	}
	b.add("changesDigest n=3", "digest.changes", map[string]any{"changes": cj}, map[string]any{"changesDigest": Hexw(cd)})
	for _, native := range []bool{false, true} {
		tag := PoaModuleTag
		src := fxModule
		if native {
			tag = RegistryNative
		}
		in := OutputCommitInput{Network: fxNetwork, ChainID: fxChainID, Registry: ValidatorRegistry, ResultID: rid, Predecessor: rootregistry.GenesisResult, Attempt: 7,
			ModuleTag: tag, Native: native, SnapshotDigest: w("snapshot"), PolicyDigest: w("policy"), MembersDigest: md, KDigest: kd, ChangesDigest: cd}
		b.add(fmt.Sprintf("outputCommit native=%v", native), "digest.outputCommit", map[string]any{"network": Hexw(in.Network), "chainId": Hexw(in.ChainID),
			"registry": hexa(in.Registry), "resultId": Hexw(rid), "predecessor": Hexw(in.Predecessor), "attempt": 7, "moduleTag": Hexw(tag), "native": native,
			"snapshotDigest": Hexw(in.SnapshotDigest), "policyDigest": Hexw(in.PolicyDigest), "membersDigest": Hexw(md), "kDigest": Hexw(kd),
			"changesDigest": Hexw(cd), "sourceModule": hexa(src)}, map[string]any{"outputCommit": Hexw(OutputCommit(in))})
	}
	nr := NativeResultID(fxNetwork, fxChainID, ValidatorRegistry, rootregistry.GenesisResult, 2, w("origin"))
	b.add("native resultId", "digest.nativeResultId", map[string]any{"network": Hexw(fxNetwork), "chainId": Hexw(fxChainID), "registry": hexa(ValidatorRegistry),
		"lastAcked": Hexw(rootregistry.GenesisResult), "attempt": 2, "origin": Hexw(w("origin"))}, map[string]any{"resultId": Hexw(nr)})
	for _, binding := range []bool{false, true} {
		reg := fxRegistration(1, 4)
		id := uint64(0)
		op := "digest.register"
		if binding {
			reg, id, op = fxRegistration(7, 2), 1, "digest.binding"
		}
		d := vrregistration.RegistrationDigest(binding, fxNetwork, fxChainID, ValidatorRegistry, fxSender, id, reg)
		ri, ei := 2, 3
		if binding {
			ri, ei = 14, 15
		}
		in := regJSON(reg)
		in["network"], in["chainId"], in["registry"], in["sender"], in["id"] = Hexw(fxNetwork), Hexw(fxChainID), hexa(ValidatorRegistry), hexa(fxSender), id
		if err := reg.ValidShape(); err != nil {
			b.fail("registration shape: %v", err)
		}
		b.add(op, op, in, map[string]any{"digest": Hexw(d), "rootPoP": Hexb(signDigest(genKey(ri), d)), "evmPoP": Hexb(signDigest(genKey(ei), d))})
	}
	standing := vrregistration.StandingDeployment{RootNetwork: fxRootNetwork, RootGenesis: w("standing root genesis"),
		Network: fxNetwork, ChainID: fxChainID, Registry: ValidatorRegistry, Custody: [20]byte{19: 5}, Election: [20]byte{19: 6}}
	for i, action := range []vrregistration.StandingAction{vrregistration.StandingEnroll, vrregistration.StandingReplace, vrregistration.StandingResume} {
		root, evm := genKey(2+2*i), genKey(3+2*i)
		rootTransport, evmTransport := genKey(10+2*i), genKey(11+2*i)
		r := vrregistration.Registration{RootNodeID: peerIDOf(rootTransport), RootKey: pubOf(root),
			EVMNodeID: peerIDOf(evmTransport), EVMKey: pubOf(evm), Payee: [20]byte{19: 7}}
		o := vrregistration.StandingOffer{Owner: fxSender, ID: 11, CustodyGeneration: 1, Version: uint64(i + 1), Nonce: uint64(i), Action: action}
		if action == vrregistration.StandingResume {
			o.CustodyGeneration = 2
		}
		digest := vrregistration.StandingDigest(standing, o, r)
		proofs := vrregistration.StandingProofs{Root: signDigest(root, digest), EVM: signDigest(evm, digest),
			RootTransport: signDigest(rootTransport, digest), EVMTransport: signDigest(evmTransport, digest)}
		if err := vrregistration.VerifyStandingService(digest, r, proofs); err != nil {
			panic(err)
		}
		in := regJSON(r)
		in["rootNetwork"], in["rootGenesis"], in["network"], in["chainId"] = standing.RootNetwork, Hexw(standing.RootGenesis), Hexw(standing.Network), Hexw(standing.ChainID)
		in["registry"], in["custody"], in["election"], in["owner"] = hexa(standing.Registry), hexa(standing.Custody), hexa(standing.Election), hexa(o.Owner)
		in["id"], in["custodyGeneration"], in["version"], in["actionNonce"], in["action"] = o.ID, o.CustodyGeneration, o.Version, o.Nonce, o.Action
		b.add(fmt.Sprintf("standing service action %d", action), "digest.standingConsent", in, map[string]any{"digest": Hexw(digest),
			"root": Hexb(proofs.Root), "evm": Hexb(proofs.EVM),
			"rootTransport": Hexb(proofs.RootTransport), "evmTransport": Hexb(proofs.EVMTransport)})
	}
	for _, bad := range []struct {
		name string
		f    func(*vrregistration.Registration)
	}{{"empty root node id", func(r *vrregistration.Registration) { r.RootNodeID = "" }}, {"129-byte evm node id", func(r *vrregistration.Registration) { r.EVMNodeID = string(make([]byte, 129)) }},
		{"32-byte key", func(r *vrregistration.Registration) { r.RootKey = r.RootKey[:32] }}, {"equal keys", func(r *vrregistration.Registration) { r.EVMKey = r.RootKey }},
		{"zero payee", func(r *vrregistration.Registration) { r.Payee = [20]byte{} }},
		{"root node id that is not a peer ID", func(r *vrregistration.Registration) { r.RootNodeID = "n1" }},
		{"evm node id of an Ed25519 key", func(r *vrregistration.Registration) { r.EVMNodeID = nodeIDTexts()[1].text }}} {
		r := fxRegistration(1, 0)
		bad.f(&r)
		err := r.ValidShape()
		if err == nil {
			b.fail("registration %s accepted", bad.name)
		}
		b.add("registration "+bad.name, "digest.registrationShape", regJSON(r), map[string]any{"error": err.Error()})
	}
	for _, c := range nodeIDTexts() {
		if got := vrregistration.ValidNodeID(c.text) == nil; got != c.valid {
			b.fail("node id %s: valid %v, want %v", c.name, got, c.valid)
		}
		b.add("node id "+c.name, "nodeId.text", map[string]any{"text": c.text}, map[string]any{"valid": c.valid})
	}
	b.add("PoA exposure", "digest.poaExposure", map[string]any{"network": Hexw(fxNetwork), "chainId": Hexw(fxChainID), "registry": hexa(ValidatorRegistry),
		"resultId": Hexw(rid), "id": 3}, map[string]any{"exposureDigest": Hexw(PoaExposureDigest(fxNetwork, fxChainID, ValidatorRegistry, rid, 3))})
	if PoaExposureDigest(fxNetwork, fxChainID, ValidatorRegistry, rid, 3) != evmassign.ExposureID(assignment.Deployment{NetworkWord: fxNetwork, ChainID: fxChainID, Custody: ValidatorRegistry}, rid, 3) {
		b.fail("PoA exposure is not the custody ExposureID formula")
	}
	b.add("retirement v2 dedup key", "digest.retirementV2Key", map[string]any{"holder": 0, "id": 7, "generation": 1},
		map[string]any{"key": Hexw(RetirementV2Key(0, 7, 1))})

	// --- records ---
	recs := []struct {
		name string
		kind uint8
		data []byte
	}{
		{"Boundary primary", recordcodec.RecBoundary, recordcodec.Boundary{ResultID: rid, ChangesEpoch: 5, InstalledRootEpoch: 5, InstalledShardEpoch: 9, ActivationRound: 1234, RejectedBitmap: 0b101}.Encode()},
		{"Boundary recovery", recordcodec.RecBoundary, recordcodec.Boundary{ResultID: rid, ChangesEpoch: 5, InstalledRootEpoch: 6, InstalledShardEpoch: 8, ActivationRound: 1300, Recovered: true}.Encode()},
		{"Boundary bitmap 16 changes", recordcodec.RecBoundary, recordcodec.Boundary{ResultID: rid, ChangesEpoch: 5, InstalledRootEpoch: 5, InstalledShardEpoch: 9, ActivationRound: 1, RejectedBitmap: 0xffff}.Encode()},
		{"OutputRejected Expired", recordcodec.RecOutputRejected, recordcodec.OutputRejected{ResultID: rid, Reason: recordcodec.RejExpired, ReadyBitmap: 0b0111}.Encode()},
		{"OutputRejected Invalidated", recordcodec.RecOutputRejected, recordcodec.OutputRejected{ResultID: rid, Reason: recordcodec.RejInvalidated}.Encode()},
		{"OutputRejected Invalid with member", recordcodec.RecOutputRejected, recordcodec.OutputRejected{ResultID: rid, Reason: recordcodec.RejInvalid, MemberID: 3}.Encode()},
		{"HolderRetirement", recordcodec.RecHolderRetirement, recordcodec.HolderRetirement{Holder: 0, ID: 7, Generation: 1, RefDigest: w("ref")}.Encode()},
		{"HolderRetirement max ids", recordcodec.RecHolderRetirement, recordcodec.HolderRetirement{Holder: 7, ID: ^uint64(0), Generation: ^uint64(0), RefDigest: w("ref")}.Encode()},
		{"PoPMissed", recordcodec.RecPoPMissed, recordcodec.PoPMissed{ResultID: rid, Deadline: 14_096, MissedBitmap: 0b10000}.Encode()},
		{"PoPMissed sixteen members", recordcodec.RecPoPMissed, recordcodec.PoPMissed{ResultID: rid, Deadline: ^uint64(0), MissedBitmap: 0xffff}.Encode()},
	}
	decodeRec := func(kind uint8, data []byte) error {
		switch kind {
		case recordcodec.RecBoundary:
			_, e := recordcodec.DecodeBoundary(data)
			return e
		case recordcodec.RecOutputRejected:
			_, e := recordcodec.DecodeOutputRejected(data)
			return e
		case recordcodec.RecHolderRetirement:
			_, e := recordcodec.DecodeHolderRetirement(data)
			return e
		case recordcodec.RecPoPMissed:
			_, e := recordcodec.DecodePoPMissed(data)
			return e
		}
		return recordcodec.CheckRecordPayload(kind, data)
	}
	for _, r := range recs {
		if err := decodeRec(r.kind, r.data); err != nil {
			b.fail("record %s: %v", r.name, err)
		}
		b.add(r.name, "record.decode", map[string]any{"kind": r.kind, "data": Hexb(r.data)}, map[string]any{"ok": true, "width": len(r.data)})
	}
	bnd := recs[0].data
	for _, bad := range []struct {
		name string
		kind uint8
		data []byte
	}{
		{"Boundary 192 bytes", recordcodec.RecBoundary, bnd[:192]},
		{"Boundary 256 bytes", recordcodec.RecBoundary, append(append([]byte{}, bnd...), make([]byte, 32)...)},
		{"Boundary recovered 2", recordcodec.RecBoundary, mutate(bnd, 5*32+31, 2)},
		{"Boundary bitmap bit 16", recordcodec.RecBoundary, mutate(bnd, 6*32+29, 1)},
		{"Boundary epoch high byte", recordcodec.RecBoundary, mutate(bnd, 32, 1)},
		{"Boundary zero result", recordcodec.RecBoundary, recordcodec.Boundary{ChangesEpoch: 1, InstalledRootEpoch: 1}.Encode()},
		{"Boundary recovery epoch not +1", recordcodec.RecBoundary, recordcodec.Boundary{ResultID: rid, ChangesEpoch: 5, InstalledRootEpoch: 5, Recovered: true}.Encode()},
		{"OutputRejected reason 0", recordcodec.RecOutputRejected, recordcodec.OutputRejected{ResultID: rid}.Encode()},
		{"OutputRejected reason 4", recordcodec.RecOutputRejected, recordcodec.OutputRejected{ResultID: rid, Reason: 4}.Encode()},
		{"OutputRejected reason high byte", recordcodec.RecOutputRejected, mutate(recs[3].data, 32+30, 1)},
		{"OutputRejected member outside Invalid", recordcodec.RecOutputRejected, recordcodec.OutputRejected{ResultID: rid, Reason: recordcodec.RejExpired, MemberID: 1}.Encode()},
		{"OutputRejected bitmap outside Expired", recordcodec.RecOutputRejected, recordcodec.OutputRejected{ResultID: rid, Reason: recordcodec.RejInvalid, ReadyBitmap: 1}.Encode()},
		{"HolderRetirement holder 8", recordcodec.RecHolderRetirement, recordcodec.HolderRetirement{Holder: 8, ID: 1, Generation: 1}.Encode()},
		{"HolderRetirement 96 bytes", recordcodec.RecHolderRetirement, recs[6].data[:96]},
		{"PoPMissed empty bitmap", recordcodec.RecPoPMissed, recordcodec.PoPMissed{ResultID: rid, Deadline: 1}.Encode()},
		{"PoPMissed zero result", recordcodec.RecPoPMissed, recordcodec.PoPMissed{Deadline: 1, MissedBitmap: 1}.Encode()},
		{"PoPMissed bitmap bit 16", recordcodec.RecPoPMissed, mutate(recs[8].data, 2*32+29, 1)},
		{"PoPMissed deadline high byte", recordcodec.RecPoPMissed, mutate(recs[8].data, 32, 1)},
		{"PoPMissed 128 bytes", recordcodec.RecPoPMissed, append(append([]byte{}, recs[8].data...), make([]byte, 32)...)},
		{"kind 10", 10, make([]byte, 32)},
		{"SessionClosed 64 bytes", recordcodec.RecSessionClosed, make([]byte, 64)},
		{"Ack id high byte", recordcodec.RecAck, mutate(make([]byte, 128), 32, 1)},
	} {
		err := decodeRec(bad.kind, bad.data)
		if err == nil {
			b.fail("record %s accepted", bad.name)
		}
		b.add(bad.name, "record.decode", map[string]any{"kind": bad.kind, "data": Hexb(bad.data)}, map[string]any{"ok": false, "error": err.Error()})
	}
	for k := uint8(1); k <= 9; k++ {
		b.add(fmt.Sprintf("width kind %d", k), "record.width", map[string]any{"kind": k, "types": recordcodec.RecordWordTypes[k]}, map[string]any{"width": RecordWidths[k]})
		if 32*len(recordcodec.RecordWordTypes[k]) != RecordWidths[k] {
			b.fail("width %d", k)
		}
	}
	b.add("import gas inputs", "record.gas", map[string]any{"scanBase": ImportScanBaseGas, "scanByte": ImportScanByteGas, "entry": ImportEntryGas,
		"maxBytes": ImportMaxBytes, "maxEntries": ImportMaxEntries}, map[string]any{"maxAdmission": ImportScanBaseGas + ImportScanByteGas*ImportMaxBytes + ImportEntryGas*ImportMaxEntries,
		"widestNewKindWords": 7, "executionBoundWords": ImportMaxWordsSeen})

	// --- change payloads ---
	pdr := fxPDR(7, 3, 2, 0, 3)
	shard := pdr.ShardID.Bytes()
	succ := fxPDR(7, 3, 3, 3, 3)
	payloads := []struct {
		name string
		kind uint8
		vals []any
	}{
		{"SetModule", rootregistry.KindSetModule, []any{fxModule, w("code"), []byte("init")}},
		{"ModuleAction Admit", rootregistry.KindModuleAction, []any{fxModule, vrword.Encode(vrword.U64(ModuleActionAdmit), vrword.U64(5))}},
		{"SetGovernor", rootregistry.KindSetGovernor, []any{fxOther, w("multisig-code")}},
		{"CommitteeLimits", rootregistry.KindCommitteeLimits, []any{uint64(4), uint64(5), uint64(7)}},
		{"FeeParams floor 1<<62", rootregistry.KindFeeParams, []any{MaxBaseFee, uint64(8), fxOther}},
		{"ReplaceAggregatorValidators", rootregistry.KindReplaceAggregator, []any{uint64(7), shard, pdrHash(pdr), mustCBOR(succ), fxChangePoPs(11, succ, 3)}},
		{"AddPartition", rootregistry.KindAddPartition, []any{mustCBOR(fxPDR(9, 3, 0, 10, 2)), fxChangePoPs(12, fxPDR(9, 3, 0, 10, 2), 10)}},
		{"UpdatePartition", rootregistry.KindUpdatePartition, []any{uint64(7), shard, pdrHash(pdr), mustCBOR(fxPDR(7, 3, 3, 0, 3))}},
		{"ScheduleActivation", rootregistry.KindScheduleActivation, []any{RuleID("vr-handoff-v2"), w("release-1.2.0"), uint64(12), uint64(1_700_100_000), "release 1.2.0"}},
		{"ForceRemove", rootregistry.KindForceRemove, []any{uint64(3)}},
		{"SetParameters", rootregistry.KindSetParameters, []any{uint64(1), uint64(800), uint64(500), uint64(10_000), uint64(18_000)}},
		{"SetStakeValues", rootregistry.KindSetStakeValues, []any{fxUCT(150), fxUCT(200)}},
	}
	var sm []byte
	for _, p := range payloads {
		enc := mustChange(p.kind, p.vals...)
		back, err := rootregistry.DecodeChangePayload(p.kind, enc)
		if err != nil || len(back) != len(p.vals) {
			b.fail("payload %s: %v", p.name, err)
		}
		b.add(p.name, "change.payload", map[string]any{"kind": p.kind, "types": rootregistry.ChangePayloadTypes[p.kind], "fields": ChangePayloadFields[p.kind], "values": abiJSON(p.vals)},
			map[string]any{"payload": Hexb(enc), "payloadHash": Hexw(PayloadHash(enc)), "size": len(enc)})
		if p.kind == rootregistry.KindSetModule {
			sm = enc
		}
	}
	lim := mustChange(rootregistry.KindCommitteeLimits, uint64(4), uint64(5), uint64(7))
	sched := mustChange(rootregistry.KindScheduleActivation, RuleID("r"), w("rel"), uint64(12), uint64(5000), "ok")
	params := mustChange(rootregistry.KindSetParameters, uint64(1), uint64(800), uint64(500), uint64(10_000), uint64(18_000))
	stakes := mustChange(rootregistry.KindSetStakeValues, fxUCT(150), fxUCT(200))
	badUTF := mustChange(rootregistry.KindScheduleActivation, RuleID("r"), w("rel"), uint64(12), uint64(5000), "ab")
	badUTF[len(badUTF)-32] = 0xff
	for _, bad := range []struct {
		name string
		kind uint8
		data []byte
	}{
		{"SetModule offset 0x80", rootregistry.KindSetModule, mutate(sm, 2*32+31, 0x80)},
		{"SetModule nonzero padding", rootregistry.KindSetModule, mutate(sm, len(sm)-1, 1)},
		{"SetModule length beyond data", rootregistry.KindSetModule, mutate(sm, 3*32+31, 64)},
		{"SetModule trailing word", rootregistry.KindSetModule, append(append([]byte{}, sm...), make([]byte, 32)...)},
		{"SetModule address high byte", rootregistry.KindSetModule, mutate(sm, 0, 1)},
		{"CommitteeLimits nMin above uint32", rootregistry.KindCommitteeLimits, mutate(lim, 27, 1)},
		{"CommitteeLimits 64 bytes", rootregistry.KindCommitteeLimits, lim[:64]},
		{"payload 16385 bytes", rootregistry.KindSetModule, mustOversize()},
		{"SetParameters version above uint32", rootregistry.KindSetParameters, mutate(params, 27, 1)},
		{"SetParameters with a sixth word", rootregistry.KindSetParameters, append(append([]byte{}, params...), make([]byte, 32)...)},
		{"SetStakeValues minimum above uint128", rootregistry.KindSetStakeValues, mutate(stakes, 15, 1)},
		{"SetStakeValues with a third word", rootregistry.KindSetStakeValues, append(append([]byte{}, stakes...), make([]byte, 32)...)},
		{"unknown kind 13", 13, lim},
	} {
		_, err := rootregistry.DecodeChangePayload(bad.kind, bad.data)
		if err == nil {
			b.fail("payload %s accepted", bad.name)
		}
		b.add(bad.name, "change.payload", map[string]any{"kind": bad.kind, "payload": Hexb(bad.data)}, map[string]any{"ok": false, "error": err.Error()})
	}
	_ = sched
	if _, err := rootregistry.DecodeChangePayload(rootregistry.KindScheduleActivation, badUTF); err != nil {
		b.fail("non-UTF-8 label refused: %v", err)
	}
	b.add("ScheduleActivation label of non-UTF-8 bytes is canonical", "change.canonicality", map[string]any{"kind": rootregistry.KindScheduleActivation, "payload": Hexb(badUTF)},
		map[string]any{"ok": true, "note": "byte canonicality only; no UTF-8 or length rule beyond the 16 KiB payload bound"})
	env := QueueEnv{KnownRootEpoch: 4, UCTime: 10_000, Pending: 3, ParamsVersion: ParametersVersion, BondUnit: fxUCT(10), PendingForce: 1, Committee: []uint64{1, 2, 3, 4, 5}, MaxGas: 30_000_000, SystemGas: 2_000_000}
	queue := []struct {
		name string
		kind uint8
		vals []any
		env  func(QueueEnv) QueueEnv
	}{
		{"limits valid", rootregistry.KindCommitteeLimits, []any{uint64(1), uint64(5), uint64(16)}, nil},
		{"limits nMax 17", rootregistry.KindCommitteeLimits, []any{uint64(1), uint64(5), uint64(17)}, nil},
		{"limits nMin 0", rootregistry.KindCommitteeLimits, []any{uint64(0), uint64(5), uint64(7)}, nil},
		{"limits nTarget below nMin", rootregistry.KindCommitteeLimits, []any{uint64(5), uint64(4), uint64(7)}, nil},
		{"fees floor 1<<62", rootregistry.KindFeeParams, []any{MaxBaseFee, uint64(8), fxOther}, nil},
		{"fees floor 1<<62 + 1", rootregistry.KindFeeParams, []any{MaxBaseFee + 1, uint64(8), fxOther}, nil},
		{"fees denominator 0", rootregistry.KindFeeParams, []any{uint64(1), uint64(0), fxOther}, nil},
		{"fees zero collector", rootregistry.KindFeeParams, []any{uint64(1), uint64(8), [20]byte{}}, nil},
		{"fees odd ordinary capacity", rootregistry.KindFeeParams, []any{uint64(1), uint64(8), fxOther}, func(e QueueEnv) QueueEnv { e.MaxGas++; return e }},
		{"schedule rootEpoch = known + 3", rootregistry.KindScheduleActivation, []any{RuleID("r"), w("rel"), uint64(7), uint64(13_600), ""}, nil},
		{"schedule rootEpoch = known + 2", rootregistry.KindScheduleActivation, []any{RuleID("r"), w("rel"), uint64(6), uint64(13_600), ""}, nil},
		{"schedule notBefore = ucTime + 3599", rootregistry.KindScheduleActivation, []any{RuleID("r"), w("rel"), uint64(7), uint64(13_599), ""}, nil},
		{"schedule label of 65 bytes (no label cap)", rootregistry.KindScheduleActivation, []any{RuleID("r"), w("rel"), uint64(7), uint64(13_600), string(make([]byte, 65))}, nil},
		{"schedule zero ruleId (FD-24)", rootregistry.KindScheduleActivation, []any{vrword.Word{}, w("rel"), uint64(7), uint64(13_600), ""}, nil},
		{"empty module action (no rule)", rootregistry.KindModuleAction, []any{fxModule, []byte{}}, nil},
		{"AddPartition with an unreadable partition id (FD-25)", rootregistry.KindAddPartition, []any{[]byte{0x83, 1, 2, 3}, []byte{0x80}}, nil},
		{"AddPartition with a readable PDR head", rootregistry.KindAddPartition, []any{mustCBOR(fxPDR(9, 3, 0, 10, 2)), []byte{0x80}}, nil},
		{"force remove member", rootregistry.KindForceRemove, []any{uint64(3)}, nil},
		{"force remove non-member", rootregistry.KindForceRemove, []any{uint64(9)}, nil},
		{"force remove fifth pending", rootregistry.KindForceRemove, []any{uint64(3)}, func(e QueueEnv) QueueEnv { e.PendingForce = 4; return e }},
		{"force remove member with a removal pending", rootregistry.KindForceRemove, []any{uint64(3)}, func(e QueueEnv) QueueEnv { e.RemovalPending = true; return e }},
		{"force remove fifth pending of a member with a removal pending", rootregistry.KindForceRemove, []any{uint64(3)}, func(e QueueEnv) QueueEnv {
			e.PendingForce, e.RemovalPending = 4, true
			return e
		}},
		{"thirty-third pending change", rootregistry.KindCommitteeLimits, []any{uint64(1), uint64(5), uint64(7)}, func(e QueueEnv) QueueEnv { e.Pending = 32; return e }},
		{"thirtieth change of another kind", rootregistry.KindCommitteeLimits, []any{uint64(1), uint64(5), uint64(7)}, func(e QueueEnv) QueueEnv { e.Pending, e.PendingParams = 31, 2; return e }},
		{"thirty-first change of another kind", rootregistry.KindCommitteeLimits, []any{uint64(1), uint64(5), uint64(7)}, func(e QueueEnv) QueueEnv { e.Pending = 30; return e }},
		{"parameters in a full queue", rootregistry.KindSetParameters, []any{uint64(1), uint64(800), uint64(500), uint64(10_000), uint64(18_000)}, func(e QueueEnv) QueueEnv { e.Pending, e.PendingParams = 31, 1; return e }},
		{"third pending parameters", rootregistry.KindSetParameters, []any{uint64(1), uint64(800), uint64(500), uint64(10_000), uint64(18_000)}, func(e QueueEnv) QueueEnv { e.PendingParams = 2; return e }},
		{"parameters version 0", rootregistry.KindSetParameters, []any{uint64(0), uint64(800), uint64(500), uint64(10_000), uint64(18_000)}, nil},
		{"parameters version 2", rootregistry.KindSetParameters, []any{uint64(2), uint64(800), uint64(500), uint64(10_000), uint64(18_000)}, nil},
		{"parameters with a T2 too short", rootregistry.KindSetParameters, []any{uint64(1), uint64(800), uint64(500), uint64(10_000), uint64(15_999)}, nil},
		{"parameters without a genesis record", rootregistry.KindSetParameters, []any{uint64(1), uint64(800), uint64(500), uint64(10_000), uint64(18_000)}, func(e QueueEnv) QueueEnv { e.ParamsVersion = 0; return e }},
		{"stake values", rootregistry.KindSetStakeValues, []any{fxUCT(150), fxUCT(200)}, nil},
		{"stake values: lowest minimum, equal limit", rootregistry.KindSetStakeValues, []any{fxUCT(100), fxUCT(100)}, nil},
		{"stake values: nine votes", rootregistry.KindSetStakeValues, []any{fxUCT(90), fxUCT(200)}, nil},
		{"stake values: minimum of 10.5 votes", rootregistry.KindSetStakeValues, []any{fxUCT(105), fxUCT(200)}, nil},
		{"stake values: limit of 19.5 votes", rootregistry.KindSetStakeValues, []any{fxUCT(100), fxUCT(195)}, nil},
		{"stake values: limit below the minimum", rootregistry.KindSetStakeValues, []any{fxUCT(150), fxUCT(140)}, nil},
		{"stake values: highest limit", rootregistry.KindSetStakeValues, []any{fxUCT(100), fxUCT(40_960)}, nil},
		{"stake values: limit too high", rootregistry.KindSetStakeValues, []any{fxUCT(100), fxUCT(40_970)}, nil},
		{"stake values: another one is pending", rootregistry.KindSetStakeValues, []any{fxUCT(150), fxUCT(200)}, func(e QueueEnv) QueueEnv { e.PendingStakes = true; return e }},
		{"stake values: thirty-first change", rootregistry.KindSetStakeValues, []any{fxUCT(150), fxUCT(200)}, func(e QueueEnv) QueueEnv { e.Pending = 30; return e }},
		{"stake values: fixed by the genesis", rootregistry.KindSetStakeValues, []any{fxUCT(150), fxUCT(200)}, func(e QueueEnv) QueueEnv { e.BondUnit = new(big.Int); return e }},
		{"set module zero code hash", rootregistry.KindSetModule, []any{fxModule, vrword.Word{}, []byte{}}, nil},
	}
	for _, q := range queue {
		e := env
		if q.env != nil {
			e = q.env(env)
		}
		p := mustChange(q.kind, q.vals...)
		err := QueueCheck(q.kind, p, e)
		b.add("queue "+q.name, "change.queue", map[string]any{"kind": q.kind, "payload": Hexb(p), "knownRootEpoch": e.KnownRootEpoch, "ucTime": e.UCTime,
			"pending": e.Pending, "pendingParameters": e.PendingParams, "parametersVersion": e.ParamsVersion, "stakeValuesPending": e.PendingStakes, "bondUnit": e.BondUnit.String(), "pendingForceRemove": e.PendingForce, "removalPending": e.RemovalPending, "committee": e.Committee, "maxGas": e.MaxGas, "systemGas": e.SystemGas},
			map[string]any{"ok": err == nil, "error": errName(err)})
	}
	// The genesis and the queue apply the same relations: minimum and limit in UCT, the bond unit in UCT.
	for _, c := range [][3]int64{{100, 100, 10}, {100, 150, 10}, {100, 200, 10}, {100, 40_960, 10}, {40_960, 40_960, 10}, {100, 40_970, 10}, {90, 200, 10}, {105, 200, 10}, {100, 195, 10}, {150, 140, 10},
		{40_970, 40_970, 10}, {10, 4_096, 1}, {10, 4_097, 1}, {100, 200, 1}, {100, 200, 100}, {1_000, 409_600, 100}, {100, 200, 0}} {
		m, l, u := fxUCT(c[0]), fxUCT(c[1]), fxUCT(c[2])
		b.add(fmt.Sprintf("minimum %d, limit %d, unit %d UCT", c[0], c[1], c[2]), "change.stakeValues", map[string]any{"minimum": m.String(), "limit": l.String(), "unit": u.String()},
			map[string]any{"ok": assignment.StakeValuesValid(m, l, u)})
	}
	for _, c := range [][3]int{{4, 0, 4}, {4, 1, 4}, {5, 1, 4}, {7, 1, 4}, {7, 2, 4}, {8, 2, 4}, {8, 3, 4}, {8, 2, 7}, {9, 2, 7}, {16, 4, 12}, {16, 4, 13}, {16, 5, 4}} {
		b.add(fmt.Sprintf("%d of %d below the minimum, smallest committee %d", c[1], c[0], c[2]), "change.minimum", map[string]any{"members": c[0], "below": c[1], "nMin": c[2]},
			map[string]any{"ok": rootregistry.MinimumHeld(c[0], c[1], c[2])})
	}

	// --- VR-mode controls ---
	chain := [32]byte(fxChainID)
	sc := fxSupport(1, RuleID("vr-handoff-v2"), w("release-1.2.0"))
	sc2 := fxSupport(1, RuleID("zz-other-rule"), w("release-1.2.0"))
	if string(sc.RuleID) > string(sc2.RuleID) {
		sc, sc2 = sc2, sc
	}
	ctlCases := []struct {
		name string
		op   uint64
		ctx  ControlContext
		data []byte
		wh   [32]byte
	}{
		{"HandoffView", OpHandoffView, ControlContext{IntentDigest: wb("intent"), View: 3}, nil, [32]byte{}},
		{"RuleSupport two rules", OpRuleSupport, ControlContext{Commitments: []rulesupport.SupportCommitment{sc, sc2}}, nil, [32]byte{}},
		{"HolderRetirement v2", OpHolderRetirement, ControlContext{EVMBlockHash: wb("block"), EVMStateRoot: wb("state")}, recs[6].data, w("witness")},
		{"RejectResult v2", OpRejectResult, ControlContext{Predecessor: wb("pred"), Attempt: 2, EVMBlockHash: wb("block"), EVMStateRoot: wb("state")}, recs[3].data, w("witness")},
		{"CloseLiability", OpCloseLiability, ControlContext{ClosedEpoch: 4, BundleSemanticID: wb("bundle")}, make([]byte, 192), w("witness")},
		{"PoPRequest", OpPoPRequest, ControlContext{IntentDigest: wb("intent")}, nil, [32]byte{}},
		{"RejectResult v2 with certified misses", OpRejectResult, ControlContext{Predecessor: wb("pred"), Attempt: 2, EVMBlockHash: wb("block"), EVMStateRoot: wb("state"),
			Misses: fxMisses()}, recs[3].data, w("witness")},
	}
	for _, c := range ctlCases {
		enc, err := EncodeVRControl(fxRootNetwork, chain, ValidatorRegistry, 5, 900, c.op, c.ctx, c.data, c.wh)
		if err != nil {
			b.fail("control %s: %v", c.name, err)
			continue
		}
		if op, _, _, err := DecodeVRControl(enc); err != nil || op != c.op {
			b.fail("control %s decode: %v", c.name, err)
		}
		b.add(c.name, "control.encode", map[string]any{"op": c.op, "network": fxRootNetwork, "chainId": Hexw(fxChainID), "registry": hexa(ValidatorRegistry),
			"orderingEpoch": 5, "orderingRound": 900, "data": Hexb(c.data), "witnessHash": Hexb(c.wh[:])}, map[string]any{"bytes": Hexb(enc)})
	}
	for _, c := range []struct {
		name string
		op   uint64
		ctx  ControlContext
		data []byte
		wh   [32]byte
	}{
		{"HandoffView view 0", OpHandoffView, ControlContext{IntentDigest: wb("intent"), View: 0}, nil, [32]byte{}},
		{"HandoffView with data", OpHandoffView, ControlContext{IntentDigest: wb("intent"), View: 1}, make([]byte, 32), [32]byte{}},
		{"HandoffView with witness", OpHandoffView, ControlContext{IntentDigest: wb("intent"), View: 1}, nil, w("witness")},
		{"RuleSupport unsorted", OpRuleSupport, ControlContext{Commitments: []rulesupport.SupportCommitment{sc2, sc}}, nil, [32]byte{}},
		{"RuleSupport empty", OpRuleSupport, ControlContext{}, nil, [32]byte{}},
		{"RejectResult v1 width", OpRejectResult, ControlContext{Predecessor: wb("pred"), EVMBlockHash: wb("b"), EVMStateRoot: wb("s")}, rid[:], w("witness")},
		{"PoPRequest zero intent", OpPoPRequest, ControlContext{IntentDigest: make([]byte, 32)}, nil, [32]byte{}},
		{"PoPRequest with witness", OpPoPRequest, ControlContext{IntentDigest: wb("intent")}, nil, w("witness")},
		{"RejectResult misses unsorted", OpRejectResult, ControlContext{Predecessor: wb("pred"), Attempt: 2, EVMBlockHash: wb("block"), EVMStateRoot: wb("state"),
			Misses: []possession.MissCertificate{fxMisses()[1], fxMisses()[0]}}, recs[3].data, w("witness")},
		{"op 7", 7, ControlContext{}, nil, [32]byte{}},
	} {
		_, err := EncodeVRControl(fxRootNetwork, chain, ValidatorRegistry, 5, 900, c.op, c.ctx, c.data, c.wh)
		if err == nil {
			b.fail("control %s accepted", c.name)
		}
		b.add(c.name, "control.encode", map[string]any{"op": c.op}, map[string]any{"ok": false, "error": err.Error()})
	}
	pr, _ := ProjectRejectResult(recs[3].data)
	b.add("RejectResult projection", "control.project", map[string]any{"data": Hexb(recs[3].data)},
		map[string]any{"records": []any{map[string]any{"kind": pr[0][0], "data": Hexb(pr[0][1].([]byte))}, map[string]any{"kind": pr[1][0], "data": Hexb(pr[1][1].([]byte))}}})
	pm, err := ProjectRejectResultMissed(recs[3].data, recordcodec.PoPMissed{Deadline: 14_096, MissedBitmap: 0b10000})
	if err != nil || len(pm) != 3 {
		b.fail("RejectResult projection with misses: %v", err)
	} else {
		var rs []any
		for _, x := range pm {
			rs = append(rs, map[string]any{"kind": x[0], "data": Hexb(x[1].([]byte))})
		}
		b.add("RejectResult projection with certified misses", "control.project", map[string]any{"data": Hexb(recs[3].data), "deadline": Dec(14_096),
			"missedBitmap": 0b10000}, map[string]any{"records": rs})
	}
	genPoPMissEncodings(b, rid)

	// --- candidate v6, handoff messages, Freeze v5 ---
	genHandoffEncodings(b, rid)
	return b.out, b.err
}

func mustOversize() []byte {
	b, _ := vrword.EncodeABI(rootregistry.ChangePayloadTypes[rootregistry.KindSetModule], []any{fxModule, w("code"), make([]byte, rootregistry.MaxChangePayload-128+1)})
	return b
}

func memberJSON(m Member) map[string]any {
	return map[string]any{"id": m.ID, "generation": m.Generation, "weight": m.Weight, "rawWeight": m.RawWeight, "rootNodeWord": Hexw(m.RootNodeWord),
		"rootKeyHash": Hexw(m.RootKeyHash), "evmNodeWord": Hexw(m.EVMNodeWord), "evmKeyHash": Hexw(m.EVMKeyHash), "payee": hexa(m.Payee),
		"exposureDigest": Hexw(m.ExposureDigest)}
}

func regJSON(r vrregistration.Registration) map[string]any {
	return map[string]any{"rootNodeId": r.RootNodeID, "rootKey": Hexb(r.RootKey), "evmNodeId": r.EVMNodeID, "evmKey": Hexb(r.EVMKey),
		"payee": hexa(r.Payee), "nonce": r.Nonce}
}

// fxUCT is n UCT in base units.
func fxUCT(n int64) *big.Int {
	return new(big.Int).Mul(big.NewInt(n), new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))
}

func abiJSON(vals []any) []any {
	out := make([]any, len(vals))
	for i, v := range vals {
		switch x := v.(type) {
		case [20]byte:
			out[i] = hexa(x)
		case vrword.Word:
			out[i] = Hexw(x)
		case []byte:
			out[i] = Hexb(x)
		case uint64:
			out[i] = Dec(x)
		case *big.Int:
			out[i] = x.String()
		default:
			out[i] = x
		}
	}
	return out
}

// fxSupport is a support commitment by member id's root key (test key 2*id).
func fxSupport(id uint64, rule, release vrword.Word) rulesupport.SupportCommitment {
	sid := vrword.U64(id)
	kh := keccak(pubOf(genKey(int(2 * id))))
	ref := Member{ID: id, Generation: 1, RootNodeWord: keccak([]byte(fmt.Sprintf("root-%d", id))), RootKeyHash: kh, EVMNodeWord: keccak([]byte(fmt.Sprintf("evm-%d", id))),
		EVMKeyHash: keccak(pubOf(genKey(int(2*id + 1)))), Payee: [20]byte{byte(id)}}.BindingRef()
	c := rulesupport.SupportCommitment{Network: fxRootNetwork, StakingID: sid[:], Generation: 1, RootKeyHash: kh[:], BindingRef: ref[:], RuleID: rule[:], ReleaseDigest: release[:]}
	msg, err := c.SignedBytes()
	if err != nil {
		panic(err)
	}
	c.Sig, err = signerOf(genKey(int(2 * id))).SignBytes(msg)
	if err != nil {
		panic(err)
	}
	return c
}

func genHandoffEncodings(b *vb, rid vrword.Word) {
	ids := []assignment.Identity{}
	for i := 1; i <= 4; i++ {
		r := fxRegistration(i, 0)
		sid := vrword.U64(uint64(i))
		exp := PoaExposureDigest(fxNetwork, fxChainID, ValidatorRegistry, rid, uint64(i))
		ids = append(ids, assignment.Identity{StakingID: sid[:], Generation: 1, RootNodeID: r.RootNodeID, RootKey: r.RootKey, EVMNodeID: r.EVMNodeID,
			EVMKey: r.EVMKey, Weight: 1, RawWeight: 1, OperatorPayee: r.Payee[:], ExposureDigest: exp[:]})
	}
	limits := mustChange(rootregistry.KindCommitteeLimits, uint64(4), uint64(4), uint64(7))
	sched := mustChange(rootregistry.KindScheduleActivation, RuleID("vr-handoff-v2"), w("release-1.2.0"), uint64(12), uint64(1_700_100_000), "release 1.2.0")
	rc := []rootregistry.RegistryChange{{ID: 3, Kind: uint64(rootregistry.KindCommitteeLimits), Payload: limits, Verdict: 0}, {ID: 9, Kind: uint64(rootregistry.KindScheduleActivation), Payload: sched, Verdict: uint64(rootregistry.VerdictPastCutoff)}}
	c := rootregistry.CandidateV6{Version: rootregistry.CandidateV6Version, Kind: assignment.KindPrimary, Network: fxRootNetwork, Predecessor: wb("pred-body"), Attempt: 1,
		OldShardEpoch: 4, OldActiveHash: wb("old-active"), Assignment: mustCBOR(fxPDR(2, 8, 5, 40, 4)), Identities: ids, SourceRef: rid[:], RegistryChanges: rc}
	for _, i := range ids {
		c.RootMembers = append(c.RootMembers, epochtrust.RootMember{NodeID: i.RootNodeID, Key: i.RootKey, Weight: 1})
		c.Bindings = append(c.Bindings, epochtrust.Binding{RootNodeID: i.RootNodeID, EVMNodeID: i.EVMNodeID})
	}
	enc, err := c.Encode()
	if err != nil {
		b.fail("candidate v6: %v", err)
		return
	}
	if back, err := rootregistry.DecodeCandidateV6(enc); err != nil || len(back.RegistryChanges) != 2 {
		b.fail("candidate v6 round trip: %v", err)
	}
	cdig := sha256.Sum256(enc)
	chd, _ := ChangesDigestOf(rc)
	// independent check: the unsigned candidate's PoPs (field 10) is the empty CBOR array 0x80 and Changes (field 16) is null 0xf6
	var generic []any
	if err := types.Cbor.Unmarshal(enc, &generic); err != nil || len(generic) != 2 {
		b.fail("candidate generic decode: %v", err)
		return
	}
	fields := generic[1].([]any)
	if pops, ok := fields[9].([]any); !ok || len(pops) != 0 || fields[15] != nil {
		b.fail("candidate v6: PoPs %#v Changes %#v", fields[9], fields[15])
	}
	b.add("candidate v6 unsigned", "handoff.candidateV6", map[string]any{"sourceRef": Hexw(rid), "registryChanges": rcJSON(rc)},
		map[string]any{"bytes": Hexb(enc), "digest": Hexb(cdig[:]), "rejectedBitmap": rootregistry.RejectedBitmap(rc), "changesDigest": Hexw(chd),
			"popsField": "0x80 (empty array)", "changesField": "0xf6 (null)"})
	nullPoPs, _ := types.Cbor.Marshal([]any{rootregistry.CandidateDomain, c}) // c.PoPs is nil here: the non-canonical null form
	if _, err := rootregistry.DecodeCandidateV6(nullPoPs); err == nil || bytes.Equal(nullPoPs, enc) {
		b.fail("candidate with null PoPs accepted")
	}
	b.add("candidate v6 with PoPs null refused", "handoff.candidateV6", map[string]any{"bytes": Hexb(nullPoPs)}, map[string]any{"ok": false, "error": "non-canonical encoding"})
	for name, f := range map[string]func(*rootregistry.CandidateV6){
		"v5 version":      func(x *rootregistry.CandidateV6) { x.Version = 5 },
		"empty SourceRef": func(x *rootregistry.CandidateV6) { x.SourceRef = nil },
		"carried Changes": func(x *rootregistry.CandidateV6) { x.Changes = []assignment.Change{{Kind: 1, Payload: []byte{1}}} },
		"ModuleAction entry": func(x *rootregistry.CandidateV6) {
			x.RegistryChanges = []rootregistry.RegistryChange{{ID: 1, Kind: 2, Payload: limits}}
		},
		"descending ids": func(x *rootregistry.CandidateV6) { x.RegistryChanges = []rootregistry.RegistryChange{rc[1], rc[0]} },
		"rejected EVM-side": func(x *rootregistry.CandidateV6) {
			x.RegistryChanges = []rootregistry.RegistryChange{{ID: 3, Kind: 4, Payload: limits, Verdict: 1}}
		},
		"two CommitteeLimits": func(x *rootregistry.CandidateV6) {
			x.RegistryChanges = []rootregistry.RegistryChange{{ID: 3, Kind: 4, Payload: limits}, {ID: 4, Kind: 4, Payload: limits}}
		},
		"verdict 16 (EVM-only)": func(x *rootregistry.CandidateV6) {
			x.RegistryChanges = []rootregistry.RegistryChange{{ID: 9, Kind: 9, Payload: sched, Verdict: 16}}
		},
	} {
		x := c
		f(&x)
		_, err := x.Encode()
		if err == nil {
			b.fail("candidate %s accepted", name)
		}
		b.add("candidate v6 "+name, "handoff.candidateV6", map[string]any{"mutation": name}, map[string]any{"ok": false, "error": err.Error()})
	}

	src := handoffview.Source{ResultID: rid[:], EVMBlockHash: wb("evm-block"), EVMBlockNumber: 812, CertRootRound: 4400, OutputCommit: wb("commit")}
	in := handoffview.Intent{Version: handoffview.IntentVersion, Network: fxRootNetwork, Genesis: wb("genesis"), PredecessorBodyID: wb("pred-body"), Attempt: 1,
		AnchorRound: handoffview.AnchorRound(4400, 4390), Source: src, Candidate: enc}
	ie, err := in.Encode()
	if err != nil {
		b.fail("intent: %v", err)
		return
	}
	idg := sha256.Sum256(ie)
	b.add("intent", "handoff.intent", map[string]any{"anchorRound": in.AnchorRound, "attemptOpenRound": 4390, "certRootRound": 4400, "candidate": Hexb(enc)},
		map[string]any{"bytes": Hexb(ie), "intentDigest": Hexb(idg[:]), "earliestActivation": handoffview.EarliestActivation(in.AnchorRound)})
	order := handoffview.AssemblerOrder(idg, []string{fxNodeID(2), fxNodeID(4), fxNodeID(6), fxNodeID(8), fxNodeID(10)})
	b.add("assembler order n=5", "handoff.assemblerOrder", map[string]any{"intentDigest": Hexb(idg[:]), "incumbents": []string{fxNodeID(2), fxNodeID(4), fxNodeID(6), fxNodeID(8), fxNodeID(10)}},
		map[string]any{"order": order, "assemblerOfSlot7": handoffview.Assembler(order, 7)})
	// the assembled candidate (here the unsigned one stands in; PoP bytes are verified, not compared)
	asm := handoffview.Assembly{IntentDigest: idg[:], Slot: 2, Candidate: enc}
	asb, _ := asm.SignedBytes()
	asm.Sig, _ = signerOf(genKey(2)).SignBytes(asb)
	if possession.VerifySignature(pubOf(genKey(2)), asm.Sig, asb) != nil {
		b.fail("assembly signature")
	}
	b.add("assembly", "handoff.assembly", map[string]any{"intentDigest": Hexb(idg[:]), "slot": 2, "candidate": Hexb(enc), "signerKey": Hexb(pubOf(genKey(2)))},
		map[string]any{"signedBytes": Hexb(asb), "sig": Hexb(asm.Sig), "bytes": Hexb(mustCBOR(asm))})
	scs := []rulesupport.SupportCommitment{fxSupport(1, RuleID("vr-handoff-v2"), w("release-1.2.0"))}
	scm, _ := scs[0].SignedBytes()
	scd, _ := scs[0].Digest()
	b.add("support commitment", "handoff.supportCommitment", map[string]any{"network": fxRootNetwork, "stakingId": Hexb(scs[0].StakingID), "generation": 1,
		"rootKeyHash": Hexb(scs[0].RootKeyHash), "ruleId": Hexb(scs[0].RuleID), "releaseDigest": Hexb(scs[0].ReleaseDigest)},
		map[string]any{"signedBytes": Hexb(scm), "sig": Hexb(scs[0].Sig), "digest": Hexb(scd[:])})
	rsd, _ := handoffview.RuleSupportDigest(scs)
	rse, _ := handoffview.RuleSupportDigest([]rulesupport.SupportCommitment{})
	b.add("rule support digest one rule", "handoff.ruleSupportDigest", map[string]any{"commitments": 1}, map[string]any{"digest": Hexb(rsd[:])})
	b.add("rule support digest empty", "handoff.ruleSupportDigest", map[string]any{"commitments": 0}, map[string]any{"digest": Hexb(rse[:])})
	var readiness []handoffview.Readiness
	body := w("successor-body")
	for i := 1; i <= 4; i++ {
		cs := []rulesupport.SupportCommitment{fxSupport(uint64(i), RuleID("vr-handoff-v2"), w("release-1.2.0"))}
		d, _ := handoffview.RuleSupportDigest(cs)
		rctx := q3format.ReceiptContext{Network: fxRootNetwork, Genesis: w("genesis"), Predecessor: w("pred-body"), Attempt: 1, CandidateDigest: cdig,
			BodyID: body, Config: w("q3-config")}
		rcpt, err := q3format.SignReceipt(rctx, ids[i-1].RootNodeID, signerOf(genKey(2*i)))
		if err != nil {
			b.fail("receipt: %v", err)
		}
		rset, err := handoffview.EncodeReadinessReceipt(rcpt)
		if err != nil {
			b.fail("receipt set: %v", err)
		}
		r := handoffview.Readiness{IntentDigest: idg[:], Slot: 2, CandidateDigest: cdig[:], BodyID: body[:], RuleSupportDigest: d[:], Commitments: cs,
			Receipt: rset, TrustBaseSig: []byte(fmt.Sprintf("trust-base-sig-%d", i))}
		if i == 1 {
			b.add("readiness receipt (singleton q3format receipt set)", "handoff.receipt", map[string]any{"network": rctx.Network, "genesis": Hexw(rctx.Genesis),
				"predecessor": Hexw(rctx.Predecessor), "attempt": rctx.Attempt, "candidateDigest": Hexw(rctx.CandidateDigest), "bodyId": Hexw(rctx.BodyID),
				"config": Hexw(rctx.Config), "nodeId": rcpt.NodeID, "signerKey": Hexb(pubOf(genKey(2)))},
				map[string]any{"message": Hexb(rctx.Message(rcpt.NodeID)), "signature": Hexb(rcpt.Signature), "receipt": Hexb(rset)})
		}
		env, err := r.EnvelopeBytes()
		if err != nil {
			b.fail("readiness: %v", err)
		}
		r.EnvelopeSig, _ = signerOf(genKey(2 * i)).SignBytes(env)
		readiness = append(readiness, r)
		if i == 1 {
			b.add("readiness envelope", "handoff.readiness", map[string]any{"intentDigest": Hexb(idg[:]), "slot": 2, "candidateDigest": Hexb(cdig[:]),
				"bodyId": Hexw(body), "ruleSupportDigest": Hexb(d[:]), "trustBaseSig": Hexb(r.TrustBaseSig), "signerKey": Hexb(pubOf(genKey(2)))},
				map[string]any{"envelopeBytes": Hexb(env), "envelopeSig": Hexb(r.EnvelopeSig), "bytes": Hexb(mustEnc(r.Encode()))})
			nr := r
			nr.Commitments = nil
			raw := mustCBOR(nr)
			if _, err := handoffview.DecodeReadiness(raw); err == nil {
				b.fail("readiness with null commitments accepted")
			}
			b.add("readiness with commitments null refused", "handoff.readiness", map[string]any{"bytes": Hexb(raw)}, map[string]any{"ok": false})
		}
	}
	var succIDs []string
	for _, i := range ids {
		succIDs = append(succIDs, i.RootNodeID)
	}
	cert := handoffview.ViewCertificate{Assembly: asm, Readiness: readiness}
	if err := cert.CheckShape(succIDs, body[:]); err != nil {
		b.fail("certificate: %v", err)
	}
	b.add("view certificate", "handoff.certificate", map[string]any{"successors": succIDs}, map[string]any{"bytes": Hexb(mustEnc(cert.Encode())), "ok": true})
	for name, f := range map[string]func(*handoffview.ViewCertificate){
		"three readiness for four": func(c *handoffview.ViewCertificate) { c.Readiness = c.Readiness[:3] },
		"readiness of another slot": func(c *handoffview.ViewCertificate) {
			r := c.Readiness[1]
			r.Slot = 3
			c.Readiness = append([]handoffview.Readiness{c.Readiness[0], r}, c.Readiness[2:]...)
		},
		"readiness of another body": func(c *handoffview.ViewCertificate) {
			r := c.Readiness[1]
			r.BodyID = wb("x")
			c.Readiness = append([]handoffview.Readiness{c.Readiness[0], r}, c.Readiness[2:]...)
		},
		"receipt of another member": func(c *handoffview.ViewCertificate) {
			r := c.Readiness[1]
			r.Receipt = c.Readiness[0].Receipt
			c.Readiness = append([]handoffview.Readiness{c.Readiness[0], r}, c.Readiness[2:]...)
		},
		"receipt set of two": func(c *handoffview.ViewCertificate) {
			r0, _ := handoffview.ReadinessReceipt(c.Readiness[0].Receipt, succIDs[0])
			r1, _ := handoffview.ReadinessReceipt(c.Readiness[1].Receipt, succIDs[1])
			two, _ := q3format.EncodeReceipts([]q3format.Receipt{r0, r1})
			r := c.Readiness[0]
			r.Receipt = two
			c.Readiness = append([]handoffview.Readiness{r}, c.Readiness[1:]...)
		},
		"rule support digest wrong": func(c *handoffview.ViewCertificate) {
			r := c.Readiness[2]
			r.RuleSupportDigest = rse[:]
			c.Readiness = append(append([]handoffview.Readiness{}, c.Readiness[:2]...), append([]handoffview.Readiness{r}, c.Readiness[3:]...)...)
		},
	} {
		x := handoffview.ViewCertificate{Assembly: cert.Assembly, Readiness: append([]handoffview.Readiness{}, cert.Readiness...)}
		f(&x)
		err := x.CheckShape(succIDs, body[:])
		if err == nil {
			b.fail("certificate %s accepted", name)
		}
		b.add("view certificate "+name, "handoff.certificate", map[string]any{"mutation": name}, map[string]any{"ok": false, "error": err.Error()})
	}
	ref, _ := fxSupport(3, RuleID("vr-handoff-v2"), w("release-1.2.0")).Digest()
	kr := func(id uint64) handoffview.Readiness {
		cs := []rulesupport.SupportCommitment{fxSupport(id, RuleID("vr-handoff-v2"), w("release-1.2.0"))}
		d, _ := handoffview.RuleSupportDigest(cs)
		r := handoffview.Readiness{IntentDigest: idg[:], Slot: 2, CandidateDigest: cdig[:], BodyID: body[:], RuleSupportDigest: d[:], Commitments: cs,
			Receipt: []byte{}, TrustBaseSig: []byte(fmt.Sprintf("k-trust-base-sig-%d", id))}
		env, _ := r.EnvelopeBytes()
		r.EnvelopeSig, _ = signerOf(genKey(int(2 * id))).SignBytes(env)
		return r
	}
	fz := handoffview.FreezeV5{Candidate: enc, Certificate: cert, RuleSupport: handoffview.RuleSupportEvidence{Refs: [][]byte{ref[:]}, Fresh: []rulesupport.SupportCommitment{fxSupport(5, RuleID("vr-handoff-v2"), w("release-1.2.0"))},
		KReadiness: []handoffview.Readiness{kr(6), kr(7)}}, Witness: []byte("witness-bytes")}
	fze, err := fz.Encode()
	if err != nil {
		b.fail("freeze: %v", err)
	}
	if back, err := handoffview.DecodeFreezeV5(fze); err != nil || len(back.RuleSupport.KReadiness) != 2 {
		b.fail("freeze round trip: %v", err)
	}
	b.add("freeze v5", "handoff.freezeV5", map[string]any{"refs": 1, "fresh": 1, "kReadiness": []int{6, 7}}, map[string]any{"bytes": Hexb(fze), "witnessHash": Hexb(func() []byte { h := sha256.Sum256(fz.Witness); return h[:] }())})
	for _, m := range []struct {
		name string
		ks   []handoffview.Readiness
	}{{"K readiness descending", []handoffview.Readiness{kr(7), kr(6)}}, {"K readiness duplicate", []handoffview.Readiness{kr(6), kr(6)}},
		{"K readiness without commitments", func() []handoffview.Readiness {
			r := kr(6)
			r.Commitments = []rulesupport.SupportCommitment{}
			return []handoffview.Readiness{r}
		}()}} {
		x := fz
		x.RuleSupport.KReadiness = m.ks
		_, err := x.Encode()
		if err == nil {
			b.fail("freeze %s accepted", m.name)
		}
		b.add("freeze v5 "+m.name, "handoff.freezeV5", map[string]any{"mutation": m.name}, map[string]any{"ok": false, "error": err.Error()})
	}
	nullRefs, _ := types.Cbor.Marshal([]any{handoffview.FreezeDomain, uint64(handoffview.FreezeVersion), handoffview.FreezeV5{Candidate: enc, Certificate: cert.Canonical(), Witness: []byte("w")}})
	if _, err := handoffview.DecodeFreezeV5(nullRefs); err == nil {
		b.fail("freeze with null lists accepted")
	}
	b.add("freeze v5 with null evidence lists refused", "handoff.freezeV5", map[string]any{"bytes": Hexb(nullRefs)}, map[string]any{"ok": false})
	bo := backoff.HandoffBackoff{Level: 3, Epoch: 5, Attempt: 2, N: 4, Intent: idg[:], LastView: 6, Prepared: true}
	boe, _ := bo.Encode()
	bod, _ := bo.Digest()
	b.add("backoff state", "handoff.backoffState", map[string]any{"level": 3, "epoch": 5, "attempt": 2, "n": 4, "intent": Hexb(idg[:]), "lastView": 6, "prepared": true, "settled": false},
		map[string]any{"bytes": Hexb(boe), "digest": Hexb(bod[:])})
}

func rcJSON(rc []rootregistry.RegistryChange) []any {
	var out []any
	for _, c := range rc {
		out = append(out, map[string]any{"id": c.ID, "kind": c.Kind, "payload": Hexb(c.Payload), "verdict": c.Verdict})
	}
	return out
}

type nodeIDText struct {
	name  string
	text  string
	valid bool
}

// nodeIDTexts are the node ID vectors (VR's NodeId.valid): peer IDs as go-libp2p writes them, and texts VR refuses.
func nodeIDTexts() []nodeIDText {
	seed := vrword.Keccak([]byte("unicity.vr.schema.ed25519"))
	ed := ed25519.NewKeyFromSeed(seed[:])
	edPub, err := libp2pcrypto.UnmarshalEd25519PublicKey(ed.Public().(ed25519.PublicKey))
	if err != nil {
		panic(err)
	}
	edID, err := peer.IDFromPublicKey(edPub)
	if err != nil {
		panic(err)
	}
	valid := fxNodeID(1)
	id, err := peer.Decode(valid)
	if err != nil {
		panic(err)
	}
	raw := []byte(id)
	encode := func(b []byte) string { return peer.ID(b).String() }
	uncompressedType := slices.Clone(raw)
	uncompressedType[6] = 4
	otherType := slices.Clone(raw)
	otherType[3] = 3
	shortKey := append(slices.Clone(raw[:5]), 0x20)
	shortKey[1] = 0x24
	shortKey = append(shortKey, raw[7:]...)
	changed := []byte(valid)
	changed[3] = map[bool]byte{true: 'A', false: 'B'}[changed[3] != 'A']
	return []nodeIDText{
		{"secp256k1 (02)", peerIDOf(genKey(2000)), true},
		{"Ed25519", edID.String(), false},
		{"secp256k1 (03)", firstWithPrefix(3), true},
		{"secp256k1 (02) second", firstWithPrefix(2), true},
		{"fixture", valid, true},
		{"CIDv1 text of a secp256k1 peer ID", peer.ToCid(id).String(), false},
		{"key prefix 04", encode(uncompressedType), false},
		{"key type 3", encode(otherType), false},
		{"32-byte key", encode(shortKey), false},
		{"one character of the key type changed", string(changed), false},
		{"one character more", valid + "1", false},
		{"one character less", valid[:52], false},
		{"0 is not base58", valid[:52] + "0", false},
		{"two leading zero bytes", "1" + valid[:52], false},
		{"name", "n1", false},
		{"empty", "", false},
		{"largest value", strings.Repeat("z", 53), false},
		{"smallest value", strings.Repeat("1", 53), false},
	}
}

// firstWithPrefix is the peer ID of the first fixture network key from 3000 on whose compressed key starts with prefix.
func firstWithPrefix(prefix byte) string {
	for i := 3000; ; i++ {
		if k := genKey(i); pubOf(k)[0] == prefix {
			return peerIDOf(k)
		}
	}
}
