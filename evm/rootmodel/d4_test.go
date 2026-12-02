package evmroot

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	base "github.com/unicitynetwork/bft-go-base/types"
)

type d4Fixture struct {
	body     epochtrust.TrustBaseBodyV2
	record   handoffstate.OrderedHandoffRecord
	snapshot handoffstate.FullSnapshot
	old      handoffmodel.D4TrustBase
	keys     map[string]ed25519.PrivateKey
}

func fixture(t *testing.T) d4Fixture {
	t.Helper()
	ws := d3Assignment()
	w, _ := ws.TotalWeight()
	pred := bytes.Repeat([]byte{0x11}, 32)
	prefreeze := handoffstate.D4PreFreezeSummary(3, pred, 1, 9, bytes.Repeat([]byte{0x88}, 32), bytes.Repeat([]byte{0x99}, 32))
	candidateContext := handoffstate.D4CandidateContextHash(3, pred, 1, bytes.Repeat([]byte{0xaa}, 32), 12)
	body := epochtrust.TrustBaseBodyV2{Version: 2, NetworkID: 3, Epoch: 8, EarliestActivation: 12, Members: ws, RootThreshold: epochtrust.RootQuorumThreshold(w), StateSummary: prefreeze, ChangeRecordHash: candidateContext, PredecessorHash: pred}
	id := body.Identity()
	r := handoffstate.OrderedHandoffRecord{Network: 3, Epoch: 7, Attempt: 1, OrderedRound: 10, ActivationRound: 13, PredecessorBodyID: pred, FrozenID: bytes.Repeat([]byte{0x44}, 32), NextBodyID: id[:], SuccessorTRHash: bytes.Repeat([]byte{0x55}, 32), Kind: "commit"}
	ctl := handoffstate.ControlState{Network: 3, Epoch: 7, Attempt: 1, OrderedRound: 10, PredecessorBodyID: pred, Phase: "committed", RecordBytes: r.Bytes(), PreviousDigest: bytes.Repeat([]byte{0x66}, 32)}
	shard := handoffstate.ShardSnapshot{Partition: 1, InputRecord: []byte("IR-H"), TechnicalRecord: []byte("TR-H"), LastCR: []byte("old-last-cr"), PendingConfig: []byte("cfg-next"), FeeStats: []byte("fees")}
	shard.Root = shard.CalculatedRoot()
	shard2 := handoffstate.ShardSnapshot{Partition: 2, InputRecord: []byte("IR-2"), TechnicalRecord: []byte("TR-2"), LastCR: []byte("last-2")}
	shard2.Root = shard2.CalculatedRoot()
	shard3 := handoffstate.ShardSnapshot{Partition: 3, InputRecord: []byte("IR-3"), TechnicalRecord: []byte("TR-3"), LastCR: []byte("last-3")}
	shard3.Root = shard3.CalculatedRoot()
	s := handoffstate.FullSnapshot{Control: ctl, Shards: []handoffstate.ShardSnapshot{shard, shard2, shard3}}
	old, keys := handoffmodel.D4FixtureTrustBase(7, map[string]uint64{"a": 1, "b": 1, "c": 1, "d": 1})
	return d4Fixture{body, r, s, old, keys}
}

func TestD4_FirstV2GenesisUsesWP1Predecessor(t *testing.T) {
	oldHash := bytes.Repeat([]byte{0x71}, 32)
	link, err := epochtrust.FirstV2PredecessorHash(epochtrust.V1Anchor{Version: 1, NetworkID: 3, Epoch: 1, HashIncludingSigs: oldHash})
	if err != nil {
		t.Fatal(err)
	}
	members := d3Assignment()
	weight, _ := members.TotalWeight()
	body := epochtrust.TrustBaseBodyV2{Version: 2, NetworkID: 3, Epoch: 2, EarliestActivation: 7,
		Members: members, RootThreshold: epochtrust.RootQuorumThreshold(weight), PredecessorHash: link}
	id := body.Identity()
	record := handoffstate.OrderedHandoffRecord{Network: 3, Epoch: 1, OrderedRound: 4, ActivationRound: 7,
		PredecessorBodyID: oldHash, NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32),
		SuccessorTRHash: bytes.Repeat([]byte{3}, 32), Kind: "commit"}
	v := handoffmodel.VerifiedHandoff{Record: record}
	g, err := handoffmodel.DeriveEpochGenesis(v, body)
	if err != nil || g.Start != 7 || g.Epoch != 2 {
		t.Fatalf("first v2 body must derive G at A*: G=%+v err=%v", g, err)
	}
	v.Record.PredecessorBodyID = nil
	if _, err := handoffmodel.DeriveEpochGenesis(v, body); !errors.Is(err, handoffmodel.ErrD4Anchor) {
		t.Fatalf("missing v1 predecessor must fail: %v", err)
	}
}
func (f d4Fixture) proof(t *testing.T, c uint64) handoffmodel.HandoffProof {
	t.Helper()
	root, e := f.snapshot.Root()
	if e != nil {
		t.Fatal(e)
	}
	path, e := f.snapshot.ControlPath()
	if e != nil {
		t.Fatal(e)
	}
	qc := handoffmodel.D4QC{Vote: handoffmodel.D4VoteInfo{Round: c + 1, Epoch: 7, ParentRound: c, Timestamp: 1700000000, CurrentRoot: bytes.Clone(root)}, Seal: handoffmodel.D4Seal{Commit: handoffmodel.D4LedgerCommitInfo{Network: 3, Round: c, Epoch: 7, Timestamp: 1699999999, Root: bytes.Clone(root)}}}
	handoffmodel.D4SignQC(&qc, f.keys, "a", "b", "c")
	record := f.record
	record.NextBodyID = bytes.Clone(record.NextBodyID)
	record.FrozenID = bytes.Clone(record.FrozenID)
	record.PredecessorBodyID = bytes.Clone(record.PredecessorBodyID)
	record.SuccessorTRHash = bytes.Clone(record.SuccessorTRHash)
	return handoffmodel.HandoffProof{Profile: handoffstate.D4Profile, Record: record, Control: f.snapshot.Control, ControlPath: path, CommitQC: qc, Snapshot: f.snapshot}
}
func mustVerified(t *testing.T, p handoffmodel.HandoffProof, old handoffmodel.D4TrustBase) handoffmodel.VerifiedHandoff {
	t.Helper()
	v, e := handoffmodel.VerifyHandoff(p, old)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func assertIs(t *testing.T, e, target error) {
	t.Helper()
	if !errors.Is(e, target) {
		t.Fatalf("got %v, want %v", e, target)
	}
}

func TestD4_SuffixPayloadRefused(t *testing.T) {
	f := fixture(t)
	parent := &D4BranchState{Control: &f.snapshot.Control, Shards: f.snapshot.Shards, PendingWork: [][]byte{[]byte("deferred")}}
	kinds := []string{"shard_success", "shard_repeat", "shard_no_quorum", "shard_timeout", "evm_tx", "governance_tx", "prepare", "freeze", "commit", "abort", "unknown"}
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			p := D4Proposal{Epoch: 7, Round: 11, PayloadKind: kind}
			assertIs(t, CanVoteOldSuffix(parent, p), handoffmodel.ErrD4Suffix)
			assertIs(t, func() error { _, e := RecoverOldSuffix(parent, p); return e }(), handoffmodel.ErrD4Suffix)
		})
	}
	mutations := []D4Proposal{{ScheduledConfig: true}, {NextEpoch: true}, {TimeoutUpdate: true}, {HiddenMutation: true}, {Payload: []byte{1}}}
	for i, p := range mutations {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			p.Epoch = 7
			p.Round = 11
			assertIs(t, CanVoteOldSuffix(parent, p), handoffmodel.ErrD4Suffix)
		})
	}
	empty, e := ExecuteOldSuffix(parent, D4Proposal{Epoch: 7, Round: 100})
	if e != nil {
		t.Fatal(e)
	}
	if !parent.Equal(empty) {
		t.Fatal("old suffix changed state")
	}
	assertIs(t, CanVoteOldSuffix(nil, D4Proposal{Epoch: 7, Round: 11}), handoffmodel.ErrD4Unready)
}

// Formula/illustrative: enumerates signer weight, not the runtime vote path.
func TestD4_SuffixPayloadNoQC_Formula(t *testing.T) {
	for _, signers := range [][]D4Signer{{{"a", 1, false, ""}, {"b", 1, false, ""}, {"c", 1, false, ""}, {"d", 1, true, ""}}, {{"a", 10, false, ""}, {"b", 6, false, ""}, {"c", 5, false, ""}, {"d", 2, true, ""}, {"e", 1, true, ""}}} {
		var total uint64
		for _, s := range signers {
			total += s.Weight
		}
		q := total*2/3 + 1
		ids := []string{}
		var sum uint64
		for _, s := range signers {
			ids = append(ids, s.ID)
			sum += s.Weight
			if sum >= q {
				break
			}
		}
		if e := PayloadSuffixQCImpossible(signers, ids, q); e != nil {
			t.Fatal(e)
		}
		r, e := ExploreD4Quorums(signers, q)
		if e != nil || r.BothQuorate {
			t.Fatalf("equivocation formed conflicting QCs: %+v %v", r, e)
		}
		lock := signers[0]
		if !lock.Vote("H") {
			t.Fatal("honest vote refused")
		}
		restarted := lock.Restart()
		if restarted.Vote("abort") {
			t.Fatal("restart lost honest lock")
		}
	}
}
func TestD4_LeaderCPlus2Crash(t *testing.T) {
	f := fixture(t)
	progress := D4OldProgress{Order: 10, Start: 13, Live: true}
	// Leader 12 crashes before aggregating QC(11); old timeouts cross A*.
	for _, round := range []uint64{12, 13, 14, 15} {
		if e := progress.Timeout(round); e != nil {
			t.Fatal(e)
		}
	}
	progress.Live = false
	assertIs(t, progress.DeliverProof(), handoffmodel.ErrD4Proof)
	if progress.NewMayBootstrap() {
		t.Fatal("new quorum started without old proof")
	}
	progress.Live = true
	if e := progress.CertifyEmpty(15); e != nil {
		t.Fatal(e)
	}
	if e := progress.CertifyEmpty(16); e != nil {
		t.Fatal(e)
	}
	c := progress.Seal
	if c != 15 || progress.Timeouts[len(progress.Timeouts)-1] < progress.Start {
		t.Fatal("later pair did not commit suffix")
	}
	if e := progress.DeliverProof(); e != nil {
		t.Fatal(e)
	}
	progress.Live = false
	if !progress.NewMayBootstrap() {
		t.Fatal("new quorum still needs old signatures after proof")
	}
	p := f.proof(t, c)
	v := mustVerified(t, p, f.old)
	g, e := handoffmodel.DeriveEpochGenesis(v, f.body)
	if e != nil {
		t.Fatal(e)
	}
	if g.Start != 13 || v.CommitSealRound <= 13 {
		t.Fatal("late proof moved fixed start")
	}
	b := handoffmodel.D4Bootstrap{}
	newTB, _ := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	if e = b.Install(v, g, f.snapshot, newTB); e != nil {
		t.Fatal(e)
	}
	if e = b.Vote(13, b.HighestQC); e != nil {
		t.Fatal(e)
	}
	if e := b.Commit(b.HighestQC, handoffmodel.D4QC{}); !errors.Is(e, handoffmodel.ErrD4CommitAnchor) {
		t.Fatal(e)
	}
}
func TestD4_DeterministicGenesis(t *testing.T) {
	f := fixture(t)
	p10 := f.proof(t, 10)
	p100 := f.proof(t, 100)
	v10 := mustVerified(t, p10, f.old)
	v100 := mustVerified(t, p100, f.old)
	g10, e := handoffmodel.DeriveEpochGenesis(v10, f.body)
	if e != nil {
		t.Fatal(e)
	}
	g100, e := handoffmodel.DeriveEpochGenesis(v100, f.body)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(g10.Bytes(), g100.Bytes()) || !bytes.Equal(g10.ID(), g100.ID()) {
		t.Fatal("proof c changed genesis")
	}
	p100.CommitQC.Signatures = map[string][]byte{}
	handoffmodel.D4SignQC(&p100.CommitQC, f.keys, "b", "c", "d")
	v100 = mustVerified(t, p100, f.old)
	g100, e = handoffmodel.DeriveEpochGenesis(v100, f.body)
	if e != nil || !bytes.Equal(g10.ID(), g100.ID()) {
		t.Fatal("signer subset changed genesis")
	}
	bad := p10
	bad.Snapshot.Shards = append([]handoffstate.ShardSnapshot(nil), p10.Snapshot.Shards...)
	bad.Snapshot.Shards[0].Root = bytes.Repeat([]byte{0x99}, 32)
	assertIs(t, func() error { _, e := handoffmodel.VerifyHandoff(bad, f.old); return e }(), handoffstate.ErrD4Snapshot)
}

func TestD4_DeterministicGenesisInputOrdering(t *testing.T) {
	f := fixture(t)
	extra := handoffstate.ShardSnapshot{Partition: 4, InputRecord: []byte("IR-4"), TechnicalRecord: []byte("TR-4"), LastCR: []byte("last-4")}
	extra.Root = extra.CalculatedRoot()
	f.snapshot.Shards = append(f.snapshot.Shards, extra)
	p1 := f.proof(t, 10)
	v1 := mustVerified(t, p1, f.old)
	g1, e := handoffmodel.DeriveEpochGenesis(v1, f.body)
	if e != nil {
		t.Fatal(e)
	}
	f.snapshot.Shards[0], f.snapshot.Shards[1] = f.snapshot.Shards[1], f.snapshot.Shards[0]
	p2 := f.proof(t, 100)
	v2 := mustVerified(t, p2, f.old)
	g2, e := handoffmodel.DeriveEpochGenesis(v2, f.body)
	if e != nil || !bytes.Equal(g1.Bytes(), g2.Bytes()) || !bytes.Equal(g1.ID(), g2.ID()) {
		t.Fatal("input order or seal round changed genesis", e)
	}
}
func TestD4_NewBootstrapTimeout(t *testing.T) {
	f := fixture(t)
	p := f.proof(t, 100)
	v := mustVerified(t, p, f.old)
	g, _ := handoffmodel.DeriveEpochGenesis(v, f.body)
	b := handoffmodel.D4Bootstrap{}
	newTB, newKeys := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	if e := b.Install(v, g, f.snapshot, newTB); e != nil {
		t.Fatal(e)
	}
	anchor := b.HighestQC
	if anchor.Round != 12 {
		t.Fatal(anchor)
	}
	tc := handoffmodel.D4TimeoutCertificate{Epoch: 8, Round: 13, HighQC: anchor}
	handoffmodel.D4SignTC(&tc, newKeys, "n1", "n2", "n3")
	if e := b.ApplyTC(tc); e != nil {
		t.Fatal(e)
	}
	head := handoffmodel.D4RecoveryHead{Parent: anchor, Proof: &p, Snapshot: &f.snapshot}
	if e := head.Verify(f.old, newTB, g); e != nil {
		t.Fatal(e)
	}
	tc.HighQC.GenesisID = bytes.Repeat([]byte{0}, 32)
	assertIs(t, tc.Verify(newTB, g), handoffmodel.ErrD4Anchor)
	leader, e := handoffmodel.D4FallbackLeader(g, []string{"n4", "n2", "n1", "n3"}, 13)
	if e != nil || leader != "n1" {
		t.Fatal("fallback leader not canonical", leader, e)
	}
	if e := b.Vote(13, anchor); e != nil {
		t.Fatal(e)
	}
	restart := b.Restart()
	assertIs(t, restart.Vote(13, anchor), handoffmodel.ErrD4Epoch)
	assertIs(t, restart.Commit(anchor, handoffmodel.D4QC{}), handoffmodel.ErrD4CommitAnchor)
	newQC := handoffmodel.D4QC{Vote: handoffmodel.D4VoteInfo{Round: 14, Epoch: 8, ParentRound: 13, Timestamp: 1700000001, CurrentRoot: g.Root}}
	handoffmodel.D4SignQC(&newQC, newKeys, "n1", "n2", "n3")
	ordinary := handoffmodel.D4Parent{Kind: handoffmodel.D4OrdinaryParent, Epoch: 8, Round: 14, QC: &newQC}
	if e := restart.Vote(15, ordinary); e != nil {
		t.Fatal(e)
	}
	childQC := handoffmodel.D4QC{Vote: handoffmodel.D4VoteInfo{Round: 15, Epoch: 8, ParentRound: 14, Timestamp: 1700000002, CurrentRoot: g.Root}, Seal: handoffmodel.D4Seal{Commit: handoffmodel.D4LedgerCommitInfo{Network: 3, Round: 14, Epoch: 8, Timestamp: 1700000001, Root: g.Root}}}
	handoffmodel.D4SignQC(&childQC, newKeys, "n1", "n2", "n3")
	if e := restart.Commit(ordinary, childQC); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(restart.Committed, []uint64{14}) {
		t.Fatal(restart.Committed)
	}
	assertIs(t, restart.Vote(16, anchor), handoffmodel.ErrD4Anchor)
}

func TestD4_NewEpochLockRejectsOlderCertifiedParent(t *testing.T) {
	f := fixture(t)
	v := mustVerified(t, f.proof(t, 100), f.old)
	g, _ := handoffmodel.DeriveEpochGenesis(v, f.body)
	newTB, keys := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	b := handoffmodel.D4Bootstrap{}
	if e := b.Install(v, g, f.snapshot, newTB); e != nil {
		t.Fatal(e)
	}
	if e := b.Vote(13, b.HighestQC); e != nil {
		t.Fatal(e)
	}
	qc14 := handoffmodel.D4QC{Vote: handoffmodel.D4VoteInfo{Round: 14, Epoch: 8, ParentRound: 13, Timestamp: 1700000001, CurrentRoot: g.Root}}
	handoffmodel.D4SignQC(&qc14, keys, "n1", "n2", "n3")
	if e := b.Vote(15, handoffmodel.D4Parent{Kind: handoffmodel.D4OrdinaryParent, Epoch: 8, Round: 14, QC: &qc14}); e != nil {
		t.Fatal(e)
	}
	qc13 := handoffmodel.D4QC{Vote: handoffmodel.D4VoteInfo{Round: 13, Epoch: 8, ParentRound: 12, Timestamp: 1700000000, CurrentRoot: g.Root}}
	handoffmodel.D4SignQC(&qc13, keys, "n1", "n2", "n3")
	stale := handoffmodel.D4Parent{Kind: handoffmodel.D4OrdinaryParent, Epoch: 8, Round: 13, QC: &qc13}
	assertIs(t, b.CanVote(16, stale), handoffmodel.ErrD4Proof)
	restarted := b.Restart()
	assertIs(t, restarted.CanVote(16, stale), handoffmodel.ErrD4Proof)
}

func TestD4_TCIntervalRejectsWrongRoundAndEpoch(t *testing.T) {
	f := fixture(t)
	v := mustVerified(t, f.proof(t, 10), f.old)
	g, _ := handoffmodel.DeriveEpochGenesis(v, f.body)
	newTB, keys := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	anchor := handoffmodel.D4Parent{Kind: handoffmodel.D4AnchorParent, GenesisID: g.ID(), Epoch: 8, Round: 12}
	for _, name := range []string{"before_start", "wrong_highqc_epoch"} {
		t.Run(name, func(t *testing.T) {
			tc := handoffmodel.D4TimeoutCertificate{Epoch: 8, Round: 13, HighQC: anchor}
			if name == "before_start" {
				tc.Round = 12
			} else {
				tc.HighQC.Epoch = 7
			}
			handoffmodel.D4SignTC(&tc, keys, "n1", "n2", "n3")
			assertIs(t, tc.Verify(newTB, g), handoffmodel.ErrD4Epoch)
		})
	}
}
func TestD4_ConsumerEpochAndRound(t *testing.T) {
	f := fixture(t)
	v := mustVerified(t, f.proof(t, 100), f.old)
	for _, name := range []string{"shard", "ureth", "SealRegistry"} {
		t.Run(name, func(t *testing.T) {
			terminal := D4ShardUC{Shard: 1, Position: D4Position{7, 100}, Root: v.Root, InputRecord: []byte("IR-H"), SignerEpoch: 7, Valid: true}
			c := D4Consumer{OrderedRound: 10, Current: &terminal, History: []D4ShardUC{terminal}}
			old := terminal
			old.Position.Round = 101
			assertIs(t, c.Accept(old), handoffmodel.ErrD4Unready)
			if c.TimeoutCount != 0 || c.RevertCount != 0 {
				t.Fatal("unclassified repeat triggered side effect")
			}
			c.Install(v)
			assertIs(t, c.Accept(old), handoffmodel.ErrD4TerminalRepeat)
			c.Ready = true
			newUC := D4ShardUC{Shard: 1, Position: D4Position{8, 13}, Root: bytes.Repeat([]byte{0x91}, 32), InputRecord: []byte("IR-H"), ParentIR: []byte("IR-H"), SignerEpoch: 8, Valid: true}
			wrongParent := newUC
			wrongParent.ParentIR = []byte("other")
			assertIs(t, c.Accept(wrongParent), handoffmodel.ErrD4Proof)
			if e := c.Accept(newUC); e != nil {
				t.Fatal(e)
			}
			outOfOrder := newUC
			outOfOrder.Position.Round = 12
			assertIs(t, c.Accept(outOfOrder), handoffmodel.ErrD4Epoch)
			c = c.Restart()
			assertIs(t, c.Accept(old), handoffmodel.ErrD4TerminalRepeat)
			if c.Current.Position != newUC.Position {
				t.Fatal("old UC replaced new")
			}
		})
	}
}

func TestD4_PositionLexicographic(t *testing.T) {
	if !(D4Position{7, 100}).Less(D4Position{8, 13}) || (D4Position{8, 13}).Less(D4Position{7, 100}) || !(D4Position{8, 13}).Less(D4Position{8, 14}) {
		t.Fatal("epoch-qualified root order was lost")
	}
}
func TestD4_ProofNegatives(t *testing.T) {
	f := fixture(t)
	cases := map[string]struct {
		mut  func(*handoffmodel.HandoffProof)
		want error
	}{"record": {func(p *handoffmodel.HandoffProof) { p.Record.Attempt++ }, handoffmodel.ErrD4Record}, "ordered_round": {func(p *handoffmodel.HandoffProof) { p.Record.OrderedRound++ }, handoffmodel.ErrD4Record}, "body": {func(p *handoffmodel.HandoffProof) { p.Record.NextBodyID[0] ^= 1 }, handoffmodel.ErrD4Record}, "network": {func(p *handoffmodel.HandoffProof) { p.Record.Network++ }, handoffmodel.ErrD4Record}, "path_key": {func(p *handoffmodel.HandoffProof) { p.ControlPath.Partition = 1 }, handoffstate.ErrD4Control}, "path_item_key": {func(p *handoffmodel.HandoffProof) { p.ControlPath.HashSteps[0].Key = handoffstate.D4ControlPartition }, handoffstate.ErrD4Control}, "missing_leaf": {func(p *handoffmodel.HandoffProof) { p.ControlPath = nil }, handoffstate.ErrD4Control}, "under_quorum": {func(p *handoffmodel.HandoffProof) { delete(p.CommitQC.Signatures, "c") }, handoffmodel.ErrD4Quorum}, "wrong_epoch": {func(p *handoffmodel.HandoffProof) { p.CommitQC.Vote.Epoch++ }, handoffmodel.ErrD4Proof}, "wrong_parent": {func(p *handoffmodel.HandoffProof) { p.CommitQC.Vote.ParentRound-- }, handoffmodel.ErrD4Proof}, "bad_timestamp": {func(p *handoffmodel.HandoffProof) { p.CommitQC.Vote.Timestamp = 0 }, handoffmodel.ErrD4Proof}, "noncommitting": {func(p *handoffmodel.HandoffProof) { p.CommitQC.Seal.Commit.Round = 0 }, handoffmodel.ErrD4Proof}, "genesis_exemption": {func(p *handoffmodel.HandoffProof) { p.CommitQC.Signatures = nil }, handoffmodel.ErrD4Quorum}, "forged_seal": {func(p *handoffmodel.HandoffProof) { p.CommitQC.Seal.Commit.Root[0] ^= 1 }, handoffmodel.ErrD4Proof}}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := f.proof(t, 10)
			tc.mut(&p)
			_, e := handoffmodel.VerifyHandoff(p, f.old)
			assertIs(t, e, tc.want)
		})
	}
	p := f.proof(t, 10)
	root, _ := f.snapshot.Root()
	qcC := handoffmodel.D4QC{Vote: handoffmodel.D4VoteInfo{Round: 10, Epoch: 7, ParentRound: 9, Timestamp: 1699999999, CurrentRoot: root}}
	handoffmodel.D4SignQC(&qcC, f.keys, "a", "b", "c")
	p.OptionalQC = &qcC
	_ = mustVerified(t, p, f.old)
	qcC.Signatures["a"][0] ^= 1
	_, e := handoffmodel.VerifyHandoff(p, f.old)
	assertIs(t, e, handoffmodel.ErrD4Proof)
	badTB := f.old
	badTB.Members = append(append([]handoffmodel.D4Member(nil), f.old.Members...), f.old.Members[0])
	_, e = handoffmodel.VerifyHandoff(f.proof(t, 10), badTB)
	assertIs(t, e, handoffmodel.ErrD4Proof)
}

func TestD4_ProofRootBindingSignedWrongRoots(t *testing.T) {
	f := fixture(t)
	for _, name := range []string{"both_roots", "seal_root_only", "vote_root_only"} {
		t.Run(name, func(t *testing.T) {
			p := f.proof(t, 10)
			wrong := bytes.Repeat([]byte{0xee}, 32)
			if name != "vote_root_only" {
				p.CommitQC.Seal.Commit.Root = wrong
			}
			if name != "seal_root_only" {
				p.CommitQC.Vote.CurrentRoot = bytes.Clone(wrong)
			}
			handoffmodel.D4SignQC(&p.CommitQC, f.keys, "a", "b", "c")
			if e := p.CommitQC.Verify(f.old); e != nil {
				t.Fatal("wrong-root QC must still be validly signed", e)
			}
			_, e := handoffmodel.VerifyHandoff(p, f.old)
			assertIs(t, e, handoffmodel.ErrD4Proof)
		})
	}
}

func TestD4_PreInstallOldUCOrder(t *testing.T) {
	current := D4ShardUC{Shard: 1, Position: D4Position{7, 10}, InputRecord: []byte("IR"), SignerEpoch: 7, Valid: true}
	for _, round := range []uint64{9, 10} {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			c := D4Consumer{Current: &current}
			stale := current
			stale.Position.Round = round
			assertIs(t, c.Accept(stale), handoffmodel.ErrD4Epoch)
			if c.Current.Position != current.Position || len(c.History) != 0 || c.TimeoutCount != 0 || c.RevertCount != 0 {
				t.Fatal("stale UC changed pre-install consumer")
			}
		})
	}
}

func TestD4_FinalizeRefusesMissingAndForgedProof(t *testing.T) {
	f := fixture(t)
	h := &handoffmodel.Handoff{Phase: handoffmodel.PhaseCommitted, Record: f.record}
	assertIs(t, h.Finalize(handoffmodel.HandoffProof{}, f.old), handoffmodel.ErrD4Proof)
	forged := f.proof(t, 10)
	forged.CommitQC.Signatures["a"][0] ^= 1
	assertIs(t, h.Finalize(forged, f.old), handoffmodel.ErrD4Proof)
	if h.Verified != nil {
		t.Fatal("forged finality installed")
	}
	if e := h.Finalize(f.proof(t, 10), f.old); e != nil {
		t.Fatal(e)
	}
	g, e := handoffmodel.DeriveEpochGenesis(*h.Verified, f.body)
	if e != nil {
		t.Fatal(e)
	}
	if e := h.Activate(g, f.snapshot); e != nil || h.Phase != handoffmodel.PhaseActivated {
		t.Fatal("verified checkpoint did not activate", e)
	}
}
func TestD4_MintedLateSuffixUC(t *testing.T) {
	f := fixture(t)
	v := mustVerified(t, f.proof(t, 10), f.old)
	for _, consumer := range []string{"shard", "ureth", "SealRegistry"} {
		t.Run(consumer, func(t *testing.T) {
			ordinary := D4Consumer{OrderedRound: 10, Current: &D4ShardUC{Shard: 1, Position: D4Position{7, 7}, InputRecord: []byte("IR-H")}}
			if e := ordinary.Accept(D4ShardUC{Shard: 1, Position: D4Position{7, 8}, Root: v.Root, InputRecord: []byte("IR-H"), SignerEpoch: 7, Valid: true}); e != nil || ordinary.TimeoutCount != 1 || ordinary.RevertCount != 1 {
				t.Fatal("ordinary old repeat did not exercise timeout/revert path", e)
			}
			c := D4Consumer{OrderedRound: 10, Current: &D4ShardUC{Shard: 1, Position: D4Position{7, 9}, InputRecord: []byte("IR-H")}}
			for _, round := range []uint64{10, 100, 1000} {
				uc := D4ShardUC{Shard: 1, Position: D4Position{7, round}, Root: v.Root, InputRecord: []byte("IR-H"), SignerEpoch: 7, Valid: true}
				assertIs(t, c.Accept(uc), handoffmodel.ErrD4Unready)
				if c.TimeoutCount != 0 || c.RevertCount != 0 {
					t.Fatal("pre-install terminal repeat caused timeout or revert")
				}
			}
			c.Install(v)
			for _, round := range []uint64{10, 100, 1000} {
				uc := D4ShardUC{Shard: 1, Position: D4Position{7, round}, Root: v.Root, InputRecord: []byte("IR-H"), SignerEpoch: 7, Valid: true}
				assertIs(t, c.Accept(uc), handoffmodel.ErrD4TerminalRepeat)
			}
			c.Ready = true
			c = c.Restart()
			if e := c.Accept(D4ShardUC{Shard: 1, Position: D4Position{8, 13}, Root: bytes.Repeat([]byte{0x91}, 32), InputRecord: []byte("IR-H"), ParentIR: []byte("IR-H"), SignerEpoch: 8, Valid: true}); e != nil {
				t.Fatal(e)
			}
			if c.TimeoutCount != 0 || c.RevertCount != 0 {
				t.Fatal("late suffix caused timeout or revert")
			}
		})
	}
}
func TestD4_DifferentCFixedStart(t *testing.T) {
	f := fixture(t)
	var id []byte
	for _, c := range []uint64{10, 100, 1000} {
		v := mustVerified(t, f.proof(t, c), f.old)
		g, e := handoffmodel.DeriveEpochGenesis(v, f.body)
		if e != nil {
			t.Fatal(e)
		}
		if g.Start != 13 {
			t.Fatal("proof-dependent floor")
		}
		if id == nil {
			id = g.ID()
		} else if !bytes.Equal(id, g.ID()) {
			t.Fatal("genesis split")
		}
	}
	newTB, _ := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	for _, c := range []uint64{10, 100} {
		v := mustVerified(t, f.proof(t, c), f.old)
		g, _ := handoffmodel.DeriveEpochGenesis(v, f.body)
		b := handoffmodel.D4Bootstrap{}
		if e := b.Install(v, g, f.snapshot, newTB); e != nil {
			t.Fatal(e)
		}
		if e := b.Vote(13, b.HighestQC); e != nil || b.LastVoted != 13 {
			t.Fatal("split new validators chased old c", e)
		}
	}
}

func TestD4_OldSuffixProofCannotAuthorizeOrdinaryInterval(t *testing.T) {
	f := fixture(t)
	p := f.proof(t, 100)
	_ = mustVerified(t, p, f.old)
	assertIs(t, handoffmodel.D4VerifyOrdinaryQC(p.CommitQC, f.old, 1, 13), handoffmodel.ErrD4Epoch)
}
func TestD4_NextEpochCarryOver(t *testing.T) {
	s := D4DeferredShard{IR: []byte("ir"), TR: []byte("tr"), LastCR: []byte("last"), PendingConfig: []byte("next"), ActiveConfig: []byte("old"), FeeStats: []byte("fee"), IREpoch: 7, TREpoch: 8}
	before := s
	if e := s.NewEpochBlock(); e != nil {
		t.Fatal(e)
	}
	if s.IREpoch != 8 || string(s.ActiveConfig) != "next" || s.Changed || string(s.IR) != "ir" || string(s.TR) != "tr" || string(s.LastCR) != "last" || !bytes.Equal(s.FeeStats, append(before.FeeStats, 1)) {
		t.Fatal("nextEpoch carry-over mismatch")
	}
	again := s
	s.NewEpochBlock()
	if !reflect.DeepEqual(s, again) {
		t.Fatal("replay double-applied")
	}
	s.PayloadCertification([]byte("ir2"))
	if !s.Changed {
		t.Fatal("subsequent certification not changed")
	}
}
func TestD4_PayloadBearingRecoveredSuffix(t *testing.T) {
	f := fixture(t)
	parent := &D4BranchState{Control: &f.snapshot.Control, Shards: f.snapshot.Shards}
	_, e := RecoverOldSuffix(parent, D4Proposal{Epoch: 7, Round: 11, PayloadKind: "evm_tx"})
	assertIs(t, e, handoffmodel.ErrD4Suffix)
}
func TestD4_MissingForgedControl(t *testing.T) {
	f := fixture(t)
	p := f.proof(t, 10)
	p.Control.RecordBytes = []byte("forged")
	_, e := handoffmodel.VerifyHandoff(p, f.old)
	assertIs(t, e, handoffmodel.ErrD4Record)
	p = f.proof(t, 10)
	p.Snapshot.Control = handoffstate.ControlState{}
	_, e = handoffmodel.VerifyHandoff(p, f.old)
	assertIs(t, e, handoffstate.ErrD4Snapshot)
}
func TestD4_AnchorCommitRefused(t *testing.T) {
	f := fixture(t)
	v := mustVerified(t, f.proof(t, 10), f.old)
	g, _ := handoffmodel.DeriveEpochGenesis(v, f.body)
	b := handoffmodel.D4Bootstrap{}
	newTB, _ := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	b.Install(v, g, f.snapshot, newTB)
	assertIs(t, b.Commit(b.HighestQC, handoffmodel.D4QC{}), handoffmodel.ErrD4CommitAnchor)
}

func TestD4_AnchorVoteSealNoncommitting(t *testing.T) {
	f := fixture(t)
	v := mustVerified(t, f.proof(t, 10), f.old)
	g, _ := handoffmodel.DeriveEpochGenesis(v, f.body)
	newTB, keys := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	b := handoffmodel.D4Bootstrap{}
	if e := b.Install(v, g, f.snapshot, newTB); e != nil {
		t.Fatal(e)
	}
	anchor := b.HighestQC
	qc, e := b.BuildVoteQC(13, anchor, g.Root, 1700000001)
	if e != nil {
		t.Fatal(e)
	}
	if qc.Seal.Commit.Round != 0 || len(qc.Seal.Commit.Root) != 0 {
		t.Fatal("vote at A* claims an anchor commit")
	}
	handoffmodel.D4SignQC(&qc, keys, "n1", "n2", "n3")
	if e := qc.Verify(newTB); e != nil {
		t.Fatal(e)
	}
	assertIs(t, b.Commit(anchor, qc), handoffmodel.ErrD4CommitAnchor)
}

// Formula/illustrative: epoch flags stand in for historical UC signatures.
func TestD4_MixedHistoricalLastCR_Illustrative(t *testing.T) {
	ucs := []D4HistoricalUC{{Epoch: 6, Shard: 1, ValidForEpoch: 6}, {Epoch: 7, Shard: 2, ValidForEpoch: 7}}
	if e := VerifyHistoricalLastCR(ucs, map[uint64]bool{6: true, 7: true, 8: true}, 8); e != nil {
		t.Fatal(e)
	}
	assertIs(t, VerifyHistoricalLastCR(ucs, map[uint64]bool{8: true}, 8), handoffmodel.ErrD4Proof)
}

// Formula/illustrative: durations are model event times, not runtime latency.
func TestD4_PauseMeasurement_Illustrative(t *testing.T) {
	normal := D4PauseMeasurement{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second, 6 * time.Second}
	crash := D4PauseMeasurement{time.Second, 4 * time.Second, 5 * time.Second, 7 * time.Second, 8 * time.Second, 9 * time.Second}
	for _, m := range []D4PauseMeasurement{normal, crash} {
		if !m.Valid() || m.Pause() <= 0 {
			t.Fatal(m)
		}
	}
}

// Formula/illustrative: replicas are constructed to probe the history checker.
func TestD4_CommittedHistoryInvariant_Illustrative(t *testing.T) {
	f := fixture(t)
	state := D4BranchState{Control: &f.snapshot.Control, Shards: f.snapshot.Shards}
	root, _ := f.snapshot.Root()
	a := D4Committed{Position: D4Position{7, 10}, Root: root, State: state, RecordID: f.record.ID()}
	replicas := []D4Replica{{ID: "a", Committed: []D4Committed{a}}, {ID: "b", Committed: []D4Committed{a}}}
	if e := ExploreCommittedHistories(replicas); e != nil {
		t.Fatal(e)
	}
	bad := a
	bad.Root = bytes.Repeat([]byte{0xee}, 32)
	replicas[1].Committed[0] = bad
	if e := ExploreCommittedHistories(replicas); e == nil {
		t.Fatal("different committed histories accepted")
	}
}

func TestD4_ExplorerGuardInvariants(t *testing.T) {
	f := fixture(t)
	v := mustVerified(t, f.proof(t, 100), f.old)
	g, e := handoffmodel.DeriveEpochGenesis(v, f.body)
	if e != nil {
		t.Fatal(e)
	}
	newTB, _ := handoffmodel.D4FixtureTrustBase(8, map[string]uint64{"n1": 1, "n2": 1, "n3": 1, "n4": 1})
	parent := D4BranchState{Control: &f.snapshot.Control, Shards: f.snapshot.Shards}
	if e := ExploreD4GuardInvariants(parent, v, g, newTB); e != nil {
		t.Fatal(e)
	}
}
func TestD4_VectorsMatchGolden(t *testing.T) {
	data, e := os.ReadFile("testdata/d4-vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var v D4VectorSet
	if e = json.Unmarshal(data, &v); e != nil {
		t.Fatal(e)
	}
	if v.Version != 2 || !reflect.DeepEqual(v.TraceCoverage, D4TraceNames()) || v.Crypto.Profile != 2 || v.Crypto.Scope != "model-crypto-only (Ed25519); runtime secp256k1 vectors are separate" || v.Crypto.ControlPartition != "ffffffff" {
		t.Fatal("v2 vector coverage mismatch")
	}
	for _, s := range []string{v.Crypto.RecordID, v.Crypto.ControlDigest, v.Crypto.Root, v.Crypto.VoteInfoHash, v.Crypto.GenesisID} {
		b, e := hex.DecodeString(s)
		if e != nil || len(b) != 32 {
			t.Fatalf("bad vector digest %q", s)
		}
	}
	if len(v.Crypto.Signatures) != 3 || len(v.Crypto.Path) == 0 {
		t.Fatal("missing real proof bytes")
	}
	f := fixture(t)
	p := f.proof(t, 10)
	verified := mustVerified(t, p, f.old)
	g, err := handoffmodel.DeriveEpochGenesis(verified, f.body)
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string][]byte{
		"record_cbor": p.Record.Bytes(), "record_id": p.Record.ID(),
		"control_cbor": p.Control.Bytes(), "control_digest": p.Control.Digest(),
		"shard_root": p.Snapshot.Shards[0].Root, "root": verified.Root,
		"vote_info_cbor": p.CommitQC.Vote.Bytes(), "vote_info_hash": p.CommitQC.Vote.Hash(),
		"ledger_commit_info_cbor": p.CommitQC.Seal.Commit.Bytes(p.CommitQC.Seal.PreviousHash), "seal_cbor": p.CommitQC.Seal.Bytes(),
		"genesis_cbor": g.Bytes(), "genesis_id": g.ID(),
		"pre_freeze_summary":     handoffstate.D4PreFreezeSummary(3, f.record.PredecessorBodyID, 1, 9, bytes.Repeat([]byte{0x88}, 32), bytes.Repeat([]byte{0x99}, 32)),
		"candidate_context_hash": handoffstate.D4CandidateContextHash(3, f.record.PredecessorBodyID, 1, bytes.Repeat([]byte{0xaa}, 32), 12),
	}
	encoded, _ := json.Marshal(v.Crypto)
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for name, want := range checks {
		var got string
		if err := json.Unmarshal(fields[name], &got); err != nil {
			t.Fatal(err)
		}
		if got != hex.EncodeToString(want) {
			t.Fatalf("independent %s differs", name)
		}
	}
	for id, sig := range v.Crypto.Signatures {
		if sig != hex.EncodeToString(p.CommitQC.Signatures[id]) {
			t.Fatalf("signature %s differs", id)
		}
	}
	if len(v.Crypto.Path) != 2 || len(p.ControlPath.HashSteps) != 2 {
		t.Fatal("control path must have two independent steps")
	}
	for i, key := range []string{"00000003", "00000002"} {
		if v.Crypto.Path[i].Key != key || v.Crypto.Path[i].Hash != hex.EncodeToString(p.ControlPath.HashSteps[i].Hash) {
			t.Fatal("independent control path differs at step", i)
		}
	}
}

func TestD4_QCBytesMatchRootTypes(t *testing.T) {
	f := fixture(t)
	p := f.proof(t, 10)
	round := &drctypes.RoundInfo{Version: 1, RoundNumber: p.CommitQC.Vote.Round, Epoch: p.CommitQC.Vote.Epoch, Timestamp: p.CommitQC.Vote.Timestamp, ParentRoundNumber: p.CommitQC.Vote.ParentRound, CurrentRootHash: p.CommitQC.Vote.CurrentRoot}
	roundBytes, e := round.MarshalCBOR()
	if e != nil || !bytes.Equal(roundBytes, p.CommitQC.Vote.Bytes()) {
		t.Fatal("model VoteInfo differs from root RoundInfo CBOR", e)
	}
	roundHash, e := round.Hash(crypto.SHA256)
	if e != nil || !bytes.Equal(roundHash, p.CommitQC.Vote.Hash()) {
		t.Fatal("model VoteInfo hash differs", e)
	}
	l := p.CommitQC.Seal.Commit
	seal := &base.UnicitySeal{Version: 1, NetworkID: base.NetworkID(l.Network), RootChainRoundNumber: l.Round, Epoch: l.Epoch, Timestamp: l.Timestamp, PreviousHash: p.CommitQC.Seal.PreviousHash, Hash: l.Root}
	sealBytes, e := seal.SigBytes()
	if e != nil || !bytes.Equal(sealBytes, p.CommitQC.Seal.Bytes()) {
		t.Fatal("model seal signed bytes differ from UnicitySeal", e)
	}
}
func TestD4_ReservedControlNotShard(t *testing.T) {
	f := fixture(t)
	f.snapshot.Shards = append(f.snapshot.Shards, handoffstate.ShardSnapshot{Partition: handoffstate.D4ControlPartition, Root: bytes.Repeat([]byte{1}, 32)})
	_, e := f.snapshot.Root()
	assertIs(t, e, handoffstate.ErrD4Snapshot)
	_ = base.PartitionID(1)
}

// InstallEpochBundle projects the successor body with NewTrustBase, which sums stakes unchecked; the weight caps are
// enforced earlier, by the Validate inside DeriveEpochGenesis. This pins that order: an over-cap body never derives a
// genesis, so it cannot reach the projection.
func TestD4_DeriveEpochGenesisValidatesWeightsBeforeProjection(t *testing.T) {
	oldHash := bytes.Repeat([]byte{0x71}, 32)
	link, err := epochtrust.FirstV2PredecessorHash(epochtrust.V1Anchor{Version: 1, NetworkID: 3, Epoch: 1, HashIncludingSigs: oldHash})
	if err != nil {
		t.Fatal(err)
	}
	members := d3Assignment()
	members[0].Weight = epochtrust.MaxMemberWeight + 1
	body := epochtrust.TrustBaseBodyV2{Version: 2, NetworkID: 3, Epoch: 2, EarliestActivation: 7,
		Members: members, RootThreshold: 1, PredecessorHash: link}
	id := body.Identity()
	record := handoffstate.OrderedHandoffRecord{Network: 3, Epoch: 1, OrderedRound: 4, ActivationRound: 7,
		PredecessorBodyID: oldHash, NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32),
		SuccessorTRHash: bytes.Repeat([]byte{3}, 32), Kind: "commit"}
	if _, err := handoffmodel.DeriveEpochGenesis(handoffmodel.VerifiedHandoff{Record: record}, body); !errors.Is(err, handoffmodel.ErrD4Anchor) {
		t.Fatalf("an over-cap member weight must be refused before projection: %v", err)
	}
}
