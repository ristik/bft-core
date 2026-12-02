package evmroot

import (
	"bytes"
	"os"
	"testing"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
)

func TestD6_NoGlobalSupplyClaim(t *testing.T) {
	if GlobalSupplyObservable {
		t.Fatal("the model claims a globally observable Execution-layer supply")
	}
}

func TestD6_AnyAgeCertificateAdmission(t *testing.T) {
	end := func(v uint64) *uint64 { return &v }
	open := CertEpoch{Start: 500, Admitted: true}
	closed := CertEpoch{Start: 10, End: end(20), Admitted: true}
	for _, tc := range []struct {
		name         string
		cert, origin uint64
		ready        bool
		e            CertEpoch
		want         bool
	}{
		{"a very old certificate of the current epoch", 500, 10_000_000, true, open, true},
		{"a very old certificate of a closed historical epoch", 15, 10_000_000, true, closed, true},
		{"r = start", 10, 1000, true, closed, true},
		{"r = end - 1", 19, 1000, true, closed, true},
		{"r = end", 20, 1000, true, closed, false},
		{"r = O", 1000, 1000, true, open, true},
		{"r = O + 1", 1001, 1000, true, open, false},
		{"r before the epoch's start", 9, 1000, true, closed, false},
		{"no usable origin", 15, 1000, false, closed, false},
		{"epoch not admitted", 15, 1000, true, CertEpoch{Start: 10, End: end(20)}, false},
	} {
		if got := AdmitCertificate(tc.cert, tc.origin, tc.ready, tc.e); got.Admitted != tc.want || (!got.Admitted && got.Reason == "") {
			t.Fatalf("%s: %+v", tc.name, got)
		}
	}
	// Each refusal is isolated: changing only the named input flips the verdict.
	base := AdmitCertificate(15, 1000, true, closed)
	if !base.Admitted {
		t.Fatal(base)
	}
	if AdmitCertificate(15, 1000, false, closed).Admitted || AdmitCertificate(15, 1000, true, CertEpoch{Start: 10, End: end(20)}).Admitted ||
		AdmitCertificate(15, 14, true, closed).Admitted || AdmitCertificate(15, 1000, true, CertEpoch{Start: 16, End: end(20), Admitted: true}).Admitted ||
		AdmitCertificate(15, 1000, true, CertEpoch{Start: 10, End: end(15), Admitted: true}).Admitted {
		t.Fatal("an isolated mutation did not change the verdict")
	}
}

// Retirement and evidence obligations never prune certificate trust: a certificate of an epoch whose validators all retired still verifies.
func TestD6_RetirementDoesNotPruneCertificateTrust(t *testing.T) {
	end := uint64(20)
	if !AdmitCertificate(15, 1_000_000, true, CertEpoch{Start: 10, End: &end, Admitted: true}).Admitted {
		t.Fatal("a certificate of a long-retired epoch was refused")
	}
}

func TestD6_CheckpointFreshnessDerivedAndStrict(t *testing.T) {
	// A policy WITHOUT an enforced real-time floor is Unsupported — the
	// round-count arithmetic on its own asserts nothing.
	roundsOnly := FreshnessPolicy{DeltaHoldRounds: 20_000, DeltaEvRounds: 8_000, MinRoundPeriodSeconds: 6, ChurnMarginSeconds: 3_600, AcquireLatencySeconds: 1_800}
	if roundsOnly.Supported() || roundsOnly.Valid() {
		t.Fatal("a policy with no enforced real-time floor was treated as supported/valid")
	}
	if roundsOnly.MaxCheckpointStalenessSeconds() != 0 || roundsOnly.MinRealTimeProtectionSeconds() != 0 {
		t.Fatal("an unsupported policy produced a nonzero staleness/protection")
	}

	// With an enforced wall-clock floor the limit is derived from THAT.
	fp := roundsOnly
	fp.EnforcedRealTimeFloorSeconds = 100_000
	if !fp.Supported() || !fp.Valid() {
		t.Fatalf("a supported, well-formed policy was rejected: valid=%v", fp.Valid())
	}
	prot := fp.MinRealTimeProtectionSeconds()
	stale := fp.MaxCheckpointStalenessSeconds()
	if prot != 100_000 || stale == 0 || stale >= prot {
		t.Fatalf("staleness limit %d not strictly < enforced protection %d", stale, prot)
	}

	// A zero per-round estimate (below the one-second unit of the advisory
	// estimate) states nothing — rejected.
	tooFast := fp
	tooFast.MinRoundPeriodSeconds = ConsensusMinRoundPeriodSeconds - 1
	if tooFast.Valid() {
		t.Fatal("a zero per-round estimate was accepted")
	}
	// An arbitrarily LARGE per-round estimate inflates the advisory window
	// without any stronger guarantee — also rejected.
	tooSlow := fp
	tooSlow.MinRoundPeriodSeconds = MaxObservedRoundPeriodSeconds + 1
	if tooSlow.Valid() {
		t.Fatalf("a per-round estimate %d > MaxObserved %d was accepted",
			tooSlow.MinRoundPeriodSeconds, MaxObservedRoundPeriodSeconds)
	}
	// The advisory number and the enforced number are reported separately.
	if fp.RoundBasedAdvisorySeconds() == 0 {
		t.Fatal("advisory round-based number went to zero for a sane policy")
	}
	// Acquisition latency with no headroom under the enforced floor: no safe limit.
	noHeadroom := fp
	noHeadroom.AcquireLatencySeconds = fp.EnforcedRealTimeFloorSeconds
	if noHeadroom.Valid() {
		t.Fatal("a policy with no acquisition headroom was accepted")
	}
}

func TestD6_WindowNestingAndKeyRetention(t *testing.T) {
	if !NestingValid(100, 200) || NestingValid(200, 200) || NestingValid(300, 200) {
		t.Fatal("window nesting check wrong")
	}
	if !KeyRetentionRequired(true, false) || !KeyRetentionRequired(false, true) || KeyRetentionRequired(false, false) {
		t.Fatal("key retention check wrong")
	}
}

func TestD6_HistoricalAuthWalksARealChain(t *testing.T) {
	chain := LinkHeaders(400_000, rep(0, 32), 300)
	head := chain[len(chain)-1].Hash()
	subject := chain[0].Hash()

	ok := AuthenticateOldBlock(subject, chain, head)
	if !ok.Authenticated || ok.ConstantSize || ok.HeaderCount != 300 {
		t.Fatalf("valid chain not authenticated: %+v", ok)
	}
	// A shorter distance authenticates with fewer headers — linear, not constant.
	short := LinkHeaders(400_000, rep(0, 32), 30)
	if r := AuthenticateOldBlock(short[0].Hash(), short, short[len(short)-1].Hash()); r.HeaderCount >= ok.HeaderCount {
		t.Fatal("header count did not shrink with distance")
	}
	// Broken linkage: not authenticated.
	broken := append([]Header(nil), chain...)
	broken[150].ParentHash = rep(0xFF, 32)
	if AuthenticateOldBlock(subject, broken, head).Authenticated {
		t.Fatal("a broken hash link authenticated")
	}
	// Wrong trusted head: not authenticated. Retired-key signatures are not
	// part of this path at all.
	if AuthenticateOldBlock(subject, chain, rep(0xAB, 32)).Authenticated {
		t.Fatal("authenticated against the wrong trusted head")
	}
}

func TestD6_MultiShardAnchorRecomputesPaths(t *testing.T) {
	ws := d6Assignment()
	const epoch uint64 = 8
	aid := sha256Bytes([]byte("assignment-8"))
	cfg0 := sha256Bytes([]byte("cfg0"))
	cfg1 := sha256Bytes([]byte("cfg1"))
	z := rep(0, 32)
	s0leaf := sha256Bytes([]byte("s0"))
	s1leaf := sha256Bytes([]byte("s1"))
	s0root := hashNode(s0leaf, z)
	s1root := hashNode(s1leaf, z)
	bl0 := shardAnchorLeaf(7, "0", cfg0, s0root)
	bl1 := shardAnchorLeaf(7, "1", cfg1, s1root)
	rStar := hashNode(bl0, bl1)
	stmt := AnchorSealStatement(rStar, epoch, aid)
	mkSeal := func(signers ...string) AnchorSeal {
		return AnchorSeal{RootStateRoot: rStar, Epoch: epoch, AssignmentID: aid, Weights: ws, Signatures: SignAnchorSeal(stmt, signers)}
	}
	bundle := AnchorBundle{
		Seal: mkSeal("root-a", "root-b", "root-c"), // 21 >= 17
		ShardPaths: []ShardAnchorPath{
			{PartitionID: 7, ShardID: "0", ConfigHash: cfg0, ShardStateRoot: s0root, Path: []PathStep{{Sibling: bl1, Left: false}}},
			{PartitionID: 7, ShardID: "1", ConfigHash: cfg1, ShardStateRoot: s1root, Path: []PathStep{{Sibling: bl0, Left: true}}},
		},
	}
	leaves := []AnchoredLeaf{
		{PartitionID: 7, ShardID: "0", LeafHash: s0leaf, Path: []PathStep{{Sibling: z, Left: false}}},
		{PartitionID: 7, ShardID: "1", LeafHash: s1leaf, Path: []PathStep{{Sibling: z, Left: false}}},
	}
	r := VerifyAnchoredHistory(bundle, leaves)
	if !r.Verified || !r.SealVerifiedOnce || r.ShardPathCount != 2 || r.SealThreshold != 17 {
		t.Fatalf("valid multi-shard anchor rejected: %+v", r)
	}

	// A tampered r* -> the honest signatures no longer verify over it.
	bad := bundle
	bad.Seal.RootStateRoot = rep(0x11, 32)
	if VerifyAnchoredHistory(bad, leaves).Verified {
		t.Fatal("a wrong r* verified")
	}
	// A leaf whose path does not recompute to its shard root.
	badLeaves := append([]AnchoredLeaf(nil), leaves...)
	badLeaves[0].LeafHash = rep(0x22, 32)
	if VerifyAnchoredHistory(bundle, badLeaves).Verified {
		t.Fatal("a bad leaf verified")
	}
	// Seal below the DERIVED threshold (root-e alone, weight 1).
	if VerifyAnchoredHistory(AnchorBundle{Seal: mkSeal("root-e"), ShardPaths: bundle.ShardPaths}, leaves).Verified {
		t.Fatal("a below-threshold seal verified")
	}
	// Unsigned seal with no threshold field to lean on: derived threshold
	// 17, weight 0.
	unsigned := bundle
	unsigned.Seal.Signatures = map[string][]byte{}
	if res := VerifyAnchoredHistory(unsigned, leaves); res.Verified || res.SealThreshold != 17 {
		t.Fatalf("an unsigned zero-weight seal verified: %+v", res)
	}
	// Forged signer: a "root-a" entry actually produced by root-e's key.
	forged := bundle
	forged.Seal.Signatures = map[string][]byte{
		"root-a": ForgeAnchorSignature(stmt, "root-a", "root-e")["root-a"],
		"root-b": bundle.Seal.Signatures["root-b"],
		"root-c": bundle.Seal.Signatures["root-c"],
	}
	if VerifyAnchoredHistory(forged, leaves).Verified {
		t.Fatal("a forged signer entry was counted toward the quorum")
	}
	// Relabelled shard path: partition 7 -> 99, same state root and path.
	// The bound leaf changes, so it no longer folds to r*.
	relabel := AnchorBundle{Seal: bundle.Seal, ShardPaths: []ShardAnchorPath{
		{PartitionID: 99, ShardID: "attacker", ConfigHash: cfg0, ShardStateRoot: s0root, Path: bundle.ShardPaths[0].Path},
		bundle.ShardPaths[1],
	}}
	relabelLeaves := []AnchoredLeaf{{PartitionID: 99, ShardID: "attacker", LeafHash: s0leaf, Path: leaves[0].Path}, leaves[1]}
	if VerifyAnchoredHistory(relabel, relabelLeaves).Verified {
		t.Fatal("a relabelled shard anchor path verified")
	}
	// Missing config hash on a path.
	noCfg := bundle
	noCfg.ShardPaths = append([]ShardAnchorPath(nil), bundle.ShardPaths...)
	noCfg.ShardPaths[0].ConfigHash = nil
	if VerifyAnchoredHistory(noCfg, leaves).Verified {
		t.Fatal("a shard path with no certified config hash verified")
	}
	// Wrong epoch: signatures made for epoch 8, seal claims epoch 9.
	we := bundle
	we.Seal.Epoch = 9
	if VerifyAnchoredHistory(we, leaves).Verified {
		t.Fatal("a seal replayed under the wrong epoch verified")
	}
}

func TestD6_ProofBundleOfflineVerification(t *testing.T) {
	ws := d6Assignment()
	const epoch uint64 = 8
	aid := sha256Bytes([]byte("assignment-8"))
	cfg := sha256Bytes([]byte("cfg"))
	z := rep(0, 32)

	// The subject is a BLOCK HEADER; its ReceiptsRoot is authenticated by
	// SubjectHeader.Hash() == SubjectHash.
	event := sha256Bytes([]byte("event: alice credited 5 UCT"))
	receiptsRoot := hashNode(receiptLeaf(0, 0, event), z)
	header := Header{Number: 900_000, ParentHash: rep(0x11, 32), ReceiptsRoot: receiptsRoot, Payload: []byte("blk")}
	subject := header.Hash()
	sRoot := hashNode(subject, z)
	bl := shardAnchorLeaf(7, "0", cfg, sRoot)
	rStar := hashNode(bl, z)
	stmt := AnchorSealStatement(rStar, epoch, aid)
	anchor := AnchorBundle{
		Seal:       AnchorSeal{RootStateRoot: rStar, Epoch: epoch, AssignmentID: aid, Weights: ws, Signatures: SignAnchorSeal(stmt, []string{"root-a", "root-b", "root-c"})},
		ShardPaths: []ShardAnchorPath{{PartitionID: 7, ShardID: "0", ConfigHash: cfg, ShardStateRoot: sRoot, Path: []PathStep{{Sibling: z, Left: false}}}},
	}
	leaf := AnchoredLeaf{PartitionID: 7, ShardID: "0", LeafHash: subject, Path: []PathStep{{Sibling: z, Left: false}}}
	receipt := &ReceiptClaim{ReceiptDigest: event, TxIndex: 0, LogIndex: 0, Path: []PathStep{{Sibling: z, Left: false}}}

	// The verifier's OWN authenticated trust anchor.
	fresh := FreshnessPolicy{DeltaHoldRounds: 20_000, DeltaEvRounds: 8_000, MinRoundPeriodSeconds: 6,
		ChurnMarginSeconds: 3_600, AcquireLatencySeconds: 1_800, EnforcedRealTimeFloorSeconds: 100_000}
	trust := VerifierTrustAnchor{Network: 1, ChainContext: []byte("ctx"), Epoch: epoch, BodyIdentity: aid,
		Weights: ws, Freshness: fresh, CheckpointAgeSeconds: 10}

	good := ProofBundle{Version: 1, ChainContext: []byte("ctx"), SubjectHash: subject, Mode: AuthLiveCertificate,
		LiveAnchor: &anchor, LiveLeaf: &leaf, SubjectHeader: &header, Receipt: receipt}
	if !good.CarriesEvidence() || !good.OfflineVerify(trust) || !good.SelfContained(trust) {
		t.Fatal("a live bundle whose subject and receipt both verify was rejected")
	}

	// FINDING: a forged event — every other byte kept — must NOT verify.
	forgedEvt := good
	fr := *receipt
	fr.ReceiptDigest = sha256Bytes([]byte("event: attacker credited 100 UCT"))
	forgedEvt.Receipt = &fr
	if !forgedEvt.CarriesEvidence() {
		t.Fatal("forged-event bundle is not structurally complete")
	}
	if forgedEvt.OfflineVerify(trust) {
		t.Fatal("a forged event verified — its digest is not in the authenticated ReceiptsRoot")
	}
	// A right event at the wrong tx/log index also fails.
	wrongIdx := good
	wi := *receipt
	wi.TxIndex = 3
	wrongIdx.Receipt = &wi
	if wrongIdx.OfflineVerify(trust) {
		t.Fatal("a receipt proof at the wrong index verified")
	}
	// A subject header whose Hash() != SubjectHash: ReceiptsRoot unauthenticated.
	badHdr := good
	bh := header
	bh.Payload = []byte("tampered")
	badHdr.SubjectHeader = &bh
	if badHdr.OfflineVerify(trust) {
		t.Fatal("an unauthenticated subject header (Hash != SubjectHash) verified")
	}

	// A fresh one-member ATTACKER assignment + valid attacker signature.
	attWs := epochtrust.WeightSet{d6Member("attacker", 1)}
	attHeader := Header{Number: 900_000, ParentHash: rep(0x22, 32), ReceiptsRoot: receiptsRoot, Payload: []byte("att")}
	attSubject := attHeader.Hash()
	attSRoot := hashNode(attSubject, z)
	attBL := shardAnchorLeaf(7, "0", cfg, attSRoot)
	attRoot := hashNode(attBL, z)
	attAID := sha256Bytes([]byte("attacker-assignment"))
	attStmt := AnchorSealStatement(attRoot, epoch, attAID)
	attAnchor := AnchorBundle{
		Seal:       AnchorSeal{RootStateRoot: attRoot, Epoch: epoch, AssignmentID: attAID, Weights: attWs, Signatures: SignAnchorSeal(attStmt, []string{"attacker"})},
		ShardPaths: []ShardAnchorPath{{PartitionID: 7, ShardID: "0", ConfigHash: cfg, ShardStateRoot: attSRoot, Path: []PathStep{{Sibling: z, Left: false}}}},
	}
	attLeaf := AnchoredLeaf{PartitionID: 7, ShardID: "0", LeafHash: attSubject, Path: []PathStep{{Sibling: z, Left: false}}}
	forged := ProofBundle{Version: 1, ChainContext: []byte("ctx"), SubjectHash: attSubject, Mode: AuthLiveCertificate,
		LiveAnchor: &attAnchor, LiveLeaf: &attLeaf, SubjectHeader: &attHeader, Receipt: receipt}
	if forged.OfflineVerify(trust) {
		t.Fatal("a bundle carrying its own attacker assignment verified against an unrelated trusted checkpoint")
	}
	attAnchor2 := attAnchor
	attAnchor2.Seal.AssignmentID = aid
	forged2 := forged
	forged2.LiveAnchor = &attAnchor2
	if forged2.OfflineVerify(trust) {
		t.Fatal("copying the honest AssignmentID let an attacker-signed seal verify")
	}

	// No anchor / header / receipt: not structurally complete, does not verify.
	naked := ProofBundle{Version: 1, ChainContext: []byte("ctx"), SubjectHash: subject, Mode: AuthLiveCertificate}
	if naked.CarriesEvidence() || naked.OfflineVerify(trust) {
		t.Fatal("a bundle with no evidence passed")
	}
	// Anchor present but seal below threshold: carries evidence, does not verify.
	weakAnchor := anchor
	weakAnchor.Seal.Signatures = SignAnchorSeal(stmt, []string{"root-e"})
	weak := good
	weak.LiveAnchor = &weakAnchor
	if !weak.CarriesEvidence() || weak.OfflineVerify(trust) {
		t.Fatal("a bundle whose seal is below threshold verified offline")
	}
	// Wrong chain context.
	wrongCtx := good
	wrongCtx.ChainContext = []byte("other-chain")
	if wrongCtx.OfflineVerify(trust) {
		t.Fatal("a bundle from a different chain context verified")
	}
	// Wrong epoch relative to the trust anchor.
	wrongEpochTrust := trust
	wrongEpochTrust.Epoch = 9
	if good.OfflineVerify(wrongEpochTrust) {
		t.Fatal("a bundle verified against a trust anchor for a different epoch")
	}
	// Stale / unsupported checkpoint policy.
	staleTrust := trust
	staleTrust.CheckpointAgeSeconds = fresh.MaxCheckpointStalenessSeconds() + 1
	if good.OfflineVerify(staleTrust) {
		t.Fatal("a bundle verified against a stale checkpoint")
	}
	unsupportedTrust := trust
	unsupportedTrust.Freshness.EnforcedRealTimeFloorSeconds = 0
	if good.OfflineVerify(unsupportedTrust) {
		t.Fatal("a bundle verified against an unsupported freshness policy")
	}
	// Leaf that is not the subject.
	otherLeaf := leaf
	otherLeaf.LeafHash = sha256Bytes([]byte("not-subject"))
	mismatch := good
	mismatch.LiveLeaf = &otherLeaf
	if mismatch.OfflineVerify(trust) {
		t.Fatal("a bundle whose anchored leaf is not the subject verified")
	}
}

func TestD6_ShardAnchorLeafFieldBoundaries(t *testing.T) {
	// Moving a byte across the shardID/configHash boundary must change the
	// hash — length-delimited encoding, not bare concatenation.
	a := shardAnchorLeaf(7, "0aa", []byte("bb"), rep(1, 32))
	b := shardAnchorLeaf(7, "0a", []byte("abb"), rep(1, 32))
	if bytes.Equal(a, b) {
		t.Fatal("shardAnchorLeaf is not injective across the shardID/configHash boundary")
	}
}

func TestD6_LockRefreshRealProofs(t *testing.T) {
	tokenID := sha256Bytes([]byte("tok"))
	digest := sha256Bytes([]byte("lock-digest"))
	oldSib := sha256Bytes([]byte("old"))
	freshSib := sha256Bytes([]byte("fresh"))
	oldW := LockWitness{Digest: digest, RootStateRoot: hashNode(digest, oldSib), Path: []PathStep{{Sibling: oldSib}}}
	freshW := LockWitness{Digest: digest, RootStateRoot: hashNode(digest, freshSib), Path: []PathStep{{Sibling: freshSib}}}
	if !oldW.Verify() || !freshW.Verify() {
		t.Fatal("a valid lock witness did not verify")
	}
	idUn, refreshed, valid := RefreshLockWitness(tokenID, digest, oldW, freshW)
	if !valid || !idUn || !refreshed {
		t.Fatalf("refresh with a valid fresh proof failed: valid=%v idUnchanged=%v refreshed=%v", valid, idUn, refreshed)
	}
	// A fresh witness whose path does not recompute.
	brokenFresh := freshW
	brokenFresh.RootStateRoot = rep(0x77, 32)
	if _, _, v := RefreshLockWitness(tokenID, digest, oldW, brokenFresh); v {
		t.Fatal("an invalid fresh witness was accepted")
	}
	// A fresh witness for a different digest.
	other := sha256Bytes([]byte("other"))
	bad := LockWitness{Digest: other, RootStateRoot: hashNode(other, oldSib), Path: []PathStep{{Sibling: oldSib}}}
	if _, _, v := RefreshLockWitness(tokenID, digest, oldW, bad); v {
		t.Fatal("a fresh witness for the wrong digest was accepted")
	}
	// Identity is a pure function of (tokenID, digest).
	if TokenLockIdentity(tokenID, digest) != TokenLockIdentity(tokenID, digest) {
		t.Fatal("token lock identity is not deterministic")
	}
	if TokenLockIdentity(tokenID, digest) == TokenLockIdentity(tokenID, other) {
		t.Fatal("token lock identity does not depend on the digest")
	}
}

func TestD6_CustodySolvencyEquation(t *testing.T) {
	// The case the earlier model missed: L=D=100, P=0, Balance=0. L>=D>=P
	// holds, but Owed()=100 and Balance=0 -> insolvent.
	insolvent := BridgeLedger{L: 100, D: 100, P: 0, Balance: 0}
	if insolvent.Invariants() != true {
		t.Fatal("ordering invariant should still hold")
	}
	if insolvent.Solvent() {
		t.Fatal("a vault owing 100 with a 0 balance was reported solvent")
	}
	solvent := BridgeLedger{L: 100, D: 100, P: 0, Balance: 100}
	if !solvent.Solvent() {
		t.Fatal("a fully-backed vault was reported insolvent")
	}
	// Identity must close: Balance + Shortfall == L - P.
	deficit := BridgeLedger{L: 100, D: 100, P: 0, Balance: 60, Shortfall: 40}
	if deficit.Solvent() {
		t.Fatal("a recorded deficit was reported solvent")
	}
	mismatch := BridgeLedger{L: 100, D: 40, P: 40, Balance: 50, Shortfall: 0}
	if mismatch.Solvent() {
		t.Fatal("an unbalanced identity was reported solvent")
	}
}

func TestD6_CustodyWalkthroughSolventThroughout(t *testing.T) {
	steps := WalkCustody(BridgeLedger{L: 100_000, D: 60_000, P: 55_000, Balance: 45_000}, 10_000)
	if len(steps) != 4 {
		t.Fatalf("got %d steps, want 4", len(steps))
	}
	for _, s := range steps {
		if !s.Solvent {
			t.Fatalf("insolvent at %s: %+v (owed %d)", s.State, s.Ledger, s.Owed)
		}
	}
	final := steps[3]
	if final.State != "paid" || final.Ledger.L != 110_000 || final.Ledger.P != 65_000 || final.Ledger.Balance != 45_000 {
		t.Fatalf("final ledger wrong: %+v", final.Ledger)
	}
}

func TestD6_TokenProfileForbidsSplitMergeMintExt(t *testing.T) {
	p := InitialEnshrinedProfile()
	if !p.Permits("transfer") || !p.Permits("burn") {
		t.Fatal("whole transfer/burn not permitted")
	}
	for _, op := range []string{"split", "merge", "mint_reason_extension"} {
		if p.Permits(op) {
			t.Fatalf("%s permitted in the initial enshrined profile", op)
		}
	}
}

func TestD6_DirectAndSuccinctSameSemanticRelation(t *testing.T) {
	full := RedemptionRelation{BindsNetwork: true, BindsConfig: true, BindsTrustBase: true, BindsNullifier: true, BindsLockRefs: true, BindsReleaseLeaves: true}
	if !SameSemanticRelation(full, full) {
		t.Fatal("identical full relations not recognised as the same")
	}
	weaker := full
	weaker.BindsNullifier = false
	if SameSemanticRelation(full, weaker) {
		t.Fatal("a path that omits the nullifier binding treated as the same relation")
	}
}

func TestD6_VectorsMatchGolden(t *testing.T) {
	const path = "testdata/d6-vectors.json"
	got, err := MarshalD6Vectors(BuildD6Vectors())
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s (run: go run ./evmroot/cmd/d6vectors -update): %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is stale — regenerate with: go run ./evmroot/cmd/d6vectors -update", path)
	}
}
