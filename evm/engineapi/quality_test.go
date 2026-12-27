package engineapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestQualityWireFieldsAreStrictAndBounded(t *testing.T) {
	for _, build := range []bool{false, true} {
		field, wrongField := "qualityProof", "qualityPair"
		base := `{"rootInput":"0x01","b1Update":"0x","records":"0x","witnesses":[],"provenance":"build"}`
		decode := func(raw string) error { return json.Unmarshal([]byte(raw), new(SealCompanion)) }
		if build {
			field, wrongField = wrongField, field
			base = `{"rootInput":"0x01","b1Update":"0x","records":"0x","transitions":[],"pairBinding":"0x01"}`
			decode = func(raw string) error { return json.Unmarshal([]byte(raw), new(SealBuildInput)) }
		}
		add := func(name, value string) string {
			return strings.TrimSuffix(base, "}") + fmt.Sprintf(`,%q:%s}`, name, value)
		}
		t.Run(field, func(t *testing.T) {
			require.NoError(t, decode(base), "legacy route and optional sealed proof")
			if build {
				require.ErrorIs(t, decode(strings.Replace(add(field, `"0x`+strings.Repeat("ab", quality.MinPairBytes)+`"`), `,"pairBinding":"0x01"`, "", 1)), ErrPairBinding)
			}
			for _, n := range []int{quality.MinPairBytes, quality.MaxPairBytes} {
				require.NoError(t, decode(add(field, `"0x`+strings.Repeat("ab", n)+`"`)))
			}
			for _, raw := range []string{
				add(field, `null`), add(field, `"0x"`), add(field, `""`), add(field, `"0x`+strings.Repeat("ab", quality.MinPairBytes-1)+`"`),
				add(field, `"0x`+strings.Repeat("ab", quality.MaxPairBytes+1)+`"`), add(field, `"0x`+strings.Repeat("a", 2*quality.MinPairBytes+1)+`"`),
				add(field, `"0x`+strings.Repeat("z0", quality.MinPairBytes)+`"`), add(field, `"`+strings.Repeat("ab", quality.MinPairBytes+1)+`"`),
				add(wrongField, `"0x`+strings.Repeat("ab", quality.MinPairBytes)+`"`), add("other", "1"), add("rootInput", `"0x01"`),
				strings.Replace(base, `"rootInput":"0x01",`, "", 1), strings.Replace(base, `"records":"0x"`, `"records":null`, 1),
				strings.TrimSuffix(add(field, `"0x`+strings.Repeat("ab", quality.MinPairBytes)+`"`), "}") + fmt.Sprintf(`,%q:"0x%s"}`, field, strings.Repeat("ab", quality.MinPairBytes)),
			} {
				require.Error(t, decode(raw), raw[:min(len(raw), 120)])
			}
		})
	}
	for _, length := range []int{0, quality.MinPairBytes - 1, quality.MaxPairBytes + 1} {
		_, err := json.Marshal(SealBuildInput{QualityPair: make(data, length)})
		require.Error(t, err)
		_, err = json.Marshal(SealCompanion{QualityProof: make(data, length)})
		require.Error(t, err)
	}
}

func qualityAssignmentFixture(t *testing.T, marker byte) *quality.Assignment {
	t.Helper()
	members := make([]continuity.Member, 4)
	for i := range members {
		m := &members[i]
		m.ID[31] = byte(i + 1)
		m.Weight = 1
		m.RootNodeID, m.EVMNodeID = fmt.Sprintf("root-%d-%d", marker, i), fmt.Sprintf("evm-%d-%d", marker, i)
		for role, key := range []*[]byte{&m.RootKey, &m.EVMKey} {
			signer, err := abcrypto.NewInMemorySecp256K1SignerFromKey(bytes.Repeat([]byte{marker + byte(2*i+role)}, 32))
			require.NoError(t, err)
			v, err := signer.Verifier()
			require.NoError(t, err)
			*key, err = v.MarshalPublicKey()
			require.NoError(t, err)
		}
	}
	a, err := quality.NewAssignment(members)
	require.NoError(t, err)
	return a
}

func qualityRecordFixture(t *testing.T, a *quality.Assignment, root, shard, round uint64) quality.Record {
	t.Helper()
	s, err := quality.NewState(quality.TestProfile, root, a)
	require.NoError(t, err)
	return quality.Record{Summary: s.Summary(shard, round)}
}

func qualityPairFixture(t *testing.T, tr *certification.TechnicalRecord, previous, current quality.Record) data {
	t.Helper()
	raw, err := quality.EncodePair(previous, current)
	require.NoError(t, err)
	p, err := quality.DecodePair(raw)
	require.NoError(t, err)
	hash := p.StatHash()
	tr.StatHash = hash[:]
	return raw
}

// The Engine adapter uses the real native pair/hash verifier and both
// historical assignment contexts. C owns the persistence/fetch implementation;
// this fixture makes its durable source available or unavailable on demand.
func qualityHistoryFixture(assignments map[uint64]*quality.Assignment) certification.QualityVerifier {
	return func(_ context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, raw []byte) error {
		p, err := certification.CheckQualityPair(uc, tr, raw)
		if err != nil {
			return err
		}
		ctx := func(s quality.Summary) quality.RecordContext {
			return quality.RecordContext{Profile: quality.TestProfile, RootEpoch: s.RootEpoch, ShardEpoch: s.ShardEpoch, ObservationRound: s.ObservationRound, Assignment: assignments[s.RootEpoch]}
		}
		return p.ValidateContext(quality.PairContext{Previous: ctx(p.Previous().Summary), Current: ctx(p.Current().Summary), SealRound: uc.GetRootRoundNumber()})
	}
}

func qualityPayload(attrs UnicityPayloadAttributes, parent data32, number uint64) ExecutionPayloadV3 {
	p := samplePayload()
	p.ParentHash, p.BlockNumber = parent, quantity(number)
	p.Timestamp, p.PrevRandao, p.FeeRecipient, p.Withdrawals = attrs.Timestamp, attrs.PrevRandao, attrs.SuggestedFeeRecipient, attrs.Withdrawals
	p.ExtraData = attrs.Commitment[:]
	p.LogsBloom, p.Transactions = make(data, 256), []data{}
	withdrawals := gethtypes.DeriveSha(gethtypes.Withdrawals{}, trie.NewStackTrie(nil))
	blob, excess := uint64(p.BlobGasUsed), uint64(p.ExcessBlobGas)
	beacon := common.Hash(attrs.ParentBeaconBlockRoot)
	h := gethtypes.Header{ParentHash: common.Hash(parent), UncleHash: gethtypes.EmptyUncleHash, Coinbase: common.Address(p.FeeRecipient), Root: common.Hash(p.StateRoot), TxHash: gethtypes.EmptyTxsHash, ReceiptHash: common.Hash(p.ReceiptsRoot), Bloom: gethtypes.BytesToBloom(p.LogsBloom), Difficulty: new(big.Int), Number: new(big.Int).SetUint64(number), GasLimit: uint64(p.GasLimit), GasUsed: uint64(p.GasUsed), Time: uint64(p.Timestamp), Extra: p.ExtraData, MixDigest: common.Hash(p.PrevRandao), BaseFee: new(big.Int).SetUint64(uint64(p.BaseFeePerGas)), WithdrawalsHash: &withdrawals, BlobGasUsed: &blob, ExcessBlobGas: &excess, ParentBeaconRoot: &beacon}
	p.BlockHash = data32(h.Hash())
	return p
}

func TestGovernedQualityBuildSealImportAndArchive(t *testing.T) {
	g := newPostGenesis(t)
	a1 := qualityAssignmentFixture(t, 11)
	record := qualityRecordFixture(t, a1, 1, 0, 5)
	old := qualityPairFixture(t, g.tr, record, record)
	record.Counters[0] = 1
	pair := qualityPairFixture(t, g.tr, record, record)
	uc := g.certifyAt(6)
	p := g.params(uc)
	g.verifier.QualityVerifier = qualityHistoryFixture(map[uint64]*quality.Assignment{1: a1})
	var available atomic.Bool
	var lookups, missingLookups atomic.Int32
	g.verifier.QualityLookup = func(_ context.Context, got *types.UnicityCertificate, tr *certification.TechnicalRecord) ([]byte, error) {
		lookups.Add(1)
		require.Equal(t, uc.TRHash, got.TRHash)
		if !available.Load() {
			missingLookups.Add(1)
			return nil, quality.ErrMissing
		}
		return bytes.Clone(pair), nil
	}
	engine, eth := newMockReth(t, Secret{}), newMockReth(t, Secret{})
	eth.on("eth_getBlockByHash", func(json.RawMessage) (any, *rpcError) {
		return blockHeaderJSON{Number: quantity(g.parent.Number), Hash: data32(g.parent.Hash), StateRoot: data32(g.parent.StateRoot)}, nil
	})
	var mu sync.Mutex
	var captured SealBuildInput
	var attrs UnicityPayloadAttributes
	var emitted data
	var retained SealCompanion
	var retainedHead pairHeader
	var builds, imports, admissions atomic.Int32
	var gate atomic.Int32
	payloadID := data{1, 2, 3, 4, 5, 6, 7, 8}
	engine.on("engine_forkchoiceUpdatedWithSealV1", func(raw json.RawMessage) (any, *rpcError) {
		mu.Lock()
		defer mu.Unlock()
		var args []json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &args))
		require.NoError(t, json.Unmarshal(args[1], &attrs))
		require.NoError(t, json.Unmarshal(args[2], &captured))
		require.Equal(t, pair, captured.QualityPair)
		builds.Add(1)
		return ForkchoiceUpdatedResponse{PayloadStatus: PayloadStatusV1{Status: PayloadStatusValid}, PayloadID: &payloadID}, nil
	})
	engine.on("engine_getPayloadWithSealV1", func(json.RawMessage) (any, *rpcError) {
		mu.Lock()
		defer mu.Unlock()
		return GetPayloadWithSealV1Response{ExecutionPayload: qualityPayload(attrs, data32(g.parent.Hash), g.parent.Number+1), SealCompanion: SealCompanion{
			RootInput: captured.RootInput, RootRecords: captured.RootRecords, B1Update: captured.B1Update, Pair: captured.Pair,
			QualityProof: emitted, Provenance: "build",
		}}, nil
	})
	engine.on("engine_newPayloadWithSealV1", func(raw json.RawMessage) (any, *rpcError) {
		mu.Lock()
		defer mu.Unlock()
		var args []json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &args))
		var companion SealCompanion
		require.NoError(t, json.Unmarshal(args[3], &companion))
		require.Equal(t, emitted, companion.QualityProof, "Go forwards the exact proof presence from the gate")
		imports.Add(1)
		if (gate.Load() == 1 && companion.QualityProof == nil) || (gate.Load() == 2 && companion.QualityProof != nil) {
			return PayloadStatusV1{Status: PayloadStatusInvalid}, nil
		}
		return PayloadStatusV1{Status: PayloadStatusValid}, nil
	})
	eth.on("unicity_getSealCompanionV1", func(json.RawMessage) (any, *rpcError) {
		mu.Lock()
		defer mu.Unlock()
		return pairCompanionLookup{Status: "found", Companion: retained}, nil
	})
	eth.on("eth_getBlockByNumber", func(json.RawMessage) (any, *rpcError) {
		mu.Lock()
		defer mu.Unlock()
		return retainedHead, nil
	})
	engine.on("engine_admitParentV1", func(json.RawMessage) (any, *rpcError) {
		admissions.Add(1)
		return true, nil
	})
	cfg := pairTestConfig(g.verifier.GenesisOrigin.BlockHash())
	engine.on("engine_sealConfigV1", pairSealConfigHandler(3, cfg.Pins.RootGenesisID))
	a, closeFn := newTestAdapterWithVerifier(t, engine, eth, g.verifier)
	defer closeFn()
	a.pair, a.parentWitness = cfg, g.source
	ctx := t.Context()

	// A complete sidecar alone is insufficient until the journal lookup has
	// made it available. A late pair permits a fresh attempt of the same job.
	g.tr.QualityPair = pair
	_, err := a.Build(ctx, p)
	require.ErrorIs(t, err, shardnode.ErrBuildUnavailable)
	require.Zero(t, builds.Load())
	available.Store(true)
	g.tr.QualityPair = old
	_, err = a.Build(ctx, p)
	require.ErrorIs(t, err, ErrQualityBinding)
	require.Zero(t, builds.Load())
	g.tr.QualityPair = pair
	id, err := a.Build(ctx, p)
	require.NoError(t, err)
	// Identical repeated inputs may share an ID; a reissued UC must not
	// overwrite the authenticated job still outstanding under that ID.
	again, err := a.Build(ctx, p)
	require.NoError(t, err)
	require.Equal(t, id, again)
	reissued := g.certifyAt(7)
	_, err = a.Build(ctx, g.params(reissued))
	require.ErrorIs(t, err, ErrQualityBinding)
	// The mock has replaced the job; restore the original input to model a
	// conforming Engine that owns its original job until sealing.
	_, err = a.Build(ctx, p)
	require.NoError(t, err)

	setEmitted := func(raw data) { mu.Lock(); emitted = raw; mu.Unlock() }
	setEmitted(pair)
	block, err := a.Seal(ctx, id)
	require.NoError(t, err)
	envelope, err := DecodeBlock(block)
	require.NoError(t, err)
	require.Equal(t, pair, envelope.SealCompanion.QualityProof)
	require.Nil(t, envelope.SealCompanion.Pair)
	require.Len(t, envelope.SealCompanion.Witnesses, 2)

	// A peer cannot replace the certified pair or omit the two witnesses.
	for _, raw := range []data{old, bytes.Repeat([]byte{0xab}, len(pair))} {
		bad := *envelope.SealCompanion
		bad.QualityProof = raw
		forged, err := EncodeBlockWithSealCompanion(envelope.ExecutionPayload, &bad)
		require.NoError(t, err)
		status, err := a.Verify(ctx, forged, p)
		require.Equal(t, shardnode.StatusInvalid, status)
		require.ErrorIs(t, err, ErrQualityBinding)
		require.ErrorIs(t, a.CheckBlockBinding(ctx, forged, p), ErrQualityBinding)
	}
	badWitnesses := *envelope.SealCompanion
	badWitnesses.Witnesses = nil
	forged, err := EncodeBlockWithSealCompanion(envelope.ExecutionPayload, &badWitnesses)
	require.NoError(t, err)
	status, err := a.Verify(ctx, forged, p)
	require.Equal(t, shardnode.StatusInvalid, status)
	require.ErrorIs(t, err, ErrCompanionWitnesses)
	require.Zero(t, imports.Load())

	// Cold peer sync has no supplied TR sidecar. Missing evidence is a
	// retryable binding failure, including when the proof field is omitted.
	g.tr.QualityPair = nil
	available.Store(false)
	status, err = a.Verify(ctx, block, p)
	require.Equal(t, shardnode.StatusSyncing, status)
	require.ErrorIs(t, err, quality.ErrMissing)
	_, _, err = a.VerifyFetched(a.HistoricalContext(ctx), block, p)
	require.ErrorIs(t, err, shardnode.ErrBlockBindingUnavailable)
	require.Zero(t, imports.Load())
	available.Store(true)
	status, verifyErr, bindingErr := a.VerifyFetched(a.HistoricalContext(ctx), block, p)
	require.NoError(t, bindingErr)
	require.NoError(t, verifyErr)
	require.Equal(t, shardnode.StatusValid, status)

	// A checkpoint starts with the block already present in ureth. Verify
	// the exact retained field, even when the checkpoint's own native pair
	// has been lost, and do not admit the head until it can be authenticated.
	mu.Lock()
	retained = *envelope.SealCompanion
	retained.Pair = bytes.Clone(captured.Pair)
	retainedHead = pairHeader{Number: fmt.Sprintf("0x%x", block.Number), Hash: fmt.Sprintf("0x%x", block.Hash), ParentHash: fmt.Sprintf("0x%x", block.ParentHash), StateRoot: fmt.Sprintf("0x%x", block.StateRoot)}
	mu.Unlock()
	setRetained := func(proof data) { mu.Lock(); retained.QualityProof = proof; mu.Unlock() }
	available.Store(false)
	require.ErrorIs(t, a.CheckHeldBlock(a.HistoricalContext(ctx), block, p), shardnode.ErrBlockBindingUnavailable)
	require.ErrorIs(t, a.AdmitHead(ctx), quality.ErrMissing)
	require.Zero(t, admissions.Load())
	available.Store(true)
	setRetained(nil)
	require.ErrorIs(t, a.CheckHeldBlock(a.HistoricalContext(ctx), block, p), ErrHeldCompanion)
	setRetained(old)
	// The ordinary startup wait must refuse a conflicting retained proof,
	// even though its actual historical pair is now available.
	require.ErrorIs(t, AwaitHeadAdmission(ctx, a.AdmitHead), ErrQualityBinding)
	require.Zero(t, admissions.Load())
	setRetained(pair)
	require.NoError(t, a.CheckHeldBlock(a.HistoricalContext(ctx), block, p))

	// Exercise the actual ordinary-startup wait with the real adapter. The
	// first bounded acquisition runs out, then the native pair arrives.
	// No request can reach the Engine's admission/build/import paths while
	// the startup wait is still fenced.
	available.Store(false)
	beforeMissing := missingLookups.Load()
	beforeBuilds, beforeImports := builds.Load(), imports.Load()
	startCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- AwaitHeadAdmission(startCtx, a.AdmitHead) }()
	require.Eventually(t, func() bool { return missingLookups.Load() > beforeMissing }, time.Second, time.Millisecond,
		"the first acquisition must exhaust while the pair is unavailable")
	require.Zero(t, admissions.Load())
	require.Equal(t, beforeBuilds, builds.Load())
	require.Equal(t, beforeImports, imports.Load())
	select {
	case err := <-done:
		t.Fatalf("startup ended instead of waiting for the pair: %v", err)
	default:
	}
	available.Store(true)
	require.NoError(t, <-done)
	require.EqualValues(t, 1, admissions.Load())
	require.Equal(t, beforeBuilds, builds.Load())
	require.Equal(t, beforeImports, imports.Load())

	// Both gate decisions round-trip through archive reconstruction exactly.
	for _, proof := range []data{pair, nil} {
		setEmitted(proof)
		id, err := a.Build(ctx, p)
		require.NoError(t, err)
		sealed, err := a.Seal(ctx, id)
		require.NoError(t, err)
		h, b, root, companion, err := ArchiveParts(sealed, uc.GetRootRoundNumber(), p.Round)
		require.NoError(t, err)
		q := archive.Request{BlockHash: [32]byte(sealed.Hash)}
		replayed, err := BlockFromArchive(q, &archive.Record{Header: h, Body: b, CanonicalRootInput: root, Companion: companion}, uc.GetRootRoundNumber(), p.Round)
		require.NoError(t, err)
		require.Equal(t, sealed.Raw, replayed.Raw)
		available.Store(false)
		status, err := a.Verify(a.HistoricalContext(ctx), replayed, p)
		require.Equal(t, shardnode.StatusSyncing, status)
		require.ErrorIs(t, err, quality.ErrMissing)
		available.Store(true)
		status, verifyErr, bindingErr := a.VerifyFetched(a.HistoricalContext(ctx), replayed, p)
		require.NoError(t, bindingErr)
		require.NoError(t, verifyErr)
		require.Equal(t, shardnode.StatusValid, status)
	}
	require.EqualValues(t, 3, imports.Load())

	// Only the Engine's post-import gate can decide the required presence.
	// The Go call must leave presence unchanged in both refusal cases.
	missing := *envelope.SealCompanion
	missing.QualityProof = nil
	missingBlock, err := EncodeBlockWithSealCompanion(envelope.ExecutionPayload, &missing)
	require.NoError(t, err)
	setEmitted(nil)
	gate.Store(1) // Service
	status, err = a.Verify(ctx, missingBlock, p)
	require.NoError(t, err)
	require.Equal(t, shardnode.StatusInvalid, status)
	setEmitted(pair)
	gate.Store(2) // NotDue
	status, err = a.Verify(ctx, block, p)
	require.NoError(t, err)
	require.Equal(t, shardnode.StatusInvalid, status)
	gate.Store(0)
	require.EqualValues(t, 5, imports.Load())

	// The reissued native certificate can use the same immutable pair once
	// its own job is requested. An altered proof in a local reply is refused.
	id, err = a.Build(ctx, g.params(reissued))
	require.NoError(t, err)
	setEmitted(old)
	_, err = a.Seal(ctx, id)
	require.ErrorIs(t, err, ErrQualityBinding)
	require.Positive(t, lookups.Load())

	g.verifier.QualityVerifier = nil
	status, err = a.Verify(ctx, block, p)
	require.Equal(t, shardnode.StatusInvalid, status)
	require.ErrorIs(t, err, ErrQualityBinding)
	require.EqualValues(t, 5, imports.Load())
}

func TestGovernedQualityUsesHistoricalCommitteeAndReissuedPair(t *testing.T) {
	w := newX2World(t, false)
	// Use a different trust base for the predecessor certificate. The
	// successor quorum has four signers; the predecessor here has one.
	w.trust[1] = w.chain.TrustBase
	oldAssignment, currentAssignment := qualityAssignmentFixture(t, 21), qualityAssignmentFixture(t, 41)
	oldRecord := qualityRecordFixture(t, oldAssignment, 1, 0, 5)
	currentRecord := qualityRecordFixture(t, currentAssignment, 2, 1, 11)
	tr := w.technical()
	pair := qualityPairFixture(t, tr, oldRecord, currentRecord)
	uc := w.certify(tr, x2AuthRootRound, 2, 0, 1, 2)

	oldTR := w.technical()
	oldTR.Epoch, oldTR.Round = 0, 2
	oldPair := qualityPairFixture(t, oldTR, oldRecord, oldRecord)
	oldUC := w.chain.CertifyFor(w.pdr[0], w.chain.Signer, w.irAt(), oldTR, 6)
	oldUC.UnicitySeal.NetworkID = w.chain.TrustBase.NetworkID
	oldUC.UnicitySeal.Signatures = nil
	require.NoError(t, oldUC.UnicitySeal.Sign(w.ids[0], w.chain.Signer))

	assignments := map[uint64]*quality.Assignment{1: oldAssignment, 2: currentAssignment}
	pairs := map[[32]byte]data{[32]byte(uc.TRHash): pair, [32]byte(oldUC.TRHash): oldPair}
	path := w.path(func(v *VerifierContext) {
		v.QualityVerifier = qualityHistoryFixture(assignments)
		v.QualityLookup = func(_ context.Context, uc *types.UnicityCertificate, _ *certification.TechnicalRecord) ([]byte, error) {
			return pairs[[32]byte(uc.TRHash)], nil
		}
	}, 2)
	ctx := t.Context()

	// A successor pair's previous record is checked under its own assignment.
	_, err := path.a.Build(ctx, w.params(uc, tr))
	require.NoError(t, err)
	require.Equal(t, 1, path.seen.buildCalls)
	assignments[1] = currentAssignment
	_, err = path.a.Build(ctx, w.params(uc, tr))
	require.ErrorIs(t, err, shardnode.ErrBuildUnavailable)
	require.Equal(t, 1, path.seen.buildCalls)
	assignments[1] = oldAssignment

	// A historical parent certificate must still authenticate under the
	// predecessor trust base. Its quality bytes remain valid for a reissue
	// of the same TR, and the live successor cannot silently use them.
	previous, err := path.a.deriveV2(path.a.HistoricalContext(ctx), w.params(oldUC, oldTR), oldUC, oldTR)
	require.NoError(t, err)
	require.Equal(t, oldPair, data(previous.Observation.TechnicalRecord().QualityPair))
	_, err = path.a.deriveV2(ctx, w.params(oldUC, oldTR), oldUC, oldTR)
	require.Error(t, err)
	delete(w.trust, 1)
	_, err = path.a.deriveV2(path.a.HistoricalContext(ctx), w.params(oldUC, oldTR), oldUC, oldTR)
	require.True(t, sourceUnavailable(err), "%v", err)
	require.Equal(t, 1, path.seen.buildCalls)
}

// A canceled ordinary startup need not wait for another acquisition, and an
// invalid quality pair is never mistaken for a missing one.
func TestAwaitHeadAdmissionCancellationAndInvalidEvidence(t *testing.T) {
	for _, cause := range []error{quality.ErrMismatch, quality.ErrCanonical, ErrQualityBinding} {
		calls := 0
		err := AwaitHeadAdmission(t.Context(), func(context.Context) error {
			calls++
			return qualityUnavailable{cause}
		})
		require.ErrorIs(t, err, cause)
		require.Equal(t, 1, calls)
	}
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	err := AwaitHeadAdmission(ctx, func(context.Context) error {
		calls++
		cancel()
		return qualityUnavailable{quality.ErrMissing}
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, calls)
}
