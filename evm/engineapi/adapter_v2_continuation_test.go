package engineapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/registry/proof"
	"github.com/unicitynetwork/bft-core/evm/registry/witness"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
)

func TestPairedClientRestartsAtCertifiedHead(t *testing.T) {
	verifier, genesisParams, headInput := bootstrapAdapterFixture(t)
	c := certifiedchain.New(t, verifier.NetworkID, 1)
	genesis, head := c.Blocks[0], c.Blocks[1]
	uc, tr := c.Certificate(1)
	uc.UnicitySeal.NetworkID = verifier.NetworkID
	uc.UnicitySeal.Signatures = nil
	v, err := c.Signer.Verifier()
	require.NoError(t, err)
	pk, err := v.MarshalPublicKey()
	require.NoError(t, err)
	id, err := network.NodeIDFromPublicKeyBytes(pk)
	require.NoError(t, err)
	require.NoError(t, uc.UnicitySeal.Sign(id.String(), c.Signer))
	params := shardnode.RoundParams{Round: tr.Round, Parent: shardnode.BlockRef{Number: 1, Hash: head.Hash.Bytes(), StateRoot: head.StateRoot.Bytes()}, AuthorizingCertificate: uc, AuthorizingTechnicalRecord: tr}
	s, _ := sourceServer(t, head.Hash, head.Evidence, nil)
	defer s.Close()
	source, err := NewParentWitnessSource(t.Context(), ParentWitnessPins{NetworkID: verifier.NetworkID, PartitionID: verifier.PartitionID, ShardID: verifier.ShardID, FullShardConfHash: verifier.GenesisOrigin.FullShardConfHash(), Registry: verifier.GenesisOrigin.ProofContext()}, registrywitness.NewHTTPCaller(s.URL, time.Second), DefaultParentWitnessBudget())
	require.NoError(t, err)
	defer source.Close()
	headWitnesses, err := encodeSealCompanionWitnesses(genesisParams.AuthorizingCertificate, genesisParams.AuthorizingTechnicalRecord)
	require.NoError(t, err)
	for _, operation := range []string{"build", "verify"} {
		for _, scenario := range []string{"restored head", "different canonical head", "invalid retained data", "healthy"} {
			t.Run(operation+"/"+scenario, func(t *testing.T) {
				eth, engine := newMockReth(t, Secret{}), newMockReth(t, Secret{})
				cfg := pairTestConfig(verifier.GenesisOrigin.BlockHash())
				engine.on("engine_sealConfigV1", pairSealConfigHandler(3, cfg.Pins.RootGenesisID))
				header := blockHeaderJSON{Number: 1, Hash: data32(head.Hash), StateRoot: data32(head.StateRoot), ParentHash: data32(genesis.Hash)}
				eth.on("eth_getBlockByHash", func(raw json.RawMessage) (any, *rpcError) {
					var args []json.RawMessage
					require.NoError(t, json.Unmarshal(raw, &args))
					var hash data32
					require.NoError(t, json.Unmarshal(args[0], &hash))
					if hash == data32(genesis.Hash) {
						return blockHeaderJSON{Hash: hash, StateRoot: data32(genesis.StateRoot)}, nil
					}
					require.Equal(t, header.Hash, hash)
					return header, nil
				})
				latestReads, companionReads, admissions := 0, 0, 0
				eth.on("eth_getBlockByNumber", func(json.RawMessage) (any, *rpcError) {
					latestReads++
					latest := header
					if scenario == "different canonical head" {
						latest.Hash = data32(word(0x55))
					}
					return latest, nil
				})
				eth.on("unicity_getSealCompanionV1", func(json.RawMessage) (any, *rpcError) {
					companionReads++
					input := bytes.Clone(headInput.Encoded)
					if scenario == "invalid retained data" {
						input[0] ^= 1
					}
					return map[string]any{"status": "found", "companion": SealCompanion{RootInput: input, Witnesses: headWitnesses}}, nil
				})
				admitted := scenario == "healthy"
				engine.on("engine_admitParentV1", func(raw json.RawMessage) (any, *rpcError) {
					var args []data
					require.NoError(t, json.Unmarshal(raw, &args))
					b, err := DecodePairBinding(args[0])
					require.NoError(t, err)
					require.Equal(t, PairImport, b.Kind)
					require.Equal(t, [32]byte(head.Hash), b.SubjectID)
					require.Equal(t, [32]byte(genesis.Hash), b.ParentHash)
					require.Equal(t, [32]byte(headInput.Commitment), b.RootInputHash)
					admissions++
					admitted = true
					return nil, nil
				})
				var requests []json.RawMessage
				status := func(raw json.RawMessage) PayloadStatusV1 {
					requests = append(requests, raw)
					if admitted {
						return PayloadStatusV1{Status: PayloadStatusValid}
					}
					return PayloadStatusV1{Status: PayloadStatusSyncing}
				}
				engine.on("engine_forkchoiceUpdatedWithSealV1", func(raw json.RawMessage) (any, *rpcError) {
					pid := data{1, 2, 3, 4, 5, 6, 7, 8}
					return ForkchoiceUpdatedResponse{PayloadStatus: status(raw), PayloadID: &pid}, nil
				})
				engine.on("engine_newPayloadWithSealV1", func(raw json.RawMessage) (any, *rpcError) { return status(raw), nil })
				a, closeFn := newTestAdapterWithVerifier(t, engine, eth, verifier)
				defer closeFn()
				a.pair, a.parentWitness = cfg, source
				success := scenario == "restored head" || scenario == "healthy"
				if operation == "build" {
					_, err := a.Build(t.Context(), params)
					if success {
						require.NoError(t, err)
					} else {
						require.ErrorIs(t, err, shardnode.ErrBuildUnavailable)
					}
				} else {
					input, err := a.deriveV2(t.Context(), params, uc, tr)
					require.NoError(t, err)
					attrs := DeriveAttributesV2(input.Input, ParentHeader{}, a.feeCollector)
					payload := samplePayload()
					payload.ParentHash, payload.BlockNumber = data32(head.Hash), 2
					payload.Timestamp, payload.PrevRandao, payload.FeeRecipient = attrs.Timestamp, attrs.PrevRandao, attrs.SuggestedFeeRecipient
					payload.ExtraData, payload.Withdrawals = input.Commitment[:], attrs.Withdrawals
					witnesses, err := encodeSealCompanionWitnesses(uc, tr)
					require.NoError(t, err)
					block, err := EncodeBlockWithSealCompanion(payload, &SealCompanion{RootInput: input.Encoded, Witnesses: witnesses})
					require.NoError(t, err)
					got, err := a.Verify(t.Context(), block, params)
					require.NoError(t, err)
					if success {
						require.Equal(t, shardnode.StatusValid, got)
					} else {
						require.Equal(t, shardnode.StatusSyncing, got)
					}
				}
				if scenario == "restored head" {
					require.Equal(t, 1, admissions)
					require.Len(t, requests, 2)
					require.JSONEq(t, string(requests[0]), string(requests[1]))
				} else {
					require.Zero(t, admissions)
					require.Len(t, requests, 1)
				}
				if scenario == "healthy" {
					require.Zero(t, latestReads)
				}
				if scenario == "different canonical head" {
					require.Zero(t, companionReads)
				}
			})
		}
	}
}

func TestAdapterV2ContinuesThroughCertifiedParents(t *testing.T) {
	verifier, _, _ := bootstrapAdapterFixture(t)
	c := certifiedchain.New(t, 3, 3)
	require.Equal(t, verifier.GenesisOrigin.BlockHash(), c.Blocks[0].Hash)
	for parentIndex := 1; parentIndex <= 2; parentIndex++ {
		t.Run(string(rune('0'+parentIndex)), func(t *testing.T) {
			parent := c.Blocks[parentIndex]
			uc, tr := c.Certificate(parentIndex)
			uc.UnicitySeal.NetworkID = verifier.NetworkID
			uc.UnicitySeal.Signatures = nil
			v, err := c.Signer.Verifier()
			require.NoError(t, err)
			pk, err := v.MarshalPublicKey()
			require.NoError(t, err)
			id, err := network.NodeIDFromPublicKeyBytes(pk)
			require.NoError(t, err)
			require.NoError(t, uc.UnicitySeal.Sign(id.String(), c.Signer))
			params := shardnode.RoundParams{Round: tr.Round, Parent: shardnode.BlockRef{Number: parent.Number, Hash: parent.Hash.Bytes(), StateRoot: parent.StateRoot.Bytes()}, AuthorizingCertificate: uc, AuthorizingTechnicalRecord: tr}
			observation, err := rootinput.AuthenticateObservationV2(context.Background(), observation.ObservationContextV2{NetworkID: verifier.NetworkID, PartitionID: verifier.PartitionID, ShardID: verifier.ShardID, ShardConfHash: verifier.ShardConfHash, RootEpoch: verifier.RootEpoch, TrustBases: verifier.TrustBases}, uc, tr)
			require.NoError(t, err)
			snapshot, err := registryproof.Verify(verifier.GenesisOrigin.ProofContext(), parent.Hash, parent.Evidence)
			require.NoError(t, err)
			want, err := rootinput.DeriveV2(rootinput.ContextV2{Genesis: verifier.GenesisOrigin, Parent: snapshot, Round: params.Round, ParentHash: params.Parent.Hash}, observation)
			require.NoError(t, err)
			if parentIndex == 2 {
				alternativeRPC, _ := sourceServer(t, parent.Hash, parent.Evidence, func(method string, value any) any {
					if method == "eth_getProof" {
						proof := value.(registryproof.GetProofResult)
						for i, j := 0, len(proof.StorageProof)-1; i < j; i, j = i+1, j-1 {
							proof.StorageProof[i], proof.StorageProof[j] = proof.StorageProof[j], proof.StorageProof[i]
						}
						return proof
					}
					return value
				})
				defer alternativeRPC.Close()
				alternative, err := NewParentWitnessSource(context.Background(), ParentWitnessPins{NetworkID: verifier.NetworkID, PartitionID: verifier.PartitionID, ShardID: verifier.ShardID, FullShardConfHash: verifier.GenesisOrigin.FullShardConfHash(), Registry: verifier.GenesisOrigin.ProofContext()}, registrywitness.NewHTTPCaller(alternativeRPC.URL, time.Second), DefaultParentWitnessBudget())
				require.NoError(t, err)
				defer alternative.Close()
				alternativeSnapshot, err := alternative.Acquire(context.Background(), params.Parent)
				require.NoError(t, err)
				alternativeResult, err := rootinput.DeriveV2(rootinput.ContextV2{Genesis: verifier.GenesisOrigin, Parent: alternativeSnapshot, Round: params.Round, ParentHash: params.Parent.Hash}, observation)
				require.NoError(t, err)
				require.Equal(t, want.Encoded, alternativeResult.Encoded, "proof response ordering is not consensus data")
			}
			s, calls := sourceServer(t, parent.Hash, parent.Evidence, nil)
			defer s.Close()
			source, err := NewParentWitnessSource(context.Background(), ParentWitnessPins{NetworkID: verifier.NetworkID, PartitionID: verifier.PartitionID, ShardID: verifier.ShardID, FullShardConfHash: verifier.GenesisOrigin.FullShardConfHash(), Registry: verifier.GenesisOrigin.ProofContext()}, registrywitness.NewHTTPCaller(s.URL, time.Second), DefaultParentWitnessBudget())
			require.NoError(t, err)
			defer source.Close()
			engine := newMockReth(t, Secret{})
			eth := newMockReth(t, Secret{})
			payloadID := data{1, 2, 3, 4, 5, 6, 7, 8}
			var gotInput SealBuildInput
			var attrs UnicityPayloadAttributes
			sealCalls := 0
			buildCalls := 0
			engine.on("engine_forkchoiceUpdatedWithSealV1", func(raw json.RawMessage) (any, *rpcError) {
				buildCalls++
				var args []json.RawMessage
				require.NoError(t, json.Unmarshal(raw, &args))
				require.NoError(t, json.Unmarshal(args[1], &attrs))
				require.NoError(t, json.Unmarshal(args[2], &gotInput))
				return ForkchoiceUpdatedResponse{PayloadStatus: PayloadStatusV1{Status: PayloadStatusValid}, PayloadID: &payloadID}, nil
			})
			engine.on("engine_newPayloadWithSealV1", func(json.RawMessage) (any, *rpcError) {
				sealCalls++
				return PayloadStatusV1{Status: PayloadStatusValid}, nil
			})
			eth.on("eth_getBlockByHash", func(json.RawMessage) (any, *rpcError) {
				return blockHeaderJSON{Number: quantity(parent.Number), Hash: data32(parent.Hash), Timestamp: 0}, nil
			})
			a, closeFn := newTestAdapterWithVerifier(t, engine, eth, verifier)
			defer closeFn()
			a.parentWitness = source
			proofCtx := shardnode.WithProofEvidence(context.Background())
			_, err = a.Build(proofCtx, params)
			require.NoError(t, err)
			builtProof := shardnode.CurrentProofEvidence(proofCtx)
			require.Len(t, builtProof.SnapshotID, 64)
			require.False(t, builtProof.VerifiedAt.IsZero())
			require.Equal(t, want.Encoded, []byte(gotInput.RootInput))
			payload := samplePayload()
			payload.ParentHash = data32(parent.Hash)
			payload.BlockNumber = quantity(parent.Number + 1)
			payload.Timestamp = attrs.Timestamp
			payload.PrevRandao = attrs.PrevRandao
			payload.FeeRecipient = attrs.SuggestedFeeRecipient
			payload.ExtraData = want.Commitment[:]
			payload.Withdrawals = attrs.Withdrawals
			witnesses, err := encodeSealCompanionWitnesses(uc, tr)
			require.NoError(t, err)
			block, err := EncodeBlockWithSealCompanion(payload, &SealCompanion{RootInput: want.Encoded, Witnesses: witnesses})
			require.NoError(t, err)
			status, err := a.Verify(proofCtx, block, params)
			require.NoError(t, err)
			require.Equal(t, shardnode.StatusValid, status)
			require.Equal(t, builtProof, shardnode.CurrentProofEvidence(proofCtx), "Build and Verify used the same verified proof")
			differentInbox := params
			differentInbox.AuthorizingCertificate = nil
			differentInbox.AuthorizingTechnicalRecord = nil
			status, err = a.Verify(context.Background(), block, differentInbox)
			require.NoError(t, err, "follower authenticates the block-bound witnesses, not its own inbox")
			require.Equal(t, shardnode.StatusValid, status)
			require.EqualValues(t, 2, calls.Load(), "Build and Verify reuse one verified parent snapshot")
			require.Equal(t, 2, sealCalls)
			bad := params
			bad.Parent.StateRoot = bytes.Repeat([]byte{0xee}, 32)
			status, err = a.Verify(context.Background(), block, bad)
			require.Equal(t, shardnode.StatusSyncing, status)
			require.ErrorIs(t, err, ErrParentWitnessMismatch)
			require.Equal(t, 2, sealCalls)
			payload.ExtraData = bytes.Repeat([]byte{0x72}, 32)
			badCommitment, err := EncodeBlockWithSealCompanion(payload, &SealCompanion{RootInput: want.Encoded, Witnesses: witnesses})
			require.NoError(t, err)
			status, err = a.Verify(context.Background(), badCommitment, params)
			require.Equal(t, shardnode.StatusInvalid, status)
			require.ErrorIs(t, err, ErrCompanionCommitment)
			require.Equal(t, 2, sealCalls)
			payload.ExtraData = want.Commitment[:]
			payload.Timestamp++
			badAttributes, err := EncodeBlockWithSealCompanion(payload, &SealCompanion{RootInput: want.Encoded, Witnesses: witnesses})
			require.NoError(t, err)
			status, err = a.Verify(context.Background(), badAttributes, params)
			require.NoError(t, err)
			require.Equal(t, shardnode.StatusInvalid, status)
			require.Equal(t, 2, sealCalls)
			payload.Timestamp--
			if parentIndex == 1 {
				repeat := c.Certify(c.Signer, c.InputRecord(1), tr, 7)
				repeat.UnicitySeal.NetworkID = verifier.NetworkID
				repeat.UnicitySeal.Signatures = nil
				require.NoError(t, repeat.UnicitySeal.Sign(id.String(), c.Signer))
				repeatParams := params
				repeatParams.AuthorizingCertificate = repeat
				repeated, err := a.deriveV2(context.Background(), repeatParams, repeat, tr)
				require.NoError(t, err, "a later root certificate for the same B1 authorizes the repeated round")
				require.NotEqual(t, want.Encoded, repeated.Encoded)
			}
			savedSignatures := uc.UnicitySeal.Signatures
			uc.UnicitySeal.Signatures = nil
			badWitnesses, err := encodeSealCompanionWitnesses(uc, tr)
			require.NoError(t, err)
			badBlock, err := EncodeBlockWithSealCompanion(payload, &SealCompanion{RootInput: want.Encoded, Witnesses: badWitnesses})
			require.NoError(t, err)
			before := calls.Load()
			status, err = a.Verify(context.Background(), badBlock, params)
			require.Equal(t, shardnode.StatusInvalid, status)
			require.Error(t, err)
			require.Equal(t, before, calls.Load(), "invalid UC must be refused before proof RPC")
			require.Equal(t, 2, sealCalls)
			uc.UnicitySeal.Signatures = savedSignatures
			unavailableRPC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"parent proof unavailable"}}`))
			}))
			defer unavailableRPC.Close()
			unavailable, err := NewParentWitnessSource(context.Background(), ParentWitnessPins{NetworkID: verifier.NetworkID, PartitionID: verifier.PartitionID, ShardID: verifier.ShardID, FullShardConfHash: verifier.GenesisOrigin.FullShardConfHash(), Registry: verifier.GenesisOrigin.ProofContext()}, registrywitness.NewHTTPCaller(unavailableRPC.URL, time.Second), DefaultParentWitnessBudget())
			require.NoError(t, err)
			defer unavailable.Close()
			a.parentWitness = unavailable
			status, err = a.Verify(context.Background(), block, params)
			require.Equal(t, shardnode.StatusSyncing, status)
			require.ErrorIs(t, err, ErrParentWitnessUnavailable)
			var transient interface{ TransientVerify() bool }
			require.ErrorAs(t, err, &transient)
			require.True(t, transient.TransientVerify())
			require.Equal(t, 2, sealCalls)
			_, err = a.Build(context.Background(), params)
			require.ErrorIs(t, err, ErrParentWitnessUnavailable)
			require.Equal(t, 1, buildCalls)
		})
	}
}

func TestAdapterV2IdlePostGenesisParentAdvancesBlock(t *testing.T) {
	verifier, _, _ := bootstrapAdapterFixture(t)
	c := certifiedchain.New(t, 3, 1)
	parent := c.Blocks[1]
	uc, tr := c.Certificate(1)
	uc.UnicitySeal.NetworkID = verifier.NetworkID
	uc.UnicitySeal.Signatures = nil
	v, err := c.Signer.Verifier()
	require.NoError(t, err)
	pk, err := v.MarshalPublicKey()
	require.NoError(t, err)
	id, err := network.NodeIDFromPublicKeyBytes(pk)
	require.NoError(t, err)
	require.NoError(t, uc.UnicitySeal.Sign(id.String(), c.Signer))
	params := shardnode.RoundParams{Round: tr.Round, Parent: shardnode.BlockRef{Number: parent.Number, Hash: parent.Hash.Bytes(), StateRoot: parent.StateRoot.Bytes()}, AuthorizingCertificate: uc, AuthorizingTechnicalRecord: tr}
	s, calls := sourceServer(t, parent.Hash, parent.Evidence, nil)
	defer s.Close()
	source, err := NewParentWitnessSource(context.Background(), ParentWitnessPins{NetworkID: verifier.NetworkID, PartitionID: verifier.PartitionID, ShardID: verifier.ShardID, FullShardConfHash: verifier.GenesisOrigin.FullShardConfHash(), Registry: verifier.GenesisOrigin.ProofContext()}, registrywitness.NewHTTPCaller(s.URL, time.Second), DefaultParentWitnessBudget())
	require.NoError(t, err)
	defer source.Close()
	engine := newMockReth(t, Secret{})
	eth := newMockReth(t, Secret{})
	payloadID := data{8, 7, 6, 5, 4, 3, 2, 1}
	var attrs UnicityPayloadAttributes
	var input SealBuildInput
	engine.on("engine_forkchoiceUpdatedWithSealV1", func(raw json.RawMessage) (any, *rpcError) {
		var args []json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &args))
		require.NoError(t, json.Unmarshal(args[1], &attrs))
		require.NoError(t, json.Unmarshal(args[2], &input))
		return ForkchoiceUpdatedResponse{PayloadStatus: PayloadStatusV1{Status: PayloadStatusValid}, PayloadID: &payloadID}, nil
	})
	engine.on("engine_getPayloadWithSealV1", func(json.RawMessage) (any, *rpcError) {
		payload := samplePayload()
		payload.ParentHash = data32(parent.Hash)
		payload.BlockNumber = quantity(parent.Number + 1)
		payload.Timestamp = attrs.Timestamp
		payload.PrevRandao = attrs.PrevRandao
		payload.FeeRecipient = attrs.SuggestedFeeRecipient
		payload.ExtraData = attrs.Commitment[:]
		payload.Withdrawals = attrs.Withdrawals
		payload.Transactions = []data{}
		return GetPayloadWithSealV1Response{ExecutionPayload: payload, SealCompanion: SealCompanion{RootInput: input.RootInput, Provenance: "build"}}, nil
	})
	engine.on("engine_newPayloadWithSealV1", func(json.RawMessage) (any, *rpcError) {
		return PayloadStatusV1{Status: PayloadStatusValid}, nil
	})
	eth.on("eth_getBlockByHash", func(json.RawMessage) (any, *rpcError) {
		return blockHeaderJSON{Number: quantity(parent.Number), Hash: data32(parent.Hash), Timestamp: 0}, nil
	})
	a, closeFn := newTestAdapterWithVerifier(t, engine, eth, verifier)
	defer closeFn()
	a.parentWitness = source
	buildID, err := a.Build(context.Background(), params)
	require.NoError(t, err)
	block, err := a.Seal(context.Background(), buildID)
	require.NoError(t, err)
	require.NotEmpty(t, block.Hash)
	require.NotEmpty(t, block.Raw)
	require.Equal(t, parent.Number+1, block.Number)
	envelope, err := DecodeBlock(block)
	require.NoError(t, err)
	require.Empty(t, envelope.ExecutionPayload.Transactions)
	require.Equal(t, []byte(attrs.Commitment[:]), []byte(envelope.ExecutionPayload.ExtraData))
	status, err := a.Verify(context.Background(), block, params)
	require.NoError(t, err)
	require.Equal(t, shardnode.StatusValid, status)
	require.EqualValues(t, 2, calls.Load(), "quiet Verify reuses the Build parent snapshot")
}
