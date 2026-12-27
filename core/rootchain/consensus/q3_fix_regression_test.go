package consensus

import (
	"bytes"
	"context"
	"crypto"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

func TestQ3InstallRejectsFabricatedSupersession(t *testing.T) {
	for _, fabricated := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal coupled activation", true: "nothing pending"}[fabricated], func(t *testing.T) {
			opts := q3fixture.Options{Assignment: true}
			if fabricated {
				opts.MutateCandidate = func(c *assignment.Candidate) {
					c.Supersedes = &assignment.Supersession{SupersededH: make([]byte, 32), BaseRootEpoch: 1, BaseShardEpoch: 0, BaseActiveHash: make([]byte, 32), ChainLen: 1, ChainCommitment: make([]byte, 32)}
				}
			}
			f := q3fixture.New(t, opts)
			r := newQ3Replica(t, f, f.NewNodes[0])
			r.mustOpen(true)
			t.Cleanup(r.close)
			require.NoError(t, r.rt.Recover(context.Background()))
			err := r.rt.Activate(context.Background(), r.bundle())
			if !fabricated {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, storage.ErrSupersessionInvalid)
			require.ErrorIs(t, err, storage.ErrNothingToSupersede)
			require.ErrorIs(t, err, ErrQ3Candidate)
			_, err = r.trust.GetByEpoch(2)
			require.ErrorIs(t, err, tbstore.ErrNotFound)
			require.Nil(t, r.manager.epochAnchor)
			require.Error(t, r.rt.Admit(2))
		})
	}
}

// All evidence is committed by the proper old committee, including each isolated
// mutation. The install must reconstruct the pending chain rather than trusting it.
func TestSuccessiveCoupledSupersessionInstall(t *testing.T) {
	cases := map[string]func(*assignment.Supersession){
		"valid":                 nil,
		"wrong H":               func(s *assignment.Supersession) { s.SupersededH[0] ^= 1 },
		"wrong base root":       func(s *assignment.Supersession) { s.BaseRootEpoch++ },
		"wrong base shard":      func(s *assignment.Supersession) { s.BaseShardEpoch++ },
		"wrong base hash":       func(s *assignment.Supersession) { s.BaseActiveHash[0] ^= 1 },
		"wrong commitment":      func(s *assignment.Supersession) { s.ChainCommitment[0] ^= 1 },
		"wrong length":          func(s *assignment.Supersession) { s.ChainLen++ },
		"omitted supersession":  nil,
		"missing retained link": nil,
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := q3fixture.New(t, q3fixture.Options{Assignment: true})
			r := newQ3Replica(t, f, f.NewNodes[0])
			r.mustOpen(true)
			t.Cleanup(r.close)
			require.NoError(t, r.rt.Recover(context.Background()))
			require.NoError(t, r.rt.Activate(context.Background(), r.bundle()))
			anchor := r.manager.epochAnchor
			_, err := r.manager.blockStore().Add(&rctypes.BlockData{Version: 3, Round: 7, Epoch: 2, Payload: &rctypes.Payload{Version: 3}, Anchor: anchor}, nil)
			require.NoError(t, err)
			first, err := r.manager.blockStore().Block(7)
			require.NoError(t, err)
			key := types.PartitionShardID{PartitionID: q3fixture.PartitionID, ShardID: types.ShardID{}.Key()}
			pending := first.ShardState.States[key]
			require.EqualValues(t, 1, pending.TR.Epoch)
			require.EqualValues(t, 0, pending.IR.Epoch)
			configs, err := r.orchestration.ShardConfigs(7)
			require.NoError(t, err)
			chain, err := storage.CommittedChain(r.orchestration, key.PartitionID, types.ShardID{}, 0)
			require.NoError(t, err)
			binding, err := chain.Supersession()
			require.NoError(t, err)
			if mutate != nil {
				mutate(binding)
			}
			second := q3fixture.New(t, q3fixture.Options{After: f, Assignment: true, Recovery: true, Installed: configs[key], ShardState: pending, MutateCandidate: func(c *assignment.Candidate) {
				if name != "omitted supersession" {
					c.Supersedes = binding
				}
			}})
			if name == "missing retained link" {
				// A fresh block store with the same authenticated checkpoint and derived index
				// has no retained first candidate. The index alone is never authority.
				empty, dbErr := storage.NewBoltStorage(filepath.Join(t.TempDir(), "empty.db"))
				require.NoError(t, dbErr)
				t.Cleanup(func() { require.NoError(t, empty.Close()) })
				var newStore *storage.BlockStore
				newStore, err = storage.NewFromCheckpoint(crypto.SHA256, f.Snapshot, empty, r.orchestration, r.manager.log, storage.GenesisPins{}, storage.ProfileHandoff)
				require.NoError(t, err)
				r.manager.storeRef.Store(newStore)
			}
			err = r.rt.Activate(context.Background(), q3active.Bundle{Envelope: second.EnvelopeBytes, Snapshot: second.Snapshot, Candidate: second.Candidate})
			if name == "valid" {
				require.NoError(t, err)
				require.NoError(t, r.rt.Admit(3))
				confs, err := r.orchestration.ShardConfigs(15)
				require.NoError(t, err)
				require.EqualValues(t, 2, confs[key].Epoch)
				r.restart()
				require.NoError(t, r.rt.Admit(3))
				require.EqualValues(t, 3, r.manager.epochAnchor.Epoch)
				// The retained pair reconstructs both links; the two-step profile admits no third transition, so the chain stops here.
				chain, err := storage.CommittedChain(r.orchestration, key.PartitionID, types.ShardID{}, 0)
				require.NoError(t, err)
				require.Len(t, chain.Steps, 2)
				require.ErrorIs(t, storage.CheckSupersessionChainLength(len(chain.Steps)), storage.ErrSupersessionChainTooLong)
				return
			}
			if name == "omitted supersession" {
				require.ErrorIs(t, err, storage.ErrAssignmentAckPending)
			} else {
				require.ErrorIs(t, err, storage.ErrSupersessionInvalid)
			}
			if name == "missing retained link" {
				require.ErrorIs(t, err, storage.ErrAssignmentHistory)
			}
			_, err = r.trust.GetByEpoch(3)
			require.ErrorIs(t, err, tbstore.ErrNotFound)
			require.Equal(t, anchor, r.manager.epochAnchor)
			require.Error(t, r.rt.Admit(3))
		})
	}
}

func runtimeRequestHistory(t *testing.T, r *q3Replica) *q3active.RequestHistory {
	t.Helper()
	h, err := r.rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: r.manager.blockStore(), Anchor: func(partition types.PartitionID, shard types.ShardID) (*types.PartitionDescriptionRecord, error) {
		for _, conf := range r.f.ExtraConfs {
			if conf.PartitionID == partition && conf.ShardID.Equal(shard) {
				return conf, nil
			}
		}
		return r.f.ShardConf, nil
	}, HashAlg: crypto.SHA256, Network: q3fixture.Network, Version: 1})
	require.NoError(t, err)
	return h
}

type substitutedCandidate []byte

func (c substitutedCandidate) HandoffCandidate([]byte) ([]byte, error) { return c, nil }

func TestRequestHistoryAuthenticatesBeforeFilteringShard(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true})
	c.activateAll()
	r := c.heavy()
	candidate, err := assignment.DecodeCandidate(c.f.Candidate)
	require.NoError(t, err)
	successor, err := candidate.Successor()
	require.NoError(t, err)
	successor.PartitionID++
	candidate.Assignment, err = types.Cbor.Marshal(successor)
	require.NoError(t, err)
	preimage, err := candidate.Encode()
	require.NoError(t, err)
	h, err := r.rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: substitutedCandidate(preimage), Anchor: func(types.PartitionID, types.ShardID) (*types.PartitionDescriptionRecord, error) {
		return c.f.ShardConf, nil
	}, HashAlg: crypto.SHA256, Network: q3fixture.Network, Version: 1})
	require.NoError(t, err)
	_, err = h.Chain(q3fixture.PartitionID, types.ShardID{})
	require.ErrorIs(t, err, q3active.ErrRequestHistory)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	require.False(t, bytes.Equal(preimage, c.f.Candidate))
}

func selectRuntimeRequestHistory(t *testing.T, r *q3Replica) *q3active.RequestHistory {
	t.Helper()
	h := runtimeRequestHistory(t, r)
	r.manager.irReqVerifier.SetRequestHistory(h)
	resolver, err := NewRequestViewResolver(h, crypto.SHA256, func(p types.PartitionID, s types.ShardID) (*storage.ShardInfo, []byte, error) {
		state, err := r.manager.blockStore().GetState()
		if err != nil {
			return nil, nil, err
		}
		id, err := state.CommittedHead.Block.Hash(crypto.SHA256)
		return r.manager.blockStore().ShardInfo(p, s), id, err
	}, nil)
	require.NoError(t, err)
	r.manager.SetViewResolver(resolver)
	return h
}

// Selection is explicit test wiring before activation and on process startup.
// A real install must preserve it; signed weighted proofs then take the same
// collection/certification and follower execution paths across a durable restart.
func TestQ3InstallPreservesSelectedRequestHistory(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true})
	histories := make([]*q3active.RequestHistory, len(c.replicas))
	for i, r := range c.replicas {
		histories[i] = selectRuntimeRequestHistory(t, r)
	}
	anchor := c.activateAll()
	exercise := func(persist bool) {
		for i, r := range c.replicas {
			require.Same(t, histories[i], r.manager.irReqVerifier.RequestHistory())
			view, enabled, err := r.manager.RequestView(q3fixture.PartitionID, types.ShardID{})
			require.NoError(t, err)
			require.True(t, enabled)
			require.EqualValues(t, 9, view.TotalWeight())
			require.EqualValues(t, 5, view.Threshold())
			// proofOn is the proof of the light or the heavy members built on the reference time, for the shard round and epoch of tr
			proofOn := func(heavy bool, tr certification.TechnicalRecord, reference uint64) *rctypes.IRChangeReq {
				req := &rctypes.IRChangeReq{Partition: q3fixture.PartitionID, Shard: types.ShardID{}, CertReason: rctypes.Quorum}
				for _, id := range view.Context().NodeIDs() {
					w, err := view.SignerWeight(id)
					require.NoError(t, err)
					if (w == 6) != heavy {
						continue
					}
					bcr := &certification.BlockCertificationRequest{PartitionID: q3fixture.PartitionID, ShardID: types.ShardID{}, NodeID: id, InputRecord: &types.InputRecord{
						Version: 1, Epoch: tr.Epoch, RoundNumber: tr.Round, PreviousHash: view.PreviousStateHash(), Hash: bytes.Repeat([]byte{0x81}, 32), BlockHash: bytes.Repeat([]byte{0x82}, 32), SummaryValue: []byte{3}, Timestamp: reference}}
					require.NoError(t, bcr.Sign(c.f.EVMSigners[id]))
					req.Requests = append(req.Requests, bcr)
				}
				return req
			}
			proof := func(heavy bool) *rctypes.IRChangeReq {
				return proofOn(heavy, view.ExpectedTR(), view.Reference().Time)
			}
			lights, heavy := proof(false), proof(true)
			_, err = r.manager.irReqVerifier.VerifyIRChangeReqView(view, lights)
			require.ErrorIs(t, err, quorumweight.ErrQuorumNotReached)
			require.NoError(t, r.manager.bufferIRChange(heavy))
			// The first successor block (7) switches the shard to the activated assignment and carries no request of it. The switch is a
			// change in the pipeline until it commits (QC of block 8), so the shard's proof is first proposed in block 9.
			var parent *storage.ExecutedBlock
			parent, err = r.manager.blockStore().Block(anchor.Slot)
			require.NoError(t, err)
			first := &rctypes.BlockData{Version: 3, Epoch: 2, Round: 7, Author: r.author(t, 7), Anchor: anchor, Payload: &rctypes.Payload{Version: 3}}
			b7, err := parent.Extend(first, r.manager.irReqVerifier, r.orchestration, crypto.SHA256, r.manager.log, r.manager.blockStore().LeaderInputs())
			require.NoError(t, err)
			second := &rctypes.BlockData{Version: 3, Epoch: 2, Round: 8, Author: r.author(t, 8), Payload: &rctypes.Payload{Version: 3},
				Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 7, ParentRoundNumber: anchor.Slot, Epoch: 2, CurrentRootHash: b7.RootHash}, LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, Epoch: 2}, Signatures: map[string]hex.Bytes{r.id().String(): {1}}}}
			b8, err := b7.Extend(second, r.manager.irReqVerifier, r.orchestration, crypto.SHA256, r.manager.log, r.manager.blockStore().LeaderInputs())
			require.NoError(t, err)
			qc8 := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 8, ParentRoundNumber: 7, Epoch: 2, CurrentRootHash: b8.RootHash},
				LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, Epoch: 2, Timestamp: 99, RootChainRoundNumber: 7, Hash: b7.RootHash}, Signatures: map[string]hex.Bytes{r.id().String(): {1}}}
			if persist {
				_, err = r.manager.blockStore().Add(first, r.manager.irReqVerifier)
				require.NoError(t, err)
				_, err = r.manager.blockStore().ProcessQc(second.Qc)
				require.NoError(t, err)
				_, err = r.manager.blockStore().Add(second, r.manager.irReqVerifier)
				require.NoError(t, err)
				_, err = r.manager.blockStore().ProcessQc(qc8)
				require.NoError(t, err)
			}
			// Block 9 carries qc8, which commits block 7. Block 7 recertified the shard in root epoch 2, so the requests of block 9 build on
			// that seal: in block 8 the shard is pending, and one built on the closed epoch's seal changes nothing.
			_, err = b7.Extend(&rctypes.BlockData{Version: 3, Epoch: 2, Round: 8, Author: r.author(t, 8), Payload: &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{heavy}}, Qc: second.Qc},
				r.manager.irReqVerifier, r.orchestration, crypto.SHA256, r.manager.log, r.manager.blockStore().LeaderInputs())
			require.ErrorIs(t, err, storage.ErrPendingChange)
			shardKey := types.PartitionShardID{PartitionID: q3fixture.PartitionID, ShardID: types.ShardID{}.Key()}
			ignored, err := b8.Extend(&rctypes.BlockData{Version: 3, Epoch: 2, Round: 9, Author: r.author(t, 9), Payload: &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{heavy}}, Qc: qc8},
				r.manager.irReqVerifier, r.orchestration, crypto.SHA256, r.manager.log, r.manager.blockStore().LeaderInputs())
			require.NoError(t, err)
			require.Equal(t, b8.ShardState.States[shardKey].IR, ignored.ShardState.States[shardKey].IR, "the request is built on the closed epoch's seal")
			require.NotContains(t, ignored.ShardState.Changed, shardKey)
			_, err = b7.GenerateCertificates(qc8, b7.ShardState.Changed)
			require.NoError(t, err)
			recert := b7.ShardState.States[shardKey].LastCR
			require.EqualValues(t, 2, recert.UC.GetRootEpoch())
			lights, heavy = proofOn(false, recert.Technical, recert.UC.UnicitySeal.Timestamp), proofOn(true, recert.Technical, recert.UC.UnicitySeal.Timestamp)
			block := func(req *rctypes.IRChangeReq) *rctypes.BlockData {
				return &rctypes.BlockData{Version: 3, Epoch: 2, Round: 9, Author: r.author(t, 9), Payload: &rctypes.Payload{Version: 3, Requests: []*rctypes.IRChangeReq{req}}, Qc: qc8}
			}
			_, err = b8.Extend(block(lights), r.manager.irReqVerifier, r.orchestration, crypto.SHA256, r.manager.log, r.manager.blockStore().LeaderInputs())
			require.ErrorIs(t, err, quorumweight.ErrQuorumNotReached)
			executed, err := b8.Extend(block(heavy), r.manager.irReqVerifier, r.orchestration, crypto.SHA256, r.manager.log, r.manager.blockStore().LeaderInputs())
			require.NoError(t, err)
			if persist {
				_, err = r.manager.blockStore().Add(block(heavy), r.manager.irReqVerifier)
				require.NoError(t, err)
			}
			shard := executed.ShardState.States[types.PartitionShardID{PartitionID: q3fixture.PartitionID, ShardID: types.ShardID{}.Key()}]
			require.Equal(t, heavy.Requests[0].InputRecord, shard.IR, "each follower executes the signed heavy proof")
			require.EqualValues(t, 1, shard.IR.Epoch)
		}
	}
	exercise(false)
	for i, r := range c.replicas {
		r.close()
		r.mustOpen(true)
		histories[i] = selectRuntimeRequestHistory(t, r)
		require.NoError(t, r.rt.Recover(context.Background()))
		r.startConsensus()
	}
	exercise(true)
}

// Production selects the view-aware request branch from the verified history: before the selection the collector keeps the committed
// ShardInfo (no view), after it every shard is judged under the view resolved from the history, the manager itself being the retained
// candidate source.
func TestSelectRequestHistorySelectsTheViewAwareBranch(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true})
	c.activateAll()
	r := c.heavy()

	_, enabled, err := r.manager.RequestView(q3fixture.PartitionID, types.ShardID{})
	require.NoError(t, err)
	require.False(t, enabled, "the legacy dispatch before the selection")

	require.ErrorIs(t, r.manager.SelectRequestHistory(nil), ErrNoRequestHistory)

	h, err := r.rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: r.manager, Anchor: func(types.PartitionID, types.ShardID) (*types.PartitionDescriptionRecord, error) {
		return r.f.ShardConf, nil
	}, HashAlg: crypto.SHA256, Network: q3fixture.Network, Version: 1})
	require.NoError(t, err)
	require.NoError(t, r.manager.SelectRequestHistory(h))
	require.Same(t, h, r.manager.irReqVerifier.RequestHistory(), "the request verifier judges under the same history")

	view, enabled, err := r.manager.RequestView(q3fixture.PartitionID, types.ShardID{})
	require.NoError(t, err)
	require.True(t, enabled, "the view-aware branch is selected")
	require.NotNil(t, view)
}
