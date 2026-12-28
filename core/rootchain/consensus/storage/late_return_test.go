package storage_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// exactReturn is the return to K from the committee f installed as shard epoch 1, which never certified a block: its candidate and body.
func (f *vxPartitions) exactReturn(t *testing.T, predecessor []byte, earliest uint64) ([]byte, q3format.BodyV3) {
	t.Helper()
	confs, err := f.orch.ShardConfigs(earliest)
	require.NoError(t, err)
	installed := confs[vxShard]
	lctx, err := storage.LifecycleFor(f.orch, vxShard.PartitionID, types.ShardID{}, 0, installed)
	require.NoError(t, err)
	require.NotNil(t, lctx.Head, "premise: a committee that has not certified")
	lc, succ, root, bindings, err := assignment.DeriveRecovery(*lctx.Head, installed)
	require.NoError(t, err)
	chain, err := storage.CommittedChain(f.orch, vxShard.PartitionID, types.ShardID{}, 0)
	require.NoError(t, err)
	supersedes, err := chain.Supersession()
	require.NoError(t, err)
	next, err := types.Cbor.Marshal(succ)
	require.NoError(t, err)
	old, err := trust.PDRHash(installed)
	require.NoError(t, err)
	raw, err := assignment.Candidate{Version: assignment.CandidateVersion, Kind: assignment.KindRecovery, Network: vxNetwork, Predecessor: predecessor,
		RootMembers: root, OldShardEpoch: installed.Epoch, OldActiveHash: old[:], Assignment: next, Supersedes: supersedes, Bindings: bindings,
		Identities: lc.Identities, Authorization: lc.Authorization, ReplacedAssignment: lc.ReplacedAssignment, Quality: lc.Quality}.Encode()
	require.NoError(t, err)

	digest := sha256.Sum256(raw)
	body := f.q3
	body.Epoch, body.EarliestActivation, body.Members = 3, earliest, nil
	for _, i := range f.k {
		body.Members = append(body.Members, trust.Member{StakingID: string(i.StakingID), NodeID: i.RootNodeID, ConsensusKey: i.RootKey, Weight: i.Weight})
	}
	body.ChangeRecordHash = handoffstate.D4CandidateContextHash(vxNetwork, predecessor, 0, digest[:], earliest)
	return raw, body
}

// A new committee does not certify, and the root returns to the old one. The rounds take 500 ms, so the Freeze orders in the last round of the
// window's certified time: after its rounds, and after the activation round its Prepare named. The return completes all the same: the Commit
// moves the activation behind itself, the old committee acknowledges, and the EVM goes on.
func TestExactReturnWithAFreezeAfterThePreparedActivationRound(t *testing.T) {
	evm := map[string]string{certification.MinCertifiedBlockIntervalParam: "8s", certification.RootRoundLengthParam: "800ms"}
	t.Run("24 rounds", func(t *testing.T) { lateReturn(t, evm, nil, nil, 24) })
	t.Run("30 rounds of 800 ms, derived from the configuration, up to the Freeze", func(t *testing.T) { lateReturn(t, evm, nil, derivedRules{}, 30) })
	t.Run("30 rounds, the length set by another shard, up to the Freeze", func(t *testing.T) {
		lateReturn(t, map[string]string{certification.MinCertifiedBlockIntervalParam: "8s"},
			map[string]string{certification.RootRoundLengthParam: "800ms"}, derivedRules{}, 30)
	})
}

// derivedRules marks a chain that derives the rounds of the window. Its Prepare carries the successor.
type derivedRules struct{ storage.V3FreezeRules }

func (derivedRules) Derived() bool { return true }

func lateReturn(t *testing.T, evm, aggregator map[string]string, rules storage.V3FreezeRules, windowRounds uint64) {
	f := newVXPartitionsWith(t, evm, aggregator, nil, false)
	checkpoint, primary, retained := f.committed(t)
	require.NoError(t, storage.InstallCommittedForTest(retained, f.orch, checkpoint, primary))
	first, err := f.activate(t, checkpoint, primary, retained)
	require.NoError(t, err)
	require.EqualValues(t, 1, first.ShardState.States[vxShard].TR.Epoch, "premise: the new committee is installed")
	require.EqualValues(t, 0, first.ShardState.States[vxShard].IR.Epoch, "premise: and has not certified")

	authority := *f.auth
	authority.Pred, authority.Root, authority.FreezeParent, authority.Rules = primary.NextBodyID, f.cand.RootMembers, f.parentEV, rules
	epoch := uint64(2)
	child := func(parent *storage.ExecutedBlock, round, ts uint64, records ...[]byte) *rctypes.BlockData {
		b := f.block(parent, round, ts, records)
		b.Epoch, b.Qc.VoteInfo.Epoch, b.Qc.VoteInfo.RoundNumber = epoch, epoch, parent.GetRound()
		return b
	}
	extend := func(parent *storage.ExecutedBlock, b *rctypes.BlockData, verifier storage.IRChangeReqVerifier) (*storage.ExecutedBlock, error) {
		return storage.ExtendVerifiedForTest(parent, b, f.orch, &authority, f.candidates, f.svc, verifier)
	}
	// every accepted block is executed a second time by a root restored from a checkpoint of its parent
	must := func(parent *storage.ExecutedBlock, b *rctypes.BlockData, verifier storage.IRChangeReqVerifier) *storage.ExecutedBlock {
		t.Helper()
		next, err := extend(parent, b, verifier)
		require.NoError(t, err)
		if parent.BlockData.Anchor == nil {
			again, err := extend(restoreExpiryCheckpoint(t, f.vxFixture, parent), b, verifier)
			require.NoError(t, err)
			require.Equal(t, next.RootHash, again.RootHash, "round %d", b.Round)
		}
		return next
	}

	const start, window = uint64(2_002), uint64(24) // the block time of the Prepare, and the seconds of the window: three blocks of 8 s
	idle := must(first, child(first, first.GetRound()+1, start-1), nil)
	p := idle.GetRound() + 1
	raw, body := f.exactReturn(t, primary.NextBodyID, p+windowRounds+storage.HandoffActivationMarginRounds)
	id, digest := body.Identity(), sha256.Sum256(raw)
	record := handoffstate.OrderedHandoffRecord{Network: vxNetwork, Epoch: 2, Kind: "prepare", OrderedRound: p, ActivationRound: body.EarliestActivation,
		PredecessorBodyID: primary.NextBodyID, NextBodyID: id[:], FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}
	records := [][]byte{record.Bytes()}
	if rules != nil {
		companion, err := storage.PrepareCompanion(body.Encode(), digest[:], raw, nil)
		require.NoError(t, err)
		records = append(records, companion)
	}
	head := must(idle, child(idle, p, start, records...), nil)
	require.Equal(t, windowRounds, max(storage.PrepareFreezeLapseRounds, head.ShardState.Control.PrepareFreezeRounds))
	// certify is a block in which the EVM shard asks for a certificate
	certify := func(parent *storage.ExecutedBlock, round, ts uint64) error {
		b := child(parent, round, ts)
		b.Payload.Requests = []*rctypes.IRChangeReq{{Partition: vxShard.PartitionID, CertReason: rctypes.Quorum}}
		_, err := extend(parent, b, &evmVerifier{epoch: 1})
		return err
	}
	last := p + 2*window // the last round of the window at two rounds a second
	for r := p + 1; r < last; r++ {
		head = must(head, child(head, r, start+(r-p)/2), nil)
	}
	require.Greater(t, last, record.ActivationRound, "premise: the Freeze comes after the activation round of the Prepare")

	record.Kind, record.OrderedRound = "freeze", last
	record.FrozenID = handoffstate.D4FrozenID(id[:], body.StateSummary, f.parentEV, digest[:], 0, primary.NextBodyID)
	companion, err := storage.FreezeV3Authorization{Version: 3, Body: body.Encode(), Parent: f.parentEV, Candidate: digest[:], Preimage: raw,
		Signatures: map[string]hex.Bytes{nodeid.Named("r1"): {1}}}.Bytes()
	require.NoError(t, err)
	late := record
	late.OrderedRound = last + 1
	tail := must(head, child(head, last, start+window), nil)
	_, err = extend(tail, child(tail, last+1, start+window, late.Bytes(), companion), nil)
	require.ErrorContains(t, err, "lapsed true", "one round later the window is over")
	require.ErrorIs(t, certify(head, last, start+window), storage.ErrHandoffFrozen, "in the last round of the window the EVM is still paused")
	require.NoError(t, certify(tail, last+1, start+window), "one round later it is not")
	for r := last + 1; r <= p+4*window; r++ { // no Freeze: the next attempt opens after two windows of time
		require.Zero(t, rootState(t, tail).Backoff.Attempt, "round %d", tail.GetRound())
		tail = must(tail, child(tail, r, start+(r-p)/2), nil)
	}
	require.Zero(t, rootState(t, tail).Backoff.Attempt)
	require.EqualValues(t, 1, rootState(t, must(tail, child(tail, p+4*window+1, start+2*window), nil)).Backoff.Attempt)
	frozen := must(head, child(head, last, start+window, record.Bytes(), companion), nil)
	require.Equal(t, "endorsed", frozen.ShardState.Control.Phase)
	require.Equal(t, digest[:], frozen.ShardState.Control.CandidateDigest)
	for _, r := range []uint64{last + 1, last + 60} { // no window ends a frozen handoff
		require.ErrorIs(t, certify(frozen, r, start+1_000), storage.ErrHandoffFrozen)
	}

	if rules != nil {
		// The Commit is the same from here on. With these rules it also judges the request history of the next epoch, which the fixture lacks.
		return
	}

	f.candidates[string(id[:])] = raw
	record.Kind, record.OrderedRound = "commit", last+1
	var ok bool
	record.ActivationRound, ok = storage.CommitActivationRound(body.EarliestActivation, record.OrderedRound)
	require.True(t, ok)
	require.EqualValues(t, record.OrderedRound+storage.HandoffActivationMarginRounds, record.ActivationRound, "the Commit moves the activation behind itself")
	record.SuccessorTRHash, err = storage.ExpectedCommitTRForTest(f.candidates, frozen.ShardState.Control, record, frozen.ShardState.States[vxShard])
	require.NoError(t, err)
	early := record
	early.ActivationRound = body.EarliestActivation
	early.SuccessorTRHash, err = storage.ExpectedCommitTRForTest(f.candidates, frozen.ShardState.Control, early, frozen.ShardState.States[vxShard])
	require.NoError(t, err)
	_, err = extend(frozen, child(frozen, early.OrderedRound, start+window, early.Bytes()), nil)
	require.ErrorIs(t, err, storage.ErrHandoffRecord, "the round the Prepare named has passed")
	done := must(frozen, child(frozen, record.OrderedRound, start+window, record.Bytes()), nil)
	require.Equal(t, "committed", done.ShardState.Control.Phase)
	checkpoint = must(done, child(done, record.OrderedRound+1, start+window+1), nil)

	// the epoch switch installs K again as shard epoch 2, on the last block K certified
	returned := vxRetained{body: map[string][]byte{string(id[:]): body.Encode()}, v5: map[string][]byte{string(id[:]): raw}}
	require.NoError(t, storage.InstallCommittedForTest(returned, f.orch, checkpoint, record))
	epoch, authority.Pred, authority.Root = 3, id[:], f.kRoot
	anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{0x6f}, 32), Epoch: 3, Slot: record.ActivationRound - 1, StateRoot: bytes.Clone(checkpoint.RootHash)}
	parent := *checkpoint
	parent.BlockData = &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: 3, Round: anchor.Slot, Timestamp: checkpoint.BlockData.Timestamp,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}, Anchor: anchor}
	opening := &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: 3, Round: record.ActivationRound, Timestamp: start + window + 5,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff, PosControls: []rctypes.PosControl{f.closure(t, record)}}, Anchor: anchor}
	head, err = extend(&parent, opening, nil)
	require.NoError(t, err)
	shard := head.ShardState.States[vxShard]
	require.EqualValues(t, 2, shard.TR.Epoch)
	require.EqualValues(t, 0, shard.IR.Epoch)
	require.Equal(t, f.parentEV, []byte(shard.IR.BlockHash))
	require.Equal(t, record.SuccessorTRHash, trHash(t, shard))

	// K acknowledges with its first block, and certifies the next one
	produce := func(state byte) {
		t.Helper()
		head = must(head, child(head, head.GetRound()+1, head.BlockData.Timestamp+1), nil) // the change before this one is certified
		shard := head.ShardState.States[vxShard]
		input := *shard.IR
		input.Epoch, input.RoundNumber, input.Timestamp = shard.TR.Epoch, shard.TR.Round, head.BlockData.Timestamp
		input.PreviousHash, input.Hash, input.BlockHash = shard.IR.Hash, bytes.Repeat([]byte{state}, 32), bytes.Repeat([]byte{state + 1}, 32)
		request := &certification.BlockCertificationRequest{PartitionID: vxShard.PartitionID, NodeID: f.members[4].evm, InputRecord: &input}
		require.NoError(t, request.Sign(f.members[4].ek.signer))
		b := child(head, head.GetRound()+1, head.BlockData.Timestamp+8)
		b.Payload.Requests = []*rctypes.IRChangeReq{{Partition: vxShard.PartitionID, CertReason: rctypes.Quorum, Requests: []*certification.BlockCertificationRequest{request}}}
		head = must(head, b, &expiryAckVerifier{input: &input})
		require.Equal(t, bytes.Repeat([]byte{state}, 32), []byte(head.ShardState.States[vxShard].IR.Hash))
	}
	produce(0x51)
	shard = head.ShardState.States[vxShard]
	require.Equal(t, shard.TR.Epoch, shard.IR.Epoch, "acknowledged")
	require.Empty(t, posState(t, head).Pending)
	require.Len(t, head.ShardState.Records, 2)
	require.Equal(t, rootrecords.KindRecoveryAck, head.ShardState.Records[0].Kind)
	require.Equal(t, rootrecords.KindBoundary, head.ShardState.Records[1].Kind)
	require.Equal(t, f.r, rootState(t, head).Acknowledged, "the election result of the committee that did not certify is settled")
	produce(0x61)
	require.Equal(t, "idle", head.ShardState.Control.Phase)
}

func trHash(t *testing.T, si *storage.ShardInfo) []byte {
	t.Helper()
	h, err := si.TR.Hash()
	require.NoError(t, err)
	return h
}
