package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
	"go.etcd.io/bbolt"
)

type qualityFixture struct {
	root QualityRoot
	orch mockOrchestration
	conf *types.PartitionDescriptionRecord
	key  types.PartitionShardID
	ids  []assignment.Identity
	// order names the leading root member for a round's offset in the epoch; nil is a plain rotation
	order func(offset uint64) int
	// dead members' root votes are missing from every certificate
	dead map[string]bool
}

func (f qualityFixture) leader(offset uint64) string {
	if f.order != nil {
		return f.root.Members[f.order(offset)].NodeID
	}
	return f.root.Members[offset%uint64(len(f.root.Members))].NodeID
}

func qualityFixtureKey(t testing.TB, i int) (string, []byte) {
	secret := sha256.Sum256([]byte(fmt.Sprintf("quality-public-test-key-%d", i)))
	signer, err := abcrypto.NewInMemorySecp256K1SignerFromKey(secret[:])
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	key, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	pub, err := libcrypto.UnmarshalSecp256k1PublicKey(key)
	require.NoError(t, err)
	id, err := peer.IDFromPublicKey(pub)
	require.NoError(t, err)
	return id.String(), key
}

func newQualityFixture(t testing.TB, n int, profile string) qualityFixture {
	f := qualityFixture{key: types.PartitionShardID{PartitionID: 1}, conf: &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 1, PartitionTypeID: epochtrust.EVMPartitionTypeID, Epoch: 1, T2Timeout: time.Second, PartitionParams: map[string]string{}}}
	f.key.ShardID = f.conf.ShardID.Key()
	if profile != "" {
		f.conf.PartitionParams[ParamQualityProfile] = profile
	}
	f.root.Policy = "obsolete-policy"
	f.root.Quorum = uint64(2*n/3 + 1)
	for i := 1; i <= n; i++ {
		r, rk := qualityFixtureKey(t, 2*i)
		e, ek := qualityFixtureKey(t, 2*i+1)
		id := make([]byte, 32)
		binary.BigEndian.PutUint64(id[24:], uint64(i))
		f.ids = append(f.ids, assignment.Identity{StakingID: id, RootNodeID: r, RootKey: rk, EVMNodeID: e, EVMKey: ek, Weight: 1})
		f.root.Members = append(f.root.Members, &types.NodeInfo{NodeID: r, SigKey: rk, Stake: 1})
		f.conf.Validators = append(f.conf.Validators, &types.NodeInfo{NodeID: e, SigKey: ek, Stake: 1})
	}
	for _, nodes := range [][]*types.NodeInfo{f.root.Members, f.conf.Validators} {
		slices.SortFunc(nodes, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	}
	f.orch = mockOrchestration{shardConfigs: func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
		return map[types.PartitionShardID]*types.PartitionDescriptionRecord{f.key: f.conf}, nil
	}, identities: func() ([]assignment.Identity, [32]byte) { return f.ids, [32]byte{} }}
	return f
}
func (f qualityFixture) LeaderCommittee(uint64) ([]string, bool, error) {
	var ids []string
	for _, m := range f.root.Members {
		ids = append(ids, m.NodeID)
	}
	return ids, true, nil
}
func (f qualityFixture) QualityRoot(uint64) (QualityRoot, error) { return f.root, nil }
func (f qualityFixture) QualityLeader(root QualityRoot, ring *rctypes.LeaderState, round uint64) (string, error) {
	return f.leader(round - ring.Start), nil
}
func (f qualityFixture) genesis(t testing.TB) *ExecutedBlock {
	b, err := NewGenesisBlock(5, crypto.SHA256, GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	return b
}

// first is the first block the shard can be judged in: its parent activates the shard and is committed.
func (f qualityFixture) first(t testing.TB) *ExecutedBlock {
	activation := f.child(t, f.genesis(t), 2, false)
	f.commit(t, activation)
	return f.child(t, activation, 3, false)
}

// resolvable is whether a child of parent may resolve the shard's round: its last change is certified on the branch.
func (f qualityFixture) resolvable(parent *ExecutedBlock) bool {
	return !parent.ShardState.States[f.key].Reference.Next(certOfBlock(parent)).Inherited
}

func (f qualityFixture) child(t testing.TB, parent *ExecutedBlock, round uint64, resolve bool) *ExecutedBlock {
	if resolve {
		return f.childResolution(t, parent, round, rctypes.T2Timeout, true)
	}
	return f.childResolution(t, parent, round, 0, false)
}

func (f qualityFixture) childResolution(t testing.TB, parent *ExecutedBlock, round uint64, kind rctypes.IRChangeReason, resolve bool) *ExecutedBlock {
	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: parent.GetRound(), Epoch: parent.BlockData.Epoch, CurrentRootHash: parent.RootHash}, Signatures: map[string]hex.Bytes{}}
	qc.LedgerCommitInfo = certOfBlock(parent).LedgerCommitInfo
	for _, m := range f.root.Members {
		if !f.dead[m.NodeID] {
			qc.Signatures[m.NodeID] = []byte{1}
		}
	}
	block := &rctypes.BlockData{Version: rctypes.VersionHandoff, Round: round, Epoch: parent.BlockData.Epoch, Timestamp: parent.BlockData.Timestamp + 1, Qc: qc, Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}
	start := parent.GetRound() + 1
	if parent.ShardState.Leader != nil {
		start = parent.ShardState.Leader.Start
	}
	block.Author = f.leader(round - start)
	var verifier IRChangeReqVerifier
	if resolve {
		old := parent.ShardState.States[f.key]
		ir := old.IR
		request := &rctypes.IRChangeReq{Partition: f.key.PartitionID, Shard: f.conf.ShardID, CertReason: kind}
		if kind == rctypes.Quorum || kind == rctypes.QuorumNotPossible {
			// Use a real signed fixture request from the scheduled producer; the independent
			// verifier fixture supplies the quorum/impossibility result for this execution test.
			for i, id := range f.ids {
				if id.EVMNodeID == old.TR.Leader {
					secret := sha256.Sum256([]byte(fmt.Sprintf("quality-public-test-key-%d", 2*(i+1)+1)))
					signer, err := abcrypto.NewInMemorySecp256K1SignerFromKey(secret[:])
					require.NoError(t, err)
					next := *old.IR
					next.RoundNumber = old.TR.Round
					next.Epoch = old.TR.Epoch
					next.Timestamp = block.Timestamp
					next.PreviousHash = bytes.Clone(old.IR.Hash)
					if kind == rctypes.Quorum {
						next.Hash = bytes.Repeat([]byte{byte(old.TR.Round)}, 32)
					}
					bcr := &certification.BlockCertificationRequest{PartitionID: f.key.PartitionID, ShardID: f.conf.ShardID, NodeID: id.EVMNodeID, InputRecord: &next}
					require.NoError(t, bcr.Sign(signer))
					request.Requests = []*certification.BlockCertificationRequest{bcr}
					if kind == rctypes.Quorum {
						ir = &next
					}
					break
				}
			}
			require.NotEmpty(t, request.Requests)
		}
		block.Payload.Requests = []*rctypes.IRChangeReq{request}
		verifier = mockIRVerifier{verify: func(uint64, *rctypes.IRChangeReq) (*types.InputRecord, error) { return ir, nil }}
	}
	b, err := parent.Extend(block, verifier, f.orch, crypto.SHA256, slog.New(slog.DiscardHandler), f)
	require.NoError(t, err)
	return b
}
func (f qualityFixture) commit(t testing.TB, b *ExecutedBlock) {
	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: b.GetRound() + 1, ParentRoundNumber: b.GetRound(), Epoch: b.BlockData.Epoch, CurrentRootHash: b.RootHash}, LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: b.GetRound(), Epoch: b.BlockData.Epoch, Timestamp: b.BlockData.Timestamp, Hash: b.RootHash}}
	_, err := b.GenerateCertificates(qc, b.ShardState.Changed, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	b.Qc, b.CommitQc = qc, qc
}

// TestCountedMembersInCertifiedSummary lets one of four members drop every block it should collect. The certified summary then names the other
// three, and a restarted and a restored root derive the same bytes. A summary with another mask is refused.
func TestCountedMembersInCertifiedSummary(t *testing.T) {
	f := newQualityFixture(t, 4, "1")
	random := rand.New(rand.NewPCG(1795, 4))
	var order []int
	f.order = func(offset uint64) int {
		for uint64(len(order)) <= offset {
			order = append(order, random.Perm(4)...)
		}
		return order[offset]
	}
	dropper := f.ids[0].RootNodeID
	parent := f.first(t)
	start := parent.ShardState.Leader.Start
	counted := func(b *ExecutedBlock) uint16 {
		pair, err := executingQualityPair(b.ShardState.States[f.key])
		require.NoError(t, err)
		return pair.Current().Summary.Counted
	}
	grow := func(parent *ExecutedBlock) *ExecutedBlock {
		round := parent.GetRound() + 1
		for f.leader(round+1-start) == dropper && f.leader(round-start) != dropper {
			round++
		}
		if f.resolvable(parent) {
			return f.childResolution(t, parent, round, rctypes.Quorum, true)
		}
		return f.child(t, parent, round, false)
	}
	for i := 0; counted(parent) == 0; i++ {
		require.Less(t, i, 300, "no mask")
		parent = grow(parent)
	}
	require.EqualValues(t, 0b1110, counted(parent))
	f.commit(t, parent)

	raw, err := types.Cbor.Marshal(parent)
	require.NoError(t, err)
	var restarted ExecutedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &restarted))
	require.NoError(t, initBlock(&restarted, f.orch))
	head := leaderCheckpoint(t, parent)
	head.Qc, head.CommitQc = parent.Qc, parent.CommitQc
	raw, err = types.Cbor.Marshal(head)
	require.NoError(t, err)
	var checkpoint abdrc.CommittedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &checkpoint))
	restored, err := NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
	require.NoError(t, err)

	masks := 0
	for live, cold := parent, []*ExecutedBlock{&restarted, restored}; masks < 3; {
		child := grow(live)
		require.NoError(t, replayQualityChild(live, child, f.orch, f))
		for i := range cold {
			cold[i] = grow(cold[i])
			require.Equal(t, child.RootHash, cold[i].RootHash)
			require.Equal(t, child.ShardState.States[f.key].Stat.Summary, cold[i].ShardState.States[f.key].Stat.Summary)
		}
		if counted(child) != 0 && !bytes.Equal(child.ShardState.States[f.key].Stat.Summary, live.ShardState.States[f.key].Stat.Summary) {
			masks++
			for _, mask := range []uint16{counted(child), 0, 0b0111} {
				bad := *child
				shard := *child.ShardState.States[f.key]
				summary, err := quality.DecodeSummary(shard.Stat.Summary)
				require.NoError(t, err)
				summary.Counted = mask
				shard.Stat.Summary, err = summary.Encode()
				require.NoError(t, err)
				shard.TR.StatHash, err = shard.statHash(crypto.SHA256)
				require.NoError(t, err)
				bad.ShardState.States = map[types.PartitionShardID]*ShardInfo{f.key: &shard}
				err = replayQualityChild(live, &bad, f.orch, f)
				if mask == counted(child) {
					require.NoError(t, err)
				} else {
					require.Error(t, err, "mask %04b", mask)
				}
			}
		}
		live = child
	}
}

// TestLongestStatisticalRecordRestartsAndImports stores and transfers the current record of 16 members with counters that need all eight bytes.
func TestLongestStatisticalRecordRestartsAndImports(t *testing.T) {
	f := newQualityFixture(t, 16, "1")
	parent := f.first(t)
	stat := &parent.ShardState.States[f.key].Stat
	for _, counter := range []*uint64{&stat.Blocks, &stat.BlockFees, &stat.BlockSize, &stat.StateSize, &stat.MaxFee, &stat.MaxBlockSize, &stat.MaxStateSize} {
		*counter = 1 << 63
	}
	head := f.childResolution(t, parent, parent.GetRound()+1, rctypes.Quorum, true)
	f.commit(t, head)
	pair, err := executingQualityPair(head.ShardState.States[f.key])
	require.NoError(t, err)
	require.Len(t, pair.CurrentBytes(), quality.MaxRecordBytes)

	raw, err := types.Cbor.Marshal(head)
	require.NoError(t, err)
	var restarted ExecutedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &restarted))
	require.NoError(t, initBlock(&restarted, f.orch))
	checkpoint := leaderCheckpoint(t, head)
	checkpoint.Qc, checkpoint.CommitQc = head.Qc, head.CommitQc
	raw, err = types.Cbor.Marshal(checkpoint)
	require.NoError(t, err)
	var imported abdrc.CommittedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &imported))
	restored, err := NewRootBlock(&imported, crypto.SHA256, f.orch, ProfileHandoff)
	require.NoError(t, err)

	child := f.child(t, head, head.GetRound()+1, false)
	for _, cold := range []*ExecutedBlock{&restarted, restored} {
		got, err := executingQualityPair(cold.ShardState.States[f.key])
		require.NoError(t, err)
		require.Equal(t, pair.Bytes(), got.Bytes())
		require.Equal(t, child.RootHash, f.child(t, cold, head.GetRound()+1, false).RootHash)
	}
}

func TestQualityRootExecutionForkAndRestart(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	first := f.first(t)
	f.commit(t, first)
	a := first.ShardState.States[f.key]
	genesis, err := executingQualityPair(a)
	require.NoError(t, err)
	require.Equal(t, genesis.PreviousBytes(), genesis.CurrentBytes())
	require.Zero(t, genesis.Current().Summary.ObservationRound)
	require.NotEmpty(t, a.LastCR.QualityPair)
	firstService := bytes.Clone(first.ShardState.Leader.Service)
	scheduler := first.ShardState.Leader.Clone()
	scheduler.Service = nil
	schedulerBytes, err := types.Cbor.Marshal(scheduler)
	require.NoError(t, err)
	wantDigest, err := first.ShardState.qualityLive.LeaderDigest(schedulerBytes)
	require.NoError(t, err)
	digest, err := first.ShardState.Leader.Digest()
	require.NoError(t, err)
	require.Equal(t, wantDigest[:], digest)
	second := f.child(t, first, 4, true)
	b := second.ShardState.States[f.key]
	pair, err := executingQualityPair(b)
	require.NoError(t, err)
	require.EqualValues(t, 4, pair.Current().Summary.ObservationRound)
	require.EqualValues(t, 2, pair.Current().Summary.Samples)
	var failures int
	for i, m := range f.ids {
		if m.EVMNodeID == a.TR.Leader {
			failures = int(pair.Current().Summary.Rows[i].EVMTurns)
			require.Zero(t, pair.Current().Summary.Rows[i].EVMSuccesses)
		}
	}
	require.Equal(t, 1, failures)
	require.Equal(t, a.LastCR.QualityPair, b.LastCR.QualityPair, "executing TR is newer than LastCR")
	fork := f.child(t, first, 6, false)
	require.NotEqual(t, second.RootHash, fork.RootHash)
	require.Equal(t, firstService, []byte(first.ShardState.Leader.Service))
	require.Equal(t, a.Stat.Summary, fork.ShardState.States[f.key].Stat.Summary)
	require.NoError(t, replayQualityChild(first, second, f.orch, f))
	// A stored child whose carried QC changes but whose service snapshot has
	// not changed must be refused even if the snapshot is structurally valid.
	changedQC := *second
	blockData := *second.BlockData
	qc := *blockData.Qc
	qc.Signatures = make(map[string]hex.Bytes)
	for id, sig := range blockData.Qc.Signatures {
		if id != f.root.Members[0].NodeID {
			qc.Signatures[id] = sig
		}
	}
	blockData.Qc = &qc
	changedQC.BlockData = &blockData
	require.Error(t, replayQualityChild(first, &changedQC, f.orch, f))
	// A valid but different branch window cannot replace the carried branch.
	bad := *second
	bad.ShardState.Leader = second.ShardState.Leader.Clone()
	bad.ShardState.Leader.Service = bytes.Clone(fork.ShardState.Leader.Service)
	require.Error(t, replayQualityChild(first, &bad, f.orch, f))
	raw, err := types.Cbor.Marshal(first)
	require.NoError(t, err)
	var restored ExecutedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &restored))
	require.NoError(t, initBlock(&restored, f.orch))
	replay := f.child(t, &restored, 4, true)
	require.Equal(t, second.RootHash, replay.RootHash)
	require.Equal(t, b.Stat.Summary, replay.ShardState.States[f.key].Stat.Summary)
	entries, err := toRecoveryShardInfo(first)
	require.NoError(t, err)
	head := abdrc.CommittedBlock{Block: first.BlockData, ShardInfo: entries, Qc: first.Qc,
		CommitQc: first.CommitQc, Control: first.ShardState.Control, Leader: first.ShardState.Leader}
	raw, err = types.Cbor.Marshal(head)
	require.NoError(t, err)
	var checkpoint abdrc.CommittedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &checkpoint))
	require.NoError(t, checkpoint.ShardInfo[0].QualityPreimagesValid())
	imported, err := NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
	require.NoError(t, err)
	require.Equal(t, second.RootHash, f.child(t, imported, 4, true).RootHash)
	checkpoint.ShardInfo[0].LastQualityPair[20] ^= 1
	_, err = NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
	require.Error(t, err)
	// A later ordinary block with no resolution leaves the certified bytes intact.
	third := f.child(t, second, 5, false)
	require.Equal(t, b.Stat.Summary, third.ShardState.States[f.key].Stat.Summary)
	require.NotEqual(t, second.ShardState.Leader.Service, third.ShardState.Leader.Service)
}

func TestQualityRootOnlyAndShardRotation(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	// The third member dies early on, so the epoch closes with it passed over.
	dead := f.ids[2]
	f.dead = map[string]bool{dead.RootNodeID: true}
	closing := f.first(t)
	for !closing.ShardState.qualityLive.PassedOver(3) || closing.GetRound() < 30 {
		closing = f.turn(t, closing, dead.EVMNodeID)
	}
	f.commit(t, closing)
	old := closing.ShardState.States[f.key]
	oldStat, err := types.Cbor.Marshal(old.Stat)
	require.NoError(t, err)
	frozen := *closing
	closed := *closing.ShardState.Control
	closed.Phase, closed.OrderedRound = "committed", closing.GetRound()
	frozen.ShardState.Control = &closed
	suffix := f.child(t, &frozen, closing.GetRound()+1, false)
	require.Equal(t, closing.RootHash, suffix.RootHash)
	require.Equal(t, closing.ShardState.Leader, suffix.ShardState.Leader)
	require.Equal(t, old.LastCR.QualityPair, suffix.ShardState.States[f.key].LastCR.QualityPair)
	for _, rotate := range []bool{false, true} {
		t.Run(fmt.Sprint(rotate), func(t *testing.T) {
			nextFixture := f
			target := *old
			hash, err := RootOnlySuccessorTRHash(old, 2)
			require.NoError(t, err)
			if rotate {
				nextFixture = newQualityFixture(t, 4, "1")
				nextFixture.conf.Epoch = 2
				nextFixture.orch.past = func(epoch uint64) (*types.PartitionDescriptionRecord, []assignment.Identity) {
					if epoch == f.conf.Epoch {
						return f.conf, f.ids
					}
					return nil, nil
				}
				rotated, _, err := advanceShardConfigurationWith(old, nextFixture.conf, crypto.SHA256, (*ShardInfo).resetTrustBase, nextFixture.ids)
				require.NoError(t, err)
				target = *rotated
				tr, err := successorTechnicalRecord(old, nextFixture.conf, crypto.SHA256, nextFixture.ids)
				require.NoError(t, err)
				hash, err = tr.Hash()
				require.NoError(t, err)
			}
			record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 1, OrderedRound: closing.GetRound(), ActivationRound: 51, Kind: "commit", PredecessorBodyID: make([]byte, 32), FrozenID: make([]byte, 32), NextBodyID: bytes.Repeat([]byte{1}, 32), SuccessorTRHash: hash}
			anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{2}, 32), Epoch: 2, Slot: 50, StateRoot: closing.RootHash}
			parent := *closing
			parent.BlockData = &rctypes.BlockData{Epoch: 2, Round: 50, Anchor: anchor}
			control := *closing.ShardState.Control
			control.Phase = "committed"
			control.OrderedRound = closing.GetRound()
			control.RecordBytes = record.Bytes()
			parent.ShardState.Control = &control
			nextControl := control
			nextControl.Epoch = 2
			nextControl.Phase = "idle"
			next := ShardStates{Control: &nextControl, States: map[types.PartitionShardID]*ShardInfo{f.key: &target}}
			block := &rctypes.BlockData{Epoch: 2, Round: 51, Anchor: anchor, Author: nextFixture.root.Members[0].NodeID}
			configs, _ := nextFixture.orch.ShardConfigs(51)
			step, err := startQuality(&parent, block, &next, configs, nextFixture.orch, true, false, nextFixture)
			require.NoError(t, err)
			require.Empty(t, parent.ShardState.Leader.History(block.Epoch))
			require.Equal(t, rctypes.LeaderHistory{{Round: 50}, {Round: 51}}, next.Leader.History(block.Epoch))
			current := next.States[f.key]
			sum, err := quality.DecodeSummary(current.Stat.Summary)
			require.NoError(t, err)
			require.EqualValues(t, 2, sum.RootEpoch)
			require.Zero(t, sum.ObservationRound)
			require.Zero(t, sum.Samples)
			r, e := step.state.Slots()
			require.EqualValues(t, 1, r)
			require.Zero(t, e)
			if rotate {
				require.Equal(t, oldStat, []byte(current.PrevEpochStat))
				require.EqualValues(t, old.TR.Round+1, current.TR.Round)
				require.Equal(t, current.TR.Round, current.AssignmentStart, "successor starts in slot zero")
				seat, err := current.evmOrder.AtRound(current.AssignmentStart, current.TR.Round)
				require.NoError(t, err)
				require.Equal(t, seat.NodeID, current.TR.Leader)
				require.False(t, step.state.PassedOver(3), "the first turn goes by the plain order")
			} else {
				require.True(t, step.state.PassedOver(3), "the authorized turn goes on")
				require.Equal(t, old.PrevEpochStat, current.PrevEpochStat)
				require.Equal(t, old.TR.Round, current.TR.Round)
				require.Equal(t, old.AssignmentStart, current.AssignmentStart)
				require.Equal(t, old.TR.Leader, current.TR.Leader)
				require.Equal(t, old.TR.FeeHash, current.TR.FeeHash)
			}
			require.NotEqual(t, old.TR.StatHash, current.TR.StatHash)
			trials := 0
			for turn := range 8 {
				// The new epoch doesn't have to learn again that the member is dead.
				kind := rctypes.Quorum
				if current.TR.Leader == dead.EVMNodeID {
					kind = rctypes.T2Timeout
					if turn > 0 {
						trials++
					}
				}
				require.NoError(t, step.resolve(current, kind, 52))
				current.TR.Round++
				require.NoError(t, current.authorizeEVMLeader(step.state))
				require.Equal(t, current.TR.Leader != dead.EVMNodeID, step.state.PassedOver(3), "passed over except in a trial, turn %d", turn)
			}
			require.LessOrEqual(t, trials, 1)
			if !rotate {
				stale, err := old.TR.Hash()
				require.NoError(t, err)
				record.SuccessorTRHash = stale
				control.RecordBytes = record.Bytes()
				badTarget := *old
				next.States[f.key] = &badTarget
				_, err = startQuality(&parent, block, &next, configs, nextFixture.orch, true, false, nextFixture)
				require.ErrorIs(t, err, ErrAssignmentHistory)
			}
		})
	}
}

func TestQualityHistoryProjectionAndRecovery(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	first := f.first(t)
	f.commit(t, first)
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	require.NoError(t, db.WriteBlock(first, true))
	second := f.child(t, first, 4, true)
	f.commit(t, second)
	require.NoError(t, db.CommitBlock(second, nil, nil, nil))
	cr := second.ShardState.States[f.key].LastCR
	hash, err := cr.Technical.Hash()
	require.NoError(t, err)
	pair, err := db.QualityPair(5, f.key.PartitionID, f.conf.ShardID, [32]byte(hash))
	require.NoError(t, err)
	require.Equal(t, cr.QualityPair, pair)
	// Interrupt before the projection: the unclean restart rolls back both
	// the head and its pending preimage, and exact replay restores both.
	require.NoError(t, db.db.Close())
	require.NoError(t, db.signing.Close())
	require.NoError(t, db.boundary.Close())
	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	_, err = db.QualityPair(5, f.key.PartitionID, f.conf.ShardID, [32]byte(hash))
	require.ErrorIs(t, err, quality.ErrMissing)
	preceding, err := db.ReadCommittedRoot(t.Context())
	require.NoError(t, err)
	require.Equal(t, first.RootHash, preceding.RootHash)
	require.NoError(t, initBlock(preceding, f.orch))
	retry := f.child(t, preceding, 4, true)
	require.Equal(t, second.RootHash, retry.RootHash)
	f.commit(t, retry)
	require.Equal(t, cr.QualityPair, retry.ShardState.States[f.key].LastCR.QualityPair)
	require.NoError(t, db.WriteBlock(second, true))
	require.NoError(t, db.Close())
	require.NoError(t, os.Remove(chainPath(path)))
	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	defer db.Close()
	head, err := db.ReadCommittedRoot(t.Context())
	require.NoError(t, err)
	require.Equal(t, second.RootHash, head.RootHash)
	pair, err = db.QualityPair(5, f.key.PartitionID, f.conf.ShardID, [32]byte(hash))
	require.NoError(t, err)
	require.Equal(t, cr.QualityPair, pair)
	require.NoError(t, initBlock(head, f.orch))
	normal := f.child(t, second, 5, false)
	replayed := f.child(t, head, 5, false)
	require.Equal(t, normal.RootHash, replayed.RootHash)
	require.NoError(t, db.WriteBlock(replayed, false))
	require.NoError(t, db.Close())
	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	defer db.Close()
	tree, err := NewBlockTree(db, f.orch, GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	store := withTree(&BlockStore{storage: db, orchestration: f.orch}, tree)
	store.SetLeaderInputs(f)
	require.NoError(t, store.ValidateQualityReplay())
	pending, err := tree.FindBlock(5)
	require.NoError(t, err)
	require.Equal(t, normal.RootHash, pending.RootHash)
	ring := tree.root.data.ShardState.Leader
	latest := &ring.Records[len(ring.Records)-1]
	saved := latest.Voters
	latest.Voters = []byte{1}
	require.ErrorIs(t, store.ValidateQualityReplay(), quality.ErrBounds)
	latest.Voters = saved
}

func TestQualityProjectionCrash(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	first := f.first(t)
	f.commit(t, first)
	second := f.child(t, first, 4, true)
	f.commit(t, second)
	last := second.ShardState.States[f.key].LastCR
	hash, err := last.Technical.Hash()
	require.NoError(t, err)
	if side := os.Getenv("BFT_TEST_QUALITY_CRASH_SIDE"); side != "" {
		db, err := OpenRootBoltStorageWithDurability(os.Getenv("BFT_TEST_QUALITY_CRASH_PATH"), RootDurability{})
		require.NoError(t, err)
		require.NoError(t, db.WriteBlock(first, true))
		require.NoError(t, db.CommitBlock(second, nil, nil, nil))
		db.boundaryPrepared = func(tx *bbolt.Tx) {
			if side == "before" {
				os.Exit(boundaryCrashExit)
			}
			if side == "after" {
				tx.OnCommit(func() { os.Exit(boundaryCrashExit) })
			}
		}
		db.historyReclaimed = func(tx *bbolt.Tx) {
			if side == "reclaimed" {
				os.Exit(boundaryCrashExit)
			}
			if side == "committed" {
				tx.OnCommit(func() { os.Exit(boundaryCrashExit) })
			}
		}
		require.NoError(t, db.WriteBlock(second, true))
		t.Fatal("target projection boundary was not reached")
	}
	for _, side := range []string{"before", "after", "reclaimed", "committed"} {
		t.Run(side, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.db")
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestQualityProjectionCrash$")
			cmd.Env = append(os.Environ(), "BFT_TEST_QUALITY_CRASH_SIDE="+side, "BFT_TEST_QUALITY_CRASH_PATH="+path)
			out, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			require.ErrorAs(t, err, &exited, string(out))
			require.Equal(t, boundaryCrashExit, exited.ExitCode(), string(out))
			db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
			require.NoError(t, err)
			defer db.Close()
			head, err := db.ReadCommittedRoot(t.Context())
			require.NoError(t, err)
			retained, err := db.QualityPair(5, f.key.PartitionID, f.conf.ShardID, [32]byte(hash))
			if side == "before" {
				require.ErrorIs(t, err, quality.ErrMissing)
				require.Equal(t, first.RootHash, head.RootHash)
				require.NoError(t, initBlock(head, f.orch))
				replay := f.child(t, head, 4, true)
				require.Equal(t, second.RootHash, replay.RootHash)
			} else {
				require.NoError(t, err)
				require.Equal(t, last.QualityPair, retained)
				require.Equal(t, second.RootHash, head.RootHash)
			}
		})
	}
}

func BenchmarkQualityRootExecution(b *testing.B) {
	for _, n := range []int{5, 16} {
		for _, profile := range []string{"", "2"} {
			b.Run(fmt.Sprintf("n%d/profile%s", n, profile), func(b *testing.B) {
				f := newQualityFixture(b, n, profile)
				parent := f.child(b, f.genesis(b), 2, false)
				// Use a full native schedule ring and service windows of the main profile.
				if profile == "" {
					parent.ShardState.Leader, _ = rctypes.NewLeaderState(bytes.Repeat([]byte{1}, 32), 1, 2, uint64(n), 2)
				}
				for i := 0; i < n*64+2; i++ {
					parent = f.child(b, parent, parent.GetRound()+1, f.resolvable(parent))
				}
				child := f.child(b, parent, parent.GetRound()+1, f.resolvable(parent))
				raw, err := types.Cbor.Marshal(child)
				require.NoError(b, err)
				pendingBytes := len(raw)
				f.commit(b, child)
				raw, err = types.Cbor.Marshal(child)
				require.NoError(b, err)
				committedBytes := len(raw)
				last := child.ShardState.States[f.key].LastCR
				pairBytes := len(last.QualityPair)
				historyBytes := 0
				if pairBytes != 0 {
					hash, err := last.Technical.Hash()
					require.NoError(b, err)
					key, err := qualityPairKey(5, f.key.PartitionID, f.conf.ShardID, [32]byte(hash))
					require.NoError(b, err)
					historyBytes = len(key) + pairBytes
				}
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					_ = f.child(b, parent, parent.GetRound()+1, f.resolvable(parent))
				}
				b.ReportMetric(float64(pendingBytes), "pending-B/block")
				b.ReportMetric(float64(committedBytes), "committed-B/block")
				b.ReportMetric(float64(pairBytes), "pair-B/resolution")
				b.ReportMetric(float64(historyBytes), "immutable-B/resolution")
			})
		}
	}
}

// Measure the actual private split-store commit path at full windows, including
// the existing batched immutable projection. No network or signing is timed.
func BenchmarkQualityRootCommit(b *testing.B) {
	for _, n := range []int{5, 16} {
		for _, profile := range []string{"", "2"} {
			b.Run(fmt.Sprintf("n%d/profile%s", n, profile), func(b *testing.B) {
				f := newQualityFixture(b, n, profile)
				parent := f.child(b, f.genesis(b), 2, false)
				if profile == "" {
					parent.ShardState.Leader, _ = rctypes.NewLeaderState(bytes.Repeat([]byte{1}, 32), 1, 2, uint64(n), 2)
				}
				for i := 0; i < n*64+2; i++ {
					parent = f.child(b, parent, parent.GetRound()+1, f.resolvable(parent))
				}
				f.commit(b, parent)
				path := filepath.Join(b.TempDir(), "root.db")
				db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
				require.NoError(b, err)
				defer db.Close()
				require.NoError(b, db.WriteBlock(parent, true))
				size := func(p string) int64 { info, err := os.Stat(p); require.NoError(b, err); return info.Size() }
				history := func() int64 {
					var total int64
					require.NoError(b, db.viewHistory(func(h historySnapshot) error {
						return h.walk(qualityPairPrefix, qualityPairPrefix, false, func(k, v []byte) (bool, error) { total += int64(len(k) + len(v)); return true, nil })
					}))
					return total
				}
				beforeBase, beforeReplica, beforeHistory := size(path), size(chainPath(path)), history()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					child := f.child(b, parent, parent.GetRound()+1, f.resolvable(parent))
					f.commit(b, child)
					require.NoError(b, db.CommitBlock(child, nil, nil, nil))
					parent = child
				}
				b.StopTimer()
				b.ReportMetric(float64(size(path)-beforeBase)/float64(b.N), "durable-file-B/round")
				b.ReportMetric(float64(size(chainPath(path))-beforeReplica)/float64(b.N), "replica-file-B/round")
				b.ReportMetric(float64(history()-beforeHistory)/float64(b.N), "immutable-B/round")
			})
		}
	}
}

// Exercise actual execution and the recovery/replay paths with the same selector.
func TestEVMOrderRequiresCanonicalStakingIdentities(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	_, err := NewShardInfo(f.conf, crypto.SHA256)
	require.ErrorIs(t, err, ErrAssignmentHistory)
	ids := slices.Clone(f.ids)
	ids[0].StakingID = bytes.Clone(ids[0].StakingID)
	ids[0].StakingID[0] = 1
	_, err = NewShardInfo(f.conf, crypto.SHA256, ids)
	require.ErrorIs(t, err, ErrAssignmentHistory)
	info, err := NewShardInfo(f.conf, crypto.SHA256, f.ids)
	require.NoError(t, err)
	info.AssignmentStart = 0
	require.ErrorIs(t, info.restoreEVMOrder(f.conf, f.orch), evmorder.ErrOrder)
}

func TestEVMOrderLiveReplayAndCheckpoint(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	parent := f.child(t, f.genesis(t), 2, false)
	f.commit(t, parent)
	var seats []evmorder.Seat
	for _, id := range f.ids {
		seats = append(seats, evmorder.Seat{ID: binary.BigEndian.Uint64(id.StakingID[24:]), NodeID: id.EVMNodeID})
	}
	order, err := evmorder.New(f.conf.PartitionID, f.conf.ShardID, f.conf.Epoch, seats)
	require.NoError(t, err)
	require.EqualValues(t, 1, parent.ShardState.States[f.key].AssignmentStart)
	turns, good := map[string]int{}, map[string]int{}
	tampered := false
	for slot := uint64(0); slot < 15; slot++ {
		old := parent.ShardState.States[f.key]
		want := order.Leader(slot)
		require.Equal(t, want.NodeID, old.TR.Leader)
		// The round is judged once its start is certified on the branch. Until then, and in one more block at slot 4, ordinary root
		// commits without a resolution only repeat the pending authority.
		for extra := slot == 4; extra || !f.resolvable(parent); extra = false {
			waiting := f.child(t, parent, parent.GetRound()+1, false)
			require.Equal(t, old.TR, waiting.ShardState.States[f.key].TR)
			parent = waiting
		}
		// Everybody fails in the first and the third cycle, so nobody fails twice in a row.
		kind := rctypes.Quorum
		if slot/5 != 1 {
			kind = []rctypes.IRChangeReason{rctypes.T2Timeout, rctypes.QuorumNotPossible}[slot%2]
		}
		next := f.childResolution(t, parent, parent.GetRound()+1, kind, true)
		require.NoError(t, replayQualityChild(parent, next, f.orch, f))
		turns[want.NodeID]++
		if kind == rctypes.Quorum {
			good[want.NodeID]++
		}
		info := next.ShardState.States[f.key]
		require.EqualValues(t, 1, info.AssignmentStart)
		require.Equal(t, order.Leader(slot+1).NodeID, info.TR.Leader)
		summary, err := quality.DecodeSummary(info.Stat.Summary)
		require.NoError(t, err)
		for i, id := range f.ids {
			require.Equal(t, turns[id.EVMNodeID], int(summary.Rows[i].EVMTurns))
			require.Equal(t, good[id.EVMNodeID], int(summary.Rows[i].EVMSuccesses))
		}
		f.commit(t, next)
		// Both a disk reopen and an authenticated checkpoint install recover the start.
		raw, err := types.Cbor.Marshal(next)
		require.NoError(t, err)
		var restored ExecutedBlock
		require.NoError(t, types.Cbor.Unmarshal(raw, &restored))
		require.NoError(t, initBlock(&restored, f.orch))
		require.Equal(t, info.AssignmentStart, restored.ShardState.States[f.key].AssignmentStart)
		entries, err := toRecoveryShardInfo(next)
		require.NoError(t, err)
		head := abdrc.CommittedBlock{Block: next.BlockData, ShardInfo: entries, Qc: next.Qc, CommitQc: next.CommitQc, Control: next.ShardState.Control, Leader: next.ShardState.Leader}
		raw, err = types.Cbor.Marshal(head)
		require.NoError(t, err)
		var checkpoint abdrc.CommittedBlock
		require.NoError(t, types.Cbor.Unmarshal(raw, &checkpoint))
		imported, err := NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
		require.NoError(t, err)
		require.Equal(t, next.RootHash, imported.RootHash)
		require.Equal(t, info.TR.Leader, imported.ShardState.States[f.key].TR.Leader)
		// Even a substituted start with the same currently selected leader changes the root commitment.
		if slot > 6 {
			for alternative := uint64(2); alternative <= info.TR.Round; alternative++ {
				seat, err := order.AtRound(alternative, info.TR.Round)
				require.NoError(t, err)
				if seat.NodeID == info.TR.Leader {
					checkpoint.ShardInfo[0].AssignmentStart = alternative
					tampered = true
					_, err = NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
					require.ErrorIs(t, err, ErrControlCheckpoint)
					break
				}
			}
		}
		parent = imported
	}
	require.True(t, tampered, "the fixture exercises a different start with the same current leader")
}

func TestReplayRejectsChangedEVMOrderStart(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	parent := f.child(t, f.genesis(t), 2, false)
	child := f.child(t, parent, 3, false)
	require.NoError(t, replayQualityChild(parent, child, f.orch, f))
	next := *child.ShardState.States[f.key]
	next.AssignmentStart++
	child.ShardState.States[f.key] = &next
	require.ErrorIs(t, replayQualityChild(parent, child, f.orch, f), evmorder.ErrOrder)
}

func TestRestoreRejectsWrongEVMSlotLeader(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	head := f.child(t, f.genesis(t), 2, false)
	require.NoError(t, initBlock(head, f.orch))
	shard := head.ShardState.States[f.key]
	leader, err := shard.selectLeader(shard.TR.Round + 1)
	require.NoError(t, err)
	require.NotEqual(t, shard.TR.Leader, leader)
	shard.TR.Leader = leader
	require.ErrorIs(t, initBlock(head, f.orch), evmorder.ErrOrder)
	shard.TR.Leader = "nobody"
	require.ErrorIs(t, shard.restoreEVMOrder(f.conf, f.orch), evmorder.ErrOrder)
}

// turn resolves the shard's round: a timeout if the given node leads it, else a
// block. Every step is replayed like after a restart.
func (f qualityFixture) turn(t testing.TB, parent *ExecutedBlock, failing string) *ExecutedBlock {
	parent = f.untilResolvable(t, parent)
	kind := rctypes.Quorum
	if parent.ShardState.States[f.key].TR.Leader == failing {
		kind = rctypes.T2Timeout
	}
	next := f.childResolution(t, parent, parent.GetRound()+1, kind, true)
	require.NoError(t, replayQualityChild(parent, next, f.orch, f))
	return next
}

func (f qualityFixture) untilResolvable(t testing.TB, parent *ExecutedBlock) *ExecutedBlock {
	for !f.resolvable(parent) {
		next := f.child(t, parent, parent.GetRound()+1, false)
		require.NoError(t, replayQualityChild(parent, next, f.orch, f))
		parent = next
	}
	return parent
}

// TestDeadMemberGetsNoEVMTurns stops one of five members. It loses one turn,
// then the others lead. Live roots, replay, a disk restart and a checkpoint
// start name the same leaders and refuse any other.
func TestDeadMemberGetsNoEVMTurns(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	dead := f.ids[1]
	parent := f.first(t)
	f.dead = map[string]bool{dead.RootNodeID: true}
	turns, lost, refused := map[string]int{}, 0, 0
	for resolved := 0; resolved < 60; resolved++ {
		leader := parent.ShardState.States[f.key].TR.Leader
		turns[leader]++
		if leader == dead.EVMNodeID {
			lost++
		}
		before := f.untilResolvable(t, parent)
		parent = f.turn(t, before, dead.EVMNodeID)
		f.commit(t, parent)
		info := parent.ShardState.States[f.key]
		owner, err := info.selectLeader(info.TR.Round)
		require.NoError(t, err)

		raw, err := types.Cbor.Marshal(parent)
		require.NoError(t, err)
		var restarted ExecutedBlock
		require.NoError(t, types.Cbor.Unmarshal(raw, &restarted))
		require.NoError(t, initBlock(&restarted, f.orch))
		head := leaderCheckpoint(t, parent)
		head.Qc, head.CommitQc = parent.Qc, parent.CommitQc
		raw, err = types.Cbor.Marshal(head)
		require.NoError(t, err)
		var checkpoint abdrc.CommittedBlock
		require.NoError(t, types.Cbor.Unmarshal(raw, &checkpoint))
		restored, err := NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
		require.NoError(t, err)
		require.Equal(t, info.TR.Leader, restored.ShardState.States[f.key].TR.Leader)

		if owner != info.TR.Leader {
			refused++
			restarted.ShardState.States[f.key].TR.Leader = owner
			require.ErrorIs(t, initBlock(&restarted, f.orch), evmorder.ErrOrder)
			checkpoint.ShardInfo[0].IRTR.Leader = owner
			_, err = NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
			require.ErrorIs(t, err, evmorder.ErrOrder)
			bad := *parent
			shard := *info
			shard.TR.Leader = owner
			bad.ShardState.States = map[types.PartitionShardID]*ShardInfo{f.key: &shard}
			require.ErrorIs(t, replayQualityChild(before, &bad, f.orch, f), evmorder.ErrOrder)
		}
		parent = restored
	}
	require.Equal(t, 4, lost, "the first of twelve own turns and every third one after it")
	require.Equal(t, 8, refused)
	for _, id := range f.ids {
		if id.EVMNodeID != dead.EVMNodeID {
			require.GreaterOrEqual(t, turns[id.EVMNodeID], 12)
		}
	}
	summary, err := quality.DecodeSummary(parent.ShardState.States[f.key].Stat.Summary)
	require.NoError(t, err)
	require.EqualValues(t, 8, summary.Rows[1].EVMTurns, "a full window without success")
	require.Zero(t, summary.Rows[1].EVMSuccesses)

	// It returns after more than three failures, so its trial comes after eight
	// own turns passed over at most. The success gives it all turns back.
	f.dead = nil
	own, led := 0, 0
	for own < 12 {
		info := parent.ShardState.States[f.key]
		owner, err := info.selectLeader(info.TR.Round)
		require.NoError(t, err)
		if owner == dead.EVMNodeID {
			own++
			if info.TR.Leader == owner {
				led++
			} else {
				require.Zero(t, led, "no turn is lost after the trial")
				require.LessOrEqual(t, own, 8)
			}
		}
		parent = f.turn(t, parent, "")
	}
	require.GreaterOrEqual(t, led, 4)
}

func TestScoringRejectsWrongEVMSlotLeader(t *testing.T) {
	f := newQualityFixture(t, 5, "1")
	parent := f.child(t, f.genesis(t), 2, false)
	child := f.child(t, parent, 3, false)
	configs, err := f.orch.ShardConfigs(3)
	require.NoError(t, err)
	step, err := startQuality(parent, child.BlockData, &child.ShardState, configs, f.orch, false, false, f)
	require.NoError(t, err)
	shard := *parent.ShardState.States[f.key]
	leader, err := shard.selectLeader(shard.TR.Round + 1)
	require.NoError(t, err)
	require.NotEqual(t, shard.TR.Leader, leader)
	shard.TR.Leader = leader
	require.ErrorIs(t, step.resolve(&shard, rctypes.T2Timeout, 3), quality.ErrMismatch)
}

// Exercise both cold paths after the empty markers and the first samples
// have aged out, with more root turns kept than the summary counts.
// Root-node order differs from staking order.
func TestLeaderHistoryAfterTrimAndRestart(t *testing.T) {
	f := newQualityFixture(t, 16, "1")
	f.ids[0].Weight = 2
	f.root.Quorum = 12 // 17 votes
	for _, m := range f.root.Members {
		if m.NodeID == f.ids[0].RootNodeID {
			m.Stake = 2
		}
	}
	for _, m := range f.conf.Validators {
		if m.NodeID == f.ids[0].EVMNodeID {
			m.Stake = 2
		}
	}
	parent := f.first(t)
	for i := 0; i < 300; i++ {
		round := parent.GetRound() + 1
		if i%10 == 0 {
			round += 1 + uint64(i/10%2)
		}
		child := f.child(t, parent, round, false)
		h := child.ShardState.Leader.History(child.BlockData.Epoch)
		last := h[len(h)-1]
		require.Equal(t, []byte{0xff, 0xff}, last.Voters)
		if round-parent.GetRound() == 1 {
			require.NotZero(t, last.Collector)
			require.Equal(t, child.BlockData.Author, f.root.Members[last.Collector-1].NodeID)
		} else {
			require.Zero(t, last.Collector)
		}
		require.NoError(t, replayQualityChild(parent, child, f.orch, f))
		parent = child
	}
	require.Len(t, parent.ShardState.Leader.Records, 71)
	for i, kept := range rootTurnsKept(t, parent) {
		require.Greater(t, kept, 8, "member %d", i)
		require.LessOrEqual(t, kept, 16, "member %d", i)
		require.EqualValues(t, 8, parent.ShardState.qualityLive.Summary(1, 1).Rows[i].RootTurns)
	}
	f.commit(t, parent)
	path := filepath.Join(t.TempDir(), "leader.db")
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	require.NoError(t, db.WriteBlock(parent, true))
	require.NoError(t, db.Close())
	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	defer db.Close()
	tree, err := NewBlockTree(db, f.orch, GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	store := withTree(&BlockStore{storage: db, orchestration: f.orch}, tree)
	store.SetLeaderInputs(f)
	require.NoError(t, store.ValidateQualityReplay())

	head := leaderCheckpoint(t, parent)
	head.Qc, head.CommitQc = parent.Qc, parent.CommitQc
	raw, err := types.Cbor.Marshal(head)
	require.NoError(t, err)
	var checkpoint abdrc.CommittedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &checkpoint))
	imported, err := NewRootBlock(&checkpoint, crypto.SHA256, f.orch, ProfileHandoff)
	require.NoError(t, err)

	live := f.child(t, parent, parent.GetRound()+1, false)
	for _, cold := range []*ExecutedBlock{tree.Root(), imported} {
		require.Equal(t, parent.ShardState.Leader, cold.ShardState.Leader)
		replayed := f.child(t, cold, live.GetRound(), false)
		require.Equal(t, live.ShardState.Leader, replayed.ShardState.Leader)
		require.Equal(t, live.RootHash, replayed.RootHash)
	}
	forged := *live
	forged.ShardState.Leader = live.ShardState.Leader.Clone()
	last := &forged.ShardState.Leader.Records[70]
	last.Collector = last.Collector%16 + 1
	require.Error(t, replayQualityChild(parent, &forged, f.orch, f))
}

// rootTurnsKept counts each member's root turns in the stored scoring state.
func rootTurnsKept(t *testing.T, b *ExecutedBlock) []int {
	t.Helper()
	var service struct {
		_                 struct{} `cbor:",toarray"`
		Epoch             uint64
		Assignment        []byte
		RootSlot, EVMSlot uint64
		Samples           []cbor.RawMessage
		Members           []struct {
			_    struct{} `cbor:",toarray"`
			Root []byte
			EVM  []cbor.RawMessage
		}
		Health     []byte
		PassedOver uint64
	}
	require.NoError(t, cbor.Unmarshal(b.ShardState.Leader.Service, &service))
	kept := make([]int, len(service.Members))
	for i, m := range service.Members {
		kept[i] = len(m.Root) / 4
	}
	return kept
}
