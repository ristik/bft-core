package consensus

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

type scoringOrchestration struct {
	conf *types.PartitionDescriptionRecord
	ids  []assignment.Identity
}

func (o scoringOrchestration) NetworkID() types.NetworkID { return o.conf.NetworkID }
func (o scoringOrchestration) ShardConfig(types.PartitionID, types.ShardID, uint64) (*types.PartitionDescriptionRecord, error) {
	return o.conf, nil
}
func (o scoringOrchestration) ShardConfigs(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	return map[types.PartitionShardID]*types.PartitionDescriptionRecord{{PartitionID: o.conf.PartitionID, ShardID: o.conf.ShardID.Key()}: o.conf}, nil
}
func (o scoringOrchestration) ShardConfigByHash(_ types.PartitionID, _ types.ShardID, hash []byte, alg crypto.Hash) (*types.PartitionDescriptionRecord, error) {
	if got, err := o.conf.Hash(alg); err != nil || !bytes.Equal(got, hash) {
		return nil, storage.ErrConfigHistory
	}
	return o.conf, nil
}
func (o scoringOrchestration) AcknowledgedIdentities(types.PartitionID, types.ShardID, uint64) ([]assignment.Identity, [32]byte, error) {
	return o.ids, [32]byte{}, nil
}

type scoringTrust struct {
	fakePolicies
	fakeSigning
	tb *types.RootTrustBaseV1
}

func (s *scoringTrust) GetByEpoch(uint64) (*types.RootTrustBaseV1, error) { return s.tb, nil }

func scoringNode(t *testing.T, i int) *types.NodeInfo {
	t.Helper()
	secret := sha256.Sum256([]byte(fmt.Sprintf("quality-execution-public-fixture-%d", i)))
	signer, err := abcrypto.NewInMemorySecp256K1SignerFromKey(secret[:])
	require.NoError(t, err)
	v, err := signer.Verifier()
	require.NoError(t, err)
	key, err := v.MarshalPublicKey()
	require.NoError(t, err)
	id, err := network.NodeIDFromPublicKeyBytes(key)
	require.NoError(t, err)
	return &types.NodeInfo{NodeID: id.String(), SigKey: key, Stake: 1}
}

// Exercise the actual production QualityLeader dispatcher through root block
// execution and a cold durable checkpoint. The missed member and collector are
// taken independently from the live selector's authenticated parent history.
func TestQualityScoringUsesLivePolicyAcrossGapAndRestart(t *testing.T) {
	for _, policy := range []string{trustbase.LeaderPolicyReputationV3} {
		t.Run(policy, func(t *testing.T) {
			orch := scoringOrchestration{conf: &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 1,
				PartitionTypeID: epochtrust.EVMPartitionTypeID, Epoch: 1, PartitionParams: map[string]string{storage.ParamQualityProfile: "1"}}}
			var nodes []*types.NodeInfo
			var members []continuity.Member
			for i := 1; i <= 4; i++ {
				r, e := scoringNode(t, 2*i), scoringNode(t, 2*i+1)
				id := continuity.StakingID{31: byte(i)}
				nodes = append(nodes, r)
				orch.conf.Validators = append(orch.conf.Validators, e)
				orch.ids = append(orch.ids, assignment.Identity{StakingID: id[:], RootNodeID: r.NodeID, RootKey: r.SigKey, EVMNodeID: e.NodeID, EVMKey: e.SigKey, Weight: 1})
				members = append(members, continuity.Member{ID: id, RootNodeID: r.NodeID, RootKey: r.SigKey, EVMNodeID: e.NodeID, EVMKey: e.SigKey, Weight: 1})
			}
			for _, set := range [][]*types.NodeInfo{nodes, orch.conf.Validators} {
				slices.SortFunc(set, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
			}
			a, err := quality.NewAssignment(members)
			require.NoError(t, err)
			trust := &scoringTrust{fakePolicies: fakePolicies{policy: policy}, fakeSigning: fakeSigning{cfg: votesig.Config{Scheme: votesig.SchemeDomainBound}}, tb: &types.RootTrustBaseV1{RootNodes: nodes, QuorumThreshold: 3}}
			inputs := trustLeaderInputs{quality: &qualityScheduleCache{}, store: trust}
			log := slog.New(slog.DiscardHandler)
			genesis, err := storage.NewGenesisBlock(5, crypto.SHA256, storage.GenesisPins{}, storage.ProfileHandoff)
			require.NoError(t, err)
			root, err := inputs.QualityRoot(genesis.BlockData.Epoch)
			require.NoError(t, err)
			omit := false
			child := func(parent *storage.ExecutedBlock, round uint64, in trustLeaderInputs) *storage.ExecutedBlock {
				t.Helper()
				ring := parent.ShardState.Leader
				if ring == nil {
					var err error
					ring, err = rctypes.NewLeaderState(parent.RootHash, parent.BlockData.Epoch, parent.GetRound()+1, uint64(len(nodes)), round)
					require.NoError(t, err)
					ring.Records = ring.Records[:1]
				}
				live, err := newEpochLeader(trust, ring.Epoch, ring.Start, nodes, nil, func() (Leader, error) {
					return reputationLeader(storage.ProfileHandoff, &rctypes.EpochAnchor{GenesisID: ring.Genesis, Epoch: ring.Epoch, Slot: ring.Start - 1}, trust.tb, trust, func() leaderHeads {
						return scoringHead{ring: ring}
					})
				})
				require.NoError(t, err)
				author, err := live.GetLeaderForRound(round)
				require.NoError(t, err)
				qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: parent.GetRound(), Epoch: parent.BlockData.Epoch, CurrentRootHash: parent.RootHash}, Signatures: map[string]hex.Bytes{}}
				for i, member := range nodes {
					if i == 0 && omit {
						continue
					}
					qc.Signatures[member.NodeID] = []byte{1}
				}
				data := &rctypes.BlockData{Version: rctypes.VersionHandoff, Round: round, Epoch: parent.BlockData.Epoch, Timestamp: parent.BlockData.Timestamp + 1, Author: author.String(), Qc: qc, Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}
				out, err := parent.Extend(data, nil, orch, crypto.SHA256, log, in)
				require.NoError(t, err)
				return out
			}
			parent := child(genesis, 2, inputs)
			qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 3, ParentRoundNumber: 2, Epoch: parent.BlockData.Epoch, CurrentRootHash: parent.RootHash}, LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: 2, Epoch: parent.BlockData.Epoch, Timestamp: parent.BlockData.Timestamp, Hash: parent.RootHash}}
			_, err = parent.GenerateCertificates(qc, parent.ShardState.Changed, log)
			require.NoError(t, err)
			parent.Qc, parent.CommitQc = qc, qc
			missed, err := inputs.QualityLeader(root, parent.ShardState.Leader, 3)
			require.NoError(t, err)
			collector, err := inputs.QualityLeader(root, parent.ShardState.Leader, 4)
			require.NoError(t, err)
			require.NotEqual(t, missed, collector)
			got := child(parent, 4, inputs)
			state, err := quality.DecodeState(got.ShardState.Leader.Service, quality.TestProfile, parent.BlockData.Epoch, a)
			require.NoError(t, err)
			summary := state.Summary(orch.conf.Epoch, 4)
			for i, m := range members {
				row := summary.Rows[i]
				if m.RootNodeID == missed {
					require.EqualValues(t, 1, row.RootTurns-row.RootSuccesses)
					require.EqualValues(t, 1, row.NextCollectorWeight)
				} else {
					require.Equal(t, row.RootTurns, row.RootSuccesses)
				}
				if m.RootNodeID == collector {
					require.Positive(t, row.RootSuccesses)
				}
			}
			// A cold root reloads the committed parent, reconstructs the live
			// scoring context and uses the same policy for the very same gap.
			path := filepath.Join(t.TempDir(), "root.db")
			db, err := storage.OpenRootBoltStorageWithDurability(path, storage.RootDurability{})
			require.NoError(t, err)
			require.NoError(t, db.WriteBlock(parent, true))
			require.NoError(t, db.Close())
			db, err = storage.OpenRootBoltStorageWithDurability(path, storage.RootDurability{})
			require.NoError(t, err)
			defer db.Close()
			tree, err := storage.NewBlockTree(db, orch, storage.GenesisPins{}, storage.ProfileHandoff)
			require.NoError(t, err)
			cold := trustLeaderInputs{quality: &qualityScheduleCache{}, store: trust}
			replayed := child(tree.Root(), 4, cold)
			require.Equal(t, got.RootHash, replayed.RootHash)
			require.Equal(t, got.ShardState.Leader.Service, replayed.ShardState.Leader.Service)
			if policy == trustbase.LeaderPolicyReputationV3 {
				// Reach sustained omission on both branches. A gap charges
				// only the final missed slot from P, even as the child evicts
				// an old voter record. The next longer gap charges nobody.
				omit = true
				p, q := parent, tree.Root()
				for r := uint64(3); r <= 48; r++ {
					p, q = child(p, r, inputs), child(q, r, cold)
					require.Equal(t, p.RootHash, q.RootHash)
				}
				for gap := uint64(1); gap <= 21; gap++ {
					r := p.GetRound() + gap + 1
					x := child(p, r, inputs)
					require.Equal(t, x.RootHash, child(q, r, cold).RootHash, gap)
					want := ""
					if gap <= 20 {
						want, err = inputs.QualityLeader(root, p.ShardState.Leader, r-1)
						require.NoError(t, err)
					}
					scored, err := quality.DecodeState(x.ShardState.Leader.Service, quality.TestProfile, p.BlockData.Epoch, a)
					require.NoError(t, err)
					for i, row := range scored.Summary(orch.conf.Epoch, r).Rows {
						misses := uint8(0)
						if members[i].RootNodeID == want {
							misses = 1
						}
						require.Equal(t, misses, row.RootTurns-row.RootSuccesses, gap)
					}
				}
			}
			// A far recovery slot is history-independent; the gap is too large
			// to charge a missed turn, but its actual collector succeeds.
			recovery := got.ShardState.Leader.Start + got.ShardState.Leader.Lag + 252
			require.Equal(t, child(got, recovery, inputs).RootHash, child(replayed, recovery, cold).RootHash)
		})
	}
}

type scoringHead struct{ ring *rctypes.LeaderState }

func (h scoringHead) LeaderHead() (uint64, *rctypes.LeaderState, bool) {
	return h.ring.Records[len(h.ring.Records)-1].Round, h.ring, false
}

// Every scored root turn names the member that had to collect it, as the
// selector schedules it on that block's own history. That includes the first
// block after skipped rounds, unequal weights and substituted turns.
func TestQualityScoringNamesNextCollector(t *testing.T) {
	const n, start = 5, 2
	orch := scoringOrchestration{conf: &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 1,
		PartitionTypeID: epochtrust.EVMPartitionTypeID, Epoch: 1, PartitionParams: map[string]string{storage.ParamQualityProfile: "1"}}}
	var nodes []*types.NodeInfo
	staking := make(map[string]int) // position in staking order
	for i := range n {
		r, e := scoringNode(t, 2*i+2), scoringNode(t, 2*i+3)
		if i == 1 {
			r.Stake, e.Stake = 2, 2
		}
		id := continuity.StakingID{31: byte(i + 1)}
		staking[r.NodeID] = i
		nodes = append(nodes, r)
		orch.conf.Validators = append(orch.conf.Validators, e)
		orch.ids = append(orch.ids, assignment.Identity{StakingID: id[:], RootNodeID: r.NodeID, RootKey: r.SigKey, EVMNodeID: e.NodeID, EVMKey: e.SigKey, Weight: r.Stake})
	}
	for _, set := range [][]*types.NodeInfo{nodes, orch.conf.Validators} {
		slices.SortFunc(set, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	}
	require.False(t, slices.IsSortedFunc(nodes, func(a, b *types.NodeInfo) int { return staking[a.NodeID] - staking[b.NodeID] }))
	trust := &scoringTrust{fakePolicies: fakePolicies{policy: trustbase.LeaderPolicyReputationV3}, fakeSigning: fakeSigning{cfg: votesig.Config{Scheme: votesig.SchemeDomainBound}},
		tb: &types.RootTrustBaseV1{RootNodes: nodes, QuorumThreshold: 5}}
	inputs := trustLeaderInputs{quality: &qualityScheduleCache{}, store: trust}
	parent, err := storage.NewGenesisBlock(5, crypto.SHA256, storage.GenesisPins{}, storage.ProfileHandoff)
	require.NoError(t, err)
	root, err := inputs.QualityRoot(parent.BlockData.Epoch)
	require.NoError(t, err)
	absent := nodes[slices.IndexFunc(nodes, func(m *types.NodeInfo) bool { return m.Stake == 1 })].NodeID
	rng := rand.New(rand.NewPCG(1795, 1))
	expected, substituted, misses := "", 0, 0
	for i := range 400 {
		gap := []uint64{0, 0, 0, 0, 0, 0, 0, 1, 2, 4*n + 5}[rng.IntN(10)]
		if i == 0 {
			gap = 3
		}
		round := parent.GetRound() + 1 + gap
		ring := parent.ShardState.Leader
		if ring == nil {
			ring, err = rctypes.NewLeaderState(parent.RootHash, parent.BlockData.Epoch, parent.GetRound()+1, n, round)
			require.NoError(t, err)
			ring.Records = ring.Records[:1]
			require.EqualValues(t, start, ring.Start)
		}
		author, err := inputs.QualityLeader(root, ring, round)
		require.NoError(t, err)
		empty := ring.Clone()
		empty.Records = empty.Records[:1]
		scheduled, err := inputs.QualityLeader(root, empty, round)
		require.NoError(t, err)
		if author != scheduled {
			substituted++
		}
		if gap == 0 {
			require.Equal(t, expected, author, "round %d", round)
		}
		qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: parent.GetRound(), Epoch: parent.BlockData.Epoch, CurrentRootHash: parent.RootHash}, Signatures: map[string]hex.Bytes{}}
		for _, m := range nodes {
			if m.NodeID != absent {
				qc.Signatures[m.NodeID] = []byte{1}
			}
		}
		data := &rctypes.BlockData{Version: rctypes.VersionHandoff, Round: round, Epoch: parent.BlockData.Epoch, Timestamp: parent.BlockData.Timestamp + 1, Author: author, Qc: qc, Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}}
		missed := ""
		if gap > 0 && gap <= 4*n+4 {
			missed, err = inputs.QualityLeader(root, ring, round-1)
			require.NoError(t, err)
			misses++
		}
		child, err := parent.Extend(data, nil, orch, crypto.SHA256, slog.New(slog.DiscardHandler), inputs)
		require.NoError(t, err)
		expected, err = inputs.QualityLeader(root, child.ShardState.Leader, round+1)
		require.NoError(t, err)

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
		require.NoError(t, cbor.Unmarshal(child.ShardState.Leader.Service, &service))
		newest := func(node string, age uint64) []byte {
			b := service.Members[staking[node]].Root
			for ; len(b) > 0; b = b[:len(b)-4] {
				if turn := b[len(b)-4:]; uint64(turn[0])<<8|uint64(turn[1]) == age {
					return turn[2:]
				}
			}
			return nil
		}
		require.Equal(t, []byte{byte(staking[expected]), 1}, newest(author, 0), "round %d", round)
		if missed != "" {
			require.Equal(t, []byte{byte(staking[author]), 0}, newest(missed, 1), "round %d", round)
		} else if gap > 0 {
			for _, m := range nodes {
				require.Nil(t, newest(m.NodeID, 1))
			}
		}
		parent = child
	}
	require.Positive(t, substituted)
	require.Positive(t, misses)
}
