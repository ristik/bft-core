package consensus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	trustactivation "github.com/unicitynetwork/bft-core/core/trustbase/activation"
	trusthistorystore "github.com/unicitynetwork/bft-core/core/trustbase/history"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Start the ordinary production managers on empty stores, with the signed
// governed genesis and actual request/leader/signing authorities installed.
// The only substituted component is message transport, shared with the
// existing live weighted-consensus suite.
func TestGovernedGenesisFirstCertification(t *testing.T) {
	const network = 5
	nodes, _ := testutils.CreateTestNodes(t, 5)
	shards, _ := testutils.CreateTestNodes(t, 5)
	slices.SortFunc(nodes, func(a, b *testutils.TestNode) int {
		return strings.Compare(a.PeerConf.ID.String(), b.PeerConf.ID.String())
	})
	unit := new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18))
	var principals []*big.Int
	for _, units := range []int64{200000, 200000, 200000, 10, 10} {
		principals = append(principals, new(big.Int).Mul(big.NewInt(units), unit))
	}
	raw, votes, err := assignment.QualityGenesisVotes(principals, assignment.StakeValues{BondUnit: unit, MinBond: new(big.Int).Mul(unit, big.NewInt(10)), VotingLimit: assignment.QualityMaxVotingStake()})
	require.NoError(t, err)
	require.Equal(t, []uint64{20, 20, 20, 10, 10}, votes)
	var roots, evms []*types.NodeInfo
	var ids []assignment.Identity
	for i, node := range nodes {
		root, evm := node.NodeInfo(t), shards[i].NodeInfo(t)
		root.Stake, evm.Stake = votes[i], votes[i]
		roots, evms = append(roots, root), append(evms, evm)
		stakingID := make([]byte, 32)
		stakingID[31] = byte(i + 1)
		ids = append(ids, assignment.Identity{StakingID: stakingID, Generation: 1, RootNodeID: root.NodeID, RootKey: root.SigKey, EVMNodeID: evm.NodeID, EVMKey: evm.SigKey, Weight: votes[i], RawWeight: raw[i], Principal: principals[i], OperatorPayee: bytes.Repeat([]byte{byte(i + 1)}, 20), ExposureDigest: bytes.Repeat([]byte{byte(i + 1)}, 32)})
	}
	slices.SortFunc(evms, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	tb, err := quorumweight.NewTrustBase(network, roots, types.WithEpochStart(1))
	require.NoError(t, err)
	for _, n := range nodes {
		require.NoError(t, tb.Sign(n.PeerConf.ID.String(), n.Signer))
	}
	cfg, err := q3format.ConfigOf(tb, q3format.Q3ConfigGovernedGenesis)
	require.NoError(t, err)
	_, err = q3format.NewHistory(tb)
	require.Error(t, err)
	pin, err := assignment.EncodeQualityGenesisPrincipals(0, ids)
	require.NoError(t, err)
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: network, PartitionID: 8, PartitionTypeID: epochtrust.EVMPartitionTypeID, TypeIDLen: 8, UnitIDLen: 256, EpochStart: 1, T2Timeout: time.Hour, Validators: evms, PartitionParams: map[string]string{epochtrust.CouplingParam: "true", storage.ParamQualityProfile: "1", assignment.QualityGenesisBondUnitParam: unit.String(), assignment.QualityGenesisPrincipalsParam: pin}}
	require.NoError(t, assignment.ValidateQualityGenesisWeights(pdr, ids))
	net := newSkewedNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	results := make(chan *certification.CertificationResponse, len(nodes)*2)
	errs := make(chan error, len(nodes))
	var managers []*ConsensusManager
	var trustStores []*tbstore.TrustBaseStore
	var directories []string
	var closeStores []func()
	open := func(n *testutils.TestNode, dir string) (*ConsensusManager, *tbstore.TrustBaseStore, func()) {
		obs := testobservability.Default(t)
		db, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		orch, err := partitions.NewOrchestration(network, filepath.Join(dir, "orchestration.db"), obs.Logger(), partitions.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = orch.Close() })
		orch.EnableHandoffProfile()
		orch.EnableGovernedGenesis()
		require.NoError(t, orch.InitGenesisShardConfigs(pdr))
		require.NoError(t, orch.SetGenesisIdentities(pdr.PartitionID, pdr.ShardID, ids))
		trust, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
		require.NoError(t, err)
		require.NoError(t, trust.Store(tb))
		rt, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: tb, Protocol: cfg})
		require.NoError(t, err)
		require.NoError(t, trust.BindSigningAuthority(rt))
		signing, err := trust.SigningConfig(1)
		require.NoError(t, err)
		require.EqualValues(t, votesig.SchemeDomainBound, signing.Scheme)
		policy, err := trust.LeaderPolicy(1)
		require.NoError(t, err)
		require.Equal(t, q3format.LeaderPolicyReputationV3, policy)
		history, err := trusthistorystore.Open(context.Background(), memorydb.New(), tb, sha256.Sum256([]byte("quality-genesis-live")), trustactivation.Verifier{})
		require.NoError(t, err)
		params := *NewConsensusParams()
		params.NetworkProfileVersion = storage.ProfileHandoff
		params.BlockRate, params.LocalTimeout = 60*time.Millisecond, 4*time.Second
		cm, err := NewConsensusManager(n.PeerConf.ID, trust, orch, net.connect(n.PeerConf.ID), n.Signer, db, obs, storage.GenesisPins{}, WithConsensusParams(params), WithRecoveryProfile2(history), WithUTBStore(openGenesisUTBStore(t, memorydb.New(), tb)), WithQ3(rt))
		require.NoError(t, err)
		require.NoError(t, rt.Attach(q3active.Participants{Root: cm, Safety: cm.safety, Shard: rt.Trust(nil), Authority: rt.Trust(nil)}))
		require.NoError(t, rt.Recover(context.Background()))
		requests, err := rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: cm, Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
			return orch.ShardConfigByEpoch(p, s, 0)
		}, GenesisIdentities: orch.AcknowledgedIdentities, HashAlg: crypto.SHA256, Network: network, Version: 1})
		require.NoError(t, err)
		_, err = requests.RequestChain(pdr.PartitionID, pdr.ShardID)
		require.NoError(t, err)
		cm.SetSuccessorRequestHistory(requests)
		require.NoError(t, cm.SelectRequestHistory(requests))
		return cm, trust, func() { require.NoError(t, db.Close()); require.NoError(t, orch.Close()) }
	}
	for _, n := range nodes {
		dir := t.TempDir()
		cm, trust, closeStore := open(n, dir)
		managers = append(managers, cm)
		trustStores = append(trustStores, trust)
		directories = append(directories, dir)
		closeStores = append(closeStores, closeStore)
	}
	for _, cm := range managers {
		wg.Add(2)
		go func() { defer wg.Done(); errs <- cm.Run(ctx) }()
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case result := <-cm.CertificationResult():
					select {
					case results <- result:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	var certifiedBlock []byte
	timer := time.NewTimer(40 * time.Second)
	defer timer.Stop()
	for {
		select {
		case err := <-errs:
			t.Fatalf("manager stopped: %v", err)
		case <-timer.C:
			t.Fatal("fresh governed genesis did not certify")
		case cr := <-results:
			if cr.UC.GetRootRoundNumber() <= 1 {
				continue
			}
			require.NotEmpty(t, cr.QualityPair)
			_, err := certification.CheckQualityPair(&cr.UC, &cr.Technical, cr.QualityPair)
			require.NoError(t, err)
			hash, err := pdr.Hash(crypto.SHA256)
			require.NoError(t, err)
			require.NoError(t, cr.UC.Verify(tb, crypto.SHA256, pdr.PartitionID, pdr.ShardID, hash))
			if certifiedBlock == nil {
				t.Logf("first ordinary certification at root round %d, seal %X", cr.UC.GetRootRoundNumber(), cr.UC.UnicitySeal.Hash)
				// The three heavy EVM members carry a weighted quorum. Three
				// of five unit votes could not certify this new input record.
				certifiedBlock = bytes.Repeat([]byte{0x42}, 32)
				ir := &types.InputRecord{Version: 1, PreviousHash: cr.UC.InputRecord.Hash, Hash: bytes.Repeat([]byte{0x23}, 32), BlockHash: certifiedBlock, SummaryValue: []byte{1}, RoundNumber: cr.Technical.Round, Epoch: cr.Technical.Epoch, Timestamp: cr.UC.UnicitySeal.Timestamp}
				var requests []*certification.BlockCertificationRequest
				for _, shard := range shards[:3] {
					requests = append(requests, testutils.CreateBlockCertificationRequest(t, ir, pdr.PartitionID, shard))
				}
				require.Eventually(t, func() bool {
					for _, cm := range managers {
						if cm.blockStore().CommittedRound() < cr.UC.GetRootRoundNumber() {
							return false
						}
					}
					return true
				}, 10*time.Second, 10*time.Millisecond)
				for _, cm := range managers {
					require.NoError(t, cm.RequestCertification(ctx, IRChangeRequest{Partition: pdr.PartitionID, Reason: Quorum, RootEpoch: 1, Requests: requests}))
				}
				continue
			}
			if !bytes.Equal(cr.UC.InputRecord.BlockHash, certifiedBlock) {
				continue
			}
			cancel()
			wg.Wait()
			verified := false
			for i, cm := range managers {
				qc := cm.blockStore().GetHighQc()
				if qc.GetRound() <= 1 {
					continue
				}
				require.EqualValues(t, votesig.SchemeDomainBound, qc.Scheme)
				require.NoError(t, qc.VerifyWith(trustStores[i]))
				verified = true
			}
			require.True(t, verified)
			// Reopen the durable stores of a replica that committed this
			// input. The manager must validate the persisted quality pair
			// and rebuild the same genesis authority on normal startup.
			restarted := false
			for i, cm := range managers {
				si, err := cm.ShardInfo(pdr.PartitionID, pdr.ShardID)
				if err != nil || !bytes.Equal(si.LastCR.UC.InputRecord.BlockHash, certifiedBlock) {
					continue
				}
				before := si.LastCR
				closeStores[i]()
				fresh, _, _ := open(nodes[i], directories[i])
				loaded, err := fresh.ShardInfo(pdr.PartitionID, pdr.ShardID)
				require.NoError(t, err)
				require.Equal(t, before.QualityPair, loaded.LastCR.QualityPair)
				require.Equal(t, before.UC, loaded.LastCR.UC)
				restarted = true
				break
			}
			require.True(t, restarted)
			t.Logf("weighted EVM input certified at root round %d, seal %X", cr.UC.GetRootRoundNumber(), cr.UC.UnicitySeal.Hash)
			return
		}
	}
}
