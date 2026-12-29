package configuredadmission

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/frontiertransport"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	constest "github.com/unicitynetwork/bft-core/core/rootchain/consensus/testutils"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/testutils/rootstorage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	rctest "github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	trustactivation "github.com/unicitynetwork/bft-core/core/trustbase/activation"
	trusthistorystore "github.com/unicitynetwork/bft-core/core/trustbase/history"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/certifiedrecords/store"
	"github.com/unicitynetwork/bft-core/evm/registry/genesis"
	"github.com/unicitynetwork/bft-core/evm/registry/proof"
	testobs "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// activationOpener dials the root hosts by their consensus node IDs (the test's libp2p hosts have their own
// identities) and can hold every exchange until released, which makes "no receipt yet" deterministic.
type activationOpener struct {
	from    host.Host
	hosts   map[peer.ID]peer.ID
	mu      sync.Mutex
	hold    chan struct{}
	blocked map[peer.ID]bool
	calls   atomic.Int32
}

func (o *activationOpener) CreateStream(ctx context.Context, to peer.ID, id string) (libnetwork.Stream, error) {
	o.calls.Add(1)
	o.mu.Lock()
	hold := o.hold
	blocked := o.blocked[to]
	o.mu.Unlock()
	if blocked {
		return nil, errors.New("root temporarily unreachable")
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return o.from.NewStream(ctx, o.hosts[to], protocol.ID(id))
}

func (o *activationOpener) holdExchanges() chan struct{} {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.hold = make(chan struct{})
	return o.hold
}

type activationGate struct{}

func (activationGate) Hold(context.Context, string) (func(), error) { return func() {}, nil }

// The whole default-startup path with real roots: each root serves through the production handlers, the shard
// side starts through the production journal admission, and readiness follows the receipt, its absence after a
// restart, and ordinary supersession.
func TestFreshnessActivationEndToEndWithProductionServing(t *testing.T) {
	testFreshnessActivation(t, false)
}

func TestGovernedFreshnessActivationEndToEnd(t *testing.T) {
	testFreshnessActivation(t, true)
}

func testFreshnessActivation(t *testing.T, governed bool) {
	t.Helper()
	count, shardCount := 4, 1
	if governed {
		count, shardCount = 5, 5
	}
	roots, rootInfos := rctest.CreateTestNodes(t, count)
	shardNodes, shardInfos := rctest.CreateTestNodes(t, shardCount)
	// Keep T2 longer than the test waits. A repeat certificate would make
	// the single request for ordinary progress stale.
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 0x00ff0001, PartitionTypeID: 999,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 2 * time.Minute, Validators: shardInfos, EpochStart: 1,
		PartitionParams: map[string]string{registrygenesis.ChainIDParam: "1337"}}
	var ids []assignment.Identity
	if governed {
		// Three capped bids and two minimum bonds. The heavy trio
		// alone can certify, the mixed trio below cannot.
		unit := new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18))
		var principals []*big.Int
		for _, units := range []int64{200000, 200000, 200000, 10, 10} {
			principals = append(principals, new(big.Int).Mul(big.NewInt(units), unit))
		}
		raw, votes, err := assignment.QualityGenesisVotes(principals, assignment.StakeValues{BondUnit: unit, MinBond: new(big.Int).Mul(unit, big.NewInt(10)), VotingLimit: assignment.QualityMaxVotingStake()})
		require.NoError(t, err)
		require.Equal(t, []uint64{20, 20, 20, 10, 10}, votes)
		for i, root := range rootInfos {
			evm := shardInfos[i]
			root.Stake, evm.Stake = votes[i], votes[i]
			id := make([]byte, 32)
			id[31] = byte(i + 1)
			ids = append(ids, assignment.Identity{StakingID: id, Generation: 1, RootNodeID: root.NodeID,
				RootKey: root.SigKey, EVMNodeID: evm.NodeID, EVMKey: evm.SigKey, Weight: votes[i], RawWeight: raw[i],
				Principal: principals[i], OperatorPayee: bytes.Repeat([]byte{byte(i + 1)}, 20), ExposureDigest: bytes.Repeat([]byte{byte(i + 1)}, 32)})
		}
		slices.SortFunc(pdr.Validators, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
		pin, err := assignment.EncodeQualityGenesisPrincipals(0, ids)
		require.NoError(t, err)
		pdr.PartitionTypeID = epochtrust.EVMPartitionTypeID
		pdr.PartitionParams[epochtrust.CouplingParam] = "true"
		pdr.PartitionParams[assignment.QualityProfileParam] = "1"
		pdr.PartitionParams[assignment.QualityGenesisBondUnitParam] = unit.String()
		pdr.PartitionParams[assignment.QualityGenesisPrincipalsParam] = pin
		require.NoError(t, assignment.ValidateQualityGenesisWeights(pdr, ids))
	}
	trust, err := quorumweight.NewTrustBase(pdr.NetworkID, rootInfos, types.WithEpochStart(1))
	require.NoError(t, err)
	for _, root := range roots {
		require.NoError(t, trust.Sign(root.PeerConf.ID.String(), root.Signer))
	}
	var protocolConfig q3format.ProtocolConfig
	mode := weightvalidation.ModeUnit
	if governed {
		protocolConfig, err = q3format.ConfigOf(trust, q3format.Q3ConfigGovernedGenesis)
		require.NoError(t, err)
		rt, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: trust, Protocol: protocolConfig})
		require.NoError(t, err)
		mode, err = rt.Mode(1)
		require.NoError(t, err)
		require.Equal(t, weightvalidation.ModeWeighted, mode)
		require.ErrorIs(t, consensus.ValidateFrontierProfile(trust), consensus.ErrFrontierProfile)
		require.NoError(t, consensus.ValidateFrontierProfileMode(trust, mode))
		bad := *trust
		bad.RootNodes = slices.Clone(trust.RootNodes)
		first := trust.RootNodes[0]
		bad.RootNodes[0] = &types.NodeInfo{NodeID: first.NodeID, SigKey: first.SigKey, Stake: first.Stake + 1}
		_, err = q3active.New(q3active.Config{DB: memorydb.New(), Genesis: &bad, Protocol: protocolConfig})
		require.Error(t, err, "a different weight cannot authenticate under the pinned signed genesis")
		bad.QuorumThreshold = trust.QuorumThreshold - 1
		require.ErrorIs(t, consensus.ValidateFrontierProfileMode(&bad, mode), consensus.ErrFrontierProfile)
	}

	artifact, prepareErr := registrygenesis.PinnedArtifact()
	require.NoError(t, prepareErr)
	pins := registrygenesis.Pins{RootEpoch: 1, RegistryCodeHash: artifact.CodeHash, SystemAddress: registrygenesis.SystemAddress, RegistryAddress: registryproof.RegistryAddress}
	generated, prepareErr := registrygenesis.Generate(pdr, pins, artifact, registrygenesis.DefaultEVMParams)
	require.NoError(t, prepareErr)
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(generated.GenesisJSON(), &doc))
	var alloc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(doc["alloc"], &alloc))
	for key := range alloc {
		if strings.EqualFold(strings.TrimPrefix(key, "0x"), strings.TrimPrefix(registryproof.RegistryAddress.Hex(), "0x")) {
			delete(alloc, key)
		}
	}
	doc["alloc"], _ = json.Marshal(alloc)
	source, _ := json.Marshal(doc)
	prepared, prepareErr := registrygenesis.PrepareGenesisJSON(pdr, pins, artifact, source, registrygenesis.GenesisJSONLimits{})
	require.NoError(t, prepareErr)
	full, prepareErr := prepared.FullConfig()
	require.NoError(t, prepareErr)
	pdr = full
	origin := prepared.Origin()
	cms := activationManagers(t, pdr, roots, trust, protocolConfig, mode, ids)
	ctx, cancel := context.WithCancel(context.Background())
	var running atomic.Int32
	for _, cm := range cms {
		running.Add(1)
		go func() { defer running.Add(-1); _ = cm.Run(ctx) }()
	}
	t.Cleanup(func() {
		cancel()
		require.Eventually(t, func() bool { return running.Load() == 0 }, 3*time.Second, 20*time.Millisecond)
	})
	require.Eventually(t, func() bool { return cms[0].CurrentRound() >= 5 }, 5*time.Second, 20*time.Millisecond)
	conf, err := pdr.Hash(crypto.SHA256)
	require.NoError(t, err)

	clientHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, clientHost.Close()) })
	opener := &activationOpener{from: clientHost, hosts: map[peer.ID]peer.ID{}}
	for _, cm := range cms {
		rootHost, hostErr := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		require.NoError(t, hostErr)
		t.Cleanup(func() { require.NoError(t, rootHost.Close()) })
		handlers, handlersErr := cm.FrontierHandlers()
		require.NoError(t, handlersErr)
		server, serverErr := frontiertransport.NewServer(ctx, []peer.ID{clientHost.ID()}, consensus.DefaultFrontierServerLimits(), handlers)
		require.NoError(t, serverErr)
		t.Cleanup(server.Close)
		rootHost.SetStreamHandler(protocol.ID(frontiertransport.FrontierProtocolID), server.FrontierHandler)
		rootHost.SetStreamHandler(protocol.ID(frontiertransport.CutProtocolID), server.CutHandler)
		require.NoError(t, clientHost.Connect(ctx, peer.AddrInfo{ID: rootHost.ID(), Addrs: rootHost.Addrs()}))
		opener.hosts[cm.VRNodeID()] = rootHost.ID()
	}

	adm := fixedTrust{trust}
	progress := configuredprogress.Context{Origin: origin, Observation: observation.ObservationContextV2{NetworkID: pdr.NetworkID, PartitionID: pdr.PartitionID, ShardID: pdr.ShardID, ShardConfHash: conf, RootEpoch: trust.Epoch, TrustBases: adm}, Record: certifiedstore.Context{NetworkID: pdr.NetworkID, PartitionID: pdr.PartitionID, ShardID: pdr.ShardID, FullShardConfHash: conf, Registry: origin.ProofContext(), TrustBases: adm}}
	store, err := configuredprogress.OpenConfiguredV2(t.TempDir()+"/journal.db", configuredprogress.Settings{Retain: 2})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	_, _, err = store.Initialize(context.Background(), progress)
	require.NoError(t, err)
	limits := configuredprogress.JournalLimits{Candidates: 2, Observations: 3, Bytes: 16 << 20}
	require.NoError(t, store.EnableJournal(context.Background(), progress, limits))
	id := shardnode.AdmissionIdentity{PartitionID: pdr.PartitionID, ShardID: pdr.ShardID, FullShardConfHash: conf, TrustBases: adm}
	callbacks := shardnode.AdmissionCallbacks{
		AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {},
		DeliverDurable:    func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error { return nil },
	}
	start := func(runCtx context.Context) (*Freshness, shardnode.CertificateAdmission) {
		f := &Freshness{Opener: opener, TrustBase: trust, Mode: mode}
		if governed {
			history, err := q3format.NewHistoryWithProtocol(trust, protocolConfig)
			require.NoError(t, err)
			f.Signing = history.Signing
		}
		a, startErr := (JournalFactory{Store: store, Origin: origin, Limits: limits, Freshness: f}).Start(runCtx, id, activationGate{}, callbacks)
		require.NoError(t, startErr)
		return f, a
	}

	// 1. Starting the admission is all it takes: the receipt is acquired from the roots, with no operator input.
	runCtx, stopRun := context.WithCancel(context.Background())
	if governed {
		bad := *trust
		bad.QuorumThreshold--
		badFresh := &Freshness{Opener: opener, TrustBase: &bad, Mode: mode}
		badCtx, stopBad := context.WithCancel(t.Context())
		badAdmission, err := (JournalFactory{Store: store, Origin: origin, Limits: limits, Freshness: badFresh}).Start(badCtx, id, activationGate{}, callbacks)
		require.NoError(t, err)
		require.ErrorIs(t, badFresh.Require(), ErrFreshnessUnavailable)
		stopBad()
		require.NoError(t, badAdmission.Close())
	}
	if governed {
		// One heavy and two light peers are three authors, but their
		// signed weight (40) is less than the required 54.
		require.EqualValues(t, 54, trust.QuorumThreshold)
		opener.mu.Lock()
		opener.blocked = map[peer.ID]bool{roots[0].PeerConf.ID: true, roots[1].PeerConf.ID: true}
		opener.mu.Unlock()
	}
	freshness, admission := start(runCtx)
	if governed {
		require.Eventually(t, func() bool { return opener.calls.Load() >= 5 }, 5*time.Second, 20*time.Millisecond)
		require.Never(t, func() bool { return freshness.Require() == nil }, 700*time.Millisecond, 20*time.Millisecond)
		opener.mu.Lock()
		opener.blocked = nil
		opener.mu.Unlock()
	}
	require.Eventually(t, func() bool { return freshness.Require() == nil }, 20*time.Second, 20*time.Millisecond, "the receipt must be acquired automatically")
	status, ok := freshness.Status()
	require.True(t, ok)
	require.False(t, status.Invalidated)

	// 2. A restart restores nothing: with the roots held back there is no receipt, however recent the last one was.
	stopRun()
	require.NoError(t, admission.Close())
	release := opener.holdExchanges()
	restartCtx, stopRestart := context.WithCancel(context.Background())
	t.Cleanup(stopRestart)
	restarted, restartedAdmission := start(restartCtx)
	t.Cleanup(func() { _ = restartedAdmission.Close() })
	require.ErrorIs(t, restarted.Require(), ErrFreshnessRequired)
	time.Sleep(100 * time.Millisecond)
	require.ErrorIs(t, restarted.Require(), ErrFreshnessRequired)
	close(release)
	require.Eventually(t, func() bool { return restarted.Require() == nil }, 20*time.Second, 20*time.Millisecond, "the restarted process acquires its own receipt")

	// 3. Ordinary progress observed through the admission supersedes bootstrap for good.
	si, err := cms[0].ShardInfo(pdr.PartitionID, pdr.ShardID)
	require.NoError(t, err)
	if governed {
		checkRetainedQualityPair(t, cms[0], si.LastCR)
	}
	stateRoot, blockHash := [32]byte{1}, [32]byte{2}
	ir := &types.InputRecord{Version: 1, RoundNumber: 1, Hash: stateRoot[:], BlockHash: blockHash[:],
		SummaryValue: []byte{2, 3, 4}, Timestamp: si.LastCR.UC.UnicitySeal.Timestamp}
	var requests []*certification.BlockCertificationRequest
	members := 1
	if governed {
		members = 3
		ir.RoundNumber = si.LastCR.Technical.Round
		ir.Epoch = si.LastCR.Technical.Epoch
		ir.PreviousHash = si.LastCR.UC.InputRecord.Hash
	}
	for _, node := range shardNodes[:members] {
		requests = append(requests, rctest.CreateBlockCertificationRequest(t, ir, pdr.PartitionID, node))
	}
	for _, cm := range cms {
		require.NoError(t, cm.RequestCertification(context.Background(), consensus.IRChangeRequest{RootEpoch: cm.InstalledRootEpoch(),
			Partition: pdr.PartitionID, Shard: pdr.ShardID, Reason: consensus.Quorum, Requests: requests}))
	}
	var pair *certification.CertificationResponse
	require.Eventually(t, func() bool {
		shard, err := cms[0].ShardInfo(pdr.PartitionID, pdr.ShardID)
		if err == nil && shard != nil && shard.LastCR != nil && shard.LastCR.UC.InputRecord.RoundNumber > 0 {
			pair = shard.LastCR
		}
		return pair != nil
	}, 5*time.Second, 20*time.Millisecond)
	if governed {
		checkRetainedQualityPair(t, cms[0], pair)
	}
	before := restarted
	require.NoError(t, before.Require())
	err = restartedAdmission.Submit(context.Background(), &pair.UC, &pair.Technical)
	require.ErrorIs(t, err, configuredprogress.ErrUnavailable, "the journal has no bootstrap certificate to continue from, so nothing is written")
	require.False(t, errors.Is(err, ErrFreshnessRequired))
	status, ok = restarted.Status()
	require.True(t, ok)
	require.True(t, status.Invalidated, "learning ordinary progress ends bootstrap even though its write failed")
	require.NoError(t, restarted.Require(), "ordinary progress needs no bootstrap receipt")
}

// The production root quality delivery path reads this exact committed pair
// through GetDB, both after the initial handshake and after ordinary progress.
func checkRetainedQualityPair(t *testing.T, cm *consensus.ConsensusManager, cr *certification.CertificationResponse) {
	t.Helper()
	history, ok := cm.VRStore().GetDB().(interface {
		QualityPair(types.NetworkID, types.PartitionID, types.ShardID, [32]byte) ([]byte, error)
	})
	require.True(t, ok, "the live root store must expose quality history")
	hash, err := cr.Technical.Hash()
	require.NoError(t, err)
	require.Len(t, hash, 32)
	raw, err := history.QualityPair(cr.UC.UnicitySeal.NetworkID, cr.Partition, cr.Shard, [32]byte(hash))
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	require.Equal(t, cr.QualityPair, raw)
}

func activationManagers(t *testing.T, pdr *types.PartitionDescriptionRecord, roots []*rctest.TestNode, trust *types.RootTrustBaseV1,
	protocolConfig q3format.ProtocolConfig, mode weightvalidation.Mode, ids []assignment.Identity) []*consensus.ConsensusManager {
	t.Helper()
	signers := map[string]abcrypto.Signer{}
	for _, root := range roots {
		signers[root.PeerConf.ID.String()] = root.Signer
	}
	mesh := constest.NewRootMockNetwork(t)
	params := consensus.NewConsensusParams()
	params.BlockRate, params.LocalTimeout = 90*time.Millisecond, 4*time.Second
	obs := testobs.Default(t)
	var managers []*consensus.ConsensusManager
	for _, root := range roots {
		ts, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
		require.NoError(t, err)
		require.NoError(t, ts.Store(trust))
		sampler := consensus.DefaultFrontierSamplerConfig(trust)
		sampler.Mode = mode
		var db storage.BoltDB
		var orch *partitions.Orchestration
		var rt *q3active.Runtime
		var opts []consensus.Option
		if mode == weightvalidation.ModeWeighted {
			params.NetworkProfileVersion = storage.ProfileHandoff
			dir := t.TempDir()
			db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			orch, err = partitions.NewOrchestration(pdr.NetworkID, filepath.Join(dir, "orchestration.db"), obs.Logger(), partitions.WithNoSync())
			require.NoError(t, err)
			t.Cleanup(func() { _ = orch.Close() })
			orch.EnableHandoffProfile()
			orch.EnableGovernedGenesis()
			require.NoError(t, orch.InitGenesisShardConfigs(pdr))
			require.NoError(t, orch.SetGenesisIdentities(pdr.PartitionID, pdr.ShardID, ids))
			rt, err = q3active.New(q3active.Config{DB: memorydb.New(), Genesis: trust, Protocol: protocolConfig})
			require.NoError(t, err)
			require.NoError(t, ts.BindSigningAuthority(rt))
			sampler.Signing, err = rt.Signing(1)
			require.NoError(t, err)
			require.EqualValues(t, votesig.SchemeDomainBound, sampler.Signing.Scheme)
			history, err := trusthistorystore.Open(t.Context(), memorydb.New(), trust, sha256.Sum256([]byte("governed-frontier")), trustactivation.Verifier{})
			require.NoError(t, err)
			entry, err := utb.BuildUnsigned(nil, utb.FromProjection(trust))
			require.NoError(t, err)
			id, err := entry.EntryID()
			require.NoError(t, err)
			store, err := utbstore.Open(memorydb.New(), entry, id)
			require.NoError(t, err)
			opts = append(opts, consensus.WithRecoveryProfile2(history), consensus.WithUTBStore(store), consensus.WithQ3(rt))
		} else {
			params.LocalTimeout = time.Second
			db, orch = rootstorage.CreateStorage(t, pdr, signers, obs.Logger())
		}
		opts = append(opts, consensus.WithConsensusParams(*params), consensus.WithFrontierSampler(sampler), consensus.WithFrontierSigning())
		id := root.PeerConf.ID
		cm, err := consensus.NewConsensusManager(id, ts, orch, mesh.Connect(id), root.Signer, db, obs, storage.GenesisPins{}, opts...)
		require.NoError(t, err)
		if rt != nil {
			require.NoError(t, rt.Attach(q3active.Participants{Root: cm, Safety: cm.SafetyModule(), Shard: rt.Trust(nil), Authority: rt.Trust(nil)}))
			require.NoError(t, rt.Recover(t.Context()))
			history, err := rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: cm, Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
				return orch.ShardConfigByEpoch(p, s, 0)
			}, GenesisIdentities: orch.AcknowledgedIdentities, HashAlg: crypto.SHA256, Network: uint64(pdr.NetworkID), Version: 1})
			require.NoError(t, err)
			cm.SetSuccessorRequestHistory(history)
			require.NoError(t, cm.SelectRequestHistory(history))
		}
		managers = append(managers, cm)
	}
	return managers
}
