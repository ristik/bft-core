package configuredadmission

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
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
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/frontiertransport"
	constest "github.com/unicitynetwork/bft-core/core/rootchain/consensus/testutils"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/testutils/rootstorage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctest "github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/shardnode"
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
	from  host.Host
	hosts map[peer.ID]peer.ID
	mu    sync.Mutex
	hold  chan struct{}
	calls atomic.Int32
}

func (o *activationOpener) CreateStream(ctx context.Context, to peer.ID, id string) (libnetwork.Stream, error) {
	o.calls.Add(1)
	o.mu.Lock()
	hold := o.hold
	o.mu.Unlock()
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
	shardNodes, shardInfos := rctest.CreateTestNodes(t, 1)
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 0x00ff0001, PartitionTypeID: 999,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 5 * time.Second, Validators: shardInfos, EpochStart: 1}

	pdr.PartitionParams = map[string]string{registrygenesis.ChainIDParam: "1337"}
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
	cms, trust := activationManagers(t, pdr)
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
		f := &Freshness{Opener: opener, TrustBase: trust}
		a, startErr := (JournalFactory{Store: store, Origin: origin, Limits: limits, Freshness: f}).Start(runCtx, id, activationGate{}, callbacks)
		require.NoError(t, startErr)
		return f, a
	}

	// 1. Starting the admission is all it takes: the receipt is acquired from the roots, with no operator input.
	runCtx, stopRun := context.WithCancel(context.Background())
	freshness, admission := start(runCtx)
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
	stateRoot, blockHash := [32]byte{1}, [32]byte{2}
	ir := &types.InputRecord{Version: 1, RoundNumber: 1, Hash: stateRoot[:], BlockHash: blockHash[:],
		SummaryValue: []byte{2, 3, 4}, Timestamp: si.LastCR.UC.UnicitySeal.Timestamp}
	request := rctest.CreateBlockCertificationRequest(t, ir, pdr.PartitionID, shardNodes[0])
	require.NoError(t, cms[0].RequestCertification(context.Background(), consensus.IRChangeRequest{RootEpoch: cms[0].InstalledRootEpoch(),
		Partition: pdr.PartitionID, Shard: pdr.ShardID, Reason: consensus.Quorum, Requests: []*certification.BlockCertificationRequest{request}}))
	var pair *certification.CertificationResponse
	require.Eventually(t, func() bool {
		shard, err := cms[0].ShardInfo(pdr.PartitionID, pdr.ShardID)
		if err == nil && shard != nil && shard.LastCR != nil && shard.LastCR.UC.InputRecord.RoundNumber > 0 {
			pair = shard.LastCR
		}
		return pair != nil
	}, 5*time.Second, 20*time.Millisecond)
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

func activationManagers(t *testing.T, pdr *types.PartitionDescriptionRecord) ([]*consensus.ConsensusManager, *types.RootTrustBaseV1) {
	t.Helper()
	roots, nodes := rctest.CreateTestNodes(t, 4)
	trust, err := types.NewTrustBase(pdr.NetworkID, nodes)
	require.NoError(t, err)
	signers := map[string]abcrypto.Signer{}
	for _, root := range roots {
		name := root.PeerConf.ID.String()
		signers[name] = root.Signer
		require.NoError(t, trust.Sign(name, root.Signer))
	}
	mesh := constest.NewRootMockNetwork(t)
	params := consensus.NewConsensusParams()
	params.BlockRate, params.LocalTimeout = 90*time.Millisecond, time.Second
	obs := testobs.Default(t)
	var managers []*consensus.ConsensusManager
	for _, root := range roots {
		ts, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
		require.NoError(t, err)
		require.NoError(t, ts.Store(trust))
		db, orch := rootstorage.CreateStorage(t, pdr, signers, obs.Logger())
		id := root.PeerConf.ID
		cm, err := consensus.NewConsensusManager(id, ts, orch, mesh.Connect(id), root.Signer, db, obs, storage.GenesisPins{},
			consensus.WithConsensusParams(*params), consensus.WithFrontierSampler(consensus.DefaultFrontierSamplerConfig(trust)), consensus.WithFrontierSigning())
		require.NoError(t, err)
		managers = append(managers, cm)
	}
	return managers, trust
}
