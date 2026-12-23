package vrroot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	trustactivation "github.com/unicitynetwork/bft-core/core/trustbase/activation"
	trusthistory "github.com/unicitynetwork/bft-core/core/trustbase/history"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	posclosure "github.com/unicitynetwork/bft-core/evm/pos/closure"
	poshistory "github.com/unicitynetwork/bft-core/evm/pos/history"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	b1registry "github.com/unicitynetwork/bft-core/evm/registry/artifact"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type checkpointVRRoot struct {
	id   peer.ID
	db   storage.BoltDB
	orch *partitions.Orchestration
	pins storage.GenesisPins
	rt   *q3active.Runtime
	cm   *consensus.ConsensusManager
	tb   *tbstore.TrustBaseStore
	utb  *utbstore.Store
	stop func()
}

func (r *checkpointVRRoot) open(t *testing.T, net *liveNet, genesis *types.RootTrustBaseV1, signer abcrypto.Signer, custody *signerjournal.Journal) {
	t.Helper()
	obs := testobservability.Default(t)
	var err error
	r.tb, err = tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, r.tb.Store(genesis))
	history, err := trusthistory.Open(t.Context(), memorydb.New(), genesis, sha256.Sum256([]byte("checkpoint-vr-live")), trustactivation.Verifier{})
	require.NoError(t, err)
	tuple, err := q3format.ConfigOf(genesis, q3format.Q3ConfigCheckpointConsent)
	require.NoError(t, err)
	r.rt, err = q3active.New(q3active.Config{DB: memorydb.New(), Genesis: genesis, Protocol: tuple})
	require.NoError(t, err)
	require.NoError(t, r.tb.BindSigningAuthority(r.rt))
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(genesis))
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	r.utb, err = utbstore.Open(memorydb.New(), entry, entryID)
	require.NoError(t, err)
	params := *consensus.NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	params.BlockRate, params.LocalTimeout = 60*time.Millisecond, 4*time.Second
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
		link, head, candidate, err := r.cm.Q3ActivationEvidence(epoch)
		if err != nil {
			return q3active.Bundle{}, err
		}
		return r.rt.BundleFor(link, head, candidate)
	}
	opts := []consensus.Option{consensus.WithConsensusParams(params), consensus.WithRecoveryProfile2(history), consensus.WithQ3(r.rt),
		consensus.WithEpochSwitch(&consensus.Q3EpochSwitch{Runtime: r.rt, Bundle: own}), consensus.WithUTBStore(r.utb),
		consensus.WithWitnessFetcher(net.witness)}
	if custody != nil {
		opts = append(opts, consensus.WithCheckpointCustody(consensus.CheckpointCustody{Journal: custody}))
	}
	r.cm, err = consensus.NewConsensusManager(r.id, r.tb, r.orch, net.connect(r.id), signer, r.db, obs, r.pins, opts...)
	require.NoError(t, err)
	require.NoError(t, r.rt.Attach(q3active.Participants{Root: r.cm, Safety: r.cm.SafetyModule(), Shard: r.rt.Trust(nil), Authority: r.rt.Trust(nil)}))
	require.NoError(t, r.rt.Recover(t.Context()))
	requests, err := r.rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: r.cm, HashAlg: crypto.SHA256, Network: uint64(genesis.NetworkID),
		Version: 1, Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
			return r.orch.ShardConfigByEpoch(p, s, 0)
		}})
	require.NoError(t, err)
	r.cm.SetSuccessorRequestHistory(requests)
	r.cm.SetRecordFetcher(checkpointVRRecords{net: net, self: r.id})
}

// witness and checkpointVRRecords are what a root node fetches from the other running roots: the witnesses of a block's controls, and the
// source-log records a recovered head commits.
func (n *liveNet) witness(_ context.Context, hash [32]byte, peers []peer.ID, maxBytes int) ([]byte, error) {
	for _, cm := range n.running("", peers...) {
		if raw, err := cm.Witness(hash); err == nil && len(raw) > 0 && len(raw) <= maxBytes {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("no running root holds the witness %x", hash)
}

type checkpointVRRecords struct {
	net  *liveNet
	self peer.ID
}

func (f checkpointVRRecords) Records(_ context.Context, from uint64, max int) ([]rootrecords.Record, error) {
	var last error
	for _, cm := range f.net.running(f.self) {
		records, err := cm.Records(from, max)
		if err == nil && len(records) > 0 {
			return records, nil
		}
		last = err
	}
	return nil, last
}

func (r *checkpointVRRoot) run(t *testing.T, net *liveNet) {
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { _ = r.cm.Run(ctx) })
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.cm.CertificationResult():
			}
		}
	})
	net.serve(r.id, r.cm)
	r.stop = sync.OnceFunc(func() { net.serve(r.id, nil); cancel(); wg.Wait() })
	t.Cleanup(r.stop)
}

func (r *checkpointVRRoot) head() (uint64, uint64, *handoffstate.ControlState) {
	state, err := r.cm.VRStore().GetState()
	if err != nil || state.CommittedHead == nil {
		return 0, 0, nil
	}
	return state.CommittedHead.Block.Epoch, state.CommittedHead.Block.Round, state.CommittedHead.Control
}

type checkpointVRProofSource struct {
	original *evmstatetest.World
	parent   [32]byte
	world    *evmstatetest.World
	pins     vrstate.Pins
	block    [32]byte
}

func (p checkpointVRProofSource) ProveCustody(ctx context.Context, stateRoot, blockHash [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	if p.original != nil && blockHash == p.parent {
		return vrstate.ProveCustody(ctx, p.original, p.pins, stateRoot, want)
	}
	if blockHash != p.block {
		return storage.CustodyFacts{}, fmt.Errorf("unknown certified EVM block %x", blockHash)
	}
	return vrstate.ProveCustody(ctx, p.world, p.pins, stateRoot, want)
}

// A failed witness must leave the signer silent even while the log is
// complete. Verify each witness at the real certified root on the signing path.
type checkpointWitness struct {
	pins    vrstate.Pins
	raw     []byte
	refused atomic.Bool
}

func (w *checkpointWitness) ProveCustody(_ context.Context, stateRoot, _ [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	facts, err := (vrstate.Authority{Pins: w.pins}).VerifyCustody(w.raw, stateRoot, want)
	if err != nil {
		w.refused.Store(true)
	}
	return facts, err
}

func checkCheckpointWitnesses(t *testing.T, voter *checkpointVRRoot, pins vrstate.Pins, old, current *evmstatetest.World, block [32]byte) {
	t.Helper()
	cm := voter.cm
	control, _ := cm.VRStore().CommittedControl()
	want, err := storage.CustodyObligationsOf(control.Pos)
	require.NoError(t, err)
	require.Empty(t, want.Pending)
	raw, _, err := vrstate.BuildCustodyWitness(t.Context(), current, pins, want)
	require.NoError(t, err)
	prior, _, err := vrstate.BuildCustodyWitness(t.Context(), old, pins, want)
	require.NoError(t, err)
	authority := vrstate.Authority{Pins: pins}
	_, err = authority.VerifyCustody(prior, old.Root(), want)
	require.NoError(t, err)
	_, err = authority.VerifyCustody(raw, current.Root(), want)
	require.NoError(t, err)
	broken := bytes.Clone(raw)
	broken[len(broken)/2] ^= 1
	for _, tc := range []struct {
		name string
		raw  []byte
	}{{"missing", nil}, {"damaged", broken}, {"previous block", prior}} {
		t.Run(tc.name+" registry proof", func(t *testing.T) {
			w := &checkpointWitness{pins: pins, raw: tc.raw}
			cm.SetCustodyProver(w)
			cm.RefreshVRDuties(cm.VRStore())
			require.EventuallyWithT(t, func(t *assert.CollectT) {
				require.True(t, w.refused.Load())
				status := cm.CheckpointVoting()
				require.False(t, status.Voting)
				require.False(t, status.Readiness)
				require.Equal(t, consensus.PrereqDuties, status.Missing)
				require.Contains(t, status.Detail, "custody: missing")
			}, 10*time.Second, 20*time.Millisecond)
			// Start the next case from a working signer. Its refusal must
			// come from the new witness, never the last read's cooldown.
			cm.SetCustodyProver(checkpointVRProofSource{pins: pins, world: current, block: block})
			cm.RefreshVRDuties(cm.VRStore())
			require.Eventually(t, func() bool { return cm.CheckpointVoting().Voting }, 10*time.Second, 20*time.Millisecond)
			require.False(t, cm.CheckpointVoting().Readiness)
		})
	}
}

// checkpointVRFixture is a live chain with a validator registry whose four incumbents installed epoch 2 through a registry handoff. Its network
// holds all traffic of epoch 2 until a test lets it through.
type checkpointVRFixture struct {
	*vrhandofffix.Fixture
	net        *liveNet
	pins       vrstate.Pins
	world      *evmstatetest.World
	registry   evmstatetest.Contract // the contracts of world
	seal       evmstatetest.Contract
	stake      evmstatetest.Contract
	genesis    *types.RootTrustBaseV1
	generation [32]byte
	shard      types.PartitionShardID
	plan       vrschedule.PreparePlan
	pub        vrschedule.SourceEntry
	roots      []*checkpointVRRoot
	hold       atomic.Bool
	// restore starts the validator of a stopped root again: from the sealed checkpoint of epoch 2, with its transferred signing history in custody
	restore func(i int) (*checkpointVRRoot, *signerjournal.Journal, *vrschedule.Sources, *vrschedule.Intents)
}

// newCheckpointVRFixture skips the test unless the binary permits checkpoint voting in the fixture's generation (see the CI step that sets it).
func newCheckpointVRFixture(t *testing.T) *checkpointVRFixture {
	t.Helper()
	f := vrhandofffix.New(t)
	fx := &checkpointVRFixture{Fixture: f}
	f.Dep.StandingConsent = true
	f.RC.Installed.T2Timeout = time.Hour
	// Seat 4 gets a fresh EVM binding in this result and moves its root key into checkpoint custody.
	seat, newEVM := f.Members[4], f.Members[5]
	seat.EK, seat.EVM = newEVM.EK, newEVM.EVM
	f.Members[4] = seat
	f.J = slices.Clone(f.K)
	f.J[3] = f.Identity(4)
	f.J[3].Generation++
	f.Out = f.Output(f.J, nil)
	out := &f.Out.State.Output
	out.ModuleTag = vrschema.DomainWord("unicity.vr.pos-p85.v1")
	out.OutputCommit = vrschema.OutputCommit(vrschema.OutputCommitInput{Network: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Registry: f.Dep.Registry,
		ResultID: f.R, Predecessor: out.Predecessor, Attempt: out.Attempt, ModuleTag: out.ModuleTag, SnapshotDigest: out.SnapshotDigest,
		PolicyDigest: out.PolicyDigest, MembersDigest: out.MembersDigest, KDigest: out.KDigest, ChangesDigest: out.ChangesDigest})
	f.Out.State.Status.HolderCount = 1
	f.Src.OutputCommit, f.Src.CertRootRound = bytes.Clone(f.Out.State.Output.OutputCommit[:]), 5
	sealCode, err := b1registry.Runtime()
	require.NoError(t, err)
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak(sealCode)}
	registry, seal := vrhandofffix.OutputContracts(t, pins, f.Out.State, 1)
	stakeCustody := evmstatetest.Contract{Addr: [20]byte{1}, CodeHash: vrword.Keccak([]byte("StakeCustody"))}
	registry.Storage[vrschema.VRSlot(vrschema.SlotStandingCustody)] = vrword.AddrWord(stakeCustody.Addr)
	registry.Storage[vrschema.VRSlot(vrschema.SlotActiveModule)] = vrword.AddrWord(out.SourceModule)
	holder, err := (vrschema.Holder{Holder: stakeCustody.Addr, CodeHash: stakeCustody.CodeHash, Module: out.SourceModule}).Words()
	require.NoError(t, err)
	for i, word := range holder {
		registry.Storage[vrschema.HolderSlot(0, uint64(i))] = word
	}
	assignmentID := possign.PrimaryAssignmentID(f.R)
	incumbent := vrword.Keccak([]byte("genesis custody assignment"))
	session := vrschema.MapSlot(f.R, vrword.U64(35))
	stakeCustody.Storage = map[[32]byte][32]byte{
		vrword.U64(4):                f.Dep.NetworkWord,
		vrword.U64(14):               incumbent,
		session:                      vrword.U64(1),
		vrschema.SlotAdd(session, 1): assignmentID,
		vrschema.SlotAdd(session, 3): vrword.U64(out.Attempt),
		vrschema.SlotAdd(session, 4): incumbent,
		vrschema.MapSlot(assignmentID, vrword.U64(32)): vrword.U64(1),
	}
	members, err := vradmit.MembersOf(f.J)
	require.NoError(t, err)
	roster := vrword.Keccak([]byte("UNICITY_STANDING_ROSTER_V1"))
	for _, m := range members {
		id, version := vrword.U64(m.ID), uint64(1)
		offer := vrword.Keccak(id[:])
		registry.Storage[vrschema.OutputConsentSlot(f.R, m.ID)] = vrword.U64(version)
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 0)] = m.BindingRef()
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 1)] = offer
		registry.Storage[vrschema.StandingOfferSlot(m.ID, version, 2)] = vrword.U64(m.Generation)
		roster = vrword.Keccak(roster[:], id[:], offer[:])
	}
	registry.Storage[vrschema.StandingRosterSlot(f.R)] = roster
	world := evmstatetest.NewWorld(t, registry, seal, stakeCustody)
	witness, err := vrstate.BuildStandingOutputWitness(t.Context(), world, pins, f.R, members)
	require.NoError(t, err)
	f.Out.State, err = vrstate.VerifyStandingOutput(witness, world.Root(), pins, f.R, members)
	require.NoError(t, err)

	now := types.NewTimestamp()
	net := &liveNet{}
	var genesis *types.RootTrustBaseV1
	var roots []*checkpointVRRoot
	var plan vrschedule.PreparePlan
	shard := types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID, ShardID: f.RC.Installed.ShardID.Key()}
	pub := vrschedule.SourceEntry{Source: f.Src, CertUCTime: now}
	wireVR := func(r *checkpointVRRoot, sources *vrschedule.Sources) *vrschedule.Intents {
		outputs := vrschedule.NewOutputs()
		outputs.Put(world.Root(), &f.Out)
		services := f.Services(pins, r.cm.VRStore())
		services.Deployment = storage.PosDeployment{RootNetwork: f.Dep.RootNetwork, Deployment: assignment.Deployment{
			NetworkWord: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry}}
		closures := posclosure.New(posclosure.History{Partition: shard.PartitionID, Shard: f.RC.Installed.ShardID,
			TrustBases: r.tb, Orchestration: poshistory.OrchestrationHistory{Orchestration: r.orch}})
		services.Authority = closures
		services.Proposer = posclosure.Proposer{Source: r.cm, Authority: closures, Deployment: services.Deployment, Registry: true}
		intents := &vrschedule.Intents{Deployment: f.Dep, Pins: pins, Config: r.rt.ProtocolConfig, Sources: sources, Outputs: outputs,
			PublicationWitness: func(blockHash, stateRoot [32]byte, result vrword.Word) ([]byte, error) {
				if blockHash != [32]byte(f.Src.EVMBlockHash) || stateRoot != world.Root() {
					return nil, fmt.Errorf("unknown certified EVM head %x at %x", stateRoot, blockHash)
				}
				raw, _, err := vrstate.BuildOutputWitness(t.Context(), world, pins, result)
				return raw, err
			}}
		services.Registry.Intents = intents
		r.cm.SetPosServices(services)
		require.NoError(t, r.cm.EnableVRHandoff(&handoffview.LeaderState{}, func(round uint64, parent *storage.ExecutedBlock, _ *rctypes.QuorumCert) ([][]byte, error) {
			step, err := vrschedule.LeaderRecords(plan, parent, round, shard, func(_, _ [32]byte) ([]byte, error) { return witness, nil },
				r.cm.VRStore().PrepareFreezeWindow, crypto.SHA256)
			return step.Records, err
		}))
		return intents
	}
	for i, k := range f.K {
		seed := f.RootWithProtocol(world.Root(), now, q3format.Q3ConfigCheckpointConsent)
		if i == 0 {
			genesis = seed.Trust
			entry, err := utb.BuildUnsigned(nil, utb.FromProjection(genesis))
			require.NoError(t, err)
			generation, err := entry.EntryID()
			require.NoError(t, err)
			if !consensus.CheckpointVotingPermitted(generation) {
				if os.Getenv("BFT_TEST_CHECKPOINT_VR") == "1" {
					t.Fatalf("the test binary needs the checkpoint voting generation %x", generation)
				}
				t.Skipf("run with the checkpoint voting generation %x", generation)
			}
		}
		id, err := peer.Decode(k.RootNodeID)
		require.NoError(t, err)
		root := &checkpointVRRoot{id: id, db: seed.DB, orch: seed.Orchestration, pins: seed.Pins}
		root.open(t, net, genesis, f.ByStaking(k.StakingID).RK.Signer, nil)
		roots = append(roots, root)
		sources, err := vrschedule.NewSources("")
		require.NoError(t, err)
		_, err = sources.Record(pub)
		require.NoError(t, err)
		intents := wireVR(root, sources)
		if i == 0 {
			parent, err := root.cm.VRStore().Block(10)
			require.NoError(t, err)
			query, on, err := root.cm.VRStore().VRQueryAt(parent)
			require.NoError(t, err)
			require.True(t, on)
			d, ok, err := intents.Derive(query)
			require.NoError(t, err)
			require.True(t, ok)
			f.BC = d.Body
			cert, _, _ := f.Certificate(d.Intent, f.Assembly(d.Intent, d.Digest, 0, nil))
			keys, _ := f.Incumbents()
			plan, err = vrschedule.VerifyPlan(d, keys, 0, cert)
			require.NoError(t, err)
		}
	}

	fx.hold.Store(true)
	net.filter = func(_, _ peer.ID, msg any) bool { return fx.hold.Load() && consensusEpoch(msg) == 2 }
	for _, r := range roots {
		r.run(t, net)
	}
	require.Eventually(t, func() bool {
		for _, r := range roots {
			if r.cm.InstalledRootEpoch() != 2 {
				return false
			}
		}
		return true
	}, 90*time.Second, 20*time.Millisecond, "the four incumbents install the real VR switch")
	voter := roots[0]
	bundle, ok, err := voter.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := voter.utb.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	generation, err := consensus.GenerationOf(voter.utb)
	require.NoError(t, err)

	fx.restore = func(i int) (*checkpointVRRoot, *signerjournal.Journal, *vrschedule.Sources, *vrschedule.Intents) {
		t.Helper()
		old := roots[i]
		dir := t.TempDir()
		_, err := signerjournal.InitHome(dir)
		require.NoError(t, err)
		home, err := signerjournal.PrepareImport(dir)
		require.NoError(t, err)
		state, err := old.db.FenceSignerTransfer(home)
		require.NoError(t, err)
		binding := signerjournal.Binding{Network: genesis.NetworkID, Generation: generation, NodeID: old.id.String(), Key: f.K[i].RootKey}
		pkg, err := signerjournal.BuildTransfer(binding, f.ByStaking(f.K[i].StakingID).RK.Signer, consensus.TransferSigningState(state), home)
		require.NoError(t, err)
		require.NoError(t, old.db.RecordSignerPackage(home, pkg))
		journal, err := signerjournal.Import(dir, pkg, binding)
		require.NoError(t, err)
		t.Cleanup(func() { _ = journal.Close() })

		fresh := &checkpointVRRoot{id: old.id, pins: old.pins}
		fresh.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = fresh.db.Close() })
		require.NoError(t, fresh.db.MarkCheckpointFollower(entryID))
		fresh.orch, err = partitions.NewOrchestration(genesis.NetworkID, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger())
		require.NoError(t, err)
		t.Cleanup(func() { _ = fresh.orch.Close() })
		fresh.orch.EnableHandoffProfile()
		shardConfigs, err := voter.orch.ShardConfigs(1)
		require.NoError(t, err)
		require.NoError(t, fresh.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(shardConfigs))...))
		require.NoError(t, fresh.orch.SetGenesisIdentities(shard.PartitionID, f.RC.Installed.ShardID, f.K))
		// Seed the installed archive at the certified sealed snapshot. Suffix backfill is a separate duty and this test
		// starts at the boundary it would complete. Activate verifies the seal, its binding and the successor entry.
		tuple, err := q3format.ConfigOf(genesis, q3format.Q3ConfigCheckpointConsent)
		require.NoError(t, err)
		rule := tuple.Identity()
		require.NoError(t, fresh.db.BindSigningRule(rule[:]))
		_, err = storage.NewFromCheckpoint(crypto.SHA256, bundle.Snapshot, fresh.db, fresh.orch, testobservability.Default(t).Logger(),
			fresh.pins, storage.ProfileHandoff)
		require.NoError(t, err)
		fresh.open(t, net, genesis, nil, journal)
		fresh.cm.SetCustodyProver(checkpointVRProofSource{world: world, pins: pins, block: [32]byte(f.Src.EVMBlockHash)})
		sources, err := vrschedule.NewSources(filepath.Join(dir, "vr-sources.json"))
		require.NoError(t, err)
		intents := wireVR(fresh, sources)
		require.NoError(t, fresh.rt.Activate(t.Context(), bundle))
		return fresh, journal, sources, intents
	}
	fx.net, fx.pins, fx.world, fx.genesis, fx.generation, fx.shard, fx.plan, fx.pub, fx.roots = net, pins, world, genesis, generation, shard, plan, pub, roots
	fx.registry, fx.seal, fx.stake = registry, seal, stakeCustody
	return fx
}

// consensusEpoch is the epoch of a proposal, vote or timeout, 0 for any other message.
func consensusEpoch(msg any) uint64 {
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		return m.Block.Epoch
	case *abdrc.VoteMsg:
		return m.VoteInfo.Epoch
	case *abdrc.TimeoutMsg:
		return m.Timeout.Epoch
	}
	return 0
}

func TestCheckpointCustodyVotesAtStagedVRSuccessorAnchor(t *testing.T) {
	fx := newCheckpointVRFixture(t)
	f, net, pins, world, generation, plan, pub, roots, restore := fx.Fixture, fx.net, fx.pins, fx.world, fx.generation, fx.plan, fx.pub, fx.roots, fx.restore
	registry, seal, stakeCustody := fx.registry, fx.seal, fx.stake

	// Prevent a first successor QC until seat 3 is stopped and the old collectors are fenced.
	want := roots[3].id
	var signed atomic.Uint64
	var successorTraffic, forwarded atomic.Bool
	net.mu.Lock()
	net.filter = func(from, to peer.ID, msg any) bool {
		if _, ok := msg.(*abdrc.IrChangeReqMsg); ok && (from == roots[1].id || from == want) {
			forwarded.Store(true)
		}
		epoch := consensusEpoch(msg)
		if epoch != 2 || fx.hold.Load() {
			return epoch == 2
		}
		if from == want {
			signed.Add(1)
		} else {
			successorTraffic.Store(true)
		}
		return false
	}
	net.mu.Unlock()
	voter := roots[0]
	roots[1].stop()
	roots[3].stop()
	roots[2].stop() // Absent for the entire successor, including closure and catch-up.
	// Only seats 2 and 4 collect shard requests. Both restart at the sealed
	// checkpoint with their own transferred signing history.
	other, otherJournal, otherSources, _ := restore(1)
	_, err := otherSources.Record(pub)
	require.NoError(t, err)
	require.NoError(t, otherJournal.SetGate(true, generation))
	fresh, journal, sources, intents := restore(3)
	collectors := []*checkpointVRRoot{other, fresh}
	live := []*checkpointVRRoot{voter, other, fresh}
	epoch, anchor, control := fresh.head()
	require.EqualValues(t, 2, epoch)
	stateAtAnchor, err := rootregistry.DecodeRootState(control.VR)
	require.NoError(t, err)
	require.Equal(t, f.R, stateAtAnchor.StagedResult)
	require.Equal(t, plan.Body.Identity(), stateAtAnchor.StagedBody)
	require.EqualValues(t, 1, stateAtAnchor.Backoff.Epoch)
	checkVRDuty := func(t *testing.T, want storage.DutyState, detail string) {
		t.Helper()
		for _, duty := range fresh.cm.CheckpointDuties().Duties {
			if duty.Kind == storage.DutyVR {
				require.Equal(t, want, duty.State, duty.Detail)
				require.Contains(t, duty.Detail, detail)
				return
			}
		}
		t.Fatal("the manager did not report the VR duty")
	}
	reopenWith := func(t *testing.T, source vrschedule.SourceEntry, waiting *vrschedule.SourceEntry) *vrschedule.Sources {
		t.Helper()
		path := filepath.Join(t.TempDir(), "vr-sources.json")
		saved, err := vrschedule.NewSources(path)
		require.NoError(t, err)
		_, err = saved.Record(source)
		require.NoError(t, err)
		if waiting != nil {
			require.NoError(t, saved.Await(*waiting))
		}
		reopened, err := vrschedule.NewSources(path)
		require.NoError(t, err)
		// Swap complete service snapshots while the fixture is stopped, so any background
		// derivation holding an earlier snapshot still sees its original durable source set.
		original := fresh.cm.VRStore().PosServices()
		services, registry := *original, *original.Registry
		registry.Intents = &vrschedule.Intents{Deployment: f.Dep, Pins: pins, Config: fresh.rt.ProtocolConfig,
			Sources: reopened, Outputs: intents.Outputs, PublicationWitness: intents.PublicationWitness}
		services.Registry = &registry
		fresh.cm.SetPosServices(&services)
		t.Cleanup(func() { fresh.cm.SetPosServices(original) })
		return reopened
	}
	t.Run("wrong durable output commitment", func(t *testing.T) {
		wrong := pub
		wrong.OutputCommit = bytes.Clone(pub.OutputCommit)
		wrong.OutputCommit[0] ^= 1
		reopenWith(t, wrong, nil)
		checkVRDuty(t, storage.DutyMissing, "staged result's first certified publication")
	})
	t.Run("durable awaiting publication stays fenced until resolved", func(t *testing.T) {
		waiting := pub
		waiting.ResultID = bytes.Repeat([]byte{0xfa}, 32)
		reopened := reopenWith(t, pub, &waiting)
		require.Len(t, reopened.AwaitingResults(), 1)
		checkVRDuty(t, storage.DutyMissing, "still owe their witness")
		_, err := reopened.Record(waiting)
		require.NoError(t, err)
		require.Empty(t, reopened.AwaitingResults())
		checkVRDuty(t, storage.DutyReconstructed, "")
	})

	query, on, err := fresh.cm.VRStore().CommittedVRQuery()
	require.NoError(t, err)
	require.True(t, on)
	require.EqualValues(t, 2, query.Epoch)
	require.EqualValues(t, 1, query.Backoff.Epoch)
	require.NoError(t, journal.SetGate(true, generation))

	other.run(t, net)
	fresh.run(t, net)
	fx.hold.Store(false)
	require.Eventually(t, successorTraffic.Load, 30*time.Second, 20*time.Millisecond)
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		status := fresh.cm.CheckpointVoting()
		require.Equal(t, consensus.PrereqDuties, status.Missing)
		require.Contains(t, status.Detail, "staged result's first certified publication")
	}, 10*time.Second, 20*time.Millisecond)
	for _, duty := range fresh.cm.CheckpointDuties().Duties {
		if duty.Kind == storage.DutyCustody {
			require.Equal(t, storage.DutyReconstructed, duty.State, duty.Detail)
		}
	}
	for _, r := range live {
		e, h, _ := r.head()
		require.EqualValues(t, 2, e)
		require.Equal(t, anchor, h, "no ordinary successor commit while the required voter has no publication")
		require.Less(t, r.cm.VRStore().GetHighQc().GetRound(), anchor+1, "no successor QC while the required voter is fenced")
	}
	require.Zero(t, signed.Load(), "the checkpoint replacement sent no signed statement")

	_, err = sources.Record(pub)
	require.NoError(t, err)
	_, ok, err := intents.Derive(query)
	require.NoError(t, err)
	require.False(t, ok, "the historical publication is available even though the old backoff cannot derive a successor intent")
	fresh.cm.RefreshVRDuties(fresh.cm.VRStore())
	for _, duty := range fresh.cm.CheckpointDuties().Duties {
		require.Equal(t, storage.DutyReconstructed, duty.State, "%s: %s", duty.Kind, duty.Detail)
	}
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		status := fresh.cm.CheckpointVoting()
		require.True(t, status.Voting, "%+v", status)
	}, 10*time.Second, 20*time.Millisecond)
	// The replacement can itself collect the first committing QC. Check the commit
	// and the third signature there even if the other two have not seen it yet.
	require.Eventually(t, func() bool {
		e, h, _ := fresh.head()
		return e == 2 && h > anchor
	}, 45*time.Second, 20*time.Millisecond, "the successor commits an ordinary block with only three participating seats")
	require.Contains(t, fresh.cm.VRStore().GetHighQc().Signatures, want.String(), "the replacement supplies the third vote")
	require.Positive(t, signed.Load())

	// The EVM head still proves the empty prefix. The remaining quorum must
	// carry the QC forward, including timeouts for the absent leader.
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		report := fresh.cm.CheckpointDuties()
		require.Len(t, report.Duties, 3)
		require.Equal(t, storage.DutyPending, report.Duties[2].State, "%+v", report)
		require.Equal(t, &storage.DutyRange{From: 0, To: 0}, report.Duties[2].Pending)
		status := fresh.cm.CheckpointVoting()
		require.True(t, status.Voting, "%+v", status)
		require.False(t, status.Readiness)
		require.Equal(t, consensus.PrereqDuties, status.ReadinessMissing)
	}, 10*time.Second, 20*time.Millisecond)
	// Exercise the operator entry, including witness storage and the real
	// journal, before and after the same two statements become signable.
	checkOperator := func(pending *storage.DutyRange) {
		t.Helper()
		for _, op := range []uint64{rctypes.OpRetirement, rctypes.OpRejectResult} {
			witness := []byte{0x81, byte(op)}
			control := rctypes.PosControl{Network: f.Dep.RootNetwork, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry,
				Registry: true, Op: op, WitnessHash: sha256.Sum256(witness), Data: make([]byte, 128)}
			if op == rctypes.OpRetirement {
				control.Retire = &rctypes.RetireContext{}
			} else {
				control.Reject = &rctypes.RejectContext{}
			}
			domain, err := abdrc.PosControlSigningBytes(control, 2)
			require.NoError(t, err)
			digest := signerjournal.RawDigest(domain, false)
			err = fresh.cm.SubmitPosControl(t.Context(), control, witness)
			if pending != nil {
				require.ErrorIs(t, err, consensus.ErrPosSubmission)
				require.ErrorIs(t, err, consensus.ErrCheckpointVotingClosed)
				require.ErrorContains(t, err, fmt.Sprintf("verified records %s await application", pending))
			} else {
				require.NoError(t, err)
			}
			require.True(t, fresh.cm.VRStore().HasWitness(control.WitnessHash))
			_, signed, err := journal.RawRecord(digest)
			require.NoError(t, err)
			require.Equal(t, pending == nil, signed, "operator signature for op %d", op)
		}
	}
	checkOperator(&storage.DutyRange{From: 0, To: 0})
	_, first, _ := fresh.head()
	laterCommit := func(round uint64) {
		t.Helper()
		require.Eventually(t, func() bool {
			for _, r := range live {
				e, h, _ := r.head()
				if e != 2 || h <= round {
					return false
				}
			}
			return true
		}, 45*time.Second, 20*time.Millisecond, "all three commit with the fourth seat absent")
		require.Contains(t, fresh.cm.VRStore().GetHighQc().Signatures, want.String())
	}
	laterCommit(first)

	// Certify the closure, its acknowledgement and boundary, then a further
	// shard block after catch-up. Only the two checkpoint collectors get the proof.
	for pass, pending := range []*storage.DutyRange{{From: 0, To: 0}, {From: 1, To: 2}, nil} {
		require.EventuallyWithT(t, func(t *assert.CollectT) {
			for _, r := range collectors {
				report := r.cm.CheckpointDuties()
				require.Len(t, report.Duties, 3)
				require.Equal(t, pending, report.Duties[2].Pending, "collector %s", r.id)
				require.True(t, r.cm.CheckpointVoting().Voting)
			}
		}, 10*time.Second, 20*time.Millisecond)
		applied, next, blockHash := certifyImport(t, f, collectors, seal, registry, stakeCustody, pins, world)
		require.EventuallyWithT(t, func(t *assert.CollectT) {
			for _, r := range live {
				state, block, ok := r.cm.VRStore().CertifiedEVMHead(nil)
				require.True(t, ok)
				require.Equal(t, blockHash, block)
				require.Equal(t, next.Root(), state)
			}
			report := fresh.cm.CheckpointDuties()
			require.Len(t, report.Duties, 3)
			status := fresh.cm.CheckpointVoting()
			require.True(t, status.Voting, "%+v", status)
			if pass == 0 {
				require.Equal(t, &storage.DutyRange{From: 1, To: 2}, report.Duties[2].Pending, "%+v", report)
				require.False(t, status.Readiness)
				return
			}
			for _, d := range report.Duties {
				require.Equal(t, storage.DutyReconstructed, d.State, d.Detail)
			}
			require.True(t, status.Readiness, "%+v", status)
		}, 45*time.Second, 20*time.Millisecond, "quorum certifies registry import %d", pass+1)
		if pass == 0 {
			require.True(t, forwarded.Load(), "a pending collector forwarded the shard proof to another root")
			checkOperator(&storage.DutyRange{From: 1, To: 2})
			checkCheckpointWitnesses(t, fresh, pins, world, next, blockHash)
		}
		seal, world = applied, next
	}
	_, certified, _ := fresh.head()
	laterCommit(certified)
	checkOperator(nil)
}

// checkpointVRHistory answers a reconstruction from the roots' observation exports, once it is released.
type checkpointVRHistory struct {
	roots   []*checkpointVRRoot
	release chan struct{}
	asked   atomic.Bool
}

func (s *checkpointVRHistory) Name() string { return "incumbents" }

func (s *checkpointVRHistory) SuffixObservations(ctx context.Context, fromEpoch, from, toEpoch, to uint64) (storage.ReplayInputs, error) {
	s.asked.Store(true)
	select {
	case <-ctx.Done():
		return storage.ReplayInputs{}, ctx.Err()
	case <-s.release:
	}
	var last error
	for _, r := range s.roots {
		set, err := r.cm.CheckpointObservations(fromEpoch, from, toEpoch, to)
		if err == nil {
			return set, nil
		}
		last = err
	}
	return storage.ReplayInputs{}, last
}

// observe consumes the observations of the registry's shard as the registry coordinator does: in order, each acknowledged, and the duties are
// derived again.
func (r *checkpointVRRoot) observe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		for ctx.Err() == nil {
			store := r.cm.VRStore()
			pending, _, err := store.PendingObservations(64)
			if err != nil || len(pending) == 0 {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			for _, o := range pending {
				if store.AckObservation(o.ID(), [32]byte{1}) != nil {
					break
				}
			}
			r.cm.RefreshVRDuties(store)
		}
	})
	t.Cleanup(func() { cancel(); wg.Wait() })
}

// A custody follower on a chain with a validator registry, the only kind of chain signer custody runs on, is cut off while another holder of its
// key votes in its place, and is released after the incumbents committed further rounds without that key. A recovery jump takes it over the other
// holder's rounds, so their certificates reach it only in the reconstruction. While that is outstanding the voting gate is closed; when it
// arrives, the follower's journal faults, and the follower has signed nothing since the jump.
func TestACustodyFollowerOnARegistryChainFaultsOnItsKeysPassedOverVotes(t *testing.T) {
	fx := newCheckpointVRFixture(t)
	net, roots := fx.net, fx.roots
	roots[3].stop()
	fresh, journal, sources, _ := fx.restore(3)
	_, err := sources.Record(fx.pub)
	require.NoError(t, err)
	require.NoError(t, journal.SetGate(true, fx.generation))
	incumbents := roots[:3]
	for _, r := range []*checkpointVRRoot{roots[0], roots[1], roots[2], fresh} {
		r.cm.VRStore().SetObservedShard(fx.shard)
	}
	open := make(chan struct{})
	close(open)
	fresh.cm.SetSuffixSources(&checkpointVRHistory{roots: incumbents, release: open})
	cfg, err := fresh.tb.SigningConfig(2)
	require.NoError(t, err)

	// the other holder votes for what root 0 votes for, in place of root 2, whose votes are dropped meanwhile
	id, key := fresh.id, fx.ByStaking(fx.K[3].StakingID).RK.Signer
	var cut, forging atomic.Bool
	var signed atomic.Uint64 // the highest round the follower released a statement of
	net.mu.Lock()
	net.filter = func(from, to peer.ID, msg any) bool {
		if consensusEpoch(msg) == 2 && fx.hold.Load() {
			return true
		}
		if from == id {
			switch m := msg.(type) {
			case *abdrc.ProposalMsg:
				signed.Store(max(signed.Load(), m.Block.Round))
			case *abdrc.VoteMsg:
				signed.Store(max(signed.Load(), m.VoteInfo.RoundNumber))
			case *abdrc.TimeoutMsg:
				signed.Store(max(signed.Load(), m.Timeout.Round))
			}
		}
		if vote, ok := msg.(*abdrc.VoteMsg); ok && forging.Load() {
			if from == roots[2].id {
				return true
			}
			if from == roots[0].id && to != id {
				other := *vote
				other.Author = id.String()
				if assert.NoError(t, other.SignDomainBound(key, cfg)) &&
					(vote.UTB == nil || assert.NoError(t, other.SignUTB(key, vote.UTB.Unsigned, vote.Envelope))) {
					net.boxes[to] <- &other
				}
			}
		}
		return cut.Load() && to == id
	}
	net.mu.Unlock()
	_, anchor, _ := fresh.head()
	fresh.observe(t)
	fresh.run(t, net)
	fx.hold.Store(false)

	control := func() string {
		return fmt.Sprintf("%+v; %s", fresh.cm.CheckpointVoting(), fresh.cm.CheckpointDuties().Summary())
	}
	if !assert.Eventually(t, func() bool {
		if _, head, _ := fresh.head(); head <= anchor {
			return false
		}
		m, err := journal.Marks(2)
		if err != nil || m.Voted == 0 {
			return false
		}
		vote, _, err := journal.SignedDecision(signerjournal.DecisionVote, 2, m.Voted)
		return err == nil && vote != nil && fresh.cm.CheckpointVoting().Voting
	}, 60*time.Second, 20*time.Millisecond, "the follower commits and votes in epoch 2") {
		t.Fatal(control())
	}
	_, _, committed := fresh.head()
	require.NotEmpty(t, committed.VR, "the chain has a registry")

	// certified reports the committed observations of the rounds from..to that carry a vote of the key, and those that do not
	certified := func(from, to uint64) (with, without int) {
		set, err := roots[0].cm.CheckpointObservations(2, from, 2, to)
		if err != nil {
			return 0, 0
		}
		for _, o := range set.Inputs {
			if o.QC == nil {
				continue
			}
			if _, ok := o.QC.Signatures[id.String()]; ok {
				with++
			} else {
				without++
			}
		}
		return with, without
	}
	cut.Store(true)
	start := roots[0].cm.CurrentRound() + 1
	forging.Store(true)
	require.Eventually(t, func() bool {
		_, head, _ := roots[0].head()
		from := max(start, fresh.cm.CurrentRound()+1)
		if head < from {
			return false
		}
		with, _ := certified(from, head)
		return with >= 5
	}, 2*time.Minute, 50*time.Millisecond, "committed certificates carry the other holder's votes")
	forging.Store(false)
	end := roots[0].cm.CurrentRound()
	require.Eventually(t, func() bool {
		_, head, _ := roots[0].head()
		if head < end+8 {
			return false
		}
		with, without := certified(end+1, head)
		m, err := journal.Marks(2)
		return err == nil && with == 0 && without >= 3 && m.Voted == fresh.cm.CurrentRound()
	}, 2*time.Minute, 50*time.Millisecond, "the incumbents commit past the other holder's rounds, and the follower has nothing left to sign")
	require.NoError(t, journal.Usable(), "nothing the cut-off follower saw carried the other holder's votes")
	before, err := journal.Marks(2)
	require.NoError(t, err)

	jumps := fresh.cm.CheckpointStatus().RecoveryJumps
	history := &checkpointVRHistory{roots: incumbents, release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(history.release) })
	defer release()
	fresh.cm.SetSuffixSources(history)
	cut.Store(false)
	require.Eventually(t, func() bool {
		st := fresh.cm.CheckpointStatus()
		return st.RecoveryJumps > jumps && st.Round > end && history.asked.Load() && !st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the follower is handed a head past the other holder's rounds")
	require.Eventually(t, func() bool {
		status := fresh.cm.CheckpointVoting()
		return !status.Voting && status.Missing == consensus.PrereqDuties
	}, 10*time.Second, 20*time.Millisecond, "the outstanding reconstruction holds the gate")
	_, at, _ := fresh.head()
	require.Eventually(t, func() bool { _, head, _ := fresh.head(); return head >= at+3 }, 60*time.Second, 20*time.Millisecond, "the chain goes on")
	require.False(t, fresh.cm.CheckpointVoting().Voting, control())
	require.NoError(t, journal.Usable(), "the live rounds carry no evidence")
	release()
	require.Eventually(t, func() bool { return journal.Usable() != nil }, 60*time.Second, 20*time.Millisecond,
		"the follower faults on the other holder's votes in the passed-over rounds")
	header, err := journal.Header()
	require.NoError(t, err)
	require.Equal(t, signerjournal.StateFaulted, header.State)
	require.Contains(t, header.Fault, "was not released from this journal")
	after, err := journal.Marks(2)
	require.NoError(t, err)
	require.Equal(t, before.Voted, after.Voted, "the follower signed nothing after the jump")
	require.LessOrEqual(t, signed.Load(), before.Voted, "no statement of the key left the follower after the jump")
}
