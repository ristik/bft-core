package consensus

import (
	"bytes"
	"crypto"
	"maps"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	posclosure "github.com/unicitynetwork/bft-core/evm/pos/closure"
	poshistory "github.com/unicitynetwork/bft-core/evm/pos/history"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestCheckpointCustodyVotesAtStagedVRSuccessorAnchor(t *testing.T) {
	f := vrhandofffix.New(t)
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
	f.Src.OutputCommit, f.Src.CertRootRound = bytes.Clone(f.Out.State.Output.OutputCommit[:]), 5
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	registry, seal := vrhandofffix.OutputContracts(t, pins, f.Out.State, 500)
	registry.Storage[vrschema.VRSlot(vrschema.SlotStandingCustody)] = vrword.AddrWord([20]byte{1})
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
	world := evmstatetest.NewWorld(t, registry, seal)
	witness, err := vrstate.BuildStandingOutputWitness(t.Context(), world, pins, f.R, members)
	require.NoError(t, err)
	f.Out.State, err = vrstate.VerifyStandingOutput(witness, world.Root(), pins, f.R, members)
	require.NoError(t, err)

	now := types.NewTimestamp()
	c := &rulesCluster{t: t, net: newSkewedNet(t)}
	var plan vrschedule.PreparePlan
	shard := types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID, ShardID: f.RC.Installed.ShardID.Key()}
	pub := vrschedule.SourceEntry{Source: f.Src, CertUCTime: now}
	wireVR := func(r *rulesRoot, sources *vrschedule.Sources) *vrschedule.Intents {
		outputs := vrschedule.NewOutputs()
		outputs.Put(world.Root(), &f.Out)
		services := f.Services(pins, r.cm.VRStore())
		services.Deployment = storage.PosDeployment{RootNetwork: f.Dep.RootNetwork, Deployment: assignment.Deployment{
			NetworkWord: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry}}
		closures := posclosure.New(posclosure.History{Partition: shard.PartitionID, Shard: f.RC.Installed.ShardID,
			TrustBases: r.cm.trustBaseStore, Orchestration: poshistory.OrchestrationHistory{Orchestration: r.orch}})
		services.Authority = closures
		services.Proposer = posclosure.Proposer{Source: r.cm, Authority: closures, Deployment: services.Deployment, Registry: true}
		intents := &vrschedule.Intents{Deployment: f.Dep, Pins: pins, Config: r.rt.ProtocolConfig, Sources: sources, Outputs: outputs}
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
			c.old = seed.Trust
			c.tuple, err = q3format.ConfigOf(c.old, q3format.Q3ConfigCheckpointConsent)
			require.NoError(t, err)
		}
		id, err := peer.Decode(k.RootNodeID)
		require.NoError(t, err)
		root := &rulesRoot{node: &testutils.TestNode{PeerConf: &network.PeerConfiguration{ID: id}, Signer: f.ByStaking(k.StakingID).RK.Signer},
			db: seed.DB, orch: seed.Orchestration, pins: seed.Pins, trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
		c.open(root)
		c.roots = append(c.roots, root)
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

	// Prevent a first successor QC until seat 3 is offline and the old seat 4 host is fenced.
	want := c.roots[3].node.PeerConf.ID
	log := newSignedLog()
	var hold atomic.Bool
	hold.Store(true)
	var successorTraffic atomic.Bool
	c.net.setFilter(func(from, _ peer.ID, msg any) bool {
		var epoch uint64
		switch m := msg.(type) {
		case *abdrc.ProposalMsg:
			epoch = m.Block.Epoch
		case *abdrc.VoteMsg:
			epoch = m.VoteInfo.Epoch
		case *abdrc.TimeoutMsg:
			epoch = m.Timeout.Epoch
		}
		if epoch != 2 || hold.Load() {
			return epoch == 2
		}
		if from == want {
			log.note(msg)
		} else {
			successorTraffic.Store(true)
		}
		return false
	})
	c.run()
	t.Cleanup(c.stop)
	c.all(90*time.Second, "the four incumbents install the real VR switch", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	old := c.roots[3]
	for _, r := range c.roots[2:] {
		r.stop()
		r.stop = nil
	}
	c.roots = c.roots[:2]
	voter := c.roots[0]
	bundle, ok, err := voter.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := voter.cm.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	generation, err := GenerationOf(voter.cm.utbStore)
	require.NoError(t, err)

	dir := t.TempDir()
	_, err = signerjournal.InitHome(dir)
	require.NoError(t, err)
	home, err := signerjournal.PrepareImport(dir)
	require.NoError(t, err)
	state, err := old.db.FenceSignerTransfer(home)
	require.NoError(t, err)
	binding := signerjournal.Binding{Network: c.old.NetworkID, Generation: generation, NodeID: want.String(), Key: f.K[3].RootKey}
	pkg, err := signerjournal.BuildTransfer(binding, old.node.Signer, TransferSigningState(state), home)
	require.NoError(t, err)
	require.NoError(t, old.db.RecordSignerPackage(home, pkg))
	journal, err := signerjournal.Import(dir, pkg, binding)
	require.NoError(t, err)
	t.Cleanup(func() { _ = journal.Close() })

	fresh := &rulesRoot{node: old.node, pins: old.pins, trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New(),
		custody: &CheckpointCustody{Journal: journal}}
	fresh.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.db.Close() })
	require.NoError(t, fresh.db.MarkCheckpointFollower(entryID))
	fresh.orch, err = partitions.NewOrchestration(c.old.NetworkID, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.orch.Close() })
	fresh.orch.EnableHandoffProfile()
	genesis, err := voter.orch.ShardConfigs(1)
	require.NoError(t, err)
	require.NoError(t, fresh.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(genesis))...))
	require.NoError(t, fresh.orch.SetGenesisIdentities(shard.PartitionID, f.RC.Installed.ShardID, f.K))
	// Seed the installed archive at the certified sealed snapshot. Suffix backfill is a separate duty and this test
	// starts at the boundary it would complete. Activate verifies the seal, its binding and the successor entry.
	rule := c.tuple.Identity()
	require.NoError(t, fresh.db.BindSigningRule(rule[:]))
	_, err = storage.NewFromCheckpoint(crypto.SHA256, bundle.Snapshot, fresh.db, fresh.orch, testobservability.Default(t).Logger(),
		fresh.pins, storage.ProfileHandoff)
	require.NoError(t, err)
	permitCheckpointVoting(t, generation)
	c.open(fresh)
	sources, err := vrschedule.NewSources(filepath.Join(dir, "vr-sources.json"))
	require.NoError(t, err)
	intents := wireVR(fresh, sources)
	require.NoError(t, fresh.rt.Activate(t.Context(), bundle))
	epoch, anchor, control := fresh.head()
	require.EqualValues(t, 2, epoch)
	stateAtAnchor, err := rootregistry.DecodeRootState(control.VR)
	require.NoError(t, err)
	require.Equal(t, f.R, stateAtAnchor.StagedResult)
	require.Equal(t, plan.Body.Identity(), stateAtAnchor.StagedBody)
	require.EqualValues(t, 1, stateAtAnchor.Backoff.Epoch)
	wantCustody, err := storage.CustodyObligationsOf(control.Pos)
	require.NoError(t, err)
	require.Equal(t, [][32]byte{plan.Body.Identity()}, wantCustody.Pending)
	custodyWitness, _, err := vrstate.BuildCustodyWitness(t.Context(), world, pins, wantCustody)
	require.NoError(t, err)
	custody, err := (vrstate.Authority{Pins: pins}).VerifyCustody(custodyWitness, world.Root(), wantCustody)
	require.NoError(t, err)
	// Supply the fixture's independent reservation fact explicitly: the production SealRegistry reader has no
	// per-handoff reservation proof. The actual voting gate still verifies the duties and the exact boundary.
	custody.Pending = []storage.CustodyPending{{BodyID: plan.Body.Identity(), Reserved: true, SessionOpen: true}}
	custody.Present, custody.StateRoot, custody.BlockHash = true, world.Root(), [32]byte(f.Src.EVMBlockHash)
	fresh.cm.SetCustodyFacts(&custody)
	query, on, err := fresh.cm.VRStore().CommittedVRQuery()
	require.NoError(t, err)
	require.True(t, on)
	require.EqualValues(t, 2, query.Epoch)
	require.EqualValues(t, 1, query.Backoff.Epoch)
	require.NoError(t, journal.SetGate(true, generation))

	c.runRoot(fresh)
	t.Cleanup(func() { fresh.stop() })
	hold.Store(false)
	require.Eventually(t, successorTraffic.Load, 30*time.Second, 20*time.Millisecond)
	require.Eventually(t, func() bool { return fresh.cm.CheckpointVoting().Missing == PrereqDuties }, 5*time.Second, 20*time.Millisecond)
	require.ErrorContains(t, dutiesComplete(fresh.cm.CheckpointDuties()), "staged result's first certified publication")
	for _, r := range append(slices.Clone(c.roots), fresh) {
		e, h, _ := r.head()
		require.EqualValues(t, 2, e)
		require.Equal(t, anchor, h, "no ordinary successor commit while the required voter has no publication")
		require.Less(t, r.cm.VRStore().GetHighQc().GetRound(), anchor+1, "no successor QC while the required voter is fenced")
	}
	n, _ := log.snapshot()
	require.Zero(t, n, "the checkpoint replacement sent no signed statement")

	_, err = sources.Record(pub)
	require.NoError(t, err)
	_, ok, err = intents.Derive(query)
	require.NoError(t, err)
	require.False(t, ok, "the historical publication is available even though the old backoff cannot derive a successor intent")
	fresh.cm.RefreshVRDuties(fresh.cm.VRStore())
	require.NoError(t, dutiesComplete(fresh.cm.CheckpointDuties()))
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		status := fresh.cm.CheckpointVoting()
		require.True(t, status.Voting, "%+v", status)
	}, 10*time.Second, 20*time.Millisecond)
	require.Eventually(t, func() bool {
		e, h, _ := voter.head()
		return e == 2 && h > anchor
	}, 45*time.Second, 20*time.Millisecond, "the successor commits an ordinary block with only three seats online")
	require.Contains(t, voter.cm.VRStore().GetHighQc().Signatures, want.String(), "the replacement supplies the third vote")
	require.Eventually(t, func() bool { n, _ := log.snapshot(); return n > 0 }, 5*time.Second, 20*time.Millisecond)
}
