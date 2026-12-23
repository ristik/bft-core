package vrroot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	vrhandoff "github.com/unicitynetwork/bft-core/evm/registry/handoff"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

func TestVRCoordinatorRecoversAColdCheckpointPastPrepare(t *testing.T) {
	f := vrhandofffix.New(t)
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	world := vrhandofffix.OutputWorld(t, pins, f.Out.State, 500)
	rule := rules.Activation{RuleID: vrword.Word{1}, ReleaseDigest: vrword.Word{2}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	seed := f.Root(world.Root(), 950, func(block *storage.ExecutedBlock, _ []byte) {
		state, err := rootregistry.DecodeRootState(block.ShardState.Control.VR)
		require.NoError(t, err)
		state.Schedule = []rules.Activation{rule}
		block.ShardState.Control.VR, err = state.Encode()
		require.NoError(t, err)
	})
	config, err := q3format.ConfigOf(seed.Trust, q3format.Q3ConfigDerived)
	require.NoError(t, err)
	obs := testobservability.Default(t)
	open := func(seed vrhandofffix.Root) *storage.BlockStore {
		store, err := storage.New(crypto.SHA256, seed.DB, seed.Orchestration, obs.Logger(), seed.Pins, storage.ProfileHandoff)
		require.NoError(t, err)
		require.NoError(t, store.ConfigureHandoffAuthority(seed.Trust))
		require.NoError(t, store.EnableV3Freeze(q3active.FreezeRules{Config: config}))
		return store
	}
	sources, err := vrschedule.NewSources("")
	require.NoError(t, err)
	f.Src.CertRootRound = 5
	_, err = sources.Record(vrschedule.SourceEntry{Source: f.Src, CertUCTime: 950})
	require.NoError(t, err)
	intents := vrschedule.Intents{Deployment: f.Dep, Pins: pins, Config: func() (q3format.ProtocolConfig, error) { return config, nil },
		Sources: sources, Outputs: vrschedule.NewOutputs()}
	intents.Outputs.Put(world.Root(), &f.Out)
	store := open(seed)
	services := f.Services(pins, store)
	services.Registry.Intents = &intents
	store.SetPosServices(services)
	parent, err := store.Block(10)
	require.NoError(t, err)
	query, on, err := store.VRQueryAt(parent)
	require.NoError(t, err)
	require.True(t, on)
	d, ok, err := intents.Derive(query)
	require.NoError(t, err)
	require.True(t, ok)
	plan := prepareWithFreshK(t, f, d, rule)
	witness, _, err := vrstate.BuildOutputWitness(t.Context(), world, pins, f.R)
	require.NoError(t, err)
	shard := types.PartitionShardID{PartitionID: vrhandofffix.EVMPart, ShardID: f.RC.Installed.ShardID.Key()}
	buildPrepare := func(p vrschedule.PreparePlan) [][]byte {
		step, err := vrschedule.LeaderRecords(p, parent, 11, shard, func([32]byte, [32]byte) ([]byte, error) { return witness, nil }, store.PrepareFreezeWindow, crypto.SHA256)
		require.NoError(t, err)
		require.Equal(t, "prepare", step.Kind)
		return step.Records
	}
	withoutFresh := plan
	withoutFresh.RuleSupport.Fresh = nil
	missingSupport := buildPrepare(withoutFresh)
	require.ErrorIs(t, store.TrialExecute(vrhandofffix.Child(parent, 1_010, missingSupport), nil), vradmit.ErrSupportWait)
	records := buildPrepare(plan)
	_, err = store.Add(vrhandofffix.Child(parent, 1_010, records), nil)
	require.NoError(t, err)
	prepared, err := store.Block(11)
	require.NoError(t, err)
	_, err = store.Add(vrhandofffix.Child(prepared, 1_020, nil), nil)
	require.NoError(t, err)
	later, err := store.Block(12)
	require.NoError(t, err)
	checkpoint := func(head *storage.ExecutedBlock) vrhandofffix.Root {
		seed := f.Root(world.Root(), head.BlockData.Timestamp, func(block *storage.ExecutedBlock, _ []byte) {
			block.BlockData.Round, block.BlockData.Payload = head.GetRound(), head.BlockData.Payload
			block.ShardState.Control = head.ShardState.Control
		})
		certifyPrepareCheckpoint(t, f, seed, config.Signing())
		return seed
	}
	holder := open(checkpoint(prepared))
	companion, err := holder.CommittedPrepareCompanion(records[0])
	require.NoError(t, err)
	require.Equal(t, records[1], companion)
	other, err := holder.CommittedPrepareCompanion([]byte("another Prepare record"))
	require.NoError(t, err)
	require.Empty(t, other)

	// The new manager starts at a certified block past Prepare. Its database has
	// never held round 11 and neither VR's output nor the witness is in its cache.
	late := checkpoint(later)
	self, err := peer.Decode(f.K[0].RootNodeID)
	require.NoError(t, err)
	provider, err := peer.Decode(f.K[1].RootNodeID)
	require.NoError(t, err)
	trust, err := trustbase.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, trust.Store(late.Trust))
	runtime, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: late.Trust, Protocol: config})
	require.NoError(t, err)
	params := *consensus.NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	cm, err := consensus.NewConsensusManager(self, trust, late.Orchestration, (&liveNet{}).connect(self), f.ByStaking(f.K[0].StakingID).RK.Signer,
		late.DB, obs, late.Pins, consensus.WithConsensusParams(params), consensus.WithQ3(runtime))
	require.NoError(t, err)
	cm.SetPosServices(f.Services(pins, cm.VRStore()))
	cold := &vrschedule.Intents{Deployment: intents.Deployment, Pins: intents.Pins, Config: intents.Config, Sources: intents.Sources,
		Outputs: vrschedule.NewOutputs()}
	q, on, err := cm.VRStore().CommittedVRQuery()
	require.NoError(t, err)
	require.True(t, on)
	require.EqualValues(t, 12, q.Round)
	require.Equal(t, "prepared", q.Control.Phase)
	require.Equal(t, records[0], q.Control.RecordBytes)
	require.EqualValues(t, 0, q.Backoff.LastView)
	require.Equal(t, make([]byte, 32), []byte(q.Backoff.Intent), "view zero has not committed an intent digest")
	companion, err = cm.VRStore().CommittedPrepareCompanion(records[0])
	require.NoError(t, err)
	require.Empty(t, companion)
	_, _, err = cold.DeriveCached(q)
	require.ErrorIs(t, err, vrschedule.ErrUnavailable)
	opener := &stageOpener{peers: map[peer.ID]*vrschedule.Service{provider: vrschedule.NewService(vrschedule.ServiceConfig{})},
		prepare: map[peer.ID]func([]byte) ([]byte, error){provider: holder.CommittedPrepareCompanion}}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	coordinator, err := New(ctx, cm, VRHandoffConfig{Intents: cold, Reader: unavailableExecution{}, EVM: shard, Opener: opener,
		Witness: func(context.Context, [32]byte, [32]byte, vrword.Word) ([]byte, error) {
			return nil, errExecutionUnavailable
		}})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		p, ok := coordinator.prepared()
		return ok && p.Body.Identity() == plan.Body.Identity() && bytes.Equal(witness, p.PreparedWitnessAt([32]byte(q.Control.FrozenParent), q.LatestEVMRoot))
	}, 5*time.Second, 10*time.Millisecond)
	p, ok := coordinator.prepared()
	require.True(t, ok)
	require.Equal(t, plan.RuleSupport.Fresh, p.RuleSupport.Fresh)
	parent, err = cm.VRStore().Block(12)
	require.NoError(t, err)
	freeze, err := coordinator.PlanVRRecordsForRound(13, parent, parent.CommitQc)
	require.NoError(t, err)
	require.Len(t, freeze, 2)
	require.NoError(t, cm.VRStore().TrialExecute(vrhandofffix.Child(parent, 1_030, freeze), nil))

	c, err := coordinator.vrCommitted(ctx)
	require.NoError(t, err)
	require.NotNil(t, coordinator.verifyRecoveredPrepare(q, c, records[1]))
	wrongBody := c
	wrongBody.PreparedBody[0] ^= 1
	require.Nil(t, coordinator.verifyRecoveredPrepare(q, wrongBody, records[1]))
	wrongState := q
	wrongState.LatestEVMRoot[0] ^= 1
	require.Nil(t, coordinator.verifyRecoveredPrepare(wrongState, c, records[1]))
	wrongParent := c
	wrongParent.FrozenParent[0] ^= 1
	require.Nil(t, coordinator.verifyRecoveredPrepare(q, wrongParent, records[1]))
	require.Nil(t, coordinator.verifyRecoveredPrepare(q, c, missingSupport[1]))
}

func certifyPrepareCheckpoint(t *testing.T, f *vrhandofffix.Fixture, seed vrhandofffix.Root, cfg votesig.Config) {
	t.Helper()
	blocks, err := seed.DB.LoadBlocks()
	require.NoError(t, err)
	require.Len(t, blocks, 1, "the restored database contains only the checkpoint")
	block := blocks[0]
	commit := block.CommitQc
	commit.VoteInfo.RoundNumber = block.GetRound() + 1
	commit.VoteInfo.ParentRoundNumber = block.GetRound()
	justify := block.BlockData.Qc
	justify.LedgerCommitInfo.NetworkID = 0
	for _, qc := range []*rctypes.QuorumCert{commit, justify} {
		v := qc.VoteInfo
		hash, err := cfg.VoteInfoHash(votesig.VoteInfo{Epoch: v.Epoch, Round: v.RoundNumber, Parent: v.ParentRoundNumber,
			Timestamp: v.Timestamp, Exec: [32]byte(v.CurrentRootHash)})
		require.NoError(t, err)
		qc.LedgerCommitInfo.PreviousHash = hash[:]
		statement, seal, commits, err := rctypes.DomainBoundStatement(cfg, v, qc.LedgerCommitInfo, qc == commit)
		require.NoError(t, err)
		qc.Scheme, qc.Envelope = cfg.Scheme, cfg.Envelope()
		qc.SealSignatures = make(map[string]hex.Bytes)
		for _, m := range f.K {
			signer := f.ByStaking(m.StakingID).RK.Signer
			qc.Signatures[m.RootNodeID], err = signer.SignBytes(statement)
			require.NoError(t, err)
			if commits {
				qc.SealSignatures[m.RootNodeID], err = signer.SignBytes(seal)
				require.NoError(t, err)
			}
		}
		require.NoError(t, qc.VerifyScheme(seed.Trust, cfg))
	}
	_, err = block.GenerateCertificates(commit, block.ShardState.Changed)
	require.NoError(t, err)
	require.NoError(t, seed.DB.WriteBlock(block, true))
}

func prepareWithFreshK(t *testing.T, f *vrhandofffix.Fixture, d vrschedule.Derived, rule rules.Activation) vrschedule.PreparePlan {
	t.Helper()
	a := f.Assembly(d.Intent, d.Digest, 0, f.PoPs(d.Intent))
	body, err := vrhandoff.DeriveBody(d.Intent, d.RootEpoch, sha256.Sum256(a.Candidate), d.Body)
	require.NoError(t, err)
	_, tb, err := vrhandoff.TrustBase(d.Intent, d.RootEpoch)
	require.NoError(t, err)
	commitment := func(m assignment.Identity) rulesupport.SupportCommitment {
		c, err := vrhandoff.SignCommitment(d.Intent.Network, m, rule.RuleID, rule.ReleaseDigest, f.ByStaking(m.StakingID).RK.Signer)
		require.NoError(t, err)
		return c
	}
	readiness := make(map[string]handoffview.Readiness)
	for _, m := range []assignment.Identity{f.J[0], f.J[1], f.J[3]} {
		r, err := vrhandoff.SignReadiness(d.Intent, a, body, m.RootNodeID, tb, []rulesupport.SupportCommitment{commitment(m)}, f.ByStaking(m.StakingID).RK.Signer)
		require.NoError(t, err)
		readiness[m.RootNodeID] = r
	}
	cert, err := vrhandoff.CertificateSubset(a, f.J, readiness, body.Identity())
	require.NoError(t, err)
	return vrschedule.PreparePlan{Intent: d.Digest, Epoch: d.RootEpoch, Attempt: d.Intent.Attempt, Predecessor: d.Intent.PredecessorBodyID,
		Result: f.R, Body: body, Certificate: cert, RuleSupport: handoffview.RuleSupportEvidence{Fresh: []rulesupport.SupportCommitment{commitment(f.K[3])}}}
}

var errExecutionUnavailable = errors.New("execution RPC unavailable")

type unavailableExecution struct{}

func (unavailableExecution) HeaderNumber(context.Context, [32]byte) (uint64, error) {
	return 0, errExecutionUnavailable
}

func (unavailableExecution) OpenOutput(context.Context, [32]byte, [32]byte) (*vrhandoff.Output, error) {
	return nil, errExecutionUnavailable
}
