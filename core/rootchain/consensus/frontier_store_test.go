package consensus

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// The frontier proxy wraps the real store of every root in default startup. Wrapping must not hide the
// optional handoff capabilities the profile-2 code asserts for (found when the H3 lane's root could not serve
// a handoff bundle after its sampler was enabled).
func TestFrontierProxyKeepsTheHandoffStoreCapabilities(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	var proxy PersistentStore = &frontierPersistentStore{PersistentStore: db, sampler: &frontierSampler{}, reader: db}

	id, body := bytes.Repeat([]byte{1}, 32), []byte{2, 3, 4}
	archive, ok := proxy.(interface{ StoreHandoffBody([]byte, []byte) error })
	require.True(t, ok)
	require.NoError(t, archive.StoreHandoffBody(id, body))
	reader, ok := proxy.(interface{ HandoffBody([]byte) ([]byte, error) })
	require.True(t, ok)
	got, err := reader.HandoffBody(id)
	require.NoError(t, err)
	require.Equal(t, body, got, "what the proxy stores is what the real store holds")
	direct, err := db.HandoffBody(id)
	require.NoError(t, err)
	require.Equal(t, body, direct)

	candidate := []byte{9, 9}
	require.NoError(t, proxy.(interface{ StoreHandoffCandidate([]byte, []byte) error }).StoreHandoffCandidate(id, candidate))
	gotCandidate, err := proxy.(interface{ HandoffCandidate([]byte) ([]byte, error) }).HandoffCandidate(id)
	require.NoError(t, err)
	require.Equal(t, candidate, gotCandidate)

	bundles, ok := proxy.(handoffBundleArchive)
	require.True(t, ok)
	require.NoError(t, bundles.StoreHandoffBundle(2, []byte{7, 7, 7}))
	bundle, err := bundles.HandoffBundle(2)
	require.NoError(t, err)
	require.Equal(t, []byte{7, 7, 7}, bundle)

	// The canonical checkpoint: without it the block tree captures none and serves the current root, which stops being the committing
	// block at the next commit (P85 run 22: no terminal bundle of epoch 1 after the install restart).
	checkpoints, ok := proxy.(interface {
		StoreHandoffCheckpoint(uint64, []byte) error
		HandoffCheckpoint(uint64) ([]byte, error)
	})
	require.True(t, ok)
	require.NoError(t, checkpoints.StoreHandoffCheckpoint(2, []byte{5, 5}))
	checkpoint, err := checkpoints.HandoffCheckpoint(2)
	require.NoError(t, err)
	require.Equal(t, []byte{5, 5}, checkpoint)

	// the output of a final handoff record, staged by branch
	outputs, ok := proxy.(interface {
		StageHandoffOutput(uint64, []byte, []byte) error
		HandoffOutput(uint64) ([]byte, []byte, error)
		StagedHandoffOutput(uint64, []byte) ([]byte, error)
	})
	require.True(t, ok)
	require.NoError(t, outputs.StageHandoffOutput(3, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)))
	_, output, err := outputs.HandoffOutput(3)
	require.NoError(t, err)
	require.Nil(t, output, "staged, not promoted")
	output, err = outputs.StagedHandoffOutput(3, bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{2}, 32), output)

	_, ok = proxy.(interface {
		InstallEpochAnchorRoot(*storage.ExecutedBlock, *drctypes.EpochAnchor, *storage.AnchorOwed) error
	})
	require.True(t, ok)
	_, ok = proxy.(epochAnchorSafetyStore)
	require.True(t, ok)
}

// The retained signing state is read through an assertion on the store: without the forwarding the start's gate took a healthy root for one whose
// state cannot be read and held it for ever (found by the revision-4 profile gate: no readiness within 30 s).
func TestFrontierProxyForwardsTheRetainedSigningState(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	var proxy PersistentStore = &frontierPersistentStore{PersistentStore: db, sampler: &frontierSampler{}, reader: db}
	reader, ok := proxy.(interface {
		PeekSigningState() (storage.SigningState, error)
	})
	require.True(t, ok, "the proxy must forward the retained signing state")

	vote := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 7}, "node1", nil)
	require.NoError(t, db.WriteVote(vote))
	require.NoError(t, db.SetHighestVotedRound(7))
	state, err := reader.PeekSigningState()
	require.NoError(t, err)
	require.EqualValues(t, 7, state.HighestVotedRound, "the marks are the store's")
	require.NotNil(t, state.LastVote, "and so is the message it keeps beside them")
	require.Equal(t, storage.TimeoutVoteMsg, state.LastVoteKind)
	_, err = db.RecordSignedDecision(storage.DecisionTimeout, 1, 7, []byte{1}, []byte{2})
	require.NoError(t, err)
	for _, audit := range []bool{false, true} {
		summary, err := proxy.(signingSummaryReader).PeekSigningSummary(audit)
		require.NoError(t, err)
		if audit {
			require.EqualValues(t, 7, summary.CheckedRound)
			require.Len(t, summary.Decisions, 1)
			require.Equal(t, storage.DecisionTimeout, summary.Decisions[0].Kind)
			summary.CheckedRound, summary.Decisions = 0, nil
		}
		require.Equal(t, state, summary)
	}
	probe := &signingSummaryProbe{BoltDB: db, auditErr: storage.ErrCorruptDecision}
	forwarding := &frontierPersistentStore{PersistentStore: probe, sampler: &frontierSampler{}, reader: db}
	_, err = forwarding.PeekSigningSummary(false)
	require.NoError(t, err)
	_, err = forwarding.PeekSigningSummary(true)
	require.ErrorIs(t, err, storage.ErrCorruptDecision, "the frontier adapter must forward the startup audit")
}

// Compare the entire concrete method set, including pointer receivers. The
// root owns the raw database for startup, offline custody, import, monitoring
// and close. Only the individually audited operations below are confined to
// that owner. Every new exported method must be forwarded or accounted for.
func TestFrontierProxyForwardsStoreCapabilities(t *testing.T) {
	ownerOnly := map[string]string{
		"BackfillCutCertificates":   "root evidence observer uses raw store",
		"CutCertificateEvents":      "root evidence observer uses raw store",
		"CutCertificateSource":      "root evidence observer uses raw store",
		"VisitCutCertificates":      "root evidence observer uses raw store",
		"BindSigningFaults":         "signing fault log uses raw store",
		"BindSigningRule":           "checked before wrapping",
		"CheckReplayFormat":         "checked before wrapping",
		"CheckpointFollowerEntry":   "checked before wrapping",
		"SignerTransferred":         "checked before wrapping",
		"SigningFaultBinding":       "signing fault log uses raw store",
		"SigningStoreID":            "custody and monitoring use raw store",
		"FenceSignerTransfer":       "offline signer custody",
		"RecordSignerPackage":       "offline signer custody",
		"SignerPackage":             "offline signer custody",
		"ScrubSigningDecisions":     "offline signing maintenance",
		"MarkCheckpointFollower":    "offline checkpoint import",
		"MarkCheckpointImport":      "offline checkpoint import",
		"FinishCheckpointImport":    "offline checkpoint import",
		"StageObservations":         "offline checkpoint import; live staging uses StageSuffixReplay",
		"CutPage":                   "offline cut inspection",
		"CutPageContext":            "offline cut inspection",
		"ReadCommittedRoot":         "offline progress command",
		"Close":                     "raw store owner closes database",
		"Decision":                  "diagnostic convenience method; consensus uses SignedDecision",
		"LastWriteTx":               "diagnostic transaction ID",
		"RecordCheckpointReplayGap": "live replay records gaps atomically with the commit",
	}
	real, proxy := reflect.TypeOf((*storage.BoltDB)(nil)), reflect.TypeOf((*frontierPersistentStore)(nil))
	value := reflect.TypeOf(storage.BoltDB{}) // startup passes the store by value
	for i := 0; i < real.NumMethod(); i++ {
		method := real.Method(i)
		if reason, ok := ownerOnly[method.Name]; ok {
			t.Logf("%s: %s", method.Name, reason)
			delete(ownerOnly, method.Name)
			continue
		}
		_, ok := value.MethodByName(method.Name)
		require.Truef(t, ok, "storage.BoltDB value does not implement live method %s", method.Name)
		m, ok := proxy.MethodByName(method.Name)
		if !ok {
			t.Errorf("frontierPersistentStore does not forward %s", method.Name)
			continue
		}
		mine := method.Type
		require.Equalf(t, mine.IsVariadic(), m.Type.IsVariadic(), "frontierPersistentStore.%s variadic", m.Name)
		require.Equalf(t, mine.NumIn(), m.Type.NumIn(), "frontierPersistentStore.%s argument count", m.Name)
		for a := 1; a < mine.NumIn(); a++ {
			require.Equalf(t, mine.In(a), m.Type.In(a), "frontierPersistentStore.%s argument %d", m.Name, a)
		}
		require.Equalf(t, mine.NumOut(), m.Type.NumOut(), "frontierPersistentStore.%s result count", m.Name)
		for r := 0; r < mine.NumOut(); r++ {
			require.Equalf(t, mine.Out(r), m.Type.Out(r), "frontierPersistentStore.%s result %d", m.Name, r)
		}
	}
	require.Empty(t, ownerOnly, "remove obsolete exclusions")
}

// A store without the capability behaves as the asserting callers behave when their assertion fails.
func TestFrontierProxyOverAStoreWithoutHandoffCapabilities(t *testing.T) {
	var proxy PersistentStore = &frontierPersistentStore{PersistentStore: nil}
	store, ok := proxy.(interface{ StoreHandoffBody([]byte, []byte) error })
	require.True(t, ok)
	require.NoError(t, store.StoreHandoffBody(nil, nil))
	body, ok := proxy.(interface{ HandoffBody([]byte) ([]byte, error) })
	require.True(t, ok)
	_, err := body.HandoffBody(nil)
	require.ErrorIs(t, err, storage.ErrAssignmentHistory)
	storeCandidate, ok := proxy.(interface{ StoreHandoffCandidate([]byte, []byte) error })
	require.True(t, ok)
	require.ErrorIs(t, storeCandidate.StoreHandoffCandidate(nil, nil), storage.ErrAssignmentHistory)
	candidates, ok := proxy.(interface{ HandoffCandidate([]byte) ([]byte, error) })
	require.True(t, ok)
	candidate, err := candidates.HandoffCandidate(nil)
	require.NoError(t, err)
	require.Nil(t, candidate)
	bundles, ok := proxy.(handoffBundleArchive)
	require.True(t, ok)
	require.NoError(t, bundles.StoreHandoffBundle(1, nil))
	bundle, err := bundles.HandoffBundle(1)
	require.NoError(t, err)
	require.Nil(t, bundle)
	anchor, ok := proxy.(interface {
		InstallEpochAnchorRoot(*storage.ExecutedBlock, *drctypes.EpochAnchor, *storage.AnchorOwed) error
	})
	require.True(t, ok)
	require.Error(t, anchor.InstallEpochAnchorRoot(nil, nil, nil), "the atomic anchor install has no fallback")
}

// The proxy forwards the record log of the real store (a root that runs the frontier sampler is every root in default startup), and a
// real store without one is a latched fault, not a silent skip.
func TestFrontierProxyForwardsTheRecordLog(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "p.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	sampler := &frontierSampler{}
	proxy := &frontierPersistentStore{PersistentStore: db, sampler: sampler, reader: db}
	var as PersistentStore = proxy
	store, ok := as.(storage.RecordStore)
	require.True(t, ok, "the proxy keeps the record capability of the store it wraps")

	rec := rootrecords.Record{Index: 0, Kind: rootrecords.KindSessionClosed, Progress: 1, UCTime: 1, Data: make([]byte, 32)}
	rec.ID = rootrecords.RecordID(rec.Index, rec.Predecessor, rec.Kind, rec.Progress, rec.UCTime, rec.Data)
	require.NoError(t, store.AppendRecords([]rootrecords.Record{rec}))
	n, err := store.RecordCount()
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	got, err := store.Records(0, 5)
	require.NoError(t, err)
	require.Equal(t, []rootrecords.Record{rec}, got)
	require.False(t, sampler.faulted.Load())

	// an append the real store refuses latches the fault
	bad := rec
	bad.Progress++
	require.ErrorIs(t, store.AppendRecords([]rootrecords.Record{bad}), storage.ErrRecordLog)
	require.True(t, sampler.faulted.Load())

	// a real store without a log
	sampler2 := &frontierSampler{}
	noLog := &frontierPersistentStore{PersistentStore: struct{ PersistentStore }{db}, sampler: sampler2, reader: db}
	require.ErrorIs(t, noLog.AppendRecords([]rootrecords.Record{rec}), storage.ErrNoRecordStore)
	require.True(t, sampler2.faulted.Load())
	_, err = noLog.RecordCount()
	require.ErrorIs(t, err, storage.ErrNoRecordStore)
	_, err = noLog.Records(0, 1)
	require.ErrorIs(t, err, storage.ErrNoRecordStore)
}

func TestFrontierProxyForwardsTheControlWitnesses(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "w.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	sampler := &frontierSampler{}
	var as PersistentStore = &frontierPersistentStore{PersistentStore: db, sampler: sampler, reader: db}
	store, ok := as.(storage.WitnessStore)
	require.True(t, ok, "the proxy keeps the witness capability of the store it wraps")

	data := []byte("canonical bundle")
	hash := sha256.Sum256(data)
	require.NoError(t, store.StoreWitness(hash, data))
	got, err := store.Witness(hash)
	require.NoError(t, err)
	require.Equal(t, data, got)
	require.False(t, sampler.faulted.Load())
	none, err := store.Witness([32]byte{1})
	require.NoError(t, err)
	require.Nil(t, none)

	require.ErrorIs(t, store.StoreWitness(hash, []byte("not the bundle")), storage.ErrWitnessStore)
	require.True(t, sampler.faulted.Load(), "a refused write latches the fault")

	sampler2 := &frontierSampler{}
	bare := &frontierPersistentStore{PersistentStore: struct{ PersistentStore }{db}, sampler: sampler2, reader: db}
	require.ErrorIs(t, bare.StoreWitness(hash, data), storage.ErrNoWitnessStore)
	require.True(t, sampler2.faulted.Load())
	_, err = bare.Witness(hash)
	require.ErrorIs(t, err, storage.ErrNoWitnessStore)
}

// The pin of the network profile is visible through the proxy of a default-startup root, and the proxy gives no fallback: a store that was
// pinned to another profile is refused through it exactly as bare, and a store that cannot pin is refused rather than skipped.
func TestFrontierProxyExposesTheProfilePinAndFailsClosed(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "p.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, db.SetNetworkProfile(storage.ProfileLegacy))
	proxy := &frontierPersistentStore{PersistentStore: db, sampler: &frontierSampler{}, reader: db}
	pinned, found, err := proxy.NetworkProfile()
	require.NoError(t, err)
	require.True(t, found)
	require.EqualValues(t, storage.ProfileLegacy, pinned)
	obs := logger.New(t)
	_, err = storage.New(crypto.SHA256, proxy, emptyOrchestrationForPin(), obs, storage.GenesisPins{}, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrNetworkProfile, "a profile-1 store is refused through the proxy as it is bare")
	_, err = storage.New(crypto.SHA256, db, emptyOrchestrationForPin(), obs, storage.GenesisPins{}, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrNetworkProfile)

	blind := &frontierPersistentStore{PersistentStore: nil}
	_, _, err = blind.NetworkProfile()
	require.ErrorIs(t, err, storage.ErrProfilePinUnsupported)
	require.ErrorIs(t, blind.SetNetworkProfile(storage.ProfileHandoff), storage.ErrProfilePinUnsupported)
	// over a blind store the handoff profile refuses to start, the legacy one has nothing to pin
	blindOverBolt := &frontierPersistentStore{PersistentStore: struct{ PersistentStore }{db}, sampler: &frontierSampler{}, reader: db}
	_, err = storage.New(crypto.SHA256, blindOverBolt, emptyOrchestrationForPin(), obs, storage.GenesisPins{}, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrNetworkProfile)
}

type pinOrchestration struct{}

func (pinOrchestration) NetworkID() types.NetworkID { return 5 }
func (pinOrchestration) ShardConfig(types.PartitionID, types.ShardID, uint64) (*types.PartitionDescriptionRecord, error) {
	return nil, nil
}
func (pinOrchestration) ShardConfigs(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	return map[types.PartitionShardID]*types.PartitionDescriptionRecord{}, nil
}
func (pinOrchestration) ShardConfigByHash(types.PartitionID, types.ShardID, []byte, crypto.Hash) (*types.PartitionDescriptionRecord, error) {
	return nil, storage.ErrConfigHistory
}

func emptyOrchestrationForPin() pinOrchestration { return pinOrchestration{} }

func TestFrontierCommitRefusesObservationWithoutAtomicBackend(t *testing.T) {
	// Any fallback write would dereference the missing underlying store.
	proxy := &frontierPersistentStore{sampler: &frontierSampler{}}
	require.ErrorIs(t, proxy.CommitBlock(nil, nil, nil, []storage.ObservationInput{{RootRound: 5}}), storage.ErrNoAtomicObservationCommit)
}

// Every observation and replay method the root asserts for on the store is forwarded by the proxy. A method the proxy does not carry makes
// the `x.(...)` assertion in BlockStore fail silently: a live root answered a replay export with "the store retains no observation history"
// even though its store had retained one, because this proxy did not forward ObservationHistory.
func TestFrontierProxyForwardsTheObservationAndReplayMethods(t *testing.T) {
	_, proxy := reflect.TypeOf(storage.BoltDB{}), reflect.TypeOf(&frontierPersistentStore{})
	for _, name := range []string{"ObservationHistory", "PendingObservations", "AckObservation",
		"MarkUnverifiedReplay", "UnverifiedReplay", "RecordReplayProofGap", "ReadReplayProofGap"} {
		_, ok := proxy.MethodByName(name)
		require.Truef(t, ok, "frontierPersistentStore does not forward %s", name)
	}
}

// The export through the wrapped store answers what the store retained: the proxy is the path every root takes, so the capability has to
// survive it, not only exist on the store below.
func TestFrontierProxyServesTheRetainedObservationHistory(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "p.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	proxy := &frontierPersistentStore{PersistentStore: db, sampler: &frontierSampler{}, reader: db}
	history, ok := PersistentStore(proxy).(storage.ObservationHistorySource)
	require.True(t, ok, "the proxy keeps the history capability of the store it wraps")

	in := storage.ObservationInput{RootEpoch: 1, RootRound: 1, ParentRound: 0, RootUCTime: 1001,
		BlockHash: [32]byte{1}, StateRoot: [32]byte{2}, ShardRound: 4}
	added, err := db.StageObservations([]storage.ObservationInput{in})
	require.NoError(t, err)
	require.Equal(t, 1, added)
	require.NoError(t, PersistentStore(proxy).(interface {
		AckObservation(storage.ObservationID, [32]byte) error
	}).AckObservation(in.ID(), [32]byte{}))
	exported, err := history.ObservationHistory(1, 1, 1, 1, 8)
	require.NoError(t, err)
	require.Equal(t, []storage.ObservationInput{in}, exported, "the proxy serves what the store retained")
}

// In addition to comparing signatures, exercise replay state through the same
// value-form BoltDB used in root startup. Pointer-only read/write methods used
// to disappear even before wrapping.
func TestFrontierProxyPreservesReplayState(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "replay.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	proxy := &frontierPersistentStore{PersistentStore: db, sampler: &frontierSampler{}, reader: db}

	// A commit that jumps from round 41 to 60 records the gap and keeps the observation at its top.
	block := func(round uint64) *storage.ExecutedBlock {
		qc := &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: 1, RoundNumber: round - 1, ParentRoundNumber: round - 2},
			LedgerCommitInfo: &types.UnicitySeal{Version: 1}}
		return &storage.ExecutedBlock{BlockData: &drctypes.BlockData{Epoch: 1, Round: round, Qc: qc}, CommitQc: qc,
			ShardState: storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{}}, HashAlgo: crypto.SHA256}
	}
	head := storage.ObservationInput{RootEpoch: 1, RootRound: 60, ParentRound: 59, RootUCTime: 1000,
		BlockHash: [32]byte{3}, StateRoot: [32]byte{4}, ShardRound: 5}
	require.NoError(t, db.WriteBlock(block(41), true))
	require.NoError(t, proxy.CommitBlockReplay(block(60), 41, []storage.ObservationInput{head}))
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.NotNil(t, gap)
	require.EqualValues(t, 41, gap.Below)
	require.EqualValues(t, 60, gap.Round)
	got, err := proxy.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.Equal(t, gap, got)
	gotHead, err := proxy.ReadReplayGapHead()
	require.NoError(t, err)
	require.Equal(t, &head, gotHead)

	tail := storage.UnverifiedReplay{FromEpoch: 1, FromRound: 61, ToEpoch: 1, ToRound: 62}
	require.NoError(t, proxy.MarkFrozenTail(tail))
	tails, err := proxy.FrozenTails()
	require.NoError(t, err)
	require.Equal(t, []storage.UnverifiedReplay{tail}, tails)
	require.False(t, proxy.ReplayLegacy())
	require.NoError(t, proxy.MarkUnverifiedReplay(tail))
	withheld, ok, err := proxy.UnverifiedReplay()
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, tail, withheld)

	in := []storage.ObservationInput{{RootEpoch: 1, RootRound: 42, ParentRound: 41, RootUCTime: 1001,
		BlockHash: [32]byte{1}, StateRoot: [32]byte{2}, ShardRound: 4}}
	_, err = proxy.StageSuffixReplay(1, 41, 1, 42, in)
	require.NoError(t, err)
	run, err := db.SuffixReplay()
	require.NoError(t, err)
	require.NotNil(t, run)
	require.NoError(t, proxy.DiscardSuffixRun(false))
	run, err = db.SuffixReplay()
	require.NoError(t, err)
	require.Nil(t, run)
}
