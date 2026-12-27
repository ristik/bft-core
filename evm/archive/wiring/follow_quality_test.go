package archivewiring

import (
	"context"
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/configured"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Each committee has a new signing key. The service assignment shrinks
// from five to four, then grows back to five in the two-handoff case. Preserve the previous record across the reset.
type followQuality struct {
	assignments   map[uint64]*quality.Assignment
	state         *quality.State
	prev, current quality.Record
}

func newFollowQuality(t *testing.T) *followQuality {
	members := make([]continuity.Member, 5)
	for i := range members {
		m := &members[i]
		m.ID[31], m.Weight = byte(i+1), 1
		m.RootNodeID, m.EVMNodeID = fmt.Sprint("root", i), fmt.Sprint("evm", i)
		for _, key := range []*[]byte{&m.RootKey, &m.EVMKey} {
			signer, err := abcrypto.NewInMemorySecp256K1Signer()
			require.NoError(t, err)
			v, err := signer.Verifier()
			require.NoError(t, err)
			*key, err = v.MarshalPublicKey()
			require.NoError(t, err)
		}
	}
	q := &followQuality{assignments: make(map[uint64]*quality.Assignment)}
	for epoch, n := range map[uint64]int{1: 5, 2: 4, 3: 5} {
		a, err := quality.NewAssignment(members[:n])
		require.NoError(t, err)
		q.assignments[epoch] = a
	}
	return q
}

func (q *followQuality) attach(t *testing.T, tr *certification.TechnicalRecord, epoch, round uint64) {
	var err error
	switch {
	case q.state == nil:
		q.state, err = quality.NewState(quality.TestProfile, epoch, q.assignments[epoch])
		require.NoError(t, err)
		q.current.Summary = q.state.Summary(tr.Epoch, 0)
		q.prev = q.current
	case q.current.Summary.RootEpoch != epoch:
		q.state, err = q.state.Reset(quality.TestProfile, epoch, q.assignments[epoch], false)
		require.NoError(t, err)
		q.prev = q.current
		q.current = quality.Record{Summary: q.state.Summary(tr.Epoch, 0)}
	default:
		require.NoError(t, q.state.ApplyEVMResolution(quality.Block, 1, 1))
		q.current.Counters[0]++
		q.current.Summary = q.state.Summary(tr.Epoch, round)
	}
	raw, err := quality.EncodePair(q.prev, q.current)
	require.NoError(t, err)
	pair, err := quality.DecodePair(raw)
	require.NoError(t, err)
	stat := pair.StatHash()
	tr.StatHash, tr.QualityPair = stat[:], raw
}

func (q *followQuality) verify(_ context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, raw []byte) error {
	p, err := certification.CheckQualityPair(uc, tr, raw)
	if err != nil {
		return err
	}
	record := func(s quality.Summary) quality.RecordContext {
		return quality.RecordContext{Profile: quality.TestProfile, RootEpoch: s.RootEpoch, ShardEpoch: 0, ObservationRound: s.ObservationRound, Assignment: q.assignments[s.RootEpoch]}
	}
	return p.ValidateContext(quality.PairContext{Current: record(p.Current().Summary), Previous: record(p.Previous().Summary), SealRound: uc.GetRootRoundNumber(), Genesis: tr.Round == 1})
}

type governedReplayFixture struct {
	*restoreExecutorFixture
	context configuredprogress.Context
}

func (e *governedReplayFixture) VerifyFetched(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error, error) {
	tr := p.AuthorizingTechnicalRecord
	if err := e.context.Observation.QualityVerifier(ctx, p.AuthorizingCertificate, tr, tr.QualityPair); err != nil {
		return shardnode.StatusInvalid, nil, err
	}
	status, err := e.Verify(ctx, b, p)
	return status, err, nil
}

func TestLateGovernedFollower(t *testing.T) {
	testGovernedCatchUp(t, 2, []string{"empty", "saved-before-bootstrap", "restart-during-replay", "validator-offline", "checkpoint-before", "checkpoint-after"})
}

func TestLateGovernedFollowerTwoHandoffs(t *testing.T) {
	testGovernedCatchUp(t, 3, []string{"away-for-two-handoffs"})
}

func testGovernedCatchUp(t *testing.T, tipEpoch uint64, modes []string) {
	t.Helper()
	ctx := t.Context()
	limits := configuredprogress.JournalLimits{Candidates: 32, Observations: 64, Bytes: 16 << 20}
	src := newWiringFixtureOpts(t, wiringOpts{blocks: 9, limits: limits, quality: newFollowQuality(t), epochs: func(h int) uint64 {
		if h > 7 {
			return tipEpoch
		}
		if h > 4 {
			return 2
		}
		return 1
	}})
	sort.Slice(src.entries, func(i, j int) bool { return src.entries[i].Candidate.Number < src.entries[j].Candidate.Number })
	remote, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	for i := range src.entries {
		q, r := src.record(t, i)
		require.NotEmpty(t, r.Extensions[archive.OriginalQualityPairKey])
		require.NotEmpty(t, r.Extensions[archive.ResultingQualityPairKey])
		require.NoError(t, remote.Put(q, r))
	}
	server, err := NewServer(remote, src.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{"replica"}, DefaultLimits())
	require.NoError(t, err)
	// The production archive protocol over in-memory pipes, without a network.
	host := &sourceHost{route: func(ctx context.Context, _ peer.ID, _ int64) (libnetwork.Stream, error, bool) {
		client, other := net.Pipe()
		go func() { defer other.Close(); _ = server.Serve(ctx, other) }()
		return &pipeStream{c: client}, nil, true
	}}
	t.Run("bootstrap missing evidence", func(t *testing.T) {
		q, rec := src.record(t, 0)
		want := rec.Extensions[archive.OriginalQualityPairKey]
		delete(rec.Extensions, archive.OriginalQualityPairKey)
		first, err := archive.Open(t.TempDir())
		require.NoError(t, err)
		require.NoError(t, first.Put(q, rec))
		partial, err := NewServer(first, src.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{"replica"}, DefaultLimits())
		require.NoError(t, err)
		h := &sourceHost{route: func(ctx context.Context, _ peer.ID, _ int64) (libnetwork.Stream, error, bool) {
			client, other := net.Pipe()
			go func() { defer other.Close(); _ = partial.Serve(ctx, other) }()
			return &pipeStream{c: client}, nil, true
		}}
		f := HeadFollower{Binding: CertifiedBinding{Context: src.context, Subject: src.subject}, Host: h, Limits: DefaultLimits()}
		u, _ := f.bootstrapFrom(ctx, "replica")
		require.Nil(t, u)
		pair := rec.Extensions[archive.ResultingQualityPairKey]
		f.QualityLookup = func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) ([]byte, error) {
			return pair, nil
		}
		u, _ = f.bootstrapFrom(ctx, "replica")
		require.Nil(t, u, "another certificate's evidence cannot unblock bootstrap")
		pair = want
		u, tr := f.bootstrapFrom(ctx, "replica")
		require.NotNil(t, u)
		require.Equal(t, want, tr.QualityPair)
	})
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			epoch := &fixtureEpoch{}
			epoch.epoch.Store(1)
			c := src.context
			c.Observation.EpochAuthority, c.Record.EpochAuthority = epoch, epoch
			trust := src.context.Observation.TrustBases.(fixtureEpochTrust)
			installed := fixtureEpochTrust{1: trust[1]}
			if mode == "away-for-two-handoffs" {
				c.Observation.TrustBases, c.Record.TrustBases = installed, installed
			}
			path := t.TempDir() + "/follower.db"
			open := func() *configuredprogress.Store {
				s, e := configuredprogress.OpenConfiguredV2(path, configuredprogress.Settings{Retain: 16})
				require.NoError(t, e)
				_, _, e = s.Initialize(ctx, c)
				require.NoError(t, e)
				require.NoError(t, s.EnableJournal(ctx, c, limits))
				return s
			}
			journal := open()
			defer func() { require.NoError(t, journal.Close()) }()
			local, e := archive.Open(t.TempDir())
			require.NoError(t, e)
			genesis := shardnode.BlockRef{Hash: c.Origin.BlockHash().Bytes(), StateRoot: c.Origin.StateRoot().Bytes()}
			exec := &governedReplayFixture{newRestoreExecutorFixture(genesis), c}
			sources := []peer.ID{"replica", "other"}
			follower := &HeadFollower{Binding: CertifiedBinding{Context: c, Subject: src.subject}, Host: host, Limits: DefaultLimits(), Sources: func() []peer.ID { return sources }}
			source := &RecoverySource{Context: c, Subject: src.subject, Local: local, Host: host, Replicas: sources, Limits: DefaultLimits(), MaxBlocks: 16}
			recovery := func() *configuredadmission.ExecutionRecovery {
				return &configuredadmission.ExecutionRecovery{Store: journal, Context: c, JournalLimits: limits, Executor: exec, Gate: shardnode.NewFinalityGate(), Genesis: genesis, Limits: configuredadmission.DefaultRecoveryLimits(), FetchArchive: source.FetchSuffix}
			}
			admit := func(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) bool {
				o, e := rootinput.AuthenticateObservationV2(ctx, c.Observation, uc, tr)
				require.NoError(t, e)
				p, _, e := journal.PrepareObservation(ctx, c, o)
				require.NoError(t, e)
				_, _, e = journal.CommitObservation(p)
				require.NoError(t, e)
				return true
			}
			terminal := src.entries[3]
			switch mode {
			case "saved-before-bootstrap":
				require.NoError(t, journal.Close())
				epoch.epoch.Store(2)
				journal = open()
				attempts := 0
				follower.Sources = func() []peer.ID {
					attempts++
					if attempts == 1 {
						return nil
					}
					return sources
				}
				startup, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				require.NoError(t, follower.RepairBootstrap(startup, journal, limits))
				require.Equal(t, 2, attempts)
				request, rec := src.record(t, 3)
				require.NoError(t, RetainTerminalCandidate(ctx, journal, c, limits, request, rec, terminal.ResultingUC))
				image, err := journal.LoadJournal(ctx, c, limits)
				require.NoError(t, err)
				require.Len(t, image.Candidates, 1)
				require.True(t, image.Candidates[0].AuthorizingQuality)
				require.True(t, image.Candidates[0].ResultingQuality)
				require.NoError(t, journal.BackfillJournalObservation(ctx, c, limits, terminal.ResultingUC, terminal.ResultingTR))
			case "checkpoint-before", "checkpoint-after":
				index := 3
				if mode == "checkpoint-after" {
					epoch.epoch.Store(2)
					index = 4
				}
				pin := src.entries[index]
				restore := &ArchiveRestore{Journal: journal, Context: c, JournalLimits: limits, Archive: local, Subject: src.subject, Replicas: sources, Host: host, Limits: DefaultLimits(), Adapter: exec, Genesis: genesis, TipUC: pin.ResultingUC, TipTR: pin.ResultingTR}
				require.NoError(t, restore.Restore(ctx))
				require.EqualValues(t, index+1, exec.finalized.Number)
			default:
				require.ErrorIs(t, follower.CheckHandoff(ctx, journal), configuredprogress.ErrUnavailable)
				follower.NeedsBootstrap = func() bool { return true }
				follower.Offer = admit
				require.True(t, follower.Poll(ctx))
				require.NoError(t, follower.CheckHandoff(ctx, journal))
				if mode == "validator-offline" || mode == "away-for-two-handoffs" {
					e := src.entries[1]
					admit(e.ResultingUC, e.ResultingTR)
					_, err := recovery().Recover(ctx, nil)
					require.NoError(t, err)
					require.EqualValues(t, 2, exec.finalized.Number)
					require.NoError(t, journal.Close())
					if mode == "away-for-two-handoffs" {
						// No live observation of either transition. Both verified
						// committees are installed before reopening at height 2.
						installed[2], installed[3] = trust[2], trust[3]
						epoch.epoch.Store(3)
					}
					journal = open()
				}
				if mode == "away-for-two-handoffs" {
					for i, index := range []int{3, 6} {
						end := src.entries[index]
						require.EqualValues(t, i+1, end.ResultingUC.GetRootEpoch())
						q, rec := src.record(t, index)
						require.NoError(t, RetainTerminalCandidate(ctx, journal, c, limits, q, rec, end.ResultingUC))
						require.NoError(t, journal.BackfillJournalObservation(ctx, c, limits, end.ResultingUC, end.ResultingTR))
					}
					require.EqualValues(t, 2, exec.finalized.Number)
				} else {
					admit(terminal.ResultingUC, terminal.ResultingTR)
				}
			}
			epoch.epoch.Store(tipEpoch)
			if mode == "restart-during-replay" {
				_, err := recovery().Recover(ctx, nil)
				require.NoError(t, err)
				require.EqualValues(t, 4, exec.finalized.Number)
				require.NoError(t, journal.Close())
				journal = open()
			}
			before := host.total()
			require.NoError(t, follower.RepairBootstrap(ctx, journal, limits))
			require.Equal(t, before, host.total(), "existing progress needs no bootstrap read")
			r := recovery()
			factory := configuredadmission.JournalFactory{Store: journal, Origin: c.Origin, ExecutionConfigV2: c.ExecutionConfigV2, Limits: limits, EpochAuthority: epoch, QualityVerifier: c.Observation.QualityVerifier, CatchUp: r.AcquireForCertificate}
			id := shardnode.AdmissionIdentity{PartitionID: c.Observation.PartitionID, ShardID: c.Observation.ShardID, FullShardConfHash: c.Observation.ShardConfHash, TrustBases: c.Observation.TrustBases}
			admission, e := factory.Start(ctx, id, r.Gate, shardnode.AdmissionCallbacks{AuthenticatedFeed: func(*types.UnicityCertificate, *certification.TechnicalRecord) {}, DeliverDurable: func(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
				_, err := r.Recover(ctx, uc)
				return err
			}})
			require.NoError(t, e)
			defer admission.Close()
			follower.NeedsBootstrap = nil
			follower.Offer = func(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) bool {
				require.Equal(t, tipEpoch, uc.GetRootEpoch())
				require.Equal(t, src.entries[8].ResultingTR.QualityPair, tr.QualityPair)
				require.NoError(t, admission.Submit(ctx, uc, tr))
				return true
			}
			require.True(t, follower.Poll(ctx))
			require.EqualValues(t, 9, exec.finalized.Number)
			require.Equal(t, []byte(src.entries[8].Candidate.Hash), []byte(exec.finalized.Hash))
		})
	}
}
