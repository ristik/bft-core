package shardnode_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/shardnode/executortest"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type refusingJournal struct{ calls int }

func (j *refusingJournal) RetainCandidate(context.Context, shardnode.Block, shardnode.RoundParams, bool) error {
	j.calls++
	return errors.New("journal fsync failed")
}

type conflictingFollowerJournal struct{}

type conflictingLeaderJournal struct{ calls int }

func (j *conflictingLeaderJournal) RetainCandidate(context.Context, shardnode.Block, shardnode.RoundParams, bool) error {
	j.calls++
	return shardnode.ErrLeaderProposalConflict
}

func (conflictingFollowerJournal) RetainCandidate(context.Context, shardnode.Block, shardnode.RoundParams, bool) error {
	return shardnode.ErrProposalRejected
}

type followerBindingExecutor struct{ shardnode.Executor }

func (followerBindingExecutor) CheckBlockBinding(context.Context, shardnode.Block, shardnode.RoundParams) error {
	return nil
}

type followerProposal struct{ block shardnode.Block }

type emptyRawSealExecutor struct{ shardnode.Executor }

func (e emptyRawSealExecutor) Seal(ctx context.Context, id shardnode.BuildID) (shardnode.Block, error) {
	b, err := e.Executor.Seal(ctx, id)
	b.Raw = nil
	return b, err
}

func (d followerProposal) Publish(context.Context, uint64, shardnode.Block) error { return nil }
func (d followerProposal) Await(context.Context, uint64, string) (shardnode.Block, error) {
	return d.block, nil
}

func TestFollowerProposalConflictDeclinesSignWithoutStopping(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	fake := executortest.New()
	genesis, err := fake.GenesisBlock(context.Background())
	require.NoError(t, err)
	block := shardnode.Block{Number: 1, Hash: []byte("block hash"), ParentHash: genesis.Hash, StateRoot: []byte("state root"), Raw: []byte("payload")}
	spy := &journalSignerSpy{}
	r := shardnode.NewRound("follower", 8, types.ShardID{}, followerBindingExecutor{fake}, followerProposal{block}, signer, &recordingSubmitter{}, nil)
	health := shardnode.NewHealth()
	r.SetHealth(health)
	r.SetProposalJournal(conflictingFollowerJournal{})
	r.SetCertificationSigner(spy)
	err = r.HandleCertificate(context.Background(), genesisUC(1000), tr(1, 0, "leader"))
	require.ErrorIs(t, err, shardnode.ErrProposalRejected)
	require.Zero(t, spy.calls)
	require.Equal(t, "unready", health.Snapshot().ExecutionRecovery)
}

func TestJournalRefusesEmptyRawBodyBeforePublicationOrSign(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	fake := executortest.New()
	fake.AddEntries([]byte("payload"))
	genesis, err := fake.GenesisBlock(context.Background())
	require.NoError(t, err)
	for _, tc := range []struct {
		name, nodeID, leader, outcome string
		executor                      shardnode.Executor
		proposal                      shardnode.Block
	}{
		{name: "leader", nodeID: "leader", leader: "leader", outcome: "stopped", executor: emptyRawSealExecutor{fake}},
		{name: "follower", nodeID: "follower", leader: "leader", outcome: "unready", executor: followerBindingExecutor{fake}, proposal: shardnode.Block{Number: 1, Hash: []byte("block hash"), ParentHash: genesis.Hash, StateRoot: []byte("state root")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			journal := &refusingJournal{}
			spy := &journalSignerSpy{}
			sub := &recordingSubmitter{}
			var d shardnode.Disseminator = &journalDisseminator{}
			if tc.name == "follower" {
				d = followerProposal{tc.proposal}
			}
			r := shardnode.NewRound(tc.nodeID, 8, types.ShardID{}, tc.executor, d, signer, sub, nil)
			health := shardnode.NewHealth()
			r.SetHealth(health)
			r.SetProposalJournal(journal)
			r.SetCertificationSigner(spy)
			err := r.HandleCertificate(context.Background(), genesisUC(1000), tr(1, 0, tc.leader))
			require.ErrorContains(t, err, "no raw body")
			require.Zero(t, journal.calls)
			require.Zero(t, spy.calls)
			require.Empty(t, sub.got)
			require.Equal(t, tc.outcome, health.Snapshot().ExecutionRecovery)
			if leader, ok := d.(*journalDisseminator); ok {
				require.Zero(t, leader.published)
			}
		})
	}
}

func TestFollowerJournalRefusesExecutorWithoutRawBinding(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	fake := executortest.New()
	genesis, err := fake.GenesisBlock(context.Background())
	require.NoError(t, err)
	block := shardnode.Block{Number: 1, Hash: []byte("block hash"), ParentHash: genesis.Hash, StateRoot: []byte("state root"), Raw: []byte("payload")}
	journal := &refusingJournal{}
	spy := &journalSignerSpy{}
	r := shardnode.NewRound("follower", 8, types.ShardID{}, fake, followerProposal{block}, signer, &recordingSubmitter{}, nil)
	r.SetHealth(shardnode.NewHealth())
	r.SetProposalJournal(journal)
	r.SetCertificationSigner(spy)
	err = r.HandleCertificate(context.Background(), genesisUC(1000), tr(1, 0, "leader"))
	require.ErrorContains(t, err, "lacks raw block binding support")
	require.Zero(t, journal.calls)
	require.Zero(t, spy.calls)
}

type journalDisseminator struct{ published int }

func (d *journalDisseminator) Publish(context.Context, uint64, shardnode.Block) error {
	d.published++
	return nil
}
func (d *journalDisseminator) Await(context.Context, uint64, string) (shardnode.Block, error) {
	return shardnode.Block{}, errors.New("unexpected Await")
}

type journalSignerSpy struct{ calls int }

func (s *journalSignerSpy) Sign(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord, *certification.BlockCertificationRequest) (*certification.BlockCertificationRequest, error) {
	s.calls++
	return nil, errors.New("unexpected signing")
}

func TestJournalFailurePreventsLeaderPublicationAndSignature(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	d := &journalDisseminator{}
	j := &refusingJournal{}
	spy := &journalSignerSpy{}
	sub := &recordingSubmitter{}
	exec := executortest.New()
	exec.AddEntries([]byte("block payload"))
	r := shardnode.NewRound("journal-leader", 8, types.ShardID{}, exec, d, signer, sub, nil)
	health := shardnode.NewHealth()
	r.SetHealth(health)
	r.SetProposalJournal(j)
	r.SetCertificationSigner(spy)
	err = r.HandleCertificate(context.Background(), genesisUC(1000), tr(1, 0, "journal-leader"))
	require.ErrorContains(t, err, "journal fsync failed")
	require.Equal(t, 1, j.calls)
	require.Zero(t, d.published, "a proposal cannot escape before its body is durable")
	require.Zero(t, spy.calls, "the signer cannot authorize an unretained proposal")
	require.Empty(t, sub.got)
	require.Equal(t, "stopped", health.Snapshot().ExecutionRecovery)
}

func TestJournaledDifferentLeaderProposalDeclinesWithoutStopping(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	d := &journalDisseminator{}
	j := &conflictingLeaderJournal{}
	spy := &journalSignerSpy{}
	sub := &recordingSubmitter{}
	exec := executortest.New()
	r := shardnode.NewRound("journal-leader", 8, types.ShardID{}, exec, d, signer, sub, nil)
	health := shardnode.NewHealth()
	r.SetHealth(health)
	r.SetProposalJournal(j)
	r.SetCertificationSigner(spy)
	metrics, reasons := reasonMetrics(t)
	r.SetMetrics(metrics)
	for attempt := 1; attempt <= 2; attempt++ {
		exec.AddEntries([]byte("different payload after restart"))
		require.NoError(t, r.HandleCertificate(context.Background(), genesisUC(1000), tr(1, 0, "journal-leader")))
		require.Equal(t, attempt, j.calls, "the node remains able to handle a later delivery")
		require.Zero(t, d.published, "the second proposal must never escape")
		require.Zero(t, spy.calls)
		require.Empty(t, sub.got)
		require.NotEqual(t, "stopped", health.Snapshot().ExecutionRecovery)
	}
	require.Contains(t, reasons(), "leader_candidate_conflict_declined")
}

// oneTooLargeJournal cannot retain the first proposal because of its size.
type oneTooLargeJournal struct{ calls int }

func (j *oneTooLargeJournal) RetainCandidate(context.Context, shardnode.Block, shardnode.RoundParams, bool) error {
	j.calls++
	if j.calls == 1 {
		return fmt.Errorf("%w: test", shardnode.ErrBlockTooLarge)
	}
	return nil
}

type paramsRecordingExecutor struct {
	shardnode.Executor
	without []bool
}

func (e *paramsRecordingExecutor) Build(ctx context.Context, p shardnode.RoundParams) (shardnode.BuildID, error) {
	e.without = append(e.without, p.WithoutTransactions)
	return e.Executor.Build(ctx, p)
}

type countingDisseminator struct{ published int }

func (d *countingDisseminator) Publish(context.Context, uint64, shardnode.Block) error {
	d.published++
	return nil
}
func (d *countingDisseminator) Await(context.Context, uint64, string) (shardnode.Block, error) {
	return shardnode.Block{}, errors.New("unexpected Await")
}

// A leader whose own block is too large to retain gives up that attempt only: it neither publishes nor signs, asks for a block without
// pool transactions the next time, and builds as usual again after that.
func TestLeaderDeclinesAnOwnBlockTooLargeToRetain(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	fake := executortest.New()
	genesis, err := fake.GenesisBlock(context.Background())
	require.NoError(t, err)
	exec, d, j, sub := &paramsRecordingExecutor{Executor: fake}, &countingDisseminator{}, &oneTooLargeJournal{}, &recordingSubmitter{}
	r := shardnode.NewRound("journal-leader", 8, types.ShardID{}, exec, d, signer, sub, nil)
	health := shardnode.NewHealth()
	r.SetHealth(health)
	r.SetProposalJournal(j)
	r.SetFinalityGate(shardnode.NewFinalityGate())
	r.SetJournalRecovery(&toggleJournalRecovery{head: genesis, ready: true})
	metrics, reasons := reasonMetrics(t)
	r.SetMetrics(metrics)
	deliver := func(uc *types.UnicityCertificate, round uint64) {
		fake.AddEntries([]byte("payload"))
		require.NoError(t, r.HandleCertificate(context.Background(), uc, tr(round, 0, "journal-leader")))
	}

	deliver(genesisUC(1000), 1)
	require.Zero(t, d.published)
	require.Empty(t, sub.got, "nothing is signed for a block that is not retained")
	require.Equal(t, "unready", health.Snapshot().ExecutionRecovery)
	require.Contains(t, reasons(), "own_block_too_large_declined_leadership")

	deliver(genesisUC(1001), 1)
	require.Equal(t, 1, d.published, "the next attempt goes through")
	require.Len(t, sub.got, 1)
	require.NotEqual(t, "stopped", health.Snapshot().ExecutionRecovery)

	r.SetJournalRecovery(nil) // the round then commits the certified block itself
	deliver(certifyFrom(sub.last(t), 2, 1002), 2)
	require.Equal(t, []bool{false, true, false}, exec.without)
}

type bindingRetries struct {
	shardnode.Executor
	bindingCalls int
	faults       int
}

func (e *bindingRetries) CheckBlockBinding(context.Context, shardnode.Block, shardnode.RoundParams) error {
	e.bindingCalls++
	if e.bindingCalls <= e.faults {
		return shardnode.ErrBlockBindingUnavailable
	}
	return nil
}

func (e *bindingRetries) Verify(context.Context, shardnode.Block, shardnode.RoundParams) (shardnode.Status, error) {
	return shardnode.StatusValid, nil
}

type sizingExecutor struct{ bindingRetries }

func (sizingExecutor) BlockSizes(b shardnode.Block) (block, state uint64, err error) {
	if len(b.Raw) == 1 {
		return 0, 0, errors.New("no block")
	}
	return uint64(len(b.Raw)), 3, nil
}

// A follower signs the sizes it computes from the block, whatever the leader claims, and abstains if there are none.
func TestFollowerSignsItsOwnSizes(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	for _, raw := range []string{"payload", "x"} {
		exec := &sizingExecutor{bindingRetries{Executor: executortest.New()}}
		genesis, err := exec.GenesisBlock(t.Context())
		require.NoError(t, err)
		proposal := followerProposal{shardnode.Block{
			Number: 1, Hash: []byte("block hash"), ParentHash: genesis.Hash, StateRoot: []byte("state root"), Raw: []byte(raw), BlockSize: 1000, StateSize: 1000,
		}}
		sub := &recordingSubmitter{}
		round := shardnode.NewRound("follower", 8, types.ShardID{}, exec, proposal, signer, sub, nil)
		err = round.HandleCertificate(t.Context(), genesisUC(1000), tr(1, 0, "leader"))
		if raw == "x" {
			require.ErrorIs(t, err, shardnode.ErrProposalRejected)
			require.Empty(t, sub.got)
			continue
		}
		require.NoError(t, err)
		require.EqualValues(t, len(raw), sub.last(t).BlockSize)
		require.EqualValues(t, 3, sub.last(t).StateSize)
	}
}

type countingFollowerJournal struct {
	beforeWrite func()
	calls       int
}

func (j *countingFollowerJournal) RetainCandidate(context.Context, shardnode.Block, shardnode.RoundParams, bool) error {
	j.beforeWrite()
	j.calls++
	return nil
}

func TestJournaledFollowerRetriesBindingBeforeRetentionOrSigning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		faults int
	}{
		{"one local proof failure", 1},
		{"both attempts unavailable", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := abcrypto.NewInMemorySecp256K1Signer()
			require.NoError(t, err)
			exec := &bindingRetries{Executor: executortest.New(), faults: tc.faults}
			genesis, err := exec.GenesisBlock(t.Context())
			require.NoError(t, err)
			proposal := followerProposal{shardnode.Block{
				Number: 1, Hash: []byte("block hash"), ParentHash: genesis.Hash,
				StateRoot: []byte("state root"), Raw: []byte("payload"),
			}}
			sub := &recordingSubmitter{}
			round := shardnode.NewRound("follower", 8, types.ShardID{}, exec, proposal, signer, sub, nil)
			round.SetAwaitTimeout(2 * time.Second)
			journal := &countingFollowerJournal{beforeWrite: func() { require.Equal(t, 2, exec.bindingCalls) }}
			round.SetProposalJournal(journal)
			start := time.Now()
			err = round.HandleCertificate(t.Context(), genesisUC(1000), tr(1, 0, "leader"))
			require.Equal(t, 2, exec.bindingCalls)
			require.GreaterOrEqual(t, time.Since(start), 500*time.Millisecond)
			if tc.faults == 2 {
				require.ErrorIs(t, err, shardnode.ErrBlockBindingUnavailable)
				require.Zero(t, journal.calls)
				require.Empty(t, sub.got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, 1, journal.calls)
			require.Len(t, sub.got, 1)
		})
	}
}
