package configuredadmission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-go-base/types"
	abhex "github.com/unicitynetwork/bft-go-base/types/hex"
)

func TestRecoveryChainWalkCoversJournalCapacityBeyondReplayBudget(t *testing.T) {
	const height = 300
	genesisHash := sha256.Sum256([]byte("genesis"))
	genesisState := sha256.Sum256([]byte("genesis state"))
	genesis := shardnode.BlockRef{Number: 0, Hash: genesisHash[:], StateRoot: genesisState[:]}
	r := &ExecutionRecovery{Genesis: genesis, JournalLimits: configuredprogress.JournalLimits{Candidates: 400}, Limits: RecoveryLimits{Blocks: 2, Bytes: 1024, Deadline: time.Second, Retries: 0}}
	image := configuredprogress.JournalSnapshot{}
	parent := genesis
	refs := []shardnode.BlockRef{genesis}
	for n := 1; n <= height; n++ {
		hash := sha256.Sum256([]byte(fmt.Sprintf("block %d", n)))
		state := sha256.Sum256([]byte(fmt.Sprintf("state %d", n)))
		entry := configuredprogress.JournalEntry{Candidate: configuredprogress.JournalCandidate{Number: uint64(n), ParentNumber: parent.Number, Hash: hash[:], StateRoot: state[:], ParentHash: parent.Hash, ParentState: parent.StateRoot}, Certified: true}
		image.Candidates = append(image.Candidates, entry)
		parent = shardnode.BlockRef{Number: uint64(n), Hash: hash[:], StateRoot: state[:]}
		refs = append(refs, parent)
	}
	image.Observations = []configuredprogress.JournalObservation{{TargetHash: parent.Hash, UC: &types.UnicityCertificate{InputRecord: &types.InputRecord{Hash: abhex.Bytes(parent.StateRoot)}}}}
	chain, err := r.chainFromImage(image)
	require.NoError(t, err)
	require.Equal(t, height, len(chain.blocks))
	require.Equal(t, parent, chain.anchor)
	r.snapshot = func(context.Context) (configuredprogress.JournalSnapshot, error) { return image, nil }
	r.Executor = &replayExecutor{head: parent, finalized: parent, refs: refs}
	r.Gate = shardnode.NewFinalityGate()
	got, err := r.Recover(context.Background(), nil)
	require.NoError(t, err, "a synced B300 node must not spend its two-block replay budget walking retained ancestry")
	require.Equal(t, parent, got)
}

func TestRecoveryIgnoresCoveredAuthorizingObservation(t *testing.T) {
	genesisHash := sha256.Sum256([]byte("genesis"))
	genesisState := sha256.Sum256([]byte("genesis state"))
	coveredHash := sha256.Sum256([]byte("covered"))
	coveredState := sha256.Sum256([]byte("covered state"))
	olderHash := sha256.Sum256([]byte("older"))
	r := &ExecutionRecovery{Genesis: shardnode.BlockRef{Hash: genesisHash[:], StateRoot: genesisState[:]}}
	image := configuredprogress.JournalSnapshot{
		Frontier: &configuredprogress.FrontierSnapshot{
			Anchor: &frontier.Record{Height: 2, Round: 6, StateRoot: coveredState,
				Subject: archive.Request{BlockHash: coveredHash}},
			ResultingUC: &types.UnicityCertificate{InputRecord: &types.InputRecord{Hash: abhex.Bytes(coveredState[:])}},
		},
		Observations: []configuredprogress.JournalObservation{{TargetHash: olderHash[:],
			UC: &types.UnicityCertificate{InputRecord: &types.InputRecord{Hash: abhex.Bytes(coveredState[:])}, UnicitySeal: &types.UnicitySeal{RootChainRoundNumber: 5}}}},
	}
	chain, err := r.chainFromImage(image)
	require.NoError(t, err)
	require.EqualValues(t, 2, chain.anchor.Number)
	require.Equal(t, shardnode.Hash(coveredHash[:]), chain.anchor.Hash)
}

func TestRecoveryKeepsSuccessorObservationsBelowPredecessorFrontierRound(t *testing.T) {
	genesisHash := sha256.Sum256([]byte("genesis"))
	genesisState := sha256.Sum256([]byte("genesis state"))
	coveredHash := sha256.Sum256([]byte("covered"))
	coveredState := sha256.Sum256([]byte("covered state"))
	anchor := shardnode.BlockRef{Number: 2, Hash: coveredHash[:], StateRoot: coveredState[:]}
	frontierUC := &types.UnicityCertificate{InputRecord: &types.InputRecord{Hash: abhex.Bytes(coveredState[:])}, UnicitySeal: &types.UnicitySeal{Epoch: 1, RootChainRoundNumber: 100}}
	successor := func(round uint64) *types.UnicityCertificate {
		return &types.UnicityCertificate{InputRecord: &types.InputRecord{Hash: abhex.Bytes(coveredState[:])}, UnicitySeal: &types.UnicitySeal{Epoch: 2, RootChainRoundNumber: round}}
	}
	latest := successor(50)
	image := configuredprogress.JournalSnapshot{
		Frontier:     &configuredprogress.FrontierSnapshot{Anchor: &frontier.Record{Height: 2, Round: 100, StateRoot: coveredState, Subject: archive.Request{BlockHash: coveredHash}}, ResultingUC: frontierUC},
		Observations: []configuredprogress.JournalObservation{{UC: successor(40)}, {UC: latest}},
	}
	r := &ExecutionRecovery{Genesis: shardnode.BlockRef{Hash: genesisHash[:], StateRoot: genesisState[:]}, Executor: &replayExecutor{head: anchor, finalized: anchor}, Gate: shardnode.NewFinalityGate()}
	r.snapshot = func(context.Context) (configuredprogress.JournalSnapshot, error) { return image, nil }
	chain, err := r.chainFromImage(image)
	require.NoError(t, err)
	require.Equal(t, latest, chain.latest, "a successor round 50 follows predecessor round 100")
	got, err := r.Recover(context.Background(), latest)
	require.NoError(t, err)
	require.Equal(t, anchor, got)
}

type replayExecutor struct {
	head, finalized shardnode.BlockRef
	refs            []shardnode.BlockRef
	forks           map[string]struct {
		ref    shardnode.BlockRef
		parent shardnode.Hash
	}
	known      map[string]bool
	verify     []uint64
	forkchoice []uint64
	invalid    uint64
	lostReply  uint64
	witnessErr error
	bindingErr error
	// retain, when set, is the real client's rule (ureth ACCOUNTING_WINDOW): an import answers SYNCING (no error, "parent accounting token is not
	// retained") unless its parent is the client's head or one of the retain-1 blocks below it.
	retain           int
	headErr          error
	beforeForkchoice func(shardnode.Hash)
	// lenient is ureth's rule: a forkchoice with the head the client already has may carry a lower finalized block, and the client takes it
	lenient bool
	// lostForkchoice applies that many forkchoice writes and then answers with an error, as a lost reply
	lostForkchoice int
	witnessAt      map[uint64]error
	onWitness      func()
	heldErr        map[uint64]error // the retained companion of a held block, by number
	// keepHeadOnAncestor is ureth's default: a forkchoice for an ancestor of the head is answered VALID and the head stays
	keepHeadOnAncestor bool
	headerCalls        int
	verifyErr          error   // an Engine transport error on every import
	verifyScript       []error // the error of the next imports, one per call (SYNCING with that error); consumed first
	afterForkchoice    func()  // runs after a forkchoice that took effect or was ignored
	finalizedErr       error
	// revertOnSecondRead: after a lost forkchoice reply that took effect, the second read of the head (the final read-back, after the retry's own
	// read) finds the old pair again, as after a restart that lost the unsaved write
	revertOnSecondRead bool
	watching           int
	oldHead, oldFin    shardnode.BlockRef
	bindingUnavailable bool // every binding check fails with an unavailable source
	headerFailAt       int  // the nth Header call fails once (1-based)
	forkchoices        int
}

func (e *replayExecutor) Head(context.Context) (shardnode.BlockRef, error) {
	if e.watching > 0 {
		e.watching++
		if e.watching == 3 { // the first read after the lost reply is the retry's, the second the final read-back
			e.watching = 0
			e.head, e.finalized = e.oldHead, e.oldFin
		}
	}
	if e.headErr != nil {
		return shardnode.BlockRef{}, e.headErr
	}
	return e.head, nil
}
func (e *replayExecutor) GenesisBlock(context.Context) (shardnode.BlockRef, error) {
	return e.refs[0], nil
}
func (e *replayExecutor) Finalized(context.Context) (shardnode.BlockRef, error) {
	if e.finalizedErr != nil {
		return shardnode.BlockRef{}, e.finalizedErr
	}
	return e.finalized, nil
}
func (e *replayExecutor) Header(_ context.Context, h shardnode.Hash) (shardnode.BlockRef, shardnode.Hash, error) {
	e.headerCalls++
	if e.headerFailAt > 0 && e.headerCalls == e.headerFailAt {
		return shardnode.BlockRef{}, nil, errors.New("transient header failure")
	}
	if f, ok := e.forks[string(h)]; ok {
		return f.ref, f.parent, nil
	}
	for i, ref := range e.refs {
		if bytes.Equal(ref.Hash, h) {
			if i == 0 {
				return ref, nil, nil
			}
			return ref, e.refs[i-1].Hash, nil
		}
	}
	return shardnode.BlockRef{}, nil, fmt.Errorf("missing header %x", h)
}
func (e *replayExecutor) Commit(_ context.Context, h shardnode.Hash) (shardnode.Status, error) {
	if e.beforeForkchoice != nil {
		e.beforeForkchoice(h)
	}
	if !e.known[string(h)] {
		return shardnode.StatusSyncing, nil
	}
	for _, ref := range e.refs {
		if bytes.Equal(ref.Hash, h) {
			e.head = ref
			e.finalized = ref
			return shardnode.StatusValid, nil
		}
	}
	return shardnode.StatusInvalid, nil
}
func (e *replayExecutor) RecoveryForkchoice(_ context.Context, h, finalized shardnode.Hash) (shardnode.Status, error) {
	if e.beforeForkchoice != nil {
		e.beforeForkchoice(h)
	}
	// finality only advances, and only to a block the client holds
	var fin *shardnode.BlockRef
	for i, ref := range e.refs {
		if bytes.Equal(ref.Hash, finalized) && e.known[string(finalized)] && (e.lenient || ref.Number >= e.finalized.Number) {
			fin = &e.refs[i]
		}
	}
	if fin == nil {
		return shardnode.StatusInvalid, nil
	}
	if !e.known[string(h)] {
		return shardnode.StatusSyncing, nil
	}
	for _, ref := range e.refs {
		if bytes.Equal(ref.Hash, h) {
			if e.keepHeadOnAncestor && e.isAncestorOfHead(ref) {
				if e.afterForkchoice != nil {
					e.afterForkchoice()
				}
				return shardnode.StatusValid, nil
			}
			oldHead, oldFin := e.head, e.finalized
			e.head = ref
			e.finalized = *fin
			e.forkchoice = append(e.forkchoice, ref.Number)
			e.forkchoices++
			if e.lostForkchoice > 0 {
				e.lostForkchoice--
				if e.revertOnSecondRead {
					e.watching, e.oldHead, e.oldFin = 1, oldHead, oldFin
				}
				return shardnode.StatusSyncing, errors.New("lost Engine reply")
			}
			return shardnode.StatusValid, nil
		}
	}
	return shardnode.StatusInvalid, nil
}
func (e *replayExecutor) CheckParentWitness(_ context.Context, ref shardnode.BlockRef) error {
	if e.onWitness != nil {
		e.onWitness()
	}
	if err, ok := e.witnessAt[ref.Number]; ok {
		return err
	}
	return e.witnessErr
}
func (e *replayExecutor) CheckBlockBinding(context.Context, shardnode.Block, shardnode.RoundParams) error {
	if e.bindingUnavailable {
		return fmt.Errorf("%w: parent header unavailable", shardnode.ErrBlockBindingUnavailable)
	}
	return e.bindingErr
}
func (e *replayExecutor) CheckHeldBlock(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) error {
	if err := e.CheckBlockBinding(ctx, b, p); err != nil {
		return err
	}
	return e.heldErr[b.Number]
}
func (e *replayExecutor) Build(context.Context, shardnode.RoundParams) (shardnode.BuildID, error) {
	panic("Build before readiness")
}
func (e *replayExecutor) Seal(context.Context, shardnode.BuildID) (shardnode.Block, error) {
	panic("Seal before readiness")
}
func (e *replayExecutor) Verify(_ context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error) {
	e.verify = append(e.verify, b.Number)
	if len(e.verifyScript) > 0 {
		err := e.verifyScript[0]
		e.verifyScript = e.verifyScript[1:]
		return shardnode.StatusSyncing, err
	}
	if e.verifyErr != nil {
		return shardnode.StatusSyncing, e.verifyErr
	}
	if e.retain > 0 && (e.head.Number < b.Number-1 || e.head.Number-(b.Number-1) >= uint64(e.retain)) {
		return shardnode.StatusSyncing, nil
	}
	if b.Number == e.invalid {
		return shardnode.StatusInvalid, nil
	}
	if !bytes.Equal(p.Parent.Hash, e.refs[b.Number-1].Hash) || !bytes.Equal(b.Raw, []byte{byte(b.Number)}) {
		return shardnode.StatusInvalid, nil
	}
	e.known[string(b.Hash)] = true
	if b.Number == e.lostReply {
		e.lostReply = 0
		return shardnode.StatusSyncing, errors.New("lost Engine reply")
	}
	return shardnode.StatusValid, nil
}

func replayFixture() (*ExecutionRecovery, *replayExecutor, *configuredprogress.JournalSnapshot) {
	refs := make([]shardnode.BlockRef, 7)
	for i := range refs {
		refs[i] = shardnode.BlockRef{Number: uint64(i), Hash: bytes.Repeat([]byte{byte(i + 1)}, 32), StateRoot: bytes.Repeat([]byte{byte(i + 20)}, 32)}
	}
	e := &replayExecutor{head: refs[0], finalized: refs[0], refs: refs, known: map[string]bool{string(refs[0].Hash): true}}
	image := &configuredprogress.JournalSnapshot{}
	for i := 1; i <= 6; i++ {
		uc := &types.UnicityCertificate{UnicitySeal: &types.UnicitySeal{Hash: bytes.Repeat([]byte{byte(i)}, 32), Timestamp: 100}}
		tr := &certification.TechnicalRecord{Round: uint64(i), Epoch: 1, Leader: "leader"}
		image.Candidates = append(image.Candidates, configuredprogress.JournalEntry{Certified: true, Candidate: configuredprogress.JournalCandidate{Round: uint64(i), Number: uint64(i), ParentNumber: uint64(i - 1), Hash: refs[i].Hash, StateRoot: refs[i].StateRoot, ParentHash: refs[i-1].Hash, ParentState: refs[i-1].StateRoot, Raw: []byte{byte(i)}, AuthorizingUC: uc, AuthorizingTR: tr}})
	}
	image.Candidates = image.Candidates[:5]
	image.Observations = []configuredprogress.JournalObservation{{UC: &types.UnicityCertificate{InputRecord: &types.InputRecord{Hash: abhex.Bytes(refs[5].StateRoot)}, UnicitySeal: &types.UnicitySeal{RootChainRoundNumber: 5}}, TargetHash: refs[5].Hash}}
	r := &ExecutionRecovery{Executor: e, Gate: shardnode.NewFinalityGate(), Genesis: refs[0], Limits: RecoveryLimits{Blocks: 8, Bytes: 100, Deadline: 2 * time.Second, Retries: 0}}
	r.snapshot = func(context.Context) (configuredprogress.JournalSnapshot, error) { return *image, nil }
	return r, e, image
}

func TestExecutionRecoveryHeadsAndIdempotence(t *testing.T) {
	for _, height := range []int{0, 3, 5, 6} {
		t.Run(fmt.Sprint(height), func(t *testing.T) {
			r, e, _ := replayFixture()
			e.head = e.refs[height]
			e.finalized = e.refs[min(height, 5)]
			for i := 0; i <= height; i++ {
				e.known[string(e.refs[i].Hash)] = true
			}
			if height == 6 {
				e.finalized = e.refs[5]
			}
			head, err := r.Recover(context.Background(), nil)
			require.NoError(t, err)
			require.Equal(t, e.refs[5], head)
			n := len(e.verify)
			_, err = r.Recover(context.Background(), nil)
			require.NoError(t, err)
			require.Len(t, e.verify, n)
			if height == 6 {
				require.Equal(t, []uint64{5}, e.forkchoice)
				require.Equal(t, e.refs[5], e.finalized)
			}
		})
	}
}

func TestExecutionRecoveryReimportsLocallyBuiltCompanionBeforeCommit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		localBlock int
	}{
		{"target", 5},
		{"ancestor", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, e, image := replayFixture()
			e.head, e.finalized = e.refs[tc.localBlock-1], e.refs[tc.localBlock-1]
			for i := 1; i <= 5; i++ {
				// The executor can make these payloads canonical by forkchoice alone.
				e.known[string(e.refs[i].Hash)] = true
			}
			image.Candidates[tc.localBlock-1].Candidate.LocallyBuilt = true
			e.beforeForkchoice = func(h shardnode.Hash) {
				require.True(t, bytes.Equal(e.refs[tc.localBlock].Hash, h) || bytes.Equal(e.refs[5].Hash, h))
				require.Contains(t, e.verify, uint64(tc.localBlock),
					"forkchoice would commit a locally built block before importing its witnessed companion")
			}

			head, err := r.Recover(context.Background(), image.Observations[0].UC)
			require.NoError(t, err)
			require.Equal(t, e.refs[5], head)
			require.Equal(t, head, e.finalized)
			verified := len(e.verify)
			_, err = r.Recover(context.Background(), image.Observations[0].UC)
			require.NoError(t, err)
			require.Len(t, e.verify, verified, "already finalized recovery is idempotent")
		})
	}
}

func TestExecutionRecoveryRefusesLocallyBuiltCompanionWhenImportFails(t *testing.T) {
	r, e, image := replayFixture()
	e.head, e.finalized = e.refs[4], e.refs[4]
	e.known[string(e.refs[5].Hash)] = true
	e.invalid = 5
	image.Candidates[4].Candidate.LocallyBuilt = true
	e.beforeForkchoice = func(shardnode.Hash) {
		t.Fatal("forkchoice followed a rejected companion import")
	}

	_, err := r.Recover(context.Background(), image.Observations[0].UC)
	require.ErrorIs(t, err, ErrRecoveryConflict)
	require.Equal(t, e.refs[4], e.head)
	require.Equal(t, e.refs[4], e.finalized)
}

func TestExecutionRecoveryMissingCorruptAndFinality(t *testing.T) {
	r, e, image := replayFixture()
	image.Observations[0].Unresolved = true
	_, err := r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.Empty(t, e.verify)
	image.Observations[0].Unresolved = false
	image.Candidates = image.Candidates[:4]
	_, err = r.Recover(context.Background(), nil)
	require.ErrorContains(t, err, "missing certified body")
	r, e, _ = replayFixture()
	e.invalid = 1
	_, err = r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryConflict)
	require.Equal(t, e.refs[0], e.head)
	r, e, _ = replayFixture()
	e.finalized = e.refs[6]
	_, err = r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryConflict)
	require.Empty(t, e.verify)
}

func TestExecutionRecoveryLostReplyAndReadinessInvalidation(t *testing.T) {
	r, e, image := replayFixture()
	r.Limits.Retries = 1
	e.lostReply = 2
	_, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, e.refs[5], e.head)
	held := image.Observations[0].UC
	ticket, err := r.Prepare(context.Background(), held)
	require.NoError(t, err)
	require.True(t, ticket.Valid())
	require.NoError(t, r.Revalidate(context.Background(), ticket, held))
	e.head = e.refs[3]
	require.ErrorIs(t, r.Revalidate(context.Background(), ticket, held), ErrRecoveryIdentity)
	e.head = e.refs[5]
	e.headErr = errors.New("RPC loss")
	require.ErrorIs(t, r.Revalidate(context.Background(), ticket, held), ErrRecoveryUnavailable)
	_, err = r.Prepare(context.Background(), held)
	require.ErrorContains(t, err, "RPC loss", "a failed head read is returned as it failed, not as an identity mismatch")
	require.NotErrorIs(t, err, ErrRecoveryIdentity)
	e.headErr = nil
	e.witnessErr = errors.New("missing parent proof")
	_, err = r.Prepare(context.Background(), held)
	require.ErrorContains(t, err, "parent witness")
}

func TestExecutionRecoveryForkAndRuntimeExecutorRestart(t *testing.T) {
	r, e, _ := replayFixture()
	fork := shardnode.BlockRef{Number: 3, Hash: bytes.Repeat([]byte{0xfa}, 32), StateRoot: e.refs[3].StateRoot}
	e.head = fork
	e.finalized = e.refs[2]
	e.forks = map[string]struct {
		ref    shardnode.BlockRef
		parent shardnode.Hash
	}{string(fork.Hash): {fork, e.refs[2].Hash}}
	for i := 0; i <= 2; i++ {
		e.known[string(e.refs[i].Hash)] = true
	}
	_, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, []uint64{3, 4, 5}, e.verify)
	// The shard stays alive while the executor returns with an older durable head.
	e.head = e.refs[3]
	e.finalized = e.refs[3]
	delete(e.known, string(e.refs[4].Hash))
	delete(e.known, string(e.refs[5].Hash))
	e.verify = nil
	_, err = r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, []uint64{4, 5}, e.verify)
	require.Equal(t, e.refs[5], e.head)
}

func TestExecutionRecoveryCancellationAndNewTarget(t *testing.T) {
	r, e, image := replayFixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := r.Recover(ctx, nil)
	require.Error(t, err)
	// A newer admitted certificate invalidates the in-flight target. The next
	// attempt reselects the new one rather than continuing with stale B5.
	r, e, image = replayFixture()
	base := r.snapshot
	calls := 0
	r.snapshot = func(ctx context.Context) (configuredprogress.JournalSnapshot, error) {
		calls++
		if calls == 3 {
			b := e.refs[6]
			image.Candidates = append(image.Candidates, configuredprogress.JournalEntry{Certified: true, Candidate: configuredprogress.JournalCandidate{Round: 6, Number: 6, ParentNumber: 5, Hash: b.Hash, StateRoot: b.StateRoot, ParentHash: e.refs[5].Hash, ParentState: e.refs[5].StateRoot, Raw: []byte{6}, AuthorizingUC: &types.UnicityCertificate{UnicitySeal: &types.UnicitySeal{Hash: abhex.Bytes(b.Hash)}}, AuthorizingTR: &certification.TechnicalRecord{Round: 6}}})
			image.Observations = append(image.Observations, configuredprogress.JournalObservation{UC: &types.UnicityCertificate{InputRecord: &types.InputRecord{Hash: abhex.Bytes(b.StateRoot)}, UnicitySeal: &types.UnicitySeal{RootChainRoundNumber: 6}}, TargetHash: b.Hash})
		}
		return base(ctx)
	}
	_, err = r.Recover(context.Background(), nil)
	require.ErrorContains(t, err, "target changed")
	_, err = r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, e.refs[6], e.head)
}

type feeProofFaultDuringReplay struct {
	*replayExecutor
	faults   []error
	attempts int
}

func (e *feeProofFaultDuringReplay) Verify(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error) {
	e.attempts++
	if len(e.faults) != 0 {
		err := e.faults[0]
		e.faults = e.faults[1:]
		return shardnode.StatusSyncing, errors.Join(engineapi.ErrFeeProofUnavailable, err)
	}
	return e.replayExecutor.Verify(ctx, b, p)
}

func TestCertifiedRecoveryRetriesAndSurvivesLocalFeeProofFaults(t *testing.T) {
	r, underlying, _ := replayFixture()
	r.Limits.Retries = 1
	var alert bytes.Buffer
	r.Log = slog.New(slog.NewTextHandler(&alert, nil))
	exec := &feeProofFaultDuringReplay{replayExecutor: underlying, faults: []error{
		errors.New("malformed local proof"), engineapi.ErrFeeProofOversized,
	}}
	r.Executor = exec
	_, err := r.Recover(t.Context(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.False(t, r.Terminal(err))
	require.Contains(t, err.Error(), engineapi.ErrFeeProofOversized.Error())
	require.Contains(t, alert.String(), "execution recovery deferred after retries")
	require.Equal(t, 2, exec.attempts)
	require.Equal(t, underlying.refs[0], underlying.finalized)
	require.Empty(t, underlying.verify, "the unavailable proof did not reach block verification")

	head, err := r.Recover(t.Context(), nil)
	require.NoError(t, err)
	require.Equal(t, underlying.refs[5], head)
	require.Equal(t, []uint64{1, 2, 3, 4, 5}, underlying.verify)
}

// isAncestorOfHead walks the client's chain from its head.
func (e *replayExecutor) isAncestorOfHead(ref shardnode.BlockRef) bool {
	cur := e.head
	for cur.Number > ref.Number {
		next, _, err := e.headerNoCount(cur.Hash)
		if err != nil {
			return false
		}
		cur = next
	}
	return equalRef(cur, ref)
}

func (e *replayExecutor) headerNoCount(h shardnode.Hash) (shardnode.BlockRef, shardnode.Hash, error) {
	n, fail := e.headerCalls, e.headerFailAt
	e.headerFailAt = 0
	defer func() { e.headerCalls, e.headerFailAt = n, fail }()
	_, parent, err := e.Header(context.Background(), h)
	if err != nil {
		return shardnode.BlockRef{}, nil, err
	}
	ref, _, err := e.Header(context.Background(), parent)
	return ref, parent, err
}
