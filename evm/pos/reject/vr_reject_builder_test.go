package posreject

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

type rejectExecutorFixture struct {
	*vrhandofffix.Fixture
	pins      vrstate.Pins
	world     *evmstatetest.World
	state     vradmit.OutputState
	progress  uint64
	store     *storage.BlockStore
	parent    *storage.ExecutedBlock
	witnesses map[[32]byte][]byte
}

func newRejectExecutorFixture(t *testing.T) *rejectExecutorFixture {
	f := vrhandofffix.New(t)
	return &rejectExecutorFixture{Fixture: f, state: f.Out.State, witnesses: map[[32]byte][]byte{},
		pins: vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
			SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}}
}

func (f *rejectExecutorFixture) build() {
	f.world = vrhandofffix.OutputWorld(f.T, f.pins, f.state, f.progress)
	f.store, f.parent = f.Executor(f.world.Root(), func(b *storage.ExecutedBlock, pred []byte) {
		b.ShardState.Control.PredecessorBodyID = pred
	})
	services := f.Services(f.pins, f.store)
	services.Witnesses = f
	f.store.SetPosServices(services)
}

func (f *rejectExecutorFixture) Witness(h [32]byte) ([]byte, error) { return f.witnesses[h], nil }

func (f *rejectExecutorFixture) must(t *testing.T, child *rctypes.BlockData) *storage.ExecutedBlock {
	t.Helper()
	_, err := f.store.Add(child, nil)
	require.NoError(t, err)
	block, err := f.store.Block(child.Round)
	require.NoError(t, err)
	return block
}

// The VR-mode RejectResult v2 builder (#1311) over the fixture's certified VR state: the root's own posreject in VR mode, as
// enableVRHandoff wires it.
func (f *rejectExecutorFixture) rejectBuilder(t *testing.T, ready uint16) *Service {
	return f.rejectBuilderLog(t, ready, nil)
}

func (f *rejectExecutorFixture) rejectBuilderLog(t *testing.T, ready uint16, log *slog.Logger) *Service {
	t.Helper()
	return f.rejectBuilderFrom(t, ready, log, f.world)
}

func (f *rejectExecutorFixture) rejectBuilderFrom(t *testing.T, ready uint16, log *slog.Logger, source evmstate.ProofSource) *Service {
	t.Helper()
	pins := f.pins
	svc, err := New(Config{
		Deployment: storage.PosDeployment{RootNetwork: f.Dep.RootNetwork,
			Deployment: assignment.Deployment{NetworkWord: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry}},
		VR:     &pins,
		Proofs: func([32]byte) evmstate.ProofSource { return source },
		Ready:  func([32]byte) uint16 { return ready },
		Log:    log,
	})
	require.NoError(t, err)
	return svc
}

// rejectionContext is what RejectionParent names for a child of the fixture's genesis: the certified EVM state, the root's authority and
// its next attempt.
func (f *rejectExecutorFixture) rejectionContext(attempt uint64) storage.RejectionContext {
	rc := storage.RejectionContext{Parent: storage.EVMParent{StateRoot: f.world.Root()}, Predecessor: [32]byte(f.parent.ShardState.Control.PredecessorBodyID), Attempt: attempt}
	copy(rc.Parent.BlockHash[:], f.Src.EVMBlockHash)
	return rc
}

// built prepares the rejection for the context and returns it stamped at the round, its witness retained as the leader retains it.
func (f *rejectExecutorFixture) built(t *testing.T, b *Service, rc storage.RejectionContext, round uint64) (rctypes.PosControl, bool) {
	t.Helper()
	b.Prepare(rc)
	b.Wait()
	p, ok := b.Ready(rc)
	if !ok {
		return rctypes.PosControl{}, false
	}
	f.witnesses[p.Control.WitnessHash] = p.Witness
	c := p.Control
	c.OrderingEpoch, c.OrderingRound = 1, round
	return c, true
}

// A due output (progress at expiresAtProgress) is built from certified VR state alone and every root's executor accepts it: OutputRejected
// (Expired, the builder's presence bitmap) then SessionClosed, R resolved, the attempt aborted; the next attempt opens and a Prepare of
// it is admitted (the next election proceeds); the builder then offers nothing more for R.
func TestVRRejectBuilderDueIsBuiltAndExecuted(t *testing.T) {
	f := newRejectExecutorFixture(t)
	f.progress = 100 + vrschema.Lifetime
	f.build()
	g := f.parent
	b := f.rejectBuilder(t, 0b0111)
	c, ok := f.built(t, b, f.rejectionContext(0), 11)
	require.True(t, ok, "due: built")
	require.True(t, c.Registry, "under the VR tag")
	data, err := recordcodec.DecodeOutputRejected(c.Data)
	require.NoError(t, err)
	require.Equal(t, recordcodec.OutputRejected{ResultID: f.R, Reason: recordcodec.RejExpired, ReadyBitmap: 0b0111}, data)
	require.Equal(t, [][32]byte{[32]byte(f.R)}, b.Pending())

	rej := f.must(t, vrhandofffix.Child(g, 1_010, nil, c))
	recs := rej.ShardState.Records
	require.Len(t, recs, 2)
	require.Equal(t, rootrecords.KindOutputRejected, recs[0].Kind)
	require.Equal(t, data.Encode(), recs[0].Data)
	require.Equal(t, rootrecords.KindSessionClosed, recs[1].Kind)
	require.True(t, f.store.RejectionResolved(rej.GetRound(), f.R))
	require.Equal(t, "aborted", rej.ShardState.Control.Phase)
	state, err := rootregistry.DecodeRootState(rej.ShardState.Control.VR)
	require.NoError(t, err)
	require.EqualValues(t, 1, state.Backoff.Attempt, "attempt 1 opens")

	// the chain proceeds: the next attempt's Prepare is admitted over the rejection
	record := handoffstate.OrderedHandoffRecord{Network: f.Dep.RootNetwork, Epoch: 1, Attempt: 1, OrderedRound: 12, ActivationRound: 12 + storage.PrepareActivationFloorRounds,
		PredecessorBodyID: rej.ShardState.Control.PredecessorBodyID, NextBodyID: bytes.Repeat([]byte{1}, 32), FrozenID: make([]byte, 32),
		SuccessorTRHash: make([]byte, 32), Kind: "prepare"}
	next := f.must(t, vrhandofffix.Child(rej, 1_011, [][]byte{record.Bytes()}))
	state, err = rootregistry.DecodeRootState(next.ShardState.Control.VR)
	require.NoError(t, err)
	require.True(t, state.Backoff.Prepared)

	b.Resolved([32]byte(f.R))
	_, ok = b.Ready(f.rejectionContext(0))
	require.False(t, ok, "a resolved result is offered no more")
}

// #1303: the root that builds an expiry rejection logs the ready bitmap it built with the result id.
func TestVRRejectBuilderLogsTheBitmapItBuilt(t *testing.T) {
	f := newRejectExecutorFixture(t)
	f.progress = 100 + vrschema.Lifetime
	f.build()
	var buf bytes.Buffer
	b := f.rejectBuilderLog(t, 0b0101, slog.New(slog.NewTextHandler(&buf, nil)))
	_, ok := f.built(t, b, f.rejectionContext(0), 11)
	require.True(t, ok)
	require.Contains(t, buf.String(), "result="+fmt.Sprintf("%x", f.R[:]))
	require.Contains(t, buf.String(), "registry=true reason=1 readyBitmap=0x0005")
}

// An output one progress unit before its expiry is not built; neither is anything when VR has no open output.
func TestVRRejectBuilderNotYetDueIsNotBuilt(t *testing.T) {
	f := newRejectExecutorFixture(t)
	f.progress = 100 + vrschema.Lifetime - 1
	f.build()
	b := f.rejectBuilder(t, 0)
	_, ok := f.built(t, b, f.rejectionContext(0), 11)
	require.False(t, ok, "not yet due")
	require.Empty(t, b.Pending())

	f.state.OpenOutput = vrword.Word{}
	f.progress = 100 + vrschema.Lifetime
	f.build()
	b = f.rejectBuilder(t, 0)
	_, ok = f.built(t, b, f.rejectionContext(0), 11)
	require.False(t, ok, "no open output")
}

// A witness of another EVM state than the parent certified is never offered: the builder checks it against the certified root first.
func TestVRRejectBuilderChecksTheWitnessAgainstTheCertifiedRoot(t *testing.T) {
	f := newRejectExecutorFixture(t)
	f.progress = 100 + vrschema.Lifetime
	f.build()
	rc := f.rejectionContext(0)
	rc.Parent.StateRoot[0] ^= 1
	_, ok := f.built(t, f.rejectBuilder(t, 0), rc, 11)
	require.False(t, ok)
}

func TestVRRejectBuilderCanRetryTheSameParentAfterProofBudgetExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRejectExecutorFixture(t)
		f.progress = 100 + vrschema.Lifetime
		f.build()
		rc := f.rejectionContext(0)
		var available atomic.Bool
		client, _ := evmstatetest.ProofRPC(t, f.world, rc.Parent.BlockHash, func(int32) bool { return available.Load() })
		builder := f.rejectBuilder(t, 0)
		builder.cfg.Proofs = RPCProofs(client)
		builder.cfg.Visible = evmstate.RPCBlockVisibility(client)

		start := time.Now()
		prepare(builder, rc)
		require.Equal(t, 5*time.Second, time.Since(start))
		_, ready := builder.Ready(rc)
		require.False(t, ready)
		require.Empty(t, builder.Pending())
		require.Empty(t, builder.negative)
		require.Empty(t, builder.attempts)
		require.Empty(t, builder.slots)

		available.Store(true)
		control, ok := f.built(t, builder, rc, 11)
		require.True(t, ok, "the same certified parent can be prepared again")
		require.True(t, control.Registry)
		require.Equal(t, rc.Parent.BlockHash, control.Reject.EVMBlockHash)
		require.Equal(t, rc.Parent.StateRoot, control.Reject.EVMStateRoot)
		require.NoError(t, f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, nil, control), nil))
	})
}

type spoofedOpenOutput struct {
	evmstate.ProofSource
	registry [20]byte
	result   vrword.Word
	changed  bool
}

func (s *spoofedOpenOutput) Proof(ctx context.Context, address [20]byte, slots [][32]byte) ([][]byte, []evmstate.SlotProof, error) {
	account, proofs, err := s.ProofSource.Proof(ctx, address, slots)
	if err == nil && !s.changed && address == s.registry && len(slots) == 1 && slots[0] == vrschema.VRSlot(vrschema.SlotOpenOutput) {
		s.changed = true
		proofs[0].Value = s.result // discovery reads the hint, while the witness opens the real slot value
	}
	return account, proofs, err
}

func TestVRRejectBuilderRequiresTheCertifiedOpenOutput(t *testing.T) {
	f := newRejectExecutorFixture(t)
	f.progress = 100 + vrschema.Lifetime
	f.state.OpenOutput = vrword.Word{0x7f} // the genuine state still retains the due output f.r
	f.build()
	source := &spoofedOpenOutput{ProofSource: f.world, registry: f.pins.Registry, result: f.R}
	var logs bytes.Buffer
	b := f.rejectBuilderFrom(t, 0, slog.New(slog.NewTextHandler(&logs, nil)), source)
	_, ok := f.built(t, b, f.rejectionContext(0), 11)
	require.True(t, source.changed)
	require.False(t, ok)
	require.Empty(t, b.Pending())
	require.Contains(t, logs.String(), "class=open-output")
}

// Voters refuse a wrong or forged RejectResult v2 however the leader made it: a witness of another EVM state (a VR that moved), a
// forged witness under the control's hash, another reason than the due table's, another attempt, and a state root the parent did not
// certify.
func TestVRRejectBuilderForgedOrWrongIsRefusedByVoters(t *testing.T) {
	f := newRejectExecutorFixture(t)
	f.progress = 100 + vrschema.Lifetime
	f.build()
	g := f.parent
	good, ok := f.built(t, f.rejectBuilder(t, 0), f.rejectionContext(0), 11)
	require.True(t, ok)
	require.NoError(t, f.store.TrialExecute(vrhandofffix.Child(g, 1_010, nil, good), nil)) // the honest one is accepted

	exec := func(c rctypes.PosControl) error {
		return f.store.TrialExecute(vrhandofffix.Child(g, 1_010, nil, c), nil)
	}
	t.Run("a witness of another EVM state", func(t *testing.T) {
		other := newRejectExecutorFixture(t)
		other.progress = 100 + vrschema.Lifetime + 7
		other.build()
		oc, ok := other.built(t, other.rejectBuilder(t, 0), other.rejectionContext(0), 11)
		require.True(t, ok)
		w := other.witnesses[oc.WitnessHash]
		c := good
		c.WitnessHash = sha256.Sum256(w)
		f.witnesses[c.WitnessHash] = w
		require.ErrorIs(t, exec(c), storage.ErrVRControlRefused)
	})
	t.Run("a forged witness under the control's hash", func(t *testing.T) {
		forged := append([]byte(nil), f.witnesses[good.WitnessHash]...)
		forged[len(forged)/2] ^= 0xff
		c := good
		c.WitnessHash = sha256.Sum256(forged)
		f.witnesses[c.WitnessHash] = forged
		require.ErrorIs(t, exec(c), storage.ErrVRControlRefused)
		// and the retained bytes are not the committed ones
		c = good
		saved := f.witnesses[good.WitnessHash]
		f.witnesses[good.WitnessHash] = forged
		require.Error(t, exec(c))
		f.witnesses[good.WitnessHash] = saved
	})
	t.Run("another reason", func(t *testing.T) {
		c := good
		c.Data = recordcodec.OutputRejected{ResultID: f.R, Reason: recordcodec.RejInvalidated}.Encode()
		require.ErrorIs(t, exec(c), vradmit.ErrReject)
	})
	t.Run("another attempt", func(t *testing.T) {
		c := good
		r := *good.Reject
		r.Attempt = 1
		c.Reject = &r
		require.ErrorIs(t, exec(c), storage.ErrRejectAttempt)
	})
	t.Run("a state root the parent did not certify", func(t *testing.T) {
		c := good
		r := *good.Reject
		r.EVMStateRoot[0] ^= 1
		c.Reject = &r
		require.ErrorIs(t, exec(c), storage.ErrNotLatestEVM)
	})
}
