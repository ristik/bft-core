package storage

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

const fixtureReservedAt = 100_000

type rejectBoundary struct {
	root, result [32]byte
	services     *PosServices
	block        *rctypes.BlockData
	control      rctypes.PosControl
}

func newRejectBoundary(lost bool, progress, rootAttempt uint64) rejectBoundary {
	root, result := [32]byte{0xa1}, [32]byte{0xc1}
	dep := PosDeployment{RootNetwork: 7, Deployment: assignment.Deployment{NetworkWord: [32]byte{1}, ChainID: [32]byte{31: 9},
		Custody: [20]byte{5}}, Election: [20]byte{3}}
	witness := []byte("certified election facts")
	hash := sha256.Sum256(witness)
	authority := &fakeEVM{reject: RejectFacts{ResultID: result, Reserved: true, Unresolved: true, Bound: true,
		NoInstalledSession: true, Lost: lost, ReservedAt: fixtureReservedAt, Progress: progress}}
	return rejectBoundary{root: root, result: result,
		services: &PosServices{Deployment: dep, Authority: &fakeAuthority{}, Witnesses: fakeWitnesses{hash: witness}, EVM: authority},
		block:    &rctypes.BlockData{Epoch: 1, Round: 50, Timestamp: 2_000, Payload: &rctypes.Payload{}},
		control: rctypes.PosControl{Network: 7, ChainID: dep.ChainID, Custody: dep.Custody, OrderingEpoch: 1, OrderingRound: 50,
			Op: rctypes.OpRejectResult, WitnessHash: hash, Data: result[:],
			Reject: &rctypes.RejectContext{PredecessorBodyID: [32]byte{0x77}, Attempt: rootAttempt, EVMStateRoot: root}}}
}

func (x rejectBoundary) run(phase string, attempt uint64) (*handoffstate.ControlState, []rootrecords.Record, rootrecords.State, error) {
	pred := [32]byte{0x77}
	control := &handoffstate.ControlState{Network: 7, Epoch: 1, PredecessorBodyID: pred[:], Phase: phase, Attempt: attempt, OrderedRound: 40}
	step := posStep{on: true, state: rootrecords.NewState(1, 1)}
	x.block.Payload.PosControls = []rctypes.PosControl{x.control}
	replaced, err := step.controls(x.block, x.services, posEnv{Control: control, LatestEVMRoot: x.root, LatestEVMOK: true})
	return replaced, step.records, step.state, err
}

func TestRejectOfALostResultAtAnIdleRoot(t *testing.T) {
	x := newRejectBoundary(true, fixtureReservedAt, 0)
	replaced, records, state, err := x.run("idle", 0)
	require.NoError(t, err)
	require.Equal(t, "aborted", replaced.Phase)
	require.EqualValues(t, 0, replaced.Attempt)
	require.Len(t, records, 1)
	require.Equal(t, rootrecords.KindSessionClosed, records[0].Kind)
	require.Equal(t, x.result[:], records[0].Data)
	require.True(t, state.IsResolved(x.result))
}

// The root's counter can advance independently of the election. The proof
// authority returns certified result facts and the executor checks its own attempt.
func TestRejectAfterRootAttemptsDrifted(t *testing.T) {
	mature := uint64(fixtureReservedAt + ResultReservationLifetimeProgress)
	x := newRejectBoundary(false, mature, 3)
	replaced, records, _, err := x.run("aborted", 2)
	require.NoError(t, err)
	require.EqualValues(t, 3, replaced.Attempt)
	require.Len(t, records, 1)

	for _, stale := range []uint64{1, 2} {
		y := newRejectBoundary(false, mature, stale)
		_, records, _, err := y.run("aborted", 2)
		require.ErrorIs(t, err, ErrRejectAttempt, "attempt %d", stale)
		require.Empty(t, records)
	}
}

func TestRejectLossBranchAtTheRoot(t *testing.T) {
	for _, progress := range []uint64{fixtureReservedAt, fixtureReservedAt + ResultReservationLifetimeProgress - 1} {
		_, records, _, err := newRejectBoundary(false, progress, 0).run("idle", 0)
		require.ErrorIs(t, err, ErrRejectNotDue)
		require.Empty(t, records)
	}

	x := newRejectBoundary(true, fixtureReservedAt, 0)
	other := [32]byte{0xab}
	x.control.Data = other[:]
	_, records, _, err := x.run("idle", 0)
	require.ErrorIs(t, err, ErrPosControlRefused, "the witness proves another result")
	require.Empty(t, records)

	y := newRejectBoundary(true, fixtureReservedAt, 0)
	y.services.Witnesses = fakeWitnesses{}
	_, _, _, err = y.run("idle", 0)
	require.ErrorIs(t, err, ErrWitnessUnavailable)
}
