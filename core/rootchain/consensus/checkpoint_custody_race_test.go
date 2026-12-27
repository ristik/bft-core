package consensus

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

func shortCustodyRace(t *testing.T) {
	race, retries, cooldown := custodyHeadRace, custodyHeadRetries, custodyProveCooldown
	custodyHeadRace, custodyHeadRetries, custodyProveCooldown = 10*time.Millisecond, 3, time.Hour
	t.Cleanup(func() { custodyHeadRace, custodyHeadRetries, custodyProveCooldown = race, retries, cooldown })
}

// The head race: the paired execution client imports the just-certified block a moment after the root commits it. A read that misses it is
// retried within the proof, and the facts are those of the head; the miss is not latched.
func TestCustodyProofRetriesThroughTheHeadRace(t *testing.T) {
	shortCustodyRace(t)
	x := &ConsensusManager{log: testobservability.Default(t).Logger()}
	var calls atomic.Int32
	prover := proverFunc(func(context.Context, [32]byte, [32]byte, storage.CustodyObligations) (storage.CustodyFacts, error) {
		if calls.Add(1) < 3 {
			return storage.CustodyFacts{}, errors.New("block not found")
		}
		return storage.CustodyFacts{RecordCursor: 7}, nil
	})
	facts := x.proveCustodyHead(prover, custodyProofPosition{root: [32]byte{1}, block: [32]byte{2}}, storage.CustodyObligations{})
	require.NotNil(t, facts)
	require.EqualValues(t, 3, calls.Load())
	require.True(t, facts.Present)
	require.Equal(t, [32]byte{1}, facts.StateRoot)
	require.Equal(t, [32]byte{2}, facts.BlockHash)
	require.EqualValues(t, 7, facts.RecordCursor)
}

// A head whose proof keeps failing is tried again only after the cooldown (an operator's status polling is no stream of reads), but a newer
// certified head is proven at once: one head's failure never closes the duty for the next.
func TestCustodyProofCooldownIsPerHead(t *testing.T) {
	shortCustodyRace(t)
	x := &ConsensusManager{log: testobservability.Default(t).Logger()}
	var calls atomic.Int32
	good := [32]byte{9}
	prover := proverFunc(func(_ context.Context, _ [32]byte, block [32]byte, _ storage.CustodyObligations) (storage.CustodyFacts, error) {
		calls.Add(1)
		if block != good {
			return storage.CustodyFacts{}, errors.New("block not found")
		}
		return storage.CustodyFacts{}, nil
	})
	require.Nil(t, x.proveCustodyHead(prover, custodyProofPosition{root: [32]byte{1}, block: [32]byte{2}}, storage.CustodyObligations{}))
	require.EqualValues(t, 1+custodyHeadRetries, calls.Load(), "the failing head was retried through the race window, then given up")
	require.Nil(t, x.proveCustodyHead(prover, custodyProofPosition{root: [32]byte{1}, block: [32]byte{2}}, storage.CustodyObligations{}))
	require.EqualValues(t, 1+custodyHeadRetries, calls.Load(), "the same head is not read again within the cooldown")
	facts := x.proveCustodyHead(prover, custodyProofPosition{root: [32]byte{3}, block: good}, storage.CustodyObligations{})
	require.NotNil(t, facts, "a newer head is proven at once")
	require.EqualValues(t, 2+custodyHeadRetries, calls.Load())
}

type custodyFixtureHead struct {
	checkpointDutyHead
	control handoffstate.ControlState
}

func (h *custodyFixtureHead) CommittedControl() (*handoffstate.ControlState, uint64) {
	return &h.control, 20
}

func (*custodyFixtureHead) CertifiedEVMHead([]byte) ([32]byte, [32]byte, bool) {
	return [32]byte{1}, [32]byte{2}, true
}

func TestCustodyProofRefreshesWhenTheSameEVMBlockGetsNewObligations(t *testing.T) {
	x := &ConsensusManager{log: testobservability.Default(t).Logger()}
	var asked []storage.CustodyObligations
	x.SetCustodyProver(proverFunc(func(_ context.Context, _, _ [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
		asked = append(asked, want)
		return storage.CustodyFacts{}, nil
	}))
	source := rootrecords.NewState(1, 1)
	vr := rootregistry.GenesisRootState(1, 4)
	vrBytes, err := vr.Encode()
	require.NoError(t, err)
	head := &custodyFixtureHead{control: handoffstate.ControlState{Pos: source.Bytes(), VR: vrBytes}}
	require.NotNil(t, x.custodyFactsAtHead(head))
	require.NotNil(t, x.custodyFactsAtHead(head))
	require.Len(t, asked, 1)

	vr.StagedBody, vr.StagedResult = [32]byte{3}, [32]byte{4}
	source, err = source.Commit(20, 2, 24, true, vr.StagedBody)
	require.NoError(t, err)
	head.control.Pos = source.Bytes()
	head.control.VR, err = vr.Encode()
	require.NoError(t, err)
	require.NotNil(t, x.custodyFactsAtHead(head))
	require.NotNil(t, x.custodyFactsAtHead(head))
	require.Len(t, asked, 2)
	require.Equal(t, storage.VRReservation{BodyID: vr.StagedBody, ResultID: vr.StagedResult, Acknowledged: vr.Acknowledged}, asked[1].VRReservation)
}

// The observer reads the same execution client as the custody proof: once it has read the head, a proof that failed on it is not held back by
// the cooldown.
func TestCustodyProofIsRetriedOnceTheObserverReadTheHead(t *testing.T) {
	shortCustodyRace(t)
	x := &ConsensusManager{log: testobservability.Default(t).Logger()}
	store := &storage.BlockStore{}
	x.storeRef.Store(store)
	x.duties = newDutyDeriver(func() (dutyPos, error) { return dutyPos{}, errors.New("not derived here") }, func() (dutyResult, bool) { return dutyResult{}, false })
	var imported atomic.Bool
	prover := proverFunc(func(context.Context, [32]byte, [32]byte, storage.CustodyObligations) (storage.CustodyFacts, error) {
		if !imported.Load() {
			return storage.CustodyFacts{}, errors.New("block not found")
		}
		return storage.CustodyFacts{}, nil
	})
	head := custodyProofPosition{root: [32]byte{1}, block: [32]byte{2}}
	require.Nil(t, x.proveCustodyHead(prover, head, storage.CustodyObligations{}))
	imported.Store(true)
	require.Nil(t, x.proveCustodyHead(prover, head, storage.CustodyObligations{}), "within the cooldown")
	x.RefreshVRDuties(store)
	require.NotNil(t, x.proveCustodyHead(prover, head, storage.CustodyObligations{}))
}

// The observer can advance while the last read of a failing proof is under way: the failure that ends it must not start the cooldown.
func TestCustodyProofIsRetriedWhenTheObserverAdvancedDuringIt(t *testing.T) {
	shortCustodyRace(t)
	custodyHeadRetries = 0
	x := &ConsensusManager{log: testobservability.Default(t).Logger()}
	store := &storage.BlockStore{}
	x.storeRef.Store(store)
	x.duties = newDutyDeriver(func() (dutyPos, error) { return dutyPos{}, errors.New("not derived here") }, func() (dutyResult, bool) { return dutyResult{}, false })
	reading, answer := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	prover := proverFunc(func(context.Context, [32]byte, [32]byte, storage.CustodyObligations) (storage.CustodyFacts, error) {
		if calls.Add(1) == 1 {
			close(reading)
			<-answer
			return storage.CustodyFacts{}, errors.New("block not found")
		}
		return storage.CustodyFacts{}, nil
	})
	head := custodyProofPosition{root: [32]byte{1}, block: [32]byte{2}}
	first := make(chan *storage.CustodyFacts, 1)
	go func() { first <- x.proveCustodyHead(prover, head, storage.CustodyObligations{}) }()
	<-reading
	x.RefreshVRDuties(store)
	close(answer)
	require.Nil(t, <-first)
	require.NotNil(t, x.proveCustodyHead(prover, head, storage.CustodyObligations{}), "no cooldown")
	require.EqualValues(t, 2, calls.Load())
}
