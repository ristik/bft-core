package consensus

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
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
	facts := x.proveCustodyHead(prover, [32]byte{1}, [32]byte{2}, storage.CustodyObligations{})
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
	require.Nil(t, x.proveCustodyHead(prover, [32]byte{1}, [32]byte{2}, storage.CustodyObligations{}))
	require.EqualValues(t, 1+custodyHeadRetries, calls.Load(), "the failing head was retried through the race window, then given up")
	require.Nil(t, x.proveCustodyHead(prover, [32]byte{1}, [32]byte{2}, storage.CustodyObligations{}))
	require.EqualValues(t, 1+custodyHeadRetries, calls.Load(), "the same head is not read again within the cooldown")
	facts := x.proveCustodyHead(prover, [32]byte{3}, good, storage.CustodyObligations{})
	require.NotNil(t, facts, "a newer head is proven at once")
	require.EqualValues(t, 2+custodyHeadRetries, calls.Load())
}
