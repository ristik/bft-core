package vrroot

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-core/internal/testutils/epochclock"
)

const backlogStartTime = 1_800_000_000

// Generate the next page without retaining 2.4 million observations in the test
// process. The production worker still observes and acknowledges every round.
type fourWeekObservationQueue struct {
	cursor storage.ObservationCursor
	page   [observationBatch]storage.ObservationInput
}

func epochObservation(round uint64) storage.ObservationInput {
	height := (round-1)/epochclock.SecondsPerBlock + 1
	var hash [32]byte
	binary.BigEndian.PutUint64(hash[24:], height)
	return storage.ObservationInput{RootEpoch: 7, RootRound: round, ParentRound: round - 1,
		RootUCTime: backlogStartTime + round, BlockHash: hash, StateRoot: hash, ShardRound: height}
}

func (q *fourWeekObservationQueue) PendingObservations(max int) ([]storage.ObservationInput, storage.ObservationCursor, error) {
	if max != len(q.page) {
		return nil, q.cursor, errors.New("expected a bounded page of 64 observations")
	}
	n := min(uint64(max), epochclock.Rounds-q.cursor.ID.Round)
	for i := range n {
		q.page[i] = epochObservation(q.cursor.ID.Round + i + 1)
	}
	return q.page[:n], q.cursor, nil
}

func (q *fourWeekObservationQueue) AckObservation(id storage.ObservationID, prev [32]byte) error {
	if q.cursor.ID.Round == epochclock.Rounds || id != epochObservation(q.cursor.ID.Round+1).ID() {
		return errors.New("the acknowledgement does not match the queue head")
	}
	q.cursor = storage.ObservationCursor{Set: true, ID: id, Prev: prev}
	return nil
}

type epochObservationReader struct {
	proofsAvailable bool
	output          *vrhandoff.Output
}

func (r *epochObservationReader) OpenOutput(_ context.Context, hash, _ [32]byte) (*vrhandoff.Output, error) {
	if binary.BigEndian.Uint64(hash[24:]) == 2 {
		if !r.proofsAvailable {
			return nil, errors.New("historical execution proof is unavailable")
		}
		return r.output, nil
	}
	return nil, nil
}

func (*epochObservationReader) HeaderNumber(_ context.Context, hash [32]byte) (uint64, error) {
	return binary.BigEndian.Uint64(hash[24:]), nil
}

func TestFourWeekObservationBacklogDrains2419200RoundsIn37800Pages(t *testing.T) {
	ctx := context.Background()
	q := &fourWeekObservationQueue{}
	result := vrword.Word{0x52}
	reader := &epochObservationReader{output: publishedOutput(result)}
	sources, err := vrschedule.NewSources("")
	require.NoError(t, err)
	v := newObsWorker(t, reader, sources, q)
	_, err = v.drain(ctx)
	require.ErrorContains(t, err, "historical execution proof")
	require.EqualValues(t, 10, q.cursor.ID.Round, "the publishing round remains pending")

	reader.proofsAvailable = true
	v = newObsWorker(t, reader, sources, q) // a restarted observer resumes from the acknowledged input
	pages := 0
	for {
		more, err := v.drain(ctx)
		require.NoError(t, err)
		pages++
		if !more {
			break
		}
	}
	require.Equal(t, 37_800, pages)
	require.EqualValues(t, 2_419_200, q.cursor.ID.Round)
	require.Equal(t, epochObservation(epochclock.Rounds).ID(), q.cursor.ID)
	source, ok := sources.Get(result)
	require.True(t, ok)
	require.EqualValues(t, 11, source.CertRootRound, "the worker records the first publication even after four weeks of queued rounds")
	require.EqualValues(t, 2, source.EVMBlockNumber)
	require.EqualValues(t, backlogStartTime+11, source.CertUCTime)
}
