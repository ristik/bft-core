package vrschema

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
)

func TestCertifiedElectionClocks(t *testing.T) {
	interval := ElectionInterval{600, 1200}
	start := CertifiedClock{200, 500}
	require.False(t, interval.Due(start, CertifiedClock{799, 5000}))
	require.False(t, interval.Due(start, CertifiedClock{4000, 1699}))
	require.True(t, interval.Due(start, CertifiedClock{800, 1700}))
	require.False(t, interval.Due(CertifiedClock{math.MaxUint64 - 1, 500}, CertifiedClock{1, 1700}))
	require.False(t, interval.Due(CertifiedClock{1, math.MaxUint64 - 1}, CertifiedClock{601, 1200}))
	p := start.Progress + ForceDeadline(interval.Rounds)
	require.False(t, interval.Overdue(start, CertifiedClock{p, 9000}))
	require.False(t, interval.Overdue(start, CertifiedClock{p + 1, 1699}))
	require.True(t, interval.Overdue(start, CertifiedClock{p + 1, 1700}))
}

func TestNativeElectionAnchors(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		m := NewVRModel([20]byte{1})
		m.Health = HealthFaulted
		m.Cadence = ElectionInterval{600, 1200}
		m.Progress, m.UCTime = 6000, 12000
		m.Changes[1] = &ModelChange{State: ChScheduled}
		reserve := func(id uint64) error {
			return m.Reserve(vrword.U64(id), [20]byte{}, true, []uint64{1}, uint64(len(m.Log)), MinEpochGap)
		}
		require.NoError(t, reserve(1))
		kind := uint8(recordcodec.RecAck)
		if recovery {
			kind = recordcodec.RecRecoveryAck
		}
		m.Import(
			LogRecord{Kind: kind, ResultID: vrword.U64(1), Clock: CertifiedClock{6200, 12500}},
			LogRecord{Kind: recordcodec.RecBoundary, ResultID: vrword.U64(1), Recovered: recovery},
		)
		m.Progress, m.UCTime = 6600, 13200
		require.ErrorIs(t, reserve(2), ErrNotCaughtUp)
		m.Apply(2)
		m.Changes[1] = &ModelChange{State: ChScheduled}
		if !recovery {
			require.ErrorIs(t, reserve(2), ErrElectionInterval)
			m.Progress, m.UCTime = 6800, 13700
		}
		require.NoError(t, reserve(2))
		m.Import(LogRecord{Kind: recordcodec.RecSessionClosed, ResultID: vrword.U64(2)})
		m.Apply(1)
		require.ErrorIs(t, reserve(3), ErrElectionInterval)
		m.Progress, m.UCTime = 60000, 120000
		m.NoteAttempt() // NoCandidate also consumes this interval.
		require.ErrorIs(t, reserve(3), ErrElectionInterval)
	}
}
