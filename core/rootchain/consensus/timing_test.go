package consensus

import (
	"context"
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	abtypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func timingShard(t *testing.T, kind types.PartitionTypeID, t2 time.Duration, ref abtypes.ShardReference) *storage.ShardInfo {
	t.Helper()
	return &storage.ShardInfo{PartitionID: types.PartitionID(kind), T2Timeout: t2, Reference: ref}
}

// The round half and the seconds half of T2 count from the same reference, before and after a change of the round length. Neither half replaces
// the other: not skipped rounds, not a parent whose clock is fast.
func TestT2CountsBothClocksFromOneReferenceAcrossAChange(t *testing.T) {
	record := func(rootRound, t2 uint64) *certification.Pace {
		p, err := certification.PaceOfMillis(rootRound, 500, 1_000, t2)
		require.NoError(t, err)
		require.NoError(t, p.Check())
		return &p
	}
	const own = 5 * time.Second
	reference := abtypes.ShardReference{Round: 10, Time: 100}
	inherited := reference
	inherited.Inherited = true
	old, longer := record(800, 5_000), record(1_499, 5_000)
	for _, tc := range []struct {
		name       string
		record     *certification.Pace
		ref        abtypes.ShardReference
		round      uint64
		parentTime uint64
		timedOut   bool
	}{
		{"genesis values: the last round before", nil, reference, 16, 105, false},
		{"genesis values", nil, reference, 17, 105, true},
		{"the same values as a record: the last round before", old, reference, 16, 105, false},
		{"the same values as a record", old, reference, 17, 105, true},
		{"longer rounds: the last round before", longer, reference, 13, 105, false},
		{"longer rounds", longer, reference, 14, 105, true},
		{"longer rounds, a second is missing", longer, reference, 14, 104, false},
		{"skipped rounds bring no time", longer, reference, 1_000, 104, false},
		{"a fast parent brings no rounds", longer, reference, 13, 10_000, false},
		{"a quiet chain", longer, reference, 5_000, 4_000, true},
		{"a pending inherited change", longer, inherited, 5_000, 4_000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			generator := &PartitionTimeoutGenerator{blockRate: 1_600 * time.Millisecond}
			si := timingShard(t, 31, own, tc.ref).WithTiming(tc.record)
			got, err := generator.GetT2Timeouts(tc.round, storage.NewRequestParents([]byte{1}, tc.parentTime, si))
			require.NoError(t, err)
			require.Equal(t, tc.timedOut, len(got) == 1)
		})
	}
}

// The EVM shard has T2 from the record, every other shard from its own configuration. All count in the rounds of the record.
func TestT2OfARecordIsThatOfTheEVMShard(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	key, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	record, err := certification.PaceOfMillis(1_000, 600, 8_000, 16_000)
	require.NoError(t, err)
	for _, tc := range []struct {
		kind              types.PartitionTypeID
		timeout           time.Duration
		genesis, governed uint64
	}{{storage.EVMPartitionTypeID, 16 * time.Second, 23, 17}, {storage.EVMPartitionTypeID + 1, 18 * time.Second, 23, 19}} {
		si, err := storage.NewShardInfo(&types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: tc.kind, TypeIDLen: 8, UnitIDLen: 256,
			T2Timeout: 18 * time.Second, Validators: []*types.NodeInfo{{NodeID: "node", SigKey: key, Stake: 1}}}, crypto.SHA256)
		require.NoError(t, err)
		require.Equal(t, tc.genesis, roundsOfT2(si, 1_600*time.Millisecond))
		si = si.WithTiming(&record)
		timeout, _ := si.T2()
		require.Equal(t, tc.timeout, timeout)
		require.Equal(t, tc.governed, roundsOfT2(si, 1_600*time.Millisecond))
		require.Equal(t, 18*time.Second, si.T2Timeout, "the configured value stays")
	}
}

// Every round takes its lengths when it starts. Without an answer it keeps those of the round before.
func TestPacemakerTakesTheLengthsOfEachRound(t *testing.T) {
	pm, err := NewPacemaker(300*time.Millisecond, 4*time.Second, observability.Default(t))
	require.NoError(t, err)
	pm.shortRoundLen = 200 * time.Millisecond
	var length, short time.Duration
	pm.roundLengths = func() (time.Duration, time.Duration) { return length, short }
	matured := func(start time.Time) time.Duration {
		for e := range pm.StatusEvents() {
			if e == pmsRoundMatured {
				break
			}
		}
		return time.Since(start)
	}
	start := time.Now()
	pm.Reset(context.Background(), 6, nil, nil)
	defer pm.Stop()
	require.GreaterOrEqual(t, matured(start), 300*time.Millisecond)

	length, short = time.Second, 600*time.Millisecond
	next := func(round uint64) time.Time {
		qc, err := newQuorumCertificate(t, NewDummyVoteInfo(round, []byte{1}), nil)
		require.NoError(t, err)
		start := time.Now()
		require.True(t, pm.AdvanceRoundQC(context.Background(), qc))
		return start
	}
	require.GreaterOrEqual(t, matured(next(7)), time.Second)
	start = next(8)
	pm.ShortenRound()
	took := matured(start)
	require.GreaterOrEqual(t, took, 600*time.Millisecond)
	require.Less(t, took, time.Second)

	length, short = 0, 0
	next(9)
	require.Equal(t, []time.Duration{time.Second, 600 * time.Millisecond}, []time.Duration{pm.minRoundLen, pm.shortRoundLen})
}
