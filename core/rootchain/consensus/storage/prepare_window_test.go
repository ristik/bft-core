package storage

import (
	"bytes"
	"crypto"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestPrepareFreezeWindowArithmetic(t *testing.T) {
	for _, tc := range []struct {
		name              string
		interval, nominal time.Duration
		want              uint64
	}{
		{"testnet", time.Second, time.Second, 24},
		{"governed mainnet", 8 * time.Second, time.Second, 24},
		{"ten seconds", 10 * time.Second, time.Second, 30},
		{"round up", 10*time.Second + 1, time.Second, 31},
		{"faster nominal rounds", 10 * time.Second, 500 * time.Millisecond, 60},
		{"at maximum", 40 * time.Second, time.Second, MaxPrepareFreezeRounds},
		{"past maximum by a fraction", 40*time.Second + 1, time.Second, 0},
		{"wide product and small quotient", math.MaxInt64, math.MaxInt64, 24},
		{"quotient exceeds uint64", math.MaxInt64, time.Nanosecond, 0},
		{"zero nominal", time.Second, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := prepareFreezeRounds(tc.interval, tc.nominal)
			if tc.want == 0 {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	const lastPrepare = math.MaxUint64 - MaxPrepareFreezeRounds - HandoffActivationMarginRounds
	activation, ok := PrepareActivationRoundForWindow(lastPrepare, MaxPrepareFreezeRounds)
	require.True(t, ok)
	require.EqualValues(t, uint64(math.MaxUint64), activation)
	_, ok = PrepareActivationRoundForWindow(lastPrepare+1, MaxPrepareFreezeRounds)
	require.False(t, ok)
}

func TestPrepareFreezeWindowUsesInstalledCadence(t *testing.T) {
	conf := newShardConf(t)
	conf.PartitionTypeID = EVMPartitionTypeID
	conf.T2Timeout = time.Minute
	key := types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}
	const round = 100
	parent := &ExecutedBlock{BlockData: &rctypes.BlockData{Round: round}, HashAlgo: crypto.SHA256,
		ShardState: ShardStates{States: map[types.PartitionShardID]*ShardInfo{key: {}}}}
	orch := mockOrchestration{shardConfigs: func(at uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
		require.EqualValues(t, round, at)
		return map[types.PartitionShardID]*types.PartitionDescriptionRecord{key: conf}, nil
	}}
	for _, tc := range []struct {
		params map[string]string
		want   uint64
	}{
		{nil, 24},
		{map[string]string{certification.MinCertifiedBlockIntervalParam: "0"}, 24},
		{map[string]string{certification.MinCertifiedBlockIntervalParam: "10s"}, 30},
		{map[string]string{certification.MinCertifiedBlockIntervalParam: "10s", NominalRootRoundDurationParam: "500ms"}, 60},
		{map[string]string{certification.MinCertifiedBlockIntervalParam: "-10s"}, 0},
		{map[string]string{NominalRootRoundDurationParam: "0"}, 0},
		{map[string]string{NominalRootRoundDurationParam: "nonsense"}, 0},
	} {
		conf.PartitionParams = tc.params
		hash, err := conf.Hash(crypto.SHA256)
		require.NoError(t, err)
		parent.ShardState.States[key].ShardConfHash = hash
		got, err := parent.prepareFreezeWindow(orch)
		if tc.want == 0 {
			require.Error(t, err, "%v", tc.params)
		} else {
			require.NoError(t, err, "%v", tc.params)
			require.Equal(t, tc.want, got, "%v", tc.params)
		}
	}
	conf.PartitionParams = map[string]string{certification.MinCertifiedBlockIntervalParam: "10s"}
	_, err := parent.prepareFreezeWindow(orch)
	require.ErrorIs(t, err, ErrShardConfMismatch, "a different cadence under an unauthenticated configuration is refused")
}

func TestPrepareFreezeWindowSurvivesPersistenceThroughCooldown(t *testing.T) {
	const p, window = 100, 30
	zero, body := make([]byte, 32), bytes.Repeat([]byte{1}, 32)
	auth := derivedAuthority{movingParentAuthority{}}
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "prepare", OrderedRound: p,
		ActivationRound: p + window + HandoffActivationMarginRounds, PredecessorBodyID: zero,
		NextBodyID: body, FrozenID: zero, SuccessorTRHash: zero}
	prepared, err := applyHandoffRecordWithWindow(initialControl(5), record.Bytes(), 5, 1, backoff.Moment{Round: p}, auth, nil, func() (uint64, error) { return window, nil })
	require.NoError(t, err)
	encoded, err := types.Cbor.Marshal(prepared)
	require.NoError(t, err)
	var restored handoffstate.ControlState
	require.NoError(t, types.Cbor.Unmarshal(encoded, &restored))
	require.Equal(t, prepared.Digest(), restored.Digest())
	require.False(t, PrepareLapsed(&restored, backoff.Moment{Round: p + window}))
	require.True(t, PrepareLapsed(&restored, backoff.Moment{Round: p + window + 1}))
	changed := restored
	changed.PrepareFreezeRounds++
	require.NotEqual(t, prepared.Digest(), changed.Digest(), "the root authenticates the fixed window")

	vr := rootregistry.GenesisRootState(1, 4)
	vr, err = vr.ApplyPrepare(1, 0, 1000)
	require.NoError(t, err)
	for _, round := range []uint64{p + 49, p + 2*window, p + 2*window + 1} {
		wantOpen := round > p+2*window
		attempt, ok, err := rootregistry.PlannedAttempt(&restored, backoff.Moment{Round: round})
		require.NoError(t, err)
		require.Equal(t, wantOpen, ok, "VR's planner, round %d", round)
		vr, err = vr.EndBlockAt(1, backoff.Moment{Round: round}, 1000+round, rootregistry.ControlOf(&restored), 4)
		require.NoError(t, err)
		require.Equal(t, attempt, vr.Backoff.Attempt, "VR's attempt bookkeeping, round %d", round)
	}

	retry := record
	retry.Attempt = 1
	retry.OrderedRound = p + 2*window
	retry.ActivationRound = retry.OrderedRound + PrepareActivationFloorRounds
	// A later Prepare can have a different configured cadence, but until then
	// the old window still determines the previous attempt's cooldown.
	_, err = applyHandoffRecord(&restored, retry.Bytes(), 5, 1, retry.OrderedRound, auth, nil)
	require.ErrorContains(t, err, "cooldown")
	retry.OrderedRound++
	retry.ActivationRound++
	next, err := applyHandoffRecord(&restored, retry.Bytes(), 5, 1, retry.OrderedRound, auth, nil)
	require.NoError(t, err)
	require.Zero(t, next.PrepareFreezeRounds, "the next attempt uses the default window")
}
