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
		{"longest interval", math.MaxInt64 / 3, math.MaxInt64, 24},
		{"most rounds", math.MaxInt64 / 3, time.Nanosecond, 0},
		{"zero nominal", time.Second, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := prepareFreezeRounds(3*tc.interval, tc.nominal)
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
		require.Contains(t, []uint64{round, rctypes.GenesisRootRound + 1}, at)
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

// The pace of a network is that of its EVM shard. Every parent gets the values of the genesis: a later configuration has no say.
func TestPaceAt(t *testing.T) {
	conf := func(partition types.PartitionID, kind types.PartitionTypeID, t2 time.Duration, params map[string]string) *types.PartitionDescriptionRecord {
		return &types.PartitionDescriptionRecord{PartitionID: partition, PartitionTypeID: kind, T2Timeout: t2, PartitionParams: params}
	}
	pace := func(genesis ...*types.PartitionDescriptionRecord) (certification.Pace, error) {
		var got []certification.Pace
		for _, state := range []*handoffstate.ControlState{nil, initialControl(5)} {
			p, err := PaceAt(mockOrchestration{shardConfigs: func(at uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
				require.EqualValues(t, rctypes.GenesisRootRound+1, at)
				configs := map[types.PartitionShardID]*types.PartitionDescriptionRecord{}
				for _, c := range genesis {
					configs[types.PartitionShardID{PartitionID: c.PartitionID, ShardID: c.ShardID.Key()}] = c
				}
				return configs, nil
			}}, state)
			if err != nil {
				return p, err
			}
			got = append(got, p)
		}
		require.Equal(t, got[0], got[1])
		return got[0], nil
	}
	evm := map[string]string{certification.RootRoundLengthParam: "800ms", certification.MinCertifiedBlockIntervalParam: "8s"}
	got, err := pace(conf(1, EVMPartitionTypeID+1, 5*time.Second, nil), conf(8, EVMPartitionTypeID, 18*time.Second, evm))
	require.NoError(t, err)
	require.Equal(t, certification.Pace{RootRound: 800 * time.Millisecond, EarlyEnd: 500 * time.Millisecond, T2: 18 * time.Second,
		BlockInterval: 8 * time.Second, PrepareWindow: 24 * time.Second}, got)
	got, err = pace(conf(8, EVMPartitionTypeID, 5*time.Second, nil))
	require.NoError(t, err)
	require.Equal(t, certification.Pace{T2: 5 * time.Second}, got)
	_, err = pace(conf(1, EVMPartitionTypeID+1, 5*time.Second, map[string]string{certification.RootRoundLengthParam: "1s"}), conf(8, EVMPartitionTypeID, 18*time.Second, evm))
	require.ErrorIs(t, err, ErrNetworkProfile)

	// an EVM shard without a length of its own follows the one another shard sets, also in the window
	delete(evm, certification.RootRoundLengthParam)
	aggregator := conf(1, EVMPartitionTypeID+1, 5*time.Second, map[string]string{certification.RootRoundLengthParam: "800ms"})
	got, err = pace(aggregator, conf(8, EVMPartitionTypeID, 18*time.Second, evm))
	require.NoError(t, err)
	require.Equal(t, certification.Pace{RootRound: 800 * time.Millisecond, EarlyEnd: 500 * time.Millisecond, T2: 18 * time.Second,
		BlockInterval: 8 * time.Second, PrepareWindow: 24 * time.Second}, got)
	rounds, err := PrepareFreezeRounds(got)
	require.NoError(t, err)
	require.EqualValues(t, 30, rounds)
}

// The check of a genesis counts the window in the rounds of the network, as execution does.
func TestValidatePrepareFreezeCadenceOfSeveralShards(t *testing.T) {
	genesis := func(interval, length string) []*types.PartitionDescriptionRecord {
		return []*types.PartitionDescriptionRecord{
			{PartitionID: 8, PartitionTypeID: EVMPartitionTypeID, PartitionParams: map[string]string{certification.MinCertifiedBlockIntervalParam: interval}},
			{PartitionID: 9, PartitionTypeID: EVMPartitionTypeID + 1, PartitionParams: map[string]string{certification.RootRoundLengthParam: length}},
		}
	}
	require.NoError(t, ValidatePrepareFreezeCadence(genesis("32s", "800ms")...))
	require.ErrorContains(t, ValidatePrepareFreezeCadence(genesis("40s", "800ms")...), "exceeds 120 rounds") // 120 rounds of 1 s, 150 of 800 ms
	require.NoError(t, ValidatePrepareFreezeCadence(genesis("40s", "800ms")[:1]...))
	require.NoError(t, ValidatePrepareFreezeCadence(genesis("45s", "1400ms")...)) // 135 rounds of 1 s, 97 of 1.4 s
	require.ErrorIs(t, ValidatePrepareFreezeCadence(append(genesis("8s", "800ms"), genesis("8s", "1s")[1])...), ErrNetworkProfile)
}

func TestPrepareWindowSeconds(t *testing.T) {
	for window, want := range map[time.Duration]uint64{0: 0, 1: 1, time.Second: 1, time.Second + 1: 2, 24 * time.Second: 24} {
		require.Equal(t, want, PrepareWindowSeconds(certification.Pace{PrepareWindow: window}), "%s", window)
	}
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
