package registry

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

func timing(t *testing.T, rootRound, earlyEnd, blockInterval, t2 uint64) certification.Pace {
	t.Helper()
	p, err := certification.PaceOfMillis(rootRound, earlyEnd, blockInterval, t2)
	require.NoError(t, err)
	require.NoError(t, p.Check())
	return p
}

func setParameters(t *testing.T, version, rootRound, earlyEnd, blockInterval, t2 uint64) []byte {
	t.Helper()
	payload, err := EncodeChange(KindSetParameters, version, rootRound, earlyEnd, blockInterval, t2)
	require.NoError(t, err)
	return payload
}

// stagedState is a state with a staged primary whose Prepare was at time 1,010.
func stagedState() RootState {
	s := GenesisRootState(2, 4)
	s.PrepareUCTime = 1_010
	s.StagedBody, s.StagedResult = [32]byte{1}, vrword.Word{2}
	return s
}

// The encoding of a state is consensus data. Without a timing record it is what it was before there were any.
func TestRootStateEncodingWithTiming(t *testing.T) {
	genesis, next := timing(t, 800, 500, 10_000, 18_000), timing(t, 1_000, 600, 8_000, 18_000)
	plain := stagedState()
	require.Equal(t, plain, plain.StageTiming(nil, genesis), "a result without a record writes nothing")
	require.Equal(t, plain, plain.ResolveTiming(false))
	raw, err := plain.Encode()
	require.NoError(t, err)
	require.EqualValues(t, 2, encodedVersion(t, raw))

	staged := plain.StageTiming(&next, genesis)
	acknowledged := staged
	acknowledged.StagedBody, acknowledged.StagedResult = [32]byte{}, vrword.Word{}
	acknowledged = acknowledged.ResolveTiming(false)
	prepared := acknowledged
	prepared.PrepareSeconds = 24
	for name, s := range map[string]RootState{"staged": staged, "acknowledged": acknowledged, "with a window": prepared} {
		raw, err := s.Encode()
		require.NoError(t, err, name)
		require.EqualValues(t, 4, encodedVersion(t, raw), name)
		back, err := DecodeRootState(raw)
		require.NoError(t, err, name)
		require.Equal(t, s.Timing, back.Timing, name)
		require.Equal(t, s.PrecedingTiming, back.PrecedingTiming, name)
		require.Equal(t, s.StagedTiming, back.StagedTiming, name)
		require.Equal(t, s.PrepareSeconds, back.PrepareSeconds, name)
		again, err := back.Encode()
		require.NoError(t, err, name)
		require.Equal(t, raw, again, name)
	}
	digest, err := prepared.Digest()
	require.NoError(t, err)
	require.Equal(t, "b630d33d92a6f5406397c4d7a654589e558cd0965dc2912df9801941dd0a4c75", hex.EncodeToString(digest[:]))
	other := prepared
	other.PrepareSeconds++
	otherDigest, err := other.Digest()
	require.NoError(t, err)
	require.NotEqual(t, digest, otherDigest)
}

func encodedVersion(t *testing.T, raw []byte) uint64 {
	t.Helper()
	var fields []any
	require.NoError(t, types.Cbor.Unmarshal(raw, &fields))
	v, ok := fields[1].(uint64)
	require.True(t, ok)
	return v
}

func TestRootStateRefusesTimingThatBelongsToNothing(t *testing.T) {
	first, next := timing(t, 800, 500, 10_000, 18_000), timing(t, 1_000, 600, 8_000, 18_000)
	broken := next
	broken.RootRound = 0
	for name, change := range map[string]func(*RootState){
		"a preceding record alone":         func(s *RootState) { s.PrecedingTiming = &first },
		"a staged record alone":            func(s *RootState) { s.StagedTiming = &next },
		"a staged record without a result": func(s *RootState) { *s = GenesisRootState(2, 4); s.Timing, s.StagedTiming = &first, &next },
		"a window without a Prepare":       func(s *RootState) { s.Timing, s.PrepareSeconds, s.PrepareUCTime = &first, 30, 0 },
		"a record outside the relations":   func(s *RootState) { s.Timing = &broken },
	} {
		s := stagedState()
		change(&s)
		_, err := s.Encode()
		require.ErrorIs(t, err, ErrRootState, name)
	}

	// a wrapper without content, and a wrapper in a wrapper, are not canonical
	base, err := stagedState().Encode()
	require.NoError(t, err)
	empty, err := types.Cbor.Marshal(rootStateWireV4{Domain: rootStateDomain, Version: 4, State: base, Timing: []uint64{}, Preceding: []uint64{}, Staged: []uint64{}})
	require.NoError(t, err)
	_, err = DecodeRootState(empty)
	require.ErrorIs(t, err, ErrRootState)
	nested, err := types.Cbor.Marshal(rootStateWireV4{Domain: rootStateDomain, Version: 4, State: empty, Timing: first.Millis(), Preceding: []uint64{}, Staged: []uint64{}})
	require.NoError(t, err)
	_, err = DecodeRootState(nested)
	require.ErrorIs(t, err, ErrRootState)
}

func TestTimingRecordLifecycle(t *testing.T) {
	genesis, a, b := timing(t, 800, 500, 10_000, 18_000), timing(t, 800, 500, 8_000, 18_000), timing(t, 1_000, 600, 8_000, 18_000)
	s := stagedState().StageTiming(&a, genesis)
	require.Equal(t, genesis, *s.Timing, "the genesis values are written down as the record in force")

	returned := s.ResolveTiming(true)
	require.Equal(t, genesis, *returned.Timing, "a return keeps the old record")
	require.Nil(t, returned.PrecedingTiming)
	require.Nil(t, returned.StagedTiming)

	s = s.ResolveTiming(false)
	require.Equal(t, a, *s.Timing)
	require.Equal(t, genesis, *s.PrecedingTiming)
	require.Nil(t, s.StagedTiming)

	// a result without a record leaves both
	require.Equal(t, s, s.StageTiming(nil, a).ResolveTiming(false))

	s = s.StageTiming(&b, a).ResolveTiming(false)
	require.Equal(t, b, *s.Timing)
	require.Equal(t, a, *s.PrecedingTiming)

	s.PrepareUCTime, s.PrepareSeconds = 5, 30
	next, err := s.EndBlock(2, backoff.Moment{Round: 100}, backoff.ControlState{Kind: backoff.CtlAborted}, 4)
	require.NoError(t, err)
	require.NotEqual(t, s.Backoff.Attempt, next.Backoff.Attempt)
	require.Zero(t, next.PrepareSeconds, "the window goes with the attempt")
	require.Equal(t, b, *next.Timing)
}

func TestCheckTiming(t *testing.T) {
	genesis := timing(t, 800, 500, 10_000, 18_000)
	aggregator := func(interval string, t2 time.Duration) map[ShardKey]*types.PartitionDescriptionRecord {
		conf := &types.PartitionDescriptionRecord{PartitionID: 9, PartitionTypeID: 9, T2Timeout: t2}
		if interval != "" {
			conf.PartitionParams = map[string]string{certification.MinCertifiedBlockIntervalParam: interval}
		}
		// the EVM shard's own configuration keeps its genesis values, whatever the record in force
		evm := &types.PartitionDescriptionRecord{PartitionID: 8, PartitionTypeID: epochtrust.EVMPartitionTypeID, T2Timeout: time.Second,
			PartitionParams: map[string]string{certification.MinCertifiedBlockIntervalParam: "10s"}}
		return map[ShardKey]*types.PartitionDescriptionRecord{{Partition: 9}: conf, {Partition: 8}: evm}
	}
	for _, tc := range []struct {
		name               string
		current, preceding certification.Pace
		record             [4]uint64
		installed          map[ShardKey]*types.PartitionDescriptionRecord
		ok                 bool
	}{
		{"a permitted step", genesis, genesis, [4]uint64{1_000, 600, 8_000, 18_000}, nil, true},
		{"the record in force again", genesis, genesis, [4]uint64{800, 500, 10_000, 18_000}, nil, true},
		{"too large a step", genesis, genesis, [4]uint64{800, 500, 1_000, 5_000}, nil, false},
		{"rounds of 250 ms", genesis, genesis, [4]uint64{250, 250, 10_000, 18_000}, nil, true},
		{"early end at the least", genesis, genesis, [4]uint64{800, 100, 10_000, 18_000}, nil, true},
		{"early end below the least", genesis, genesis, [4]uint64{800, 99, 10_000, 18_000}, nil, false},
		{"T2 at its limit", genesis, genesis, [4]uint64{800, 500, 10_000, 120_000}, nil, true},
		{"T2 above its limit", genesis, genesis, [4]uint64{800, 500, 10_000, 120_001}, nil, false},
		{"the preceding record is above the limit", genesis, timing(t, 800, 500, 10_000, 120_001), [4]uint64{800, 500, 10_000, 120_001}, nil, true},
		{"the longest interval", timing(t, 1_499, 500, 20_000, 120_000), genesis, [4]uint64{1_499, 500, 59_000, 120_000}, nil, true},
		{"an interval of a minute", timing(t, 1_499, 500, 20_000, 120_000), genesis, [4]uint64{1_499, 500, 60_000, 120_000}, nil, false},
		{"another shard without an interval", genesis, genesis, [4]uint64{800, 800, 10_000, 18_000}, aggregator("", time.Second), true},
		{"another shard fits", genesis, genesis, [4]uint64{800, 600, 10_000, 18_000}, aggregator("1s", 4401*time.Millisecond), true},
		{"another shard doesn't fit", genesis, genesis, [4]uint64{800, 600, 10_000, 18_000}, aggregator("1s", 4400*time.Millisecond), false},
		{"another shard's interval can't be read", genesis, genesis, [4]uint64{800, 600, 10_000, 18_000}, aggregator("soon", 18*time.Second), false},
		{"no values in force", certification.Pace{}, certification.Pace{}, [4]uint64{800, 500, 10_000, 18_000}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record, err := TimingRecord(setParameters(t, ParametersVersion, tc.record[0], tc.record[1], tc.record[2], tc.record[3]))
			require.NoError(t, err)
			err = FoldInput{Installed: tc.installed, Timing: Timing{Current: tc.current, Preceding: tc.preceding}}.CheckTiming(record)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrTiming)
			}
		})
	}
	_, err := TimingRecord(setParameters(t, 2, 800, 500, 10_000, 18_000))
	require.ErrorIs(t, err, ErrTiming, "another version")
	_, err = TimingRecord(setParameters(t, ParametersVersion, 800, 500, 10_000, 1<<31))
	require.Error(t, err)
}

// A new or changed shard must fit the values in force and those before them.
func TestCheckShardTiming(t *testing.T) {
	short, long := timing(t, 800, 500, 10_000, 18_000), timing(t, 800, 600, 10_000, 18_000) // with 1 s they need 4,001 and 4,401 ms
	shard := func(interval string, t2 time.Duration) *types.PartitionDescriptionRecord {
		return &types.PartitionDescriptionRecord{PartitionID: 9, PartitionTypeID: 9, T2Timeout: t2,
			PartitionParams: map[string]string{certification.MinCertifiedBlockIntervalParam: interval}}
	}
	fits := func(current, preceding certification.Pace, conf *types.PartitionDescriptionRecord) bool {
		return FoldInput{Timing: Timing{Current: current, Preceding: preceding}}.CheckShardTiming(conf) == nil
	}
	tight, wide := shard("1s", 4_300*time.Millisecond), shard("1s", 4_500*time.Millisecond)
	require.True(t, fits(short, short, tight))
	require.False(t, fits(long, short, tight), "the record in force")
	require.False(t, fits(short, long, tight), "the record before it")
	require.True(t, fits(short, long, wide))
	require.True(t, fits(long, short, wide))
	require.True(t, fits(long, long, &types.PartitionDescriptionRecord{T2Timeout: time.Second}), "a shard without an interval")
	require.False(t, fits(short, short, shard("soon", time.Minute)))
	require.True(t, fits(certification.Pace{}, certification.Pace{}, shard("1s", time.Millisecond)), "a network without a round length")

	// A shard of a fast network fits its values with 2,700 ms, but its nodes start with the round length of their own configuration: 160 ms, 800 ms
	// or the fixed rate.
	fast := timing(t, 160, 100, 1_000, 5_000)
	conf := shard("1s", 3*time.Second)
	require.False(t, fits(fast, fast, conf))
	conf.PartitionParams[certification.RootRoundLengthParam] = "800ms"
	require.False(t, fits(fast, fast, conf))
	conf.PartitionParams[certification.RootRoundLengthParam] = "160ms"
	require.True(t, fits(fast, fast, conf))
}

func TestSetParametersIsAloneInItsList(t *testing.T) {
	record := RegistryChange{ID: 5, Kind: uint64(KindSetParameters), Payload: setParameters(t, ParametersVersion, 800, 500, 8_000, 18_000)}
	removal, err := EncodeChange(KindForceRemove, uint64(3))
	require.NoError(t, err)
	other := RegistryChange{ID: 6, Kind: uint64(KindForceRemove), Payload: removal}
	require.NoError(t, CheckRegistryBounds([]RegistryChange{record}))
	require.NoError(t, CheckRegistryBounds([]RegistryChange{other}))
	require.Error(t, CheckRegistryBounds([]RegistryChange{record, other}))
	other.ID = 4
	require.Error(t, CheckRegistryBounds([]RegistryChange{other, record}))
	record.Kind = uint64(KindSetStakeValues) + 1
	require.Error(t, CheckRegistryBounds([]RegistryChange{record}))
}

func TestAcceptedTiming(t *testing.T) {
	record := RegistryChange{ID: 5, Kind: uint64(KindSetParameters), Payload: setParameters(t, ParametersVersion, 800, 500, 8_000, 18_000)}
	got, err := AcceptedTiming([]RegistryChange{record})
	require.NoError(t, err)
	require.Equal(t, timing(t, 800, 500, 8_000, 18_000), *got)
	record.Verdict = uint64(VerdictInvalid)
	got, err = AcceptedTiming([]RegistryChange{record, {ID: 6, Kind: uint64(KindForceRemove)}})
	require.NoError(t, err)
	require.Nil(t, got)
	record.Verdict, record.Payload = uint64(VerdictAccepted), nil
	_, err = AcceptedTiming([]RegistryChange{record})
	require.Error(t, err)
}
