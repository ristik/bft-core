package vrschema

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/internal/testutils/registryvectors"
	"github.com/unicitynetwork/bft-go-base/types"
)

type timingValues struct {
	RootRound     string `json:"rootRound"`
	EarlyEnd      string `json:"earlyEnd"`
	BlockInterval string `json:"blockInterval"`
	T2            string `json:"t2"`
}

func (v timingValues) millis(t *testing.T) (out [4]uint64) {
	t.Helper()
	for i, s := range []string{v.RootRound, v.EarlyEnd, v.BlockInterval, v.T2} {
		var err error
		out[i], err = strconv.ParseUint(s, 10, 64)
		require.NoError(t, err)
	}
	return out
}

func setParametersChange(t *testing.T, version uint64, v [4]uint64) rootregistry.RegistryChange {
	t.Helper()
	payload, err := rootregistry.EncodeChange(rootregistry.KindSetParameters, version, v[0], v[1], v[2], v[3])
	require.NoError(t, err)
	return rootregistry.RegistryChange{ID: 5, Kind: uint64(rootregistry.KindSetParameters), Payload: payload}
}

// The fold accepts exactly the steps of the shared vectors with a T2 within the limit of the roots.
func TestFoldOfSetParametersFollowsTheSharedSteps(t *testing.T) {
	var accepted, refused, outside int
	for _, v := range registryvectors.Read(t, filepath.Join(vectorDir, "pace.json"), "pace.step") {
		var in struct {
			From timingValues `json:"from"`
			To   timingValues `json:"to"`
		}
		var want struct {
			Broken certification.PaceRule `json:"broken"`
		}
		require.NoError(t, json.Unmarshal(v.Input, &in))
		require.NoError(t, json.Unmarshal(v.Expect, &want))
		f, to := in.From.millis(t), in.To.millis(t)
		from, err := certification.PaceOfMillis(f[0], f[1], f[2], f[3])
		if err != nil {
			continue // such a record is never in force
		}
		fold := rootregistry.FoldInput{Timing: rootregistry.Timing{Current: from, Preceding: from}}
		inRange := to[3] <= 120_000 || to == f
		verdict := rootregistry.VerdictInvalid
		switch {
		case want.Broken != certification.PaceHolds:
			refused++
		case !inRange:
			outside++
		default:
			accepted++
			verdict = rootregistry.VerdictAccepted
		}
		got, err := FoldVerdicts(fold, []rootregistry.RegistryChange{setParametersChange(t, 1, to)})
		require.NoError(t, err, v.Name)
		require.Equal(t, []uint8{verdict}, got, v.Name)

		if want.Broken == certification.PaceHolds && !inRange { // as the preceding record it is accepted
			record, err := certification.PaceOfMillis(to[0], to[1], to[2], to[3])
			require.NoError(t, err)
			fold.Timing.Preceding = record
			got, err = FoldVerdicts(fold, []rootregistry.RegistryChange{setParametersChange(t, 1, to)})
			require.NoError(t, err, v.Name)
			require.Equal(t, []uint8{rootregistry.VerdictAccepted}, got, v.Name)
		}
	}
	require.NotZero(t, accepted)
	require.NotZero(t, refused)
	require.NotZero(t, outside)
}

func TestFoldOfSetParametersRefusesWhatTheRegistryCannotBind(t *testing.T) {
	from, err := certification.PaceOfMillis(800, 500, 10_000, 18_000)
	require.NoError(t, err)
	in := rootregistry.FoldInput{Timing: rootregistry.Timing{Current: from, Preceding: from}}
	c := setParametersChange(t, 1, [4]uint64{800, 500, 8_000, 18_000})

	got, err := FoldVerdicts(in, []rootregistry.RegistryChange{setParametersChange(t, 2, [4]uint64{800, 500, 8_000, 18_000})})
	require.NoError(t, err)
	require.Equal(t, []uint8{rootregistry.VerdictInvalid}, got, "a version this release doesn't know")

	short := c
	short.Payload = c.Payload[:len(c.Payload)-32]
	_, err = FoldVerdicts(in, []rootregistry.RegistryChange{short})
	require.ErrorIs(t, err, ErrFoldList)

	second := c
	second.ID++
	_, err = FoldVerdicts(in, []rootregistry.RegistryChange{c, second})
	require.Error(t, err, "it is alone in its result")

	got, err = FoldVerdicts(rootregistry.FoldInput{}, []rootregistry.RegistryChange{c})
	require.NoError(t, err)
	require.Equal(t, []uint8{rootregistry.VerdictInvalid}, got, "without the values in force nothing is accepted")
}

// A new shard and a changed one fit the values in force and those before them. A network without a round length accepts them as before.
func TestFoldOfShardChangesFollowsTheTiming(t *testing.T) {
	short, err := certification.PaceOfMillis(800, 500, 10_000, 18_000)
	require.NoError(t, err)
	long, err := certification.PaceOfMillis(800, 600, 10_000, 18_000)
	require.NoError(t, err)

	agg := fxPDR(7, 3, 2, 0, 3)
	changed := fxPDR(7, 3, 3, 0, 3)
	changed.Validators = agg.Validators
	added := fxPDR(9, 3, 0, 20, 2)
	for _, pdr := range []*types.PartitionDescriptionRecord{changed, added} { // with an interval of 1 s: 4,001 ms at 500 ms and 4,401 ms at 600 ms
		pdr.PartitionParams = map[string]string{certification.MinCertifiedBlockIntervalParam: "1s"}
		pdr.T2Timeout = 4_300 * time.Millisecond
	}
	changes := []rootregistry.RegistryChange{
		{ID: 2, Kind: uint64(rootregistry.KindUpdatePartition), Payload: mustChange(rootregistry.KindUpdatePartition, uint64(7), agg.ShardID.Bytes(), pdrHash(agg), mustCBOR(changed))},
		{ID: 3, Kind: uint64(rootregistry.KindAddPartition), Payload: mustChange(rootregistry.KindAddPartition, mustCBOR(added), fxChangePoPs(3, added, 20))},
	}
	for name, tc := range map[string]struct {
		timing  rootregistry.Timing
		verdict uint8
	}{
		"both fit":                 {rootregistry.Timing{Current: short, Preceding: short}, rootregistry.VerdictAccepted},
		"too tight for the record": {rootregistry.Timing{Current: long, Preceding: short}, rootregistry.VerdictInvalid},
		"too tight for a way back": {rootregistry.Timing{Current: short, Preceding: long}, rootregistry.VerdictInvalid},
		"no values":                {rootregistry.Timing{}, rootregistry.VerdictAccepted},
	} {
		in := rootregistry.FoldInput{Network: fxRootNetwork, SuccessorRootEpoch: 6, PartitionCeiling: rootregistry.PartitionCeiling, Timing: tc.timing,
			Installed: map[rootregistry.ShardKey]*types.PartitionDescriptionRecord{{Partition: 7, Shard: string(agg.ShardID.Bytes())}: agg}}
		got, err := FoldVerdicts(in, changes)
		require.NoError(t, err, name)
		require.Equal(t, []uint8{tc.verdict, tc.verdict}, got, name)
	}
}
