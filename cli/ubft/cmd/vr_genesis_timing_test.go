package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

func timedConf(params map[string]string) *types.PartitionDescriptionRecord {
	return &types.PartitionDescriptionRecord{PartitionID: 8, PartitionTypeID: epochtrust.EVMPartitionTypeID, T2Timeout: 18 * time.Second, EpochStart: 1, PartitionParams: params}
}

var completeTiming = map[string]string{certification.RootRoundLengthParam: "800ms", certification.MinCertifiedBlockIntervalParam: "10s"}

func TestVRGenesisTimingIsTheShardConfigurations(t *testing.T) {
	record := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000, Version: vrschema.ParametersVersion}
	read := func(conf *types.PartitionDescriptionRecord, p vrschema.Parameters) (*vrTiming, vrStorage, error) {
		words, err := p.Words()
		require.NoError(t, err)
		registry, want := vrStorage{}, vrStorage{}
		for i, slot := range vrschema.ParametersSlots() {
			registry.set(slot, words[i])
		}
		timing, err := vrGenesisTiming(conf, registry, want)
		return timing, want, err
	}
	timing, want, err := read(timedConf(completeTiming), record)
	require.NoError(t, err)
	require.Equal(t, &vrTiming{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}, timing)
	require.Len(t, want, 2, "the slots are part of the storage expected")

	none, want, err := read(timedConf(nil), vrschema.Parameters{})
	require.NoError(t, err, "a registry without a record")
	require.Nil(t, none)
	require.Empty(t, want)

	for name, change := range map[string]func(*vrschema.Parameters){
		"root round":     func(p *vrschema.Parameters) { p.RootRound++ },
		"early end":      func(p *vrschema.Parameters) { p.EarlyEnd-- },
		"block interval": func(p *vrschema.Parameters) { p.BlockInterval = 9_000 },
		"T2":             func(p *vrschema.Parameters) { p.T2++ },
		"a change":       func(p *vrschema.Parameters) { p.ChangeID = 1 },
		"version":        func(p *vrschema.Parameters) { p.Version = 2 },
	} {
		p := record
		change(&p)
		_, _, err := read(timedConf(completeTiming), p)
		require.ErrorIs(t, err, ErrVRGenesis, name)
	}
	_, _, err = read(timedConf(map[string]string{certification.MinCertifiedBlockIntervalParam: "10s"}), record)
	require.ErrorIs(t, err, ErrVRGenesis, "a configuration without a round length")
}

func TestVRPlanTakesTheTimingOfTheShardConfiguration(t *testing.T) {
	timing, err := vrPlanTiming(timedConf(completeTiming), true)
	require.NoError(t, err)
	require.Equal(t, &vrTiming{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}, timing)
	raw, err := json.Marshal(vrGenesisInput{Timing: timing})
	require.NoError(t, err)
	require.Contains(t, string(raw), `"timing":{"rootRound":800,"earlyEnd":500,"blockInterval":10000,"t2":18000}`, "the names the contracts read")

	for name, params := range map[string]map[string]string{
		"nothing": nil, "no interval": {certification.RootRoundLengthParam: "800ms"}, "no round": {certification.MinCertifiedBlockIntervalParam: "10s"},
	} {
		_, err = vrPlanTiming(timedConf(params), true)
		require.ErrorIs(t, err, ErrVRGenesis, "a governed genesis has a record: %s", name)
		timing, err = vrPlanTiming(timedConf(params), false)
		require.NoError(t, err, name)
		require.Nil(t, timing, name)
	}
	_, err = vrPlanTiming(timedConf(map[string]string{certification.RootRoundLengthParam: "800ms", certification.MinCertifiedBlockIntervalParam: "18s"}), true)
	require.ErrorIs(t, err, ErrVRGenesis, "values the registry would refuse")
}

// Contracts that ignore the timing of the input leave the registry without a record.
func TestVRGenesisTimingIsTheInputs(t *testing.T) {
	record := vrTiming{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}
	other := record
	other.T2++
	require.NoError(t, checkPlannedTiming(nil, nil))
	require.NoError(t, checkPlannedTiming(&record, &vrTiming{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}))
	require.ErrorContains(t, checkPlannedTiming(&record, nil), "has no timing record")
	require.ErrorContains(t, checkPlannedTiming(nil, &record), "the input has none")
	require.ErrorIs(t, checkPlannedTiming(&record, &other), ErrVRGenesis)

	v := vrFixtureInput(t)
	v.input.Timing = &record
	_, err := vrVerify(v)
	require.ErrorContains(t, err, "not the plan", "an input with values that the configuration does not have")
}

func TestVRVerifyRefusesAnotherTimingRecord(t *testing.T) {
	v := vrFixtureInput(t)
	var genesis map[string]any
	require.NoError(t, json.Unmarshal(v.genesis, &genesis))
	words, err := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000, Version: vrschema.ParametersVersion}.Words()
	require.NoError(t, err)
	slots := genesis["alloc"].(map[string]any)[lowerHex(vrschema.ValidatorRegistry[:])].(map[string]any)["storage"].(map[string]any)
	for i, slot := range vrschema.ParametersSlots() {
		slots[lowerHex(slot[:])] = lowerHex(words[i][:])
	}
	v.genesis, err = json.Marshal(genesis)
	require.NoError(t, err)
	_, err = vrVerify(v)
	require.ErrorIs(t, err, ErrVRGenesis)
	require.ErrorContains(t, err, "timing record", "the configuration sets no timing values")
}

func TestRootStartRefusesAnotherTimingRecord(t *testing.T) {
	conf, err := readShardConf(vrTestdata(t, "full-shard-conf.json"))
	require.NoError(t, err)
	conf.T2Timeout = 18 * time.Second
	for k, v := range completeTiming {
		conf.PartitionParams[k] = v
	}
	var deployment vrRootDeployment
	require.NoError(t, vrStrictJSON(vrTestdata(t, "vr-deployment.json"), &deployment))
	load := func(timing *vrTiming) error {
		deployment.Timing = timing
		raw, err := json.Marshal(deployment)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "vr-deployment.json")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		_, _, err = loadVRRootDeployment(path, deployment.RootNetwork, []*types.PartitionDescriptionRecord{conf})
		return err
	}
	require.NoError(t, load(nil))
	require.NoError(t, load(&vrTiming{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}))
	require.ErrorContains(t, load(&vrTiming{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 17_000}), "differs from the EVM shard configuration")
}

func TestGenesisShardsStartWithTheNetwork(t *testing.T) {
	evm := timedConf(completeTiming)
	other := func(start uint64) *types.PartitionDescriptionRecord {
		return &types.PartitionDescriptionRecord{PartitionID: 9, PartitionTypeID: 9, T2Timeout: 5 * time.Second, EpochStart: start}
	}
	check := func(confs ...*types.PartitionDescriptionRecord) error { return storage.CheckGenesisShards(confs) }
	require.NoError(t, check(evm, other(2)))
	require.ErrorIs(t, check(evm, other(3)), storage.ErrNetworkProfile)
	require.ErrorIs(t, loadShardConfs(nil, true, []*types.PartitionDescriptionRecord{evm, other(3)}), storage.ErrNetworkProfile, "a root does not start")
	require.NoError(t, check(timedConf(nil), other(3)), "a network without a round length starts shards as before")
}

// Every genesis shard must fit the values of the network, and an accepted one starts, also where the build interval is zero.
func TestGenesisShardsFitTheTiming(t *testing.T) {
	evm := timedConf(completeTiming)
	for _, round := range []string{"", "160ms", "800ms"} {
		for t2 := 2 * time.Second; t2 <= 6*time.Second; t2 += 100 * time.Millisecond {
			conf := &types.PartitionDescriptionRecord{PartitionID: 9, PartitionTypeID: 9, T2Timeout: t2,
				PartitionParams: map[string]string{certification.MinCertifiedBlockIntervalParam: "1s"}}
			if round != "" {
				conf.PartitionParams[certification.RootRoundLengthParam] = round
			}
			if round == "160ms" {
				evm.PartitionParams = map[string]string{certification.RootRoundLengthParam: round, certification.MinCertifiedBlockIntervalParam: "6s"}
			} else {
				evm.PartitionParams = completeTiming
			}
			err := storage.CheckGenesisShards([]*types.PartitionDescriptionRecord{evm, conf})
			require.Equal(t, round == "160ms" && t2 >= 2_500*time.Millisecond || t2 > 4_000*time.Millisecond, err == nil, "round %s, T2 %s: %v", round, t2, err)
			if err != nil {
				require.ErrorIs(t, loadShardConfs(nil, true, []*types.PartitionDescriptionRecord{evm, conf}), storage.ErrNetworkProfile, "a root does not start")
				continue
			}
			own, err := certification.PaceOf(conf)
			require.NoError(t, err)
			rate := consensus.ShardRootBlockRate(own)
			require.NoError(t, shardnode.CheckBlockInterval(time.Second, t2, rate))
			require.NoError(t, shardnode.CheckCertifiedBlockInterval(time.Second, 0, t2, rate))
		}
	}
}
