package consensus

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

// roundLengthOrchestration has one shard configuration per element, all of them installed at every round up to laterFrom.
type roundLengthOrchestration struct {
	Orchestration
	genesis, later []string // the configured lengths, "" for none
	laterFrom      uint64
}

func (o roundLengthOrchestration) ShardConfigs(round uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	lengths := o.genesis
	if o.laterFrom != 0 && round >= o.laterFrom {
		lengths = o.later
	}
	confs := map[types.PartitionShardID]*types.PartitionDescriptionRecord{}
	for i, length := range lengths {
		conf := &types.PartitionDescriptionRecord{PartitionID: types.PartitionID(i + 1)}
		if length != "" {
			conf.PartitionParams = map[string]string{certification.RootRoundLengthParam: length}
		}
		confs[types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}] = conf
	}
	return confs, nil
}

func TestNetworkParameters(t *testing.T) {
	const t2 = 18 * time.Second
	for name, tc := range map[string]struct {
		orchestration roundLengthOrchestration
		round, short  time.Duration
		t2Rounds      uint64
		refused       string
	}{
		"not configured":         {roundLengthOrchestration{genesis: []string{"", ""}}, 450 * time.Millisecond, 0, 41, ""},
		"configured":             {roundLengthOrchestration{genesis: []string{"", "800ms"}}, 800 * time.Millisecond, 500 * time.Millisecond, 23, ""},
		"a second":               {roundLengthOrchestration{genesis: []string{"1s"}}, time.Second, 625 * time.Millisecond, 19, ""},
		"later one has no say":   {roundLengthOrchestration{genesis: []string{"800ms"}, later: []string{"1s"}, laterFrom: 100}, 800 * time.Millisecond, 500 * time.Millisecond, 23, ""},
		"two different lengths":  {roundLengthOrchestration{genesis: []string{"800ms", "1s"}}, 0, 0, 0, "root round lengths"},
		"too short":              {roundLengthOrchestration{genesis: []string{"99ms"}}, 0, 0, 0, "root round length"},
		"half the local timeout": {roundLengthOrchestration{genesis: []string{"1500ms"}}, 0, 0, 0, "root round length"},
		"not a duration":         {roundLengthOrchestration{genesis: []string{"800"}}, 0, 0, 0, certification.RootRoundLengthParam},
		"negative":               {roundLengthOrchestration{genesis: []string{"-1s"}}, 0, 0, 0, "must be positive"},
	} {
		t.Run(name, func(t *testing.T) {
			given := *NewConsensusParams()
			params, short, err := networkParameters(given, tc.orchestration)
			if tc.refused != "" {
				require.ErrorContains(t, err, tc.refused)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.round, params.BlockRate/2)
			require.Equal(t, tc.short, short)
			require.Equal(t, tc.t2Rounds, t2TimeoutToRootRounds(t2, params.BlockRate/2))
			require.EqualValues(t, BlockRate*time.Millisecond, given.BlockRate, "the caller's parameters are left alone")
		})
	}
}

// Four roots with the same genesis configuration and two different local paces count T2 in the same rounds.
func TestLocalPaceDoesNotChangeT2(t *testing.T) {
	var n int
	cms, _ := createConsensusManagersWithPDR(t, 4, nil, func(*types.RootTrustBaseV1) []Option {
		if n++; n%2 == 0 {
			return nil
		}
		return []Option{WithTargetBlockInterval(200 * time.Millisecond)}
	}, nil, func(conf *types.PartitionDescriptionRecord) {
		conf.PartitionParams = map[string]string{certification.RootRoundLengthParam: "400ms"}
	})
	paces := map[time.Duration]time.Duration{}
	for _, cm := range cms {
		paces[cm.pacemaker.minRoundLen] = cm.pacemaker.shortRoundLen
		require.EqualValues(t, 800*time.Millisecond, cm.params.BlockRate)
		require.EqualValues(t, 800*time.Millisecond, cm.irReqVerifier.params.BlockRate)
		require.EqualValues(t, 800*time.Millisecond, cm.t2Timeouts.blockRate)
	}
	require.Equal(t, map[time.Duration]time.Duration{200 * time.Millisecond: 0, 400 * time.Millisecond: 250 * time.Millisecond}, paces)
}

func TestShardRootBlockRate(t *testing.T) {
	conf := &types.PartitionDescriptionRecord{}
	rate, err := ShardRootBlockRate(conf)
	require.NoError(t, err)
	require.Equal(t, 900*time.Millisecond, rate)
	conf.PartitionParams = map[string]string{certification.RootRoundLengthParam: "800ms"}
	rate, err = ShardRootBlockRate(conf)
	require.NoError(t, err)
	require.Equal(t, time.Second, rate)
	conf.PartitionParams[certification.RootRoundLengthParam] = "0"
	_, err = ShardRootBlockRate(conf)
	require.Error(t, err)
}

func TestPacemakerShortenRound(t *testing.T) {
	const round, short, timeout = 2 * time.Second, 500 * time.Millisecond, 4 * time.Second
	// matures starts a round, calls act in it and returns how long the round took to mature
	matures := func(t *testing.T, short time.Duration, act func(*Pacemaker)) (*Pacemaker, time.Time, time.Duration) {
		pm, err := NewPacemaker(round, timeout, observability.Default(t))
		require.NoError(t, err)
		pm.shortRoundLen = short
		pm.ShortenRound() // before the first round: nothing to shorten
		start := time.Now()
		pm.Reset(context.Background(), 6, nil, nil)
		t.Cleanup(pm.Stop)
		act(pm)
		require.Equal(t, pmsRoundMatured, <-pm.StatusEvents())
		return pm, start, time.Since(start)
	}
	t.Run("no request", func(t *testing.T) {
		_, _, took := matures(t, short, func(*Pacemaker) {})
		require.GreaterOrEqual(t, took, round)
	})
	t.Run("not enabled", func(t *testing.T) {
		_, _, took := matures(t, 0, (*Pacemaker).ShortenRound)
		require.GreaterOrEqual(t, took, round)
	})
	t.Run("request at the start keeps the short length and the timeout", func(t *testing.T) {
		pm, start, took := matures(t, short, func(pm *Pacemaker) { pm.ShortenRound(); pm.ShortenRound() })
		require.GreaterOrEqual(t, took, short)
		require.Less(t, took, round)
		require.Equal(t, pmsRoundTimeout, <-pm.StatusEvents())
		require.GreaterOrEqual(t, time.Since(start), timeout-50*time.Millisecond)
	})
	t.Run("request after the short length ends the round at once", func(t *testing.T) {
		_, _, took := matures(t, short, func(pm *Pacemaker) { time.Sleep(2 * short); pm.ShortenRound() })
		require.GreaterOrEqual(t, took, 2*short)
		require.Less(t, took, round)
	})
	t.Run("the next round has its full length", func(t *testing.T) {
		pm, _, _ := matures(t, short, (*Pacemaker).ShortenRound)
		start := time.Now()
		qc, err := newQuorumCertificate(t, NewDummyVoteInfo(7, []byte{1}), nil)
		require.NoError(t, err)
		require.True(t, pm.AdvanceRoundQC(context.Background(), qc))
		for e := range pm.StatusEvents() {
			if e == pmsRoundMatured {
				break
			}
		}
		require.GreaterOrEqual(t, time.Since(start), round)
	})
}

func TestRequestInFlight(t *testing.T) {
	cms, _ := createConsensusManagersWithPDR(t, 1, nil, nil, nil, nil)
	x := cms[0]
	genesis, err := x.blockStore().Block(drctypes.GenesisRootRound)
	require.NoError(t, err)
	request := &drctypes.Payload{Requests: []*drctypes.IRChangeReq{{}}}
	qcOf := func(round uint64) *drctypes.QuorumCert {
		return &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: round}}
	}
	require.False(t, x.requestInFlight(genesis.BlockData), "a committed block has nothing to wait for")
	require.False(t, x.requestInFlight(nil))
	require.False(t, x.requestInFlight(&drctypes.BlockData{Round: 2, Payload: &drctypes.Payload{}, Qc: qcOf(1)}))
	require.True(t, x.requestInFlight(&drctypes.BlockData{Round: 2, Payload: request, Qc: qcOf(1)}))
	require.False(t, x.requestInFlight(&drctypes.BlockData{Round: 9, Payload: &drctypes.Payload{}, Qc: qcOf(8)}), "an unknown parent is no reason")
}
