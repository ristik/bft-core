package cmd

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestShardQualityFirstTimeoutKeepsGenesisInputRecord(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	for i := range f.Incumbent {
		// Governed staking identities are ordered, nonzero u64 values.
		id := make([]byte, 32)
		binary.BigEndian.PutUint64(id[24:], uint64(i+1))
		f.Incumbent[i].StakingID = id
	}
	a, err := qualityAssignment(f.Incumbent)
	require.NoError(t, err)
	rt, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: f.Old})
	require.NoError(t, err)
	h := &shardQualityHistory{
		profile: quality.TestProfile, genesis: f.ShardConf, genesisRoot: f.Old.GetEpoch(),
		genesisAssignment: a, genesisIDs: f.Incumbent, runtime: rt,
		assignments: make(map[uint64]quality.RecordContext), issuance: make(map[uint64]qualityIssuance),
	}
	state, err := quality.NewState(h.profile, h.genesisRoot, a)
	require.NoError(t, err)
	initial := quality.Record{Summary: state.Summary(f.ShardConf.Epoch, 0)}
	verify := func(trRound, sealRound uint64, current quality.Record) error {
		t.Helper()
		raw, err := quality.EncodePair(initial, current)
		require.NoError(t, err)
		pair, err := quality.DecodePair(raw)
		require.NoError(t, err)
		statHash := pair.StatHash()
		tr := &certification.TechnicalRecord{Round: trRound, Epoch: f.ShardConf.Epoch,
			Leader: f.Incumbent[0].EVMNodeID, StatHash: statHash[:], FeeHash: make([]byte, 32)}
		trHash, err := tr.Hash()
		require.NoError(t, err)
		// verify is called after native certificate authentication. Both
		// authorizations retain the genesis IR but commit their own TR.
		uc := &types.UnicityCertificate{
			InputRecord: &types.InputRecord{RoundNumber: 0, Epoch: f.ShardConf.Epoch}, TRHash: trHash,
			ShardTreeCertificate:   types.ShardTreeCertificate{Shard: f.ShardConf.ShardID},
			UnicityTreeCertificate: &types.UnicityTreeCertificate{Partition: f.ShardConf.PartitionID},
			UnicitySeal:            &types.UnicitySeal{NetworkID: f.ShardConf.NetworkID, Epoch: h.genesisRoot, RootChainRoundNumber: sealRound},
		}
		return h.verify(t.Context(), uc, tr, raw)
	}
	require.NoError(t, verify(1, 2, initial), "the initial TR carries the reset")
	require.NoError(t, state.ApplyOrdinary(quality.OrdinaryChild{ParentRound: 1, ChildRound: 2, ParentEpoch: h.genesisRoot, ChildEpoch: h.genesisRoot, Leader: 1, NextCollector: 2}))
	require.NoError(t, state.ApplyOrdinary(quality.OrdinaryChild{ParentRound: 2, ChildRound: 3, ParentEpoch: h.genesisRoot, ChildEpoch: h.genesisRoot,
		ParentOrdinary: true, Leader: 2, NextCollector: 3, ParentVoters: []uint64{1, 2, 3}}))
	require.NoError(t, state.ApplyEVMResolution(quality.Timeout, 1, 1))
	repeated := quality.Record{Summary: state.Summary(f.ShardConf.Epoch, 3)}
	require.EqualValues(t, 1, repeated.Summary.Samples)
	require.NoError(t, verify(2, 3, repeated), "the first timeout still certifies IR 0 but authorizes TR 2")
	require.ErrorIs(t, verify(2, 3, initial), quality.ErrMismatch, "a later TR cannot reissue the reset")
	require.ErrorIs(t, verify(1, 3, repeated), quality.ErrMismatch, "the initial TR cannot carry an ordinary observation")
}

func TestQualityIssuanceRequiresExactRotationAndReset(t *testing.T) {
	summary := quality.Summary{Profile: quality.TestProfile, RootEpoch: 1, ShardEpoch: 1, Rows: make([]quality.Row, 4)}
	for i := range summary.Rows {
		summary.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
	}
	initial := quality.Record{Summary: summary}
	last := initial
	last.Summary.ObservationRound = 7
	last.Counters[0] = 9
	pair := func(previous, current quality.Record) *quality.Pair {
		t.Helper()
		raw, err := quality.EncodePair(previous, current)
		require.NoError(t, err)
		p, err := quality.DecodePair(raw)
		require.NoError(t, err)
		return p
	}
	genesis := pair(initial, initial)
	g := qualityIssuance{previous: genesis.PreviousBytes(), reset: genesis.CurrentBytes()}
	require.NoError(t, g.check(genesis, bytes.Repeat([]byte{1}, 32), true))
	require.ErrorIs(t, g.check(genesis, bytes.Repeat([]byte{1}, 32), false), quality.ErrMismatch)

	closing := pair(initial, last)
	for _, shard := range []uint64{1, 2} {
		t.Run(map[uint64]string{1: "root-only", 2: "shard-rotation"}[shard], func(t *testing.T) {
			next := summary
			next.RootEpoch, next.ShardEpoch = 2, shard
			reset, err := closing.ResetSummary(next)
			require.NoError(t, err)
			tr := bytes.Repeat([]byte{2}, 32)
			anchor := qualityIssuance{previous: reset.PreviousBytes(), reset: reset.CurrentBytes(), resetTR: tr}
			require.NoError(t, anchor.check(reset, tr, false))
			require.ErrorIs(t, anchor.check(reset, bytes.Repeat([]byte{3}, 32), false), quality.ErrMismatch)
			wrong := reset.Previous()
			wrong.Counters[0]++
			require.ErrorIs(t, anchor.check(pair(wrong, reset.Current()), tr, false), quality.ErrMismatch)
			altered := reset.Current()
			altered.Counters[0]++
			require.ErrorIs(t, anchor.check(pair(reset.Previous(), altered), tr, false), quality.ErrMismatch)
			ordinary := reset.Current()
			ordinary.Summary.ObservationRound = 14
			ordinary.Counters[0]++
			require.NoError(t, anchor.check(pair(reset.Previous(), ordinary), bytes.Repeat([]byte{3}, 32), false))
			require.ErrorIs(t, anchor.check(pair(reset.Previous(), ordinary), tr, false), quality.ErrMismatch)
		})
	}
}

// After a parameter result the first record of the epoch has the closing summary, whose observation round lies before the epoch.
func TestQualityIssuanceAcceptsOnlyTheExactCarriedSummary(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	for i := range f.Incumbent {
		id := make([]byte, 32)
		binary.BigEndian.PutUint64(id[24:], uint64(i+1))
		f.Incumbent[i].StakingID = id
	}
	a, err := qualityAssignment(f.Incumbent)
	require.NoError(t, err)
	state, err := quality.NewState(quality.TestProfile, 1, a)
	require.NoError(t, err)
	raw, err := quality.EncodePair(quality.Record{Summary: state.Summary(1, 0)}, quality.Record{Counters: [7]uint64{9}, Summary: state.Summary(1, 17)})
	require.NoError(t, err)
	closing, err := quality.DecodePair(raw)
	require.NoError(t, err)
	carried, err := closing.CarrySummary(2, 2, a)
	require.NoError(t, err)

	first, later := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	issuance := qualityIssuance{previous: carried.PreviousBytes(), reset: carried.CurrentBytes(), resetTR: first, round: 17, start: 21}
	require.NoError(t, issuance.check(carried, first, false))
	require.ErrorIs(t, issuance.check(carried, later, false), quality.ErrMismatch, "only the first authorization has it")
	for observed, accepted := range map[uint64]bool{0: false, 16: false, 17: false, 18: false, 20: false, 21: true, 30: true} {
		current := carried.Current()
		current.Counters[0], current.Summary.ObservationRound = 1, observed
		raw, err := quality.EncodePair(carried.Previous(), current)
		require.NoError(t, err)
		pair, err := quality.DecodePair(raw)
		require.NoError(t, err)
		require.Equal(t, accepted, issuance.check(pair, later, false) == nil, "observation round %d", observed)
		require.Error(t, issuance.check(pair, first, false))
	}
}
