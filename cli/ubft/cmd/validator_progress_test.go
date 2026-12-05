package cmd

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func progressFixturePoint(height, epoch, ir, next uint64, id string) progressPoint {
	return progressPoint{
		block: signedUCBlock{Hash: common.BigToHash(new(big.Int).SetUint64(height)), Parent: common.BigToHash(new(big.Int).SetUint64(height - 1)), Number: hexutil.Uint64(height)},
		epoch: epoch, sealed: 100 + height, input: types.InputRecord{RoundNumber: ir, Epoch: epoch, Hash: []byte{0, 0, 0, 0}},
		next: certification.TechnicalRecord{Round: next, Epoch: epoch, Leader: id}, config: [32]byte{1},
	}
}

func TestValidatorProgressCountsCertifiedRepeatsAndTheirScheduledLeaders(t *testing.T) {
	a := progressFixturePoint(4, 2, 20, 23, "d")
	b := progressFixturePoint(5, 2, 23, 24, "a")
	c := progressFixturePoint(6, 2, 24, 25, "b")
	calls := map[uint64]int{}
	s := executionProgress{cache: map[uint64]progressPoint{}, remaining: 5, configs: map[[32]byte][]string{{1}: {"a", "b", "c", "d"}},
		read: func(_ context.Context, n uint64) (progressPoint, error) {
			calls[n]++
			return b, nil
		}}
	ctx := t.Context()
	var count progressCount
	require.NoError(t, s.countSpan(ctx, &count, a, c))
	require.Equal(t, progressCount{Rounds: 4, Lost: 2, ByLeader: map[string]uint64{"b": 1, "c": 1}}, count)
	_, err := s.point(ctx, 5)
	require.NoError(t, err)
	require.Equal(t, 1, calls[5], "one verified witness is reused across overlapping queries")
	delete(s.configs, a.config)
	count = progressCount{}
	require.NoError(t, s.countSpan(ctx, &count, a, c))
	require.Equal(t, progressCount{Rounds: 4, Lost: 2, Unassigned: 2}, count)
	c.epoch++
	require.ErrorIs(t, s.countSpan(ctx, &progressCount{}, a, c), errProgressWitness)
}

func TestValidatorProgressExcludesTheHandoffRecertification(t *testing.T) {
	points := map[uint64]progressPoint{
		8: progressFixturePoint(8, 1, 70, 71, "a"), 9: progressFixturePoint(9, 2, 70, 75, "d"),
		10: progressFixturePoint(10, 2, 75, 76, "a"), 11: progressFixturePoint(11, 2, 76, 80, "a"),
		12: progressFixturePoint(12, 2, 80, 81, "b"), 13: progressFixturePoint(13, 3, 80, 81, "b"),
	}
	s := executionProgress{left: 8, remaining: 20, cache: map[uint64]progressPoint{}, read: func(_ context.Context, n uint64) (progressPoint, error) {
		p, ok := points[n]
		if !ok {
			return p, fmt.Errorf("unexpected point %d", n)
		}
		return p, nil
	}}
	e := progressEpoch{Epoch: 2}
	require.NoError(t, s.measureEpoch(t.Context(), &e, points[13]))
	require.Equal(t, &progressCount{Rounds: 5, Lost: 3, Unassigned: 3}, e.EVM)
	require.EqualValues(t, 9, e.EVMFirstHeight)
	require.EqualValues(t, 11, e.EVMLastHeight)
}

func TestValidatorProgressClassifiesRootHandoffsAndRecovery(t *testing.T) {
	e := progressEpoch{Epoch: 2, Start: 100}
	require.Equal(t, "bootstrap", e.rootClass(nil, 119, 4))
	require.Equal(t, "ordinary", e.rootClass(nil, 120, 4))
	require.Equal(t, "recovery", e.rootClass(nil, 372, 4))
	prev := &storage.CutEntry{Key: storage.CutKey{Round: 371}, Cut: storage.DurableCut{Control: &handoffstate.ControlState{Phase: "endorsed"}}}
	child := &storage.CutEntry{Key: storage.CutKey{Round: 374}, Cut: storage.DurableCut{Control: &handoffstate.ControlState{Phase: "committed"},
		Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{ParentRoundNumber: 371}}}}
	e.countRootEdge(prev, child, nil, 4)
	require.Equal(t, &progressCount{Rounds: 3, Lost: 2, Unassigned: 2}, e.RootHandoff)
	require.Nil(t, e.Root)
}

func TestValidatorProgressOutputPreservesUnknownAndIncludesCaveat(t *testing.T) {
	r := validatorProgressReport{Caveat: progressCaveat, Epochs: []progressEpoch{{Epoch: 2, EVM: &progressCount{Rounds: 8, Lost: 1,
		ByLeader: map[string]uint64{"leader": 1}}}}}
	for _, format := range []string{"text", "json", "prometheus"} {
		var out bytes.Buffer
		require.NoError(t, r.write(&out, format))
		require.Contains(t, out.String(), progressCaveat)
		switch format {
		case "text":
			require.Contains(t, out.String(), "unknown")
		case "json":
			require.Contains(t, out.String(), `"ordinaryRoot": null`)
		case "prometheus":
			require.Contains(t, out.String(), `unicity_validator_progress_source_limited{epoch="2",kind="root_ordinary"} 1`)
			require.Contains(t, out.String(), `unicity_validator_progress_scheduled_leader_lost_rounds{epoch="2",kind="evm",leader="leader"} 1`)
		}
	}
	require.EqualValues(t, 15, *progressAge(time.Unix(25, 0), 10))
	require.Nil(t, progressAge(time.Unix(25, 0), 0))
}

func TestValidatorProgressOpensRootSnapshotsReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	_, err := storage.OpenBoltStorageReadOnly(path)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoFileExists(t, path)
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	snapshot, err := storage.OpenBoltStorageReadOnly(path)
	require.NoError(t, err)
	cuts, err := snapshot.CutPage(nil, 1)
	require.NoError(t, err)
	require.Empty(t, cuts)
	require.NoError(t, snapshot.Close())
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
