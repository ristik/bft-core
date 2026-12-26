package consensus

import (
	"crypto"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

type noVRIntent struct{}

func (noVRIntent) Intent(storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return storage.VRIntent{}, false, nil
}

func (n noVRIntent) IntentCached(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return n.Intent(q)
}

func newVRStartupManager(t *testing.T) *ConsensusManager {
	t.Helper()
	image, err := rootregistry.GenesisRootState(1, 4).Encode()
	require.NoError(t, err)
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	log := logger.New(t)
	store, err := storage.New(crypto.SHA256, db, emptyOrchestrationForPin(), log, storage.GenesisPins{Registry: image}, storage.ProfileHandoff)
	require.NoError(t, err)
	x := &ConsensusManager{log: log, q3: fakeQ3{}}
	x.storeRef.Store(store)
	x.SetPosServices(&storage.PosServices{Registry: &storage.VRServices{Intents: noVRIntent{}}})
	return x
}

func TestVRActivationRequiresAndInstallsProposalPlanner(t *testing.T) {
	x := newVRStartupManager(t)
	state := &handoffview.LeaderState{}
	require.ErrorIs(t, x.EnableVRHandoff(state, nil), ErrVRHandoff)
	require.Nil(t, x.vr)

	parent, err := x.blockStore().Block(rctypes.GenesisRootRound)
	require.NoError(t, err)
	want := [][]byte{{1}}
	plan := func(round uint64, got *storage.ExecutedBlock, qc *rctypes.QuorumCert) ([][]byte, error) {
		require.Equal(t, parent.GetRound()+1, round)
		require.Same(t, parent, got)
		require.Same(t, parent.Qc, qc)
		return want, nil
	}
	require.NoError(t, x.EnableVRHandoff(state, plan))
	got, err := x.handoffRecordsForRound(parent.GetRound()+1, parent.Qc)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestVRStartupRefusesIncompleteWiring(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop func(*ConsensusManager)
		want string
	}{
		{"missing intent provider", func(x *ConsensusManager) { x.VRServices().Intents = nil }, "intent provider"},
		{"missing Q3 history", func(x *ConsensusManager) { x.q3 = nil }, "verified Q3 history"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newVRStartupManager(t)
			state := &handoffview.LeaderState{}
			plan := func(uint64, *storage.ExecutedBlock, *rctypes.QuorumCert) ([][]byte, error) { return nil, nil }
			require.NoError(t, x.EnableVRHandoff(state, plan))
			tc.drop(x)

			err := x.Run(t.Context())
			require.ErrorIs(t, err, ErrVRHandoff)
			require.ErrorContains(t, err, tc.want)
			require.False(t, x.workerRunning.Load())

			x.vr, x.vrRecordsForRound = nil, nil
			err = x.EnableVRHandoff(state, plan)
			require.ErrorIs(t, err, ErrVRHandoff)
			require.ErrorContains(t, err, tc.want)
			require.Nil(t, x.vr)
			require.Nil(t, x.vrRecordsForRound)
		})
	}
}

type startupQ3 struct {
	fakeQ3
	cfg    q3format.ProtocolConfig
	freeze storage.V3FreezeRules
	err    error
}

func (q startupQ3) ProtocolConfig() (q3format.ProtocolConfig, error) { return q.cfg, q.err }
func (q startupQ3) FreezeRules() storage.V3FreezeRules               { return q.freeze }

func TestRevision4AuthorityMustBeAvailableAtStartup(t *testing.T) {
	x := newVRStartupManager(t)
	cfg := q3format.Q3ConfigDerived(5, [32]byte{1})
	bad := errors.New("protocol unavailable")
	q := startupQ3{cfg: cfg, err: bad}
	require.ErrorIs(t, configureHandoffAuthorities(x.blockStore(), nil, nil, q, nil), bad)
	x.q3 = q
	_, err := x.VRReadinessProjection()
	require.ErrorIs(t, err, bad)
	q.err = nil
	require.ErrorIs(t, configureHandoffAuthorities(x.blockStore(), nil, nil, q, nil), storage.ErrFreezeV3Disabled)
	q.freeze = q3active.FreezeRules{Config: q3format.Q3Config(cfg.Network, cfg.Genesis)}
	require.ErrorIs(t, configureHandoffAuthorities(x.blockStore(), nil, nil, q, nil), storage.ErrFreezeV3Disabled)
	x.q3 = q
	_, err = x.VRReadinessProjection()
	require.ErrorIs(t, err, storage.ErrFreezeV3Disabled)
}
