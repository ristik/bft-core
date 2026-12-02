package consensus

import (
	"context"
	"crypto"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

func TestVRActivationRequiresAndInstallsProposalPlanner(t *testing.T) {
	image, err := rootregistry.GenesisRootState(1, 4).Encode()
	require.NoError(t, err)
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	log := logger.NOP() // The cancelled workers may finish after the test returns.
	store, err := storage.New(crypto.SHA256, db, emptyOrchestrationForPin(), log, storage.GenesisPins{Registry: image}, storage.ProfileHandoff)
	require.NoError(t, err)
	services := &storage.PosServices{Registry: &storage.VRServices{}}
	store.SetPosServices(services)
	x := &ConsensusManager{log: log, q3: fakeQ3{}}
	x.storeRef.Store(store)

	sources, err := vrschedule.NewSources("")
	require.NoError(t, err)
	cfg := VRHandoffConfig{
		Intents: &vrschedule.Intents{Sources: sources},
		Reader:  recordingReader{},
		Witness: func(context.Context, [32]byte, [32]byte, vrword.Word) ([]byte, error) { return nil, nil },
	}
	require.ErrorIs(t, x.EnableVRHandoff(t.Context(), cfg, nil), ErrVRHandoff)
	require.Nil(t, x.vr)
	require.Nil(t, services.Registry.Intents)

	parent, err := store.Block(rctypes.GenesisRootRound)
	require.NoError(t, err)
	want := [][]byte{{1}}
	plan := func(round uint64, got *storage.ExecutedBlock, qc *rctypes.QuorumCert) ([][]byte, error) {
		require.Equal(t, parent.GetRound()+1, round)
		require.Same(t, parent, got)
		require.Same(t, parent.Qc, qc)
		return want, nil
	}
	require.NoError(t, x.EnableVRHandoff(t.Context(), cfg, plan))
	got, err := x.handoffRecordsForRound(parent.GetRound()+1, parent.Qc)
	require.NoError(t, err)
	require.Equal(t, want, got)
}
