package consensus

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func TestCheckpointFollowerSigningIsDisabled(t *testing.T) {
	safety, err := NewSafetyModule(5, "root", checkpointFollowerSigner{}, nil)
	require.NoError(t, err)
	block := &drctypes.BlockData{Epoch: 5}
	vote, err := safety.MakeVote(block, nil, nil, nil)
	require.ErrorIs(t, err, ErrCheckpointSigningDisabled)
	require.Nil(t, vote)
	timeout := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 5}}
	require.ErrorIs(t, safety.SignTimeout(timeout, nil), ErrCheckpointSigningDisabled)
	require.Empty(t, timeout.Signature)
	proposal := &abdrc.ProposalMsg{Block: block}
	require.ErrorIs(t, safety.Sign(5, proposal), ErrCheckpointSigningDisabled)
	require.Empty(t, proposal.Signature)
	for _, sign := range []func([]byte) ([]byte, error){safety.signer.SignBytes, safety.signer.SignHash} {
		sig, err := sign(make([]byte, 32))
		require.ErrorIs(t, err, ErrCheckpointSigningDisabled)
		require.Nil(t, sig)
	}

	// These paths must also skip signing work and retransmission in the
	// ordinary worker, even if the follower has an elected seat.
	cm := &ConsensusManager{checkpointEntry: [32]byte{1}}
	cm.sendTimeoutVote(t.Context(), "pacemaker")
	cm.processNewRoundEvent(t.Context())
	require.NoError(t, cm.castVote(t.Context(), block, nil))
}

func TestCheckpointFollowerMarkerSurvivesReopening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	outside, err := db.CheckpointFollowerEntry()
	require.NoError(t, err)
	require.Zero(t, outside)
	id := [32]byte{1}
	require.NoError(t, db.MarkCheckpointFollower(id))
	require.NoError(t, db.Close())

	db, err = storage.NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	stored, err := db.CheckpointFollowerEntry()
	require.NoError(t, err)
	require.Equal(t, id, stored)
	require.NoError(t, db.MarkCheckpointFollower(id))
	require.ErrorContains(t, db.MarkCheckpointFollower([32]byte{2}), "already bound")
}
