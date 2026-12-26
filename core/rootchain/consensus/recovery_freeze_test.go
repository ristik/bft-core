package consensus

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

func TestCheckpointFreezeFetchRotatesTheFirstPeer(t *testing.T) {
	x, _, author, other := witnessFixture(t)
	x.storeRef.Store(&storage.BlockStore{})
	data := []byte("the authenticated Freeze witness")
	digest := sha256.Sum256(data)
	head := &abdrc.CommittedBlock{Block: blockWith(author), Control: &handoffstate.ControlState{FreezeCompanionHash: digest[:]}}
	var asked []peer.ID
	x.witnesses = func(_ context.Context, hash [32]byte, ids []peer.ID, limit int) ([]byte, error) {
		require.Equal(t, digest, hash)
		require.Equal(t, storage.MaxCandidateBytes, limit)
		require.Len(t, ids, 1)
		asked = append(asked, ids[0])
		return data, nil
	}
	for range 2 {
		pull, err := x.prepareFreeze(head, func(ids []peer.ID) []peer.ID { return ids })
		require.NoError(t, err)
		got, err := pull(t.Context())
		require.NoError(t, err)
		require.Equal(t, data, got)
	}
	require.ElementsMatch(t, []peer.ID{author, other}, asked)
}

func TestCheckpointFreezeFetchRetainsTheCompanionAcrossReplacement(t *testing.T) {
	s := newStuckRoot(t)
	store := s.blockStore()
	raw := []byte("checkpoint companion")
	hash := sha256.Sum256(raw)
	require.NoError(t, store.OfferWitness(raw))
	require.True(t, store.HasWitness(hash))
	require.False(t, store.HasCheckpointWitness(hash))
	s.witnesses = func(_ context.Context, got [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		require.Equal(t, hash, got)
		return raw, nil
	}
	// Exercise the lookup independently of the checkpoint's state-root proof.
	head := clone(t, s.answer).CommittedHead
	head.Control.FreezeCompanionHash = hash[:]
	pull, err := s.prepareFreeze(head, func(ids []peer.ID) []peer.ID { return ids })
	require.NoError(t, err)
	require.NotNil(t, pull)
	companion, err := pull(t.Context())
	require.NoError(t, err)
	replay := &storage.RecoveryReplay{State: s.answer, Companion: companion}
	replacement, err := store.InstallReplay(replay, store.CommittedRound())
	require.NoError(t, err)
	require.Nil(t, replacement.OfferedWitness(hash))
	require.True(t, replacement.HasCheckpointWitness(hash))
	_, reopened := startFrom(t, s.replica, lockImage(t, s.path), nil)
	got, err := reopened.Witness(hash)
	require.NoError(t, err)
	require.Equal(t, raw, got)
}
