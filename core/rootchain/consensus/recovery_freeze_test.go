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
