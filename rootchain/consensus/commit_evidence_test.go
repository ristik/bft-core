package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
)

// heldEvidence is a store that misses the candidate of one digest until it is retained.
type heldEvidence struct {
	bodyID, digest []byte
	retained       []byte
}

func (h *heldEvidence) MissingCommitEvidence(c *evmroot.ControlState) ([]byte, []byte, bool, error) {
	if c == nil || c.Phase != "endorsed" || len(c.CandidateDigest) == 0 {
		return nil, nil, false, nil
	}
	return h.bodyID, h.digest, h.retained == nil, nil
}

func (h *heldEvidence) RetainCommitEvidence(bodyID, digest, preimage []byte) error {
	if !bytes.Equal(bodyID, h.bodyID) || !bytes.Equal(digest, h.digest) {
		return storage.ErrAssignmentEvidence
	}
	h.retained = preimage
	return nil
}

// #1381: a root missing the candidate its endorsed parent binds fetches it by the digest, checks and retains it; bytes of another digest
// or no fetcher defer H (ErrAssignmentEvidence) and retain nothing; a root-only or non-endorsed control fetches nothing.
func TestFetchCommitEvidence(t *testing.T) {
	x, _, author, other := witnessFixture(t)
	candidate := []byte("the bound candidate")
	digest := sha256.Sum256(candidate)
	control := &evmroot.ControlState{Phase: "endorsed", CandidateDigest: digest[:]}
	peers := func() []peer.ID { return []peer.ID{author, other} }
	newStore := func() *heldEvidence { return &heldEvidence{bodyID: bytes.Repeat([]byte{1}, 32), digest: digest[:]} }

	// no fetcher: deferred
	store := newStore()
	require.ErrorIs(t, x.fetchCommitEvidence(context.Background(), store, control, peers), storage.ErrAssignmentEvidence)
	require.Nil(t, store.retained)

	var asked [][32]byte
	x.witnesses = func(_ context.Context, h [32]byte, p []peer.ID, maxBytes int) ([]byte, error) {
		asked = append(asked, h)
		require.Equal(t, []peer.ID{author, other}, p)
		require.Equal(t, storage.MaxCandidateBytes, maxBytes)
		return candidate, nil
	}
	require.NoError(t, x.fetchCommitEvidence(context.Background(), store, control, peers))
	require.Equal(t, candidate, store.retained)
	require.Equal(t, [][32]byte{digest}, asked)
	// held now: nothing is fetched again
	require.NoError(t, x.fetchCommitEvidence(context.Background(), store, control, peers))
	require.Len(t, asked, 1)

	// another digest's bytes are refused, nothing retained
	store = newStore()
	x.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { return []byte("other"), nil }
	require.ErrorIs(t, x.fetchCommitEvidence(context.Background(), store, control, peers), storage.ErrAssignmentEvidence)
	require.Nil(t, store.retained)
	// unavailable everywhere: deferred
	x.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { return nil, errors.New("not held") }
	require.ErrorIs(t, x.fetchCommitEvidence(context.Background(), store, control, peers), storage.ErrAssignmentEvidence)

	// root-only and non-endorsed controls need nothing
	x.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { t.Fatal("fetched"); return nil, nil }
	require.NoError(t, x.fetchCommitEvidence(context.Background(), store, &evmroot.ControlState{Phase: "endorsed"}, peers))
	require.NoError(t, x.fetchCommitEvidence(context.Background(), store, &evmroot.ControlState{Phase: "committed"}, peers))
	require.NoError(t, x.fetchCommitEvidence(context.Background(), store, nil, peers))
}
