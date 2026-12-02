package evidencefixture

import (
	"bytes"
	gocrypto "crypto"
	"crypto/sha256"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	"testing"

	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

// Fixture is a root committee of four fixed keys with trust bases for epochs 1 to 3; epoch 2 signs with the domain-bound scheme.
type Fixture struct {
	Store   *trustbase.TrustBaseStore
	Signers map[string]abcrypto.Signer
	IDs     []string
	Config  votesig.Config
}

func New(t *testing.T) *Fixture {
	t.Helper()
	f := &Fixture{Signers: map[string]abcrypto.Signer{}, Config: votesig.Config{Scheme: votesig.SchemeDomainBound, Network: 5, Genesis: sha256.Sum256([]byte("rootevidence-test-genesis"))}}
	var nodes []*types.NodeInfo
	for _, id := range []string{"1", "2", "3", "4"} {
		k := sha256.Sum256([]byte("rootevidence-test-key/" + id))
		s, err := abcrypto.NewInMemorySecp256K1SignerFromKey(k[:])
		require.NoError(t, err)
		v, err := s.Verifier()
		require.NoError(t, err)
		key, err := v.MarshalPublicKey()
		require.NoError(t, err)
		f.Signers[id] = s
		f.IDs = append(f.IDs, id)
		nodes = append(nodes, &types.NodeInfo{NodeID: id, SigKey: key, Stake: 1})
	}
	store, err := trustbase.NewTrustBaseStore(memorydb.New(), logger.New(t))
	require.NoError(t, err)
	var prev *types.RootTrustBaseV1
	for epoch, start := uint64(1), uint64(1); epoch <= 3; epoch, start = epoch+1, start+9 {
		opts := []types.Option{types.WithEpoch(epoch), types.WithEpochStart(start)}
		if prev != nil {
			h, err := prev.Hash(gocrypto.SHA256)
			require.NoError(t, err)
			opts = append(opts, types.WithPreviousTrustBaseHash(h))
		}
		cp := make([]*types.NodeInfo, len(nodes))
		for i, n := range nodes {
			cp[i] = &types.NodeInfo{NodeID: n.NodeID, SigKey: bytes.Clone(n.SigKey), Stake: n.Stake}
		}
		tb, err := types.NewTrustBase(5, cp, opts...)
		require.NoError(t, err)
		for _, id := range f.IDs {
			require.NoError(t, tb.Sign(id, f.Signers[id]))
		}
		require.NoError(t, store.Store(tb))
		prev = tb
	}
	require.NoError(t, store.ActivateSigning(2, f.Config))
	f.Store = store
	return f
}

// vote is a scheme 2 vote of the author; exec makes two votes of one slot differ. A committing vote also carries a seal signature.
func (f *Fixture) Vote(t *testing.T, author string, epoch, round uint64, committing bool, exec byte) *abdrc.VoteMsg {
	t.Helper()
	execHash := bytes.Repeat([]byte{exec}, 32)
	vi := votesig.VoteInfo{Epoch: epoch, Round: round, Parent: round - 1}
	copy(vi.Exec[:], execHash)
	vh, err := f.Config.VoteInfoHash(vi)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, PreviousHash: vh[:]}
	if committing {
		seal = &types.UnicitySeal{Version: 1, NetworkID: types.NetworkID(f.Config.Network), PreviousHash: vh[:], RootChainRoundNumber: round - 1,
			Epoch: epoch, Timestamp: 4242, Hash: bytes.Repeat([]byte{0xc0}, 32)}
	}
	v := &abdrc.VoteMsg{VoteInfo: &drctypes.RoundInfo{Version: 1, RoundNumber: round, Epoch: epoch, ParentRoundNumber: round - 1, CurrentRootHash: execHash},
		LedgerCommitInfo: seal, Author: author}
	require.NoError(t, v.SignDomainBound(f.Signers[author], f.Config))
	return v
}

func (f *Fixture) Observe(t *testing.T, author string, epoch, round uint64, committing bool, exec byte) *rootevidence.Observation {
	t.Helper()
	o, err := rootevidence.Observe(f.Vote(t, author, epoch, round, committing, exec), f.Store)
	require.NoError(t, err)
	return o
}

func NewJournal(t *testing.T, budget uint64) *rootevidence.Journal {
	t.Helper()
	j, err := rootevidence.NewJournal(memorydb.New(), budget)
	require.NoError(t, err)
	return j
}
