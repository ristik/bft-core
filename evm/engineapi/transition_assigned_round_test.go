package engineapi

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/registry/genesis"
	"github.com/unicitynetwork/bft-core/evm/registry/proof"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
	"github.com/unicitynetwork/bft-go-base/types"
	"strings"
	"testing"
)

type oneEpochTrust struct{ tb *types.RootTrustBaseV1 }

func (s oneEpochTrust) GetByEpoch(_ context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
	if epoch != s.tb.Epoch {
		return nil, fmt.Errorf("epoch %d unavailable", epoch)
	}
	return s.tb, nil
}

// The adapter binds a transition template to the authenticated shard assignment.
func TestInstalledTransitionAdapterUsesAssignedShardRound(t *testing.T) {
	chain := certifiedchain.New(t, 3, 0)
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(chain.Genesis.GenesisJSON(), &doc))
	var alloc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(doc["alloc"], &alloc))
	for key := range alloc {
		if strings.EqualFold(strings.TrimPrefix(key, "0x"), strings.TrimPrefix(registryproof.RegistryAddress.Hex(), "0x")) {
			delete(alloc, key)
		}
	}
	doc["alloc"], _ = json.Marshal(alloc)
	source, err := json.Marshal(doc)
	require.NoError(t, err)
	artifact, err := registrygenesis.PinnedArtifact()
	require.NoError(t, err)
	prepared, err := registrygenesis.PrepareGenesisJSON(certifiedchain.Config(3), chain.Pins, artifact, source, registrygenesis.GenesisJSONLimits{})
	require.NoError(t, err)
	origin := prepared.Origin()
	snapshot, err := registryproof.Verify(origin.ProofContext(), origin.BlockHash(), origin.Evidence())
	require.NoError(t, err)
	genesisHash := [32]byte(origin.BlockHash())
	genesisConf := [32]byte(origin.FullShardConfHash())
	transition := handoff.EVMTransition{OldRootEpoch: 1, NewRootEpoch: 2, OldActiveConfHash: genesisConf, NewActiveConfHash: genesisConf,
		NextBodyID: [32]byte{1}, GenesisID: [32]byte{2}, Ack: handoff.AckRecord{FrozenID: [32]byte{3}, CommitID: [32]byte{4},
			FrozenParent: genesisHash, SuccessorParent: genesisHash, SuccessorTR: [32]byte{6}, EVMRound: 1}}
	transitionBytes, err := transition.Encode()
	require.NoError(t, err)

	tr := certifiedchain.Technical(0)
	tr.Round = transition.Ack.EVMRound
	uc := chain.Certify(chain.Signer, &types.InputRecord{Version: 1}, tr, 4)
	uc.UnicitySeal.NetworkID = 3
	uc.UnicitySeal.Epoch = 2
	uc.UnicitySeal.Signatures = nil
	verifier, err := chain.Signer.Verifier()
	require.NoError(t, err)
	key, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	id, err := network.NodeIDFromPublicKeyBytes(key)
	require.NoError(t, err)
	require.NoError(t, uc.UnicitySeal.Sign(id.String(), chain.Signer))
	tb := *chain.TrustBase
	tb.Epoch = 2
	tb.Signatures = nil
	vc := &VerifierContext{NetworkID: 3, PartitionID: 8, ShardID: types.ShardID{},
		ShardConfHash: origin.FullShardConfHash().Bytes(), RootEpoch: 1, TrustBases: oneEpochTrust{&tb},
		GenesisOrigin: origin, BootstrapSnapshot: snapshot, Transition: transitionBytes}
	adapter := NewAdapter(Config{Verifier: vc}, nil)
	params := shardnode.RoundParams{Round: tr.Round, Parent: shardnode.BlockRef{Number: 0,
		Hash: origin.BlockHash().Bytes(), StateRoot: origin.StateRoot().Bytes()},
		AuthorizingCertificate: uc, AuthorizingTechnicalRecord: tr}
	_, err = adapter.PrepareBuild(context.Background(), params)
	require.NoError(t, err)
	wrong := transition
	wrong.Ack.EVMRound = 7
	vc.Transition, err = wrong.Encode()
	require.NoError(t, err)
	_, err = adapter.PrepareBuild(context.Background(), params)
	require.NoError(t, err, "a stale template round is rebound to the authenticated shard assignment")
}
