package rootchain

import (
	"context"
	"errors"
	"testing"

	p2peer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

type withholdingManager struct {
	mockConsensusManager
	late bool
}

func (m withholdingManager) WithholdLateCertificate(context.Context, *certification.CertificationResponse) bool {
	return m.late
}

// A handshake and a refused request answer with the shard's last certificate. One that is held back sends nothing and is no error, and the handshake
// still subscribes the node, so that it gets the next certificate without asking again.
func TestAnswersToAShardHoldBackALateCertificate(t *testing.T) {
	nodeID := generateNodeID(t)
	certResp := validCertificationResponse(t)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	publicKey, err := verifier.MarshalPublicKey()
	require.NoError(t, err)

	for name, late := range map[string]bool{"sent": false, "held back": true} {
		t.Run(name, func(t *testing.T) {
			sends := 0
			partNet := mockPartitionNet{send: func(context.Context, any, ...p2peer.ID) error { sends++; return nil }}
			cm := withholdingManager{late: late, mockConsensusManager: mockConsensusManager{
				shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) {
					return newMockShardInfo(t, nodeID.String(), publicKey, certResp), nil
				},
			}}
			node, err := New(&network.Peer{}, partNet, cm, testobservability.NOPObservability())
			require.NoError(t, err)
			answers := 2
			if late {
				answers = 0
			}
			require.NoError(t, handshakeOfItself(node, t.Context(), &handshake.Handshake{PartitionID: certResp.Partition, ShardID: certResp.Shard, NodeID: nodeID.String()}))
			require.NoError(t, node.sendRejection(t.Context(), nodeID.String(), &certResp, certification.CertStatusRequestInvalid, errors.New("stale")))
			require.Equal(t, answers, sends)

			// the next commit's certificate reaches the node the handshake subscribed
			node.subscription.Send(t.Context(), &certResp)
			node.subscription.Wait()
			require.Equal(t, answers+1, sends)
		})
	}
}
