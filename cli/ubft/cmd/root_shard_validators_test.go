package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	testobserve "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	tbutil "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"
)

// A running root knows the validators of its shards: it takes a request from one that is larger than any other host may send, and answers it.
func TestRootTakesTheRequestsOfItsShardsValidators(t *testing.T) {
	home := t.TempDir()
	keys := testKeys(t)
	require.NoError(t, util.WriteJsonFile(filepath.Join(home, keyConfFileName), keys))
	signer, err := keys.Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	rootID, err := keys.NodeID()
	require.NoError(t, err)
	tb, err := types.NewTrustBase(5, []*types.NodeInfo{tbutil.NewNodeInfoFromVerifier(t, rootID.String(), verifier)}, types.WithEpoch(1), types.WithEpochStart(1))
	require.NoError(t, err)
	require.NoError(t, tb.Sign(rootID.String(), signer))
	tbFile := filepath.Join(home, "trust-base.json")
	require.NoError(t, util.WriteJsonFile(tbFile, tb))

	free := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	rpc, address := fmt.Sprintf("127.0.0.1:%d", free()), fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", free())
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() {
		cmd := rootNodeRunCmd(&baseFlags{HomeDir: home, observe: testobserve.Default(t)})
		cmd.SilenceUsage = true
		cmd.SetArgs([]string{"--address", address, "--rpc-server-address", rpc, "--trust-base", tbFile})
		stopped <- cmd.ExecuteContext(ctx)
	}()
	defer func() {
		cancel()
		if err := <-stopped; err != nil && !errors.Is(err, context.Canceled) {
			require.NoError(t, err)
		}
	}()

	// host is another host with a connection to the root; send gives the root a request of the size in its own name
	host := func() (self *network.Peer, nw *network.ShardNetwork, send func(size int)) {
		self = testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
		nw, err := network.NewShardNetwork(self, testobserve.Default(t), network.DefaultShardNetworkOptions)
		require.NoError(t, err)
		t.Cleanup(nw.Close)
		self.Network().Peerstore().AddAddrs(rootID, []multiaddr.Multiaddr{multiaddr.StringCast(address)}, peerstore.PermanentAddrTTL)
		return self, nw, func(size int) {
			// an error is no failure: the root refuses what has no place by resetting the stream
			_ = nw.Send(t.Context(), &certification.BlockCertificationRequest{PartitionID: 1, NodeID: self.ID().String(), ZkProof: make([]byte, size),
				InputRecord: &types.InputRecord{Version: 1, RoundNumber: 1}, Signature: []byte{1}}, rootID)
		}
	}
	answered := func(nw *network.ShardNetwork, wait time.Duration) bool {
		select {
		case msg := <-nw.ReceivedChannel():
			nw.Delivered(msg)
			return true
		case <-time.After(wait):
			return false
		}
	}
	validator, validatorNet, fromValidator := host()
	_, otherNet, fromOther := host()

	conf, err := json.Marshal(&types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 1, PartitionTypeID: 1, TypeIDLen: 8, UnitIDLen: 256,
		T2Timeout: 2500 * time.Millisecond, EpochStart: 1, Validators: []*types.NodeInfo{tbutil.NewNodeInfoFromVerifier(t, validator.ID().String(), verifier)}})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://"+rpc+"/api/v1/configurations", bytes.NewReader(conf))
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		return resp.Body.Close() == nil && resp.StatusCode == http.StatusOK
	}, time.Minute, 50*time.Millisecond, "the root takes the shard's configuration")

	require.Eventually(t, func() bool {
		fromOther(0)
		return answered(otherNet, time.Second)
	}, time.Minute, time.Millisecond, "the root answers for the shard")
	const large = 5 << 20 // one host may have at most half of the 8 MiB for hosts that are no validators
	fromOther(large)
	require.False(t, answered(otherNet, 2*time.Second))
	require.Eventually(t, func() bool {
		fromValidator(large)
		return answered(validatorNet, time.Second)
	}, time.Minute, time.Millisecond, "a validator has places of its own")
}
