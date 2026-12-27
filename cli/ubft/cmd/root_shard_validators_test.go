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
	"go.opentelemetry.io/otel/metric"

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
	refused := make(chan struct{}, 1)
	processed := make(chan struct{}, 1)
	observe := refusalObservability{Observability: testobserve.Default(t), refused: refused, processed: processed}
	go func() {
		cmd := rootNodeRunCmd(&baseFlags{HomeDir: home, observe: observe})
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
		// The client's write timeout is not what this test checks; the default 300 ms can cut off a 5 MiB request on a loaded host.
		opts := network.DefaultShardNetworkOptions
		opts.BlockCertificationTimeout = 5 * time.Second
		nw, err := network.NewShardNetwork(self, testobserve.Default(t), opts)
		require.NoError(t, err)
		t.Cleanup(nw.Close)
		self.Network().Peerstore().AddAddrs(rootID, []multiaddr.Multiaddr{multiaddr.StringCast(address)}, peerstore.PermanentAddrTTL)
		return self, nw, func(size int) {
			// an error is no failure: the root refuses what has no place by resetting the stream
			_ = nw.Send(t.Context(), &certification.BlockCertificationRequest{PartitionID: 1, NodeID: self.ID().String(), ZkProof: make([]byte, size),
				InputRecord: &types.InputRecord{Version: 1, RoundNumber: 1}, Signature: []byte{1}}, rootID)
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

	// Wait until the committed root holds the shard, then send each request once and wait for its own event: an answer, or the network's
	// refusal. A negative wait for an answer could pass merely because the answer was slow on a loaded machine. The five-minute timers
	// below are only guards against a hung test, not time limits the test checks.
	awaitCommittedShard(t, ctx, rpc, 1)
	fromOther(0)
	var smallAnswered, smallProcessed bool
	smallGuard := time.NewTimer(5 * time.Minute)
	defer smallGuard.Stop()
	for !smallAnswered || !smallProcessed {
		select {
		case <-refused:
			t.Fatal("the root refused a small request from a host that is no validator")
		case msg := <-otherNet.ReceivedChannel():
			otherNet.Delivered(msg)
			smallAnswered = true
		case <-processed:
			smallProcessed = true
		case <-ctx.Done():
			t.Fatal("the root did not answer for the shard")
		case <-smallGuard.C:
			t.Fatal("within 5 minutes the root did not answer and process a small request from a host that is no validator")
		}
	}
	const large = 5 << 20 // one host may have at most half of the 8 MiB for hosts that are no validators
	fromOther(large)
	largeGuard := time.NewTimer(5 * time.Minute)
	defer largeGuard.Stop()
	select {
	case <-refused:
		// refused before its payload was read, so it neither reaches the node nor is answered
	case <-processed:
		t.Fatal("the root queued a large request from a host that is no validator")
	case msg := <-otherNet.ReceivedChannel():
		otherNet.Delivered(msg)
		t.Fatal("the root answered a large request from a host that is no validator")
	case <-ctx.Done():
		t.Fatal("the root neither refused nor queued a large request from a host that is no validator")
	case <-largeGuard.C:
		t.Fatal("within 5 minutes the root neither refused nor queued a large request from a host that is no validator")
	}
	select {
	case <-processed:
		t.Fatal("the root queued a large request from a host that is no validator")
	case msg := <-otherNet.ReceivedChannel():
		otherNet.Delivered(msg)
		t.Fatal("the root answered a large request from a host that is no validator")
	default:
	}
	validatorGuard := time.NewTimer(5 * time.Minute)
	defer validatorGuard.Stop()
	for {
		fromValidator(large)
		select {
		case msg := <-validatorNet.ReceivedChannel():
			validatorNet.Delivered(msg)
			return
		case <-refused:
			// The root's copy of the validator list is refreshed periodically; let it see the committed shard before retrying.
			select {
			case <-ctx.Done():
				t.Fatal("the root did not answer a validator's large request")
			case <-validatorGuard.C:
				t.Fatal("within 5 minutes the root did not answer a validator's large request")
			case <-time.After(200 * time.Millisecond):
			}
		case <-ctx.Done():
			t.Fatal("the root did not answer a validator's large request")
		case <-validatorGuard.C:
			t.Fatal("within 5 minutes the root did not answer a validator's large request")
		}
	}
}

// awaitCommittedShard waits until the root's committed head includes the shard, so the root answers for it from its installed state.
func awaitCommittedShard(t *testing.T, ctx context.Context, rpc string, partition types.PartitionID) {
	t.Helper()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	guard := time.NewTimer(5 * time.Minute) // only a guard against a hung test, not a time limit this test checks
	defer guard.Stop()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rpc+"/api/v1/roundInfo", nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			var info roundInfoResponse
			decodeErr := json.NewDecoder(resp.Body).Decode(&info)
			_ = resp.Body.Close()
			if decodeErr == nil {
				for _, si := range info.PartitionShards {
					if si.PartitionID == partition {
						return
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("the root did not commit the shard's configuration")
		case <-guard.C:
			t.Fatal("within 5 minutes the root did not commit the shard's configuration")
		case <-ticker.C:
		}
	}
}

// refusalObservability turns the network's refusal counter and the root node's processed-message counter into events, so the test observes
// a refusal or a queued message instead of waiting for an answer that must not come.
type refusalObservability struct {
	*testobserve.Observability
	refused   chan<- struct{}
	processed chan<- struct{}
}

func (o refusalObservability) Meter(name string, opts ...metric.MeterOption) metric.Meter {
	m := o.Observability.Meter(name, opts...)
	switch name {
	case "LibP2PNetwork":
		return signalMeter{Meter: m, counter: "p2p.refused_frames", events: o.refused}
	case "rootchain.node":
		return signalMeter{Meter: m, counter: "exec.msg.count", events: o.processed}
	default:
		return m
	}
}

type signalMeter struct {
	metric.Meter
	counter string
	events  chan<- struct{}
}

func (m signalMeter) Int64Counter(name string, opts ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	c, err := m.Meter.Int64Counter(name, opts...)
	if err != nil || name != m.counter {
		return c, err
	}
	return signalCounter{Int64Counter: c, events: m.events}, nil
}

type signalCounter struct {
	metric.Int64Counter
	events chan<- struct{}
}

func (c signalCounter) Add(ctx context.Context, incr int64, opts ...metric.AddOption) {
	c.Int64Counter.Add(ctx, incr, opts...)
	select {
	case c.events <- struct{}{}:
	default:
	}
}
