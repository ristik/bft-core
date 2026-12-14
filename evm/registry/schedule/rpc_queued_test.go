package vrschedule

import (
	"context"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
)

func emptyOutputProofFixture(t *testing.T) (vrstate.Pins, *evmstatetest.World, CertifiedEVM) {
	t.Helper()
	pins := vrstate.Pins{Registry: vrschema.ValidatorRegistry, RegistryCode: [32]byte{0x88}, NetworkWord: [32]byte{0x12}}
	limits, err := (vrschema.CommitteeLimits{NMin: 4, NTarget: 4, NMax: 7}).Word()
	require.NoError(t, err)
	status, err := (vrschema.Status{KnownRootEpoch: 1}).Word()
	require.NoError(t, err)
	world := evmstatetest.NewWorld(t, evmstatetest.Contract{Addr: pins.Registry, CodeHash: pins.RegistryCode,
		Storage: map[[32]byte][32]byte{
			vrschema.VRSlot(vrschema.SlotNetwork): pins.NetworkWord, vrschema.VRSlot(vrschema.SlotCommitteeLimits): limits,
			vrschema.VRSlot(vrschema.SlotStatus): status,
		}})
	block := CertifiedEVM{RootEpoch: 1, RootRound: 7, ParentRound: 6, BlockHash: [32]byte{0x39}, StateRoot: world.Root()}
	return pins, world, block
}

func TestVRObserverRetriesTheCertifiedProofBeforeRecordingTheResult(t *testing.T) {
	pins, world, block := emptyOutputProofFixture(t)
	client, proved := evmstatetest.ProofRPC(t, world, block.BlockHash, func(attempt int32) bool { return attempt > 1 })
	observer := &Observer{Reader: RPC{Client: client, Pins: pins, RetryMissingProofBlock: true}, Outputs: NewOutputs()}
	require.NoError(t, observer.Observe(t.Context(), block))
	out, known := observer.Outputs.At(block.StateRoot)
	require.True(t, proved(vrschema.VRSlot(vrschema.SlotOpenOutput)), "the RPC served the open-output slot proof")
	require.True(t, known, "the proven empty output is cached")
	require.Nil(t, out)
	require.Equal(t, block.RootRound, observer.lastRound)
}

func TestVRObserverLeavesTheCursorAndCacheUnchangedUntilTheProofVerifies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pins, world, block := emptyOutputProofFixture(t)
		var available atomic.Bool
		var attempts atomic.Int32
		client, proved := evmstatetest.ProofRPC(t, world, block.BlockHash, func(attempt int32) bool {
			attempts.Store(attempt)
			return available.Load()
		})
		// End the read between polls so the test observes the missing-block error after exhausting the wait.
		const budget = 900 * time.Millisecond
		observer := &Observer{Reader: RPC{Client: client, Pins: pins, Timeout: budget, RetryMissingProofBlock: true}, Outputs: NewOutputs()}
		previous, previousRoot := vrword.Word{0x12}, [32]byte{0x34}
		observer.Resume(true, block.RootEpoch, block.ParentRound, previous)
		observer.Outputs.Put(previousRoot, nil)
		assertUnchanged := func() {
			t.Helper()
			_, known := observer.Outputs.At(previousRoot)
			require.True(t, known)
			require.Len(t, observer.Outputs.by, 1)
			require.True(t, observer.primed)
			require.Equal(t, block.RootEpoch, observer.lastEpoch)
			require.Equal(t, block.ParentRound, observer.lastRound)
			require.Equal(t, previous, observer.PreviousResult())
		}
		start := time.Now()
		require.ErrorIs(t, observer.Observe(t.Context(), block), evmstate.ErrProofBlockUnavailable)
		require.Equal(t, budget, time.Since(start))
		require.Greater(t, attempts.Load(), int32(1))
		require.False(t, proved(vrschema.VRSlot(vrschema.SlotOpenOutput)))
		assertUnchanged()

		available.Store(true)
		wrong := block
		wrong.StateRoot[0] ^= 0x80
		require.ErrorIs(t, observer.Observe(t.Context(), wrong), evmstate.ErrProof)
		assertUnchanged()

		require.NoError(t, observer.Observe(t.Context(), block))
		out, known := observer.Outputs.At(block.StateRoot)
		require.True(t, known)
		require.Nil(t, out)
		require.Equal(t, block.RootRound, observer.lastRound)
		require.Zero(t, observer.PreviousResult())
	})
}

// The production RPC.QueuedSchedules and RPC.HeaderNumber through an in-process Ethereum JSON-RPC server (astra r7/r8): every VR view read
// carries the certified block's hash as the EIP-1898 selector, the queued ScheduleActivation changes (and only those) are decoded, and the
// header is fetched by hash with its hash verified.
func TestQueuedSchedulesAndHeaderNumberThroughJSONRPC(t *testing.T) {
	blockHash := [32]byte{0xcd}
	header := &gethtypes.Header{Number: big.NewInt(3), Difficulty: big.NewInt(0), GasLimit: 30_000_000}
	headerHash := [32]byte(header.Hash())
	sched, err := vrclient.ScheduleActivationPayload(vrschema.RuleID("future-rule-v9"), vrword.Word{9}, 12, 5000, "future")
	require.NoError(t, err)
	var selectors []map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var call struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		require.NoError(t, json.Unmarshal(body, &call))
		var result any
		switch call.Method {
		case "eth_getBlockByHash":
			var h string
			require.NoError(t, json.Unmarshal(call.Params[0], &h))
			if h == hexutil.Encode(headerHash[:]) {
				result = header
			}
		case "eth_call":
			var tx struct {
				To   common.Address `json:"to"`
				Data hexutil.Bytes  `json:"data"`
			}
			require.NoError(t, json.Unmarshal(call.Params[0], &tx))
			var at map[string]string
			require.NoError(t, json.Unmarshal(call.Params[1], &at))
			selectors = append(selectors, at)
			require.Equal(t, common.Address(vrschema.ValidatorRegistry), tx.To)
			method, merr := vrclient.VRABI.MethodById(tx.Data[:4])
			require.NoError(t, merr)
			var out []byte
			switch method.Name {
			case "pendingChanges":
				out, err = method.Outputs.Pack([]uint64{4, 5, 6})
			case "change":
				args, aerr := method.Inputs.Unpack(tx.Data[4:])
				require.NoError(t, aerr)
				switch args[0].(uint64) {
				case 4:
					out, err = method.Outputs.Pack(vrclient.ChangeView{Kind: vrclient.KindCommitteeLimits, State: 1, Payload: []byte("limits")})
				case 5:
					out, err = method.Outputs.Pack(vrclient.ChangeView{Kind: vrclient.KindScheduleActivation, State: 1, Payload: sched})
				case 6:
					out, err = method.Outputs.Pack(vrclient.ChangeView{Kind: vrclient.KindScheduleActivation, State: 2, Payload: []byte("not a schedule")})
				}
			}
			require.NoError(t, err)
			result = hexutil.Bytes(out)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": result})
	}))
	defer srv.Close()
	client, err := rpc.Dial(srv.URL)
	require.NoError(t, err)
	r := RPC{Client: client, Pins: vrstate.Pins{Registry: vrschema.ValidatorRegistry}}

	got, err := r.QueuedSchedules(context.Background(), blockHash)
	require.NoError(t, err)
	require.Len(t, got, 1, "only the decodable ScheduleActivation change")
	require.Equal(t, vrschema.RuleID("future-rule-v9"), got[0].RuleID)
	require.EqualValues(t, 12, got[0].RootEpoch)
	require.EqualValues(t, 5, got[0].ChangeID)
	require.NotEmpty(t, selectors)
	for _, at := range selectors {
		require.Equal(t, map[string]string{"blockHash": hexutil.Encode(blockHash[:])}, at, "every view read is at the certified hash (EIP-1898)")
	}

	n, err := r.HeaderNumber(context.Background(), headerHash)
	require.NoError(t, err)
	require.EqualValues(t, 3, n)
	_, err = r.HeaderNumber(context.Background(), [32]byte{0xee})
	require.ErrorIs(t, err, ErrRead, "a block the node does not hold")
}
