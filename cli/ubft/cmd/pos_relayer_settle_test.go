package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/evm/pos/relayer"
	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
)

const (
	poolNothingToDo = "0x5c52a868"
	poolOtherRevert = "0xdeadbeef"
)

// poolNode is an execution client with a reward pool of some unread records: a transaction reads two of them, and with none left the pool
// reverts NothingToDo. closeInterval is never due.
type poolNode struct {
	mu      sync.Mutex
	records []int // unread records after block i
	sent    int   // transactions mined
	// stale answers one read of "latest" (the head number too) with the state before the last mined transaction.
	stale     bool
	staleCall bool
	staleHead bool
	// beforeEstimate and beforeMine are another party's settlement landing first, once.
	beforeEstimate, beforeMine bool
	refuse                     string // every estimate reverts with this
	// behind: the head is never reported past block 0
	behind bool
	status map[string]map[string]any
}

func (n *poolNode) settleElsewhere() {
	n.records = append(n.records, max(n.records[len(n.records)-1]-2, 0))
}

func (n *poolNode) serve(t *testing.T) string {
	t.Helper()
	advance, err := posrelayer.AdvanceRecordsCalldata(2)
	require.NoError(t, err)
	n.status = map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		head := len(n.records) - 1
		revert := func(data string) {
			resp["error"] = map[string]any{"code": 3, "message": "execution reverted", "data": data}
		}
		// due answers a call of data on the state after block
		due := func(data []byte, block int) {
			if bytes.Equal(data, advance) && n.records[block] > 0 {
				resp["result"] = "0x"
				return
			}
			revert(poolNothingToDo)
		}
		callData := func() []byte {
			var call struct {
				Data hexutil.Bytes `json:"data"`
			}
			_ = json.Unmarshal(req.Params[0], &call)
			return call.Data
		}
		switch req.Method {
		case "eth_blockNumber":
			if n.staleHead {
				n.staleHead = false
				head--
			}
			if n.behind {
				head = 0
			}
			resp["result"] = hexutil.Uint64(head)
		case "eth_getTransactionCount":
			resp["result"] = hexutil.Uint64(n.sent)
		case "eth_getBlockByNumber":
			resp["result"] = map[string]any{"baseFeePerGas": "0x7"}
		case "eth_call":
			var tag string
			_ = json.Unmarshal(req.Params[1], &tag)
			block := head
			if tag != "latest" {
				b, err := strconv.ParseUint(strings.TrimPrefix(tag, "0x"), 16, 32)
				if err != nil || int(b) > head {
					resp["error"] = map[string]any{"code": -32000, "message": "header not found"}
					break
				}
				block = int(b)
			} else if n.staleCall {
				n.staleCall = false
				block--
			}
			due(callData(), block)
		case "eth_estimateGas":
			if n.beforeEstimate {
				n.beforeEstimate = false
				n.settleElsewhere()
				head++
			}
			if n.refuse != "" {
				revert(n.refuse)
				break
			}
			if data := callData(); bytes.Equal(data[:4], advance[:4]) {
				due(data, head)
			}
			if resp["error"] == nil {
				resp["result"] = "0x5208"
			}
		case "eth_sendRawTransaction":
			var raw hexutil.Bytes
			_ = json.Unmarshal(req.Params[0], &raw)
			tx := new(types.Transaction)
			if err := tx.UnmarshalBinary(raw); err != nil {
				return
			}
			if n.beforeMine {
				n.beforeMine = false
				n.settleElsewhere()
				head++
			}
			status := "0x1"
			if n.records[head] == 0 {
				status = "0x0"
				n.records = append(n.records, 0)
			} else {
				n.settleElsewhere() // ours
			}
			n.sent++
			n.status[tx.Hash().Hex()] = map[string]any{"status": status, "blockNumber": hexutil.Uint64(len(n.records) - 1)}
			if n.stale {
				n.staleCall, n.staleHead = true, true
			}
			resp["result"] = tx.Hash()
		case "eth_getTransactionReceipt":
			var h string
			_ = json.Unmarshal(req.Params[0], &h)
			resp["result"] = n.status[h]
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// settle runs `pos-relayer tx reward settle` against the node.
func (n *poolNode) settle(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	return n.reward(t, "settle", extra...)
}

// reward runs a `pos-relayer tx reward` command against the node.
func (n *poolNode) reward(t *testing.T, command string, extra ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	word := func(b string, size int) string { return "0x" + strings.Repeat(b, size) }
	deployment, err := json.Marshal(posDeploymentFile{NetworkWord: word("01", 32), ChainID: "31337", Custody: word("02", 20),
		CustodyCode: word("03", 32), Registry: word("04", 20), RegistryCode: word("05", 32), Election: word("06", 20),
		ElectionCode: word("07", 32), RewardPool: word("08", 20), RewardPoolCode: word("09", 32)})
	require.NoError(t, err)
	key, err := ethcrypto.GenerateKey()
	require.NoError(t, err)
	depPath, keyPath := filepath.Join(dir, "deployment.json"), filepath.Join(dir, "sender")
	require.NoError(t, os.WriteFile(depPath, deployment, 0o600))
	require.NoError(t, os.WriteFile(keyPath, []byte("0x"+hex.EncodeToString(ethcrypto.FromECDSA(key))), 0o600))

	cmd := newPosTxCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"reward", command, "--eth-rpc", n.serve(t), "--pos-deployment", depPath, "--sender-key", keyPath}, extra...))
	err = cmd.ExecuteContext(context.Background())
	return out.String(), err
}

func TestRewardSettle(t *testing.T) {
	left := func(n *poolNode) int { return n.records[len(n.records)-1] }

	t.Run("a read that still shows the state before the last transaction", func(t *testing.T) {
		n := &poolNode{records: []int{4}, stale: true}
		out, err := n.settle(t)
		require.NoError(t, err, out)
		require.Contains(t, out, "reward pool idle after 2 step(s)")
		require.NotContains(t, out, "no longer due", "the step is chosen on the state of the receipt's block")
		require.Zero(t, left(n))
	})
	t.Run("someone else settles before the simulation", func(t *testing.T) {
		n := &poolNode{records: []int{2}, beforeEstimate: true}
		out, err := n.settle(t)
		require.NoError(t, err, out)
		require.Contains(t, out, "advance: no longer due, choosing again")
		require.Contains(t, out, "reward pool idle after")
		require.Zero(t, left(n))
	})
	t.Run("a mined failure ends the command", func(t *testing.T) {
		// someone else's settlement lands first: ours is mined and reverts, although the pool now says NothingToDo
		n := &poolNode{records: []int{2}, beforeMine: true}
		out, err := n.settle(t)
		require.ErrorContains(t, err, "reverted", out)
		require.Regexp(t, `(?m)^advance: 0x[0-9a-f]{64}$`, out)
		require.NotContains(t, out, "no longer due, choosing")
		require.Equal(t, 1, n.sent, "nothing is paid for again")
	})
	t.Run("a head that does not reach the receipt stops the settlement", func(t *testing.T) {
		defer func(d time.Duration) { vrclient.HeadWait = d }(vrclient.HeadWait)
		vrclient.HeadWait = 20 * time.Millisecond
		n := &poolNode{records: []int{4}, behind: true}
		out, err := n.settle(t)
		require.ErrorContains(t, err, "is mined in block 1", out)
		require.ErrorContains(t, err, "run again to continue")
		require.Regexp(t, `(?m)^advance: 0x[0-9a-f]{64}$`, out)
		require.Less(t, strings.Index(out, "advance: 0x"), strings.Index(out, "Error: "), "the line comes before the error")
		require.Equal(t, 1, n.sent)
	})
	t.Run("a single command warns about it", func(t *testing.T) {
		defer func(d time.Duration) { vrclient.HeadWait = d }(vrclient.HeadWait)
		vrclient.HeadWait = 20 * time.Millisecond
		n := &poolNode{records: []int{4}, behind: true}
		out, err := n.reward(t, "fund", "--value-wei", "1")
		require.NoError(t, err, out)
		require.Regexp(t, `(?m)^fund: 0x[0-9a-f]{64}$`, out)
		require.Contains(t, out, "warning: fund: transaction ")
		require.Less(t, strings.Index(out, "fund: 0x"), strings.Index(out, "warning: "), "the line comes before the warning")
		require.Contains(t, out, "is mined in block 1")
		require.Equal(t, 1, n.sent)
	})
	t.Run("data after the four bytes is another refusal", func(t *testing.T) {
		n := &poolNode{records: []int{2}, refuse: poolNothingToDo + "00"}
		out, err := n.settle(t)
		require.ErrorIs(t, err, ErrPosRelayer, out)
		require.NotContains(t, out, "no longer due, choosing")
		require.Zero(t, n.sent)
	})
	t.Run("refusals are bounded by --max-steps", func(t *testing.T) {
		n := &poolNode{records: []int{2}, refuse: poolNothingToDo}
		out, err := n.settle(t, "--max-steps", "3")
		require.NoError(t, err, out)
		require.Equal(t, 3, strings.Count(out, "no longer due"), out)
		require.Contains(t, out, "stopped after 0 step(s)")
	})
	t.Run("another refusal is an error", func(t *testing.T) {
		n := &poolNode{records: []int{2}, refuse: poolOtherRevert}
		out, err := n.settle(t)
		require.ErrorIs(t, err, ErrPosRelayer, out)
		require.ErrorContains(t, err, poolOtherRevert)
		require.NotContains(t, out, "no longer due, choosing")
	})
}
