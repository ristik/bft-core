package cmd

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/vrclient"
	"github.com/unicitynetwork/bft-core/vrclient/vrfake"
)

func TestPoSApplyReusesTheReconciledSender(t *testing.T) {
	chain, url := fakeNetwork(t)
	home := initHome(t, url)
	_, keys := loadHome(t, home)
	sender := vrclient.Sender{Key: keys.Operator}
	chain.Fund(sender.From(), new(big.Int).Mul(big.NewInt(2), big.NewInt(1e18)))
	chain.With(func(c *vrfake.Chain) {
		c.Tag, c.Custody, c.Election, c.Evidence = vrclient.ModuleTagPoS, common.Address{0xc1}, common.Address{0xe1}, common.Address{0xe2}
		c.Pos = vrfake.NewPos()
		c.HideReceipts = true
		c.Nonces[sender.From()] = 7
	})

	out, err := runValidator(t, home, "apply", "--wait", "15ms")
	require.ErrorContains(t, err, "was not mined", out)
	require.Equal(t, 1, chain.Sends(), "only the first VR registration was sent")
	require.Zero(t, readConfig(t, home).ID)

	var moduleReads int
	chain.With(func(c *vrfake.Chain) {
		c.HideReceipts = false
		c.Logs = nil // the registration index still lags the receipt and registration nonce
		c.AfterCall = func(_ *vrfake.Chain, to common.Address, data []byte, _ common.Hash) {
			if to == c.Registry && bytes.Equal(data, vrclient.VRABI.Methods["activeModule"].ID) {
				moduleReads++
			}
		}
	})
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "already mined")
	require.Equal(t, 1, moduleReads, "the PoS dispatch uses the open connection and sender")
	require.EqualValues(t, 5, readConfig(t, home).ID)
	chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 4)
		require.Equal(t, vrclient.VRABI.Methods["register"].ID, selector(c.Sent[0]))
		require.Equal(t, vrclient.CustodyABI.Methods["register"].ID, selector(c.Sent[1]))
		require.Equal(t, vrclient.PosElectionABI.Methods["admitDelegation"].ID, selector(c.Sent[2]))
		require.Equal(t, vrclient.CustodyABI.Methods["bond"].ID, selector(c.Sent[3]))
		require.EqualValues(t, 11, c.Nonces[sender.From()])
	})

	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "nothing to do")
	require.Equal(t, 4, chain.Sends())
}

func TestValidatorRecoveryWaitsForExplicitResolveBeforePolicyGuards(t *testing.T) {
	for _, tc := range []struct {
		name    string
		result  string
		retired bool
		want    string
	}{
		{name: "missing result", want: "requires a certified --result"},
		{name: "wrong result", result: (common.Hash{0xff}).Hex(), want: "differs from expected"},
		{name: "retired", result: (common.Hash{0x77}).Hex(), retired: true, want: "requested retirement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, url := fakeNetwork(t)
			home := initHome(t, url)
			v, keys := loadHome(t, home)
			reg, _, _, err := registration(v, keys, 0)
			require.NoError(t, err)
			rid := [32]byte{0x77}
			election := common.Address{0xe1}
			var original common.Hash
			responses := readinessRPC(func(result any, method string, args []any) error {
				switch method {
				case "eth_getTransactionCount":
					*result.(*hexutil.Uint64) = 7
				case "eth_getTransactionReceipt":
				case "eth_sendRawTransaction":
					var tx types.Transaction
					require.NoError(t, tx.UnmarshalBinary(args[0].(hexutil.Bytes)))
					original = tx.Hash()
					return fmt.Errorf("did not receive broadcast acknowledgement")
				default:
					t.Fatalf("unexpected RPC %s", method)
				}
				return nil
			})
			sender := vrclient.Sender{RPC: responses, Key: keys.Operator, ChainID: chain.ChainID, Wait: time.Second}
			id := chain.AddMember(sender.From(), reg)
			chain.With(func(c *vrfake.Chain) {
				c.Tag, c.Custody, c.Election, c.Evidence = vrclient.ModuleTagPoS, common.Address{0xc1}, election, common.Address{0xe2}
				c.Pos = vrfake.NewPos()
				c.Pos.Positions[id] = &vrfake.Position{Generation: 1, OpenLots: 1, RetirementRequested: tc.retired}
				c.Pos.OpenResult = rid
				c.Pos.Frozen = []vrclient.FrozenMember{{Id: id, Generation: 1, Weight: 1, Raw: 1}}
				c.Nonces[sender.From()] = 7
			})

			dir := v.abs(v.cfg.DataDir)
			if dir == "" {
				dir = v.home
			}
			sender, err = sender.WithJournal(filepath.Join(dir, "vr-transactions", fmt.Sprintf("%x", chain.Network)))
			require.NoError(t, err)
			defer sender.CloseJournal()
			data, err := vrclient.PosCalldata(vrclient.PosPublishABI, "finalizeCandidate", rid)
			require.NoError(t, err)
			_, _, err = sender.Send(context.Background(), vrclient.Plan{From: sender.From(), Tx: vrclient.Tx{To: election, Data: data},
				Gas: 24_000, Tip: big.NewInt(8), FeeCap: big.NewInt(16)})
			require.ErrorContains(t, err, "did not receive broadcast acknowledgement")
			sender.CloseJournal()

			args := []string{"pos-publish", "--participate", "--proof-member", fmt.Sprint(id)}
			if tc.result != "" {
				args = append(args, "--result", tc.result)
			}
			out, err := runValidator(t, home, args...)
			if tc.retired {
				require.NoError(t, err, out)
				require.Contains(t, out, tc.want)
			} else {
				require.ErrorContains(t, err, tc.want, out)
			}
			out, err = runValidator(t, home, "tx", "status")
			require.NoError(t, err, out)
			require.Contains(t, out, original.Hex())
			require.Contains(t, out, "broadcast acknowledged: false")
			chain.With(func(c *vrfake.Chain) {
				require.EqualValues(t, 7, c.Nonces[sender.From()], "guards and status must never broadcast")
				c.Nonces[sender.From()]++ // a different finalized transaction consumed the nonce
			})
			out, err = runValidator(t, home, "tx", "resolve")
			require.NoError(t, err, out)
			require.Contains(t, out, "finalized nonce 8 consumed journal nonce 7")
			out, err = runValidator(t, home, "tx", "status")
			require.NoError(t, err, out)
			require.Contains(t, out, "no outstanding transaction")
			require.Zero(t, chain.Sends())
		})
	}
}
