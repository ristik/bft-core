package cmd

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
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

func posApplyBondNetwork(t *testing.T) (*vrfake.Chain, string) {
	t.Helper()
	chain, url := fakeNetwork(t)
	home := initHome(t, url)
	_, keys := loadHome(t, home)
	chain.Fund((vrclient.Sender{Key: keys.Operator}).From(), new(big.Int).Mul(big.NewInt(5), big.NewInt(1e18)))
	chain.With(func(c *vrfake.Chain) {
		c.Tag, c.Custody, c.Election, c.Evidence = vrclient.ModuleTagPoS, common.Address{0xc1}, common.Address{0xe1}, common.Address{0xe2}
		c.Pos = vrfake.NewPos()
	})
	return chain, home
}

func TestPoSApplyKeepsFirstBondReceiptAcrossStalePositions(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	stale := func(_ uint64, p vrfake.Position) vrfake.Position {
		p.OpenLots, p.LotCount = 0, 0
		return p
	}
	chain.With(func(c *vrfake.Chain) { c.Pos.PositionView = stale })
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "bonded lot", out)
	require.Equal(t, 4, chain.Sends())

	out, err = runValidator(t, home, "tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "awaiting confirmation")
	out, err = runValidator(t, home, "apply", "--bond", "2000000000000000000")
	require.ErrorContains(t, err, "not visible yet", out)
	require.Equal(t, 4, chain.Sends(), "the stale first-bond view cannot send another bond")
	chain.With(func(c *vrfake.Chain) { c.Head-- })
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "older than required block", out)
	require.Equal(t, 4, chain.Sends(), "a view older than the receipt cannot confirm its effect")
	chain.With(func(c *vrfake.Chain) { c.Head++ })

	chain.With(func(c *vrfake.Chain) { c.Pos.PositionView = nil })
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "nothing to do")
	chain.With(func(c *vrfake.Chain) { c.Pos.PositionView = stale })
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "older than its confirmed state", out)
	require.Equal(t, 4, chain.Sends(), "the confirmation remains a durable floor after the receipt is cleared")
}

func TestPoSApplyConfirmsRebondBeforeDelegation(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) {
		p := c.Pos.Positions[id]
		p.RetirementRequested, p.OpenLots = true, 0
		c.Pos.PositionView = func(_ uint64, p vrfake.Position) vrfake.Position {
			p.Generation, p.RetirementRequested, p.OpenLots = 1, true, 0
			return p
		}
	})
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "bonded lot", out)
	require.Equal(t, 5, chain.Sends(), "only the re-bond was sent")
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "not visible yet", out)
	require.Equal(t, 5, chain.Sends())
	chain.With(func(c *vrfake.Chain) { c.Pos.PositionView = nil })
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, 6, chain.Sends(), "the fresh view permits only delegation of the new generation")
	chain.With(func(c *vrfake.Chain) {
		require.Equal(t, []string{"admit", "bond", "bond", "admit"}, c.Pos.Order)
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
	})
}

func TestPoSUnknownBondFencesAmountChangesUntilResolveProvesLaterGeneration(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	chain.With(func(c *vrfake.Chain) {
		c.AfterSend = func(c *vrfake.Chain, data []byte) {
			if bytes.Equal(selector(data), vrclient.CustodyABI.Methods["bond"].ID) {
				c.HideReceipts = true
			}
		}
	})
	out, err := runValidator(t, home, "apply", "--wait", "20ms")
	require.ErrorContains(t, err, "was not mined", out)
	require.Equal(t, 4, chain.Sends())
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "outcome unknown")
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) {
		c.AfterSend, c.HideReceipts = nil, false
		c.Pos.PositionView = func(_ uint64, p vrfake.Position) vrfake.Position {
			p.OpenLots, p.LotCount = 0, 0
			return p
		}
	})
	out, err = runValidator(t, home, "apply", "--bond", "2000000000000000000")
	require.ErrorContains(t, err, "consumed without a tracked receipt", out)
	require.Equal(t, 4, chain.Sends(), "an altered amount cannot bypass the same identity's fence")
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "outcome unknown at generation 1")

	chain.With(func(c *vrfake.Chain) {
		c.Pos.PositionView = nil
		c.MoveHeadLocked(func(c *vrfake.Chain) {
			p := c.Pos.Positions[id]
			p.Generation, p.OpenLots, p.LotCount = 2, 0, 0
			c.Pos.Delegations[[2]uint64{id, 2}] = c.Pos.Delegations[[2]uint64{id, 1}]
		})
	})
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "consumed without a tracked receipt", out)
	require.Equal(t, 4, chain.Sends(), "the new plan waits for explicit resolution")
	chain.With(func(c *vrfake.Chain) { c.Head -= 2 })
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "waiting for a finalized view")
	chain.With(func(c *vrfake.Chain) { c.Head += 2 })
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "generation advanced to 2 at finalized block")
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, 5, chain.Sends())
	chain.With(func(c *vrfake.Chain) {
		require.EqualValues(t, 2, c.Pos.Positions[id].Generation)
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
	})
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
			sender, err = sender.WithJournal(dir, "vr-transactions", fmt.Sprintf("%x", chain.Network))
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
