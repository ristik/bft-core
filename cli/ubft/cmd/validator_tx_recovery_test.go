package cmd

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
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
	require.ErrorContains(t, err, "the journaled bond", out)
	require.Equal(t, 4, chain.Sends(), "the stale first-bond view cannot send another bond")
	chain.With(func(c *vrfake.Chain) { c.Head-- })
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "execution header", out)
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

func TestValidatorRotateRefusesChangedPayeeWhileJournaled(t *testing.T) {
	chain, url := fakeNetwork(t)
	home := initHome(t, url)
	_, keys := loadHome(t, home)
	chain.Fund((vrclient.Sender{Key: keys.Operator}).From(), big.NewInt(1e18))
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	payeeA, payeeB := common.Address{0xaa}, common.Address{0xbb}
	chain.With(func(c *vrfake.Chain) { c.HideReceipts = true })
	out, err = runValidator(t, home, "rotate", "--new-payee", payeeA.Hex(), "--wait", "20ms")
	require.ErrorContains(t, err, "was not mined", out)
	require.Equal(t, 3, chain.Sends())

	chain.With(func(c *vrfake.Chain) { c.HideReceipts = false })
	out, err = runValidator(t, home, "rotate", "--new-payee", payeeB.Hex())
	require.ErrorContains(t, err, "transaction journal holds operation", out)
	require.ErrorContains(t, err, payeeA.Hex())
	require.ErrorContains(t, err, "tx status or resolve")
	require.NotContains(t, out, "staged:")
	require.Equal(t, payeeA, chain.Identity(id).Staged.Payee)
	require.Equal(t, 3, chain.Sends())

	out, err = runValidator(t, home, "rotate", "--new-payee", payeeA.Hex())
	require.NoError(t, err, out)
	require.Contains(t, out, "staged:")
	require.Contains(t, out, "payee "+payeeA.Hex())
	require.Equal(t, 3, chain.Sends(), "recovery confirms the signed proposal without sending")
	out, err = runValidator(t, home, "rotate", "--new-payee", payeeB.Hex())
	require.NoError(t, err, out)
	require.Contains(t, out, "payee "+payeeB.Hex())
	require.Equal(t, payeeB, chain.Identity(id).Staged.Payee)
	require.Equal(t, 4, chain.Sends())
}

func TestPoSResolveFindsArchivedBondReceiptAfterMaturity(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	bondSent := make(chan struct{})
	var bondOnce sync.Once
	chain.With(func(c *vrfake.Chain) {
		c.AfterSend = func(c *vrfake.Chain, data []byte) {
			if bytes.Equal(selector(data), vrclient.CustodyABI.Methods["bond"].ID) {
				c.HideReceipts = true
				bondOnce.Do(func() { close(bondSent) })
			}
		}
	})
	// End the receipt wait when the hidden bond has been sent, not on a wall-clock deadline that can expire during earlier RPCs on a loaded host.
	previousWait := txWaitContext
	txWaitContext = func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		bounded, cancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-bondSent:
				cancel()
			case <-bounded.Done():
			}
		}()
		return bounded, cancel
	}
	t.Cleanup(func() { txWaitContext = previousWait })
	out, err := runValidator(t, home, "apply", "--wait", "20ms")
	txWaitContext = previousWait
	require.ErrorContains(t, err, "was not mined", out)
	require.Equal(t, 4, chain.Sends())
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "canonical block includes attempt")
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
	require.Equal(t, 4, chain.Sends(), "changing the amount cannot bypass the same identity's fence")

	chain.With(func(c *vrfake.Chain) {
		c.Pos.PositionView = nil
		c.MoveHeadLocked(func(c *vrfake.Chain) {
			p := c.Pos.Positions[id]
			p.RetirementRequested, p.OpenLots = true, 0
			require.EqualValues(t, 1, p.Generation, "the next bond itself must open generation 2")
		})
	})
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "consumed without a tracked receipt", out)
	require.Equal(t, 4, chain.Sends(), "the new plan waits for explicit resolution")
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "confirmed bond of 1000000000000000000 wei")
	require.Contains(t, out, "generation 1")
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, 6, chain.Sends())
	chain.With(func(c *vrfake.Chain) {
		require.EqualValues(t, 2, c.Pos.Positions[id].Generation)
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
	})
}

func TestPoSResolveReleasesRebondWhenFinalizedNonceBelongsToAnotherTransaction(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	_, keys := loadHome(t, home)
	owner := (vrclient.Sender{Key: keys.Operator}).From()
	chain.With(func(c *vrfake.Chain) {
		p := c.Pos.Positions[id]
		p.RetirementRequested, p.OpenLots = true, 0
		c.RejectSend = true
	})
	out, err = runValidator(t, home, "apply", "--wait", "20ms")
	require.ErrorContains(t, err, "broadcast unavailable", out)
	require.Equal(t, 4, chain.Sends())
	chain.With(func(c *vrfake.Chain) {
		c.ConsumeNonceLocked(owner, common.Hash{0xc5})
		c.RejectSend = false
	})
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "a different finalized transaction consumed the nonce and the intended effect is absent")
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, 6, chain.Sends())
	chain.With(func(c *vrfake.Chain) {
		require.EqualValues(t, 2, c.Pos.Positions[id].Generation)
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
	})
}

func TestPoSResolveFindsArchivedClaimReceiptAndPermitsAnotherClaim(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) {
		c.ClaimCredit = big.NewInt(100)
		c.Pos.Positions[id].OpenLots = 0
		c.HideReceipts = true
	})
	out, err = runValidator(t, home, "claim", "--wait", "20ms")
	require.ErrorContains(t, err, "was not mined", out)
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "canonical block includes attempt")
	chain.With(func(c *vrfake.Chain) {
		c.ClaimCredit, c.HideReceipts = big.NewInt(200), false
	})
	out, err = runValidator(t, home, "claim")
	require.ErrorContains(t, err, "consumed without a tracked receipt", out)
	require.Equal(t, 5, chain.Sends())
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "claimed 100 wei")
	out, err = runValidator(t, home, "claim")
	require.NoError(t, err, out)
	require.Contains(t, out, "claimed 200 base units")
	require.Equal(t, 6, chain.Sends())
}

func TestPoSReorgedBondReceiptCannotConfirmReusedLot(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	chain.With(func(c *vrfake.Chain) {
		c.Pos.PositionView = func(_ uint64, p vrfake.Position) vrfake.Position {
			p.OpenLots = 0
			return p
		}
	})
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "bonded lot", out)
	require.Equal(t, 4, chain.Sends())
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) {
		replacement := common.Hash{0xb4}
		c.BlockHashes = map[uint64]common.Hash{c.Head: replacement}
		c.Pos.PositionView = nil
		p := c.Pos.Positions[id]
		require.EqualValues(t, 1, p.Generation)
		require.EqualValues(t, 1, p.OpenLots)
		lots := c.Pos.BondLots[[2]uint64{id, 1}]
		// The replacement branch holds a bond of different value at the same lot ID.
		data, err := vrclient.CustodyABI.Events["Bonded"].Inputs.NonIndexed().Pack(uint64(1), big.NewInt(2e18))
		require.NoError(t, err)
		c.Logs = append(c.Logs, map[string]any{"address": c.Custody, "topics": []common.Hash{
			vrclient.CustodyABI.Events["Bonded"].ID, common.BigToHash(new(big.Int).SetUint64(id)), common.BigToHash(lots[0])},
			"data": hexutil.Bytes(data), "blockHash": replacement})
	})
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "receipt is no longer canonical", out)
	require.Equal(t, 4, chain.Sends())
	out, err = runValidator(t, home, "tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "outcome unknown")
	require.NotContains(t, out, "awaiting confirmation")
}

func TestPoSApplyCanRecoverBondReorgedAfterEffectWasVisible(t *testing.T) {
	chain, home := posApplyBondNetwork(t)
	var bondHash, blockHash common.Hash
	chain.With(func(c *vrfake.Chain) {
		c.AfterSend = func(c *vrfake.Chain, data []byte) {
			if bytes.Equal(selector(data), vrclient.CustodyABI.Methods["bond"].ID) {
				previous := c.Head - 1
				c.FinalizedHead = &previous
			}
		}
	})
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "waiting for a finalized view", out)
	require.Equal(t, 4, chain.Sends())
	id := readConfig(t, home).ID
	v, keys := loadHome(t, home)
	readFloor := func() vrclient.PositionFloor {
		t.Helper()
		dataDir := v.abs(v.cfg.DataDir)
		if dataDir == "" {
			dataDir = v.home
		}
		s, err := (vrclient.Sender{Key: keys.Operator, ChainID: chain.ChainID}).WithJournal(dataDir, "vr-transactions", fmt.Sprintf("%x", chain.Network))
		require.NoError(t, err)
		defer s.CloseJournal()
		floor, err := s.PositionFloor(vrclient.TxGeneration{Contract: chain.Custody, ID: id})
		require.NoError(t, err)
		return floor
	}
	require.Zero(t, readFloor(), "a canonical but unfinalized bond cannot establish a floor")
	chain.With(func(c *vrfake.Chain) {
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots, "the bond's effect was visible")
		for hash, receipt := range c.Receipts {
			if receipt["blockNumber"] == hexutil.Uint64(c.Head) {
				bondHash, blockHash = hash, receipt["blockHash"].(common.Hash)
			}
		}
	})
	require.NotEmpty(t, bondHash)
	out, err = runValidator(t, home, "tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, bondHash.Hex())
	require.Contains(t, out, blockHash.Hex())
	out, err = runValidator(t, home, "tx", "resolve", "--confirm-effect", bondHash.Hex())
	require.ErrorContains(t, err, "waiting for a finalized view", out)
	_, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err)
	require.Zero(t, readFloor(), "explicit resolution cannot establish an unfinalized floor either")

	chain.With(func(c *vrfake.Chain) {
		c.ReplaceHeadLocked(common.Hash{0xb4})
		c.AfterSend, c.FinalizedHead = nil, nil
		pos := c.Pos.Positions[id]
		pos.OpenLots, pos.LotCount = 0, 0
		delete(c.Pos.BondLots, [2]uint64{id, pos.Generation})
		c.MoveHeadLocked(func(*vrfake.Chain) {})
	})
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "receipt is no longer canonical", out)
	out, err = runValidator(t, home, "tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "outcome unknown")
	require.Contains(t, out, bondHash.Hex(), "the original signed attempt is recoverable")
	require.Zero(t, readFloor(), "the orphaned effect never establishes a floor")
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Equal(t, 5, chain.Sends(), "resolve rebroadcasts the original bond")
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "nothing to do")
	require.Equal(t, 5, chain.Sends())
	require.EqualValues(t, 1, readFloor().BondedGeneration)
	chain.With(func(c *vrfake.Chain) {
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
		require.NotEqual(t, blockHash, c.Receipts[bondHash]["blockHash"])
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
				c.ConsumeNonceLocked(sender.From(), common.Hash{0xaa})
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
