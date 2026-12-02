package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

func signerSetArgs(addrs [vrclient.MultisigSignerCount]common.Address) []string {
	var args []string
	for _, addr := range addrs {
		args = append(args, "--signer", addr.Hex())
	}
	return args
}

func signerSetRecoveryFixture(t *testing.T) (*govNet, string, string, [vrclient.MultisigSignerCount]common.Address) {
	t.Helper()
	g := newGovNet(t)
	var next [vrclient.MultisigSignerCount]common.Address
	g.chain.With(func(c *vrfake.Chain) { next = c.Signers })
	next[0] = common.HexToAddress("0x42")
	prop, bundle := filepath.Join(g.dir, "change.json"), filepath.Join(g.dir, "bundle.json")
	out, err := runGov(t, g.args(append([]string{"signers", "propose", "--out", prop}, signerSetArgs(next)...)...)...)
	require.NoError(t, err, out)
	args := signerApprovalArgs(t, prop, g.keys[0], g.keys[1], g.keys[2])
	out, err = runGov(t, g.args(append(args, "--out", bundle)...)...)
	require.NoError(t, err, out)
	var p govProposal
	require.NoError(t, readJSON(prop, &p))
	_, change, err := signerSetProposal(p)
	require.NoError(t, err)
	return g, prop, bundle, change.Next
}

func savedSignerSetAttempt(t *testing.T, dir string) (*types.Transaction, bool) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "vr-transactions", "*", "*.json"))
	require.NoError(t, err)
	require.Len(t, paths, 1)
	var entry struct {
		Attempts []struct {
			Raw      hexutil.Bytes
			Accepted bool
		}
	}
	require.NoError(t, readJSON(paths[0], &entry))
	require.Len(t, entry.Attempts, 1)
	var tx types.Transaction
	require.NoError(t, tx.UnmarshalBinary(entry.Attempts[0].Raw))
	return &tx, entry.Attempts[0].Accepted
}

func TestGovernanceSignerSetExplicitRecovery(t *testing.T) {
	g, prop, bundle, next := signerSetRecoveryFixture(t)
	other := next
	other[0] = common.HexToAddress("0x43")

	run := func(args ...string) (string, error) {
		return runGov(t, g.args(append(args, "--sender-key", g.sender, "--data-dir", g.dir, "--wait", "100ms")...)...)
	}
	g.chain.With(func(c *vrfake.Chain) { c.RejectSend = true })
	_, err := run("signers", "stage", "--bundle", bundle)
	require.ErrorContains(t, err, "broadcast unavailable")
	stage, accepted := savedSignerSetAttempt(t, g.dir)
	require.False(t, accepted)
	stageHash := stage.Hash()
	require.Zero(t, g.chain.Sends())
	out, err := run("tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, stageHash.Hex())
	require.Contains(t, out, "broadcast acknowledged: false")
	g.chain.With(func(c *vrfake.Chain) { c.RejectSend = false })
	out, err = run("tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "verified the expected SignersProposed effect")
	require.Equal(t, 1, g.chain.Sends())
	g.chain.With(func(c *vrfake.Chain) {
		require.Contains(t, c.Receipts, stageHash, "the exact persisted bytes were sent")
		c.Progress += 2000
		c.UcTime += 3600
		c.RejectSend = true
	})
	_, err = run("signers", "apply", "--proposal", prop)
	require.ErrorContains(t, err, "broadcast unavailable")
	apply, accepted := savedSignerSetAttempt(t, g.dir)
	require.False(t, accepted)
	applyHash := apply.Hash()
	_, err = run("tx", "resolve")
	require.ErrorContains(t, err, "original --proposal")

	g.chain.With(func(c *vrfake.Chain) {
		c.RejectSend = false
		c.AfterSend = func(c *vrfake.Chain, data []byte) {
			if bytes.Equal(data, vrclient.MultisigABI.Methods["applySigners"].ID) {
				encoded, err := vrclient.MultisigABI.Events["SignersChanged"].Inputs.Pack(other)
				require.NoError(t, err)
				c.Logs[len(c.Logs)-1]["data"] = hexutil.Bytes(encoded)
			}
		}
	})
	out, err = run("tx", "resolve", "--proposal", prop)
	require.NoError(t, err, out)
	require.Contains(t, out, "receipt does not prove the expected SignersChanged effect")
	require.Contains(t, out, "saved evidence in")
	require.Equal(t, 2, g.chain.Sends())
	g.chain.With(func(c *vrfake.Chain) { require.Contains(t, c.Receipts, applyHash) })
	out, err = run("tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "no outstanding transaction")
	require.Contains(t, out, "receipt does not prove the expected SignersChanged effect")

	g.chain.With(func(c *vrfake.Chain) {
		c.RestageSignersLocked(next)
		finalized := c.Head
		c.FinalizedHead = &finalized
		c.AfterSend = func(c *vrfake.Chain, _ []byte) {
			c.Logs[len(c.Logs)-1]["address"] = common.HexToAddress("0x99")
		}
	})
	_, err = run("signers", "apply", "--proposal", prop)
	require.ErrorContains(t, err, "receipt does not prove the expected SignersChanged effect")
	require.ErrorContains(t, err, "resolve with the original inputs")
	out, err = run("tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "awaiting confirmation")
	g.chain.With(func(c *vrfake.Chain) { c.FinalizedHead = nil })
	out, err = run("tx", "resolve", "--proposal", prop)
	require.NoError(t, err, out)
	require.Contains(t, out, "saved evidence in")
	require.Equal(t, 3, g.chain.Sends(), "an occupied mismatch journal can be resolved without resending")

	g.chain.With(func(c *vrfake.Chain) {
		c.RestageSignersLocked(next)
		c.AfterSend = func(c *vrfake.Chain, _ []byte) { c.Logs = c.Logs[:len(c.Logs)-1] }
	})
	_, err = run("signers", "apply", "--proposal", prop)
	require.ErrorContains(t, err, "The finalized receipt was archived")
	out, err = run("tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "no outstanding transaction")
}

func TestGovernanceSignerSetApplyAfterDifferentFinalizedTransaction(t *testing.T) {
	g, prop, bundle, next := signerSetRecoveryFixture(t)
	run := func(args ...string) (string, error) {
		return runGov(t, g.args(append(args, "--sender-key", g.sender, "--data-dir", g.dir, "--wait", "100ms")...)...)
	}
	out, err := run("signers", "stage", "--bundle", bundle)
	require.NoError(t, err, out)
	g.chain.With(func(c *vrfake.Chain) {
		c.Progress += 2000
		c.UcTime += 3600
		c.RejectSend = true
	})
	_, err = run("signers", "apply", "--proposal", prop)
	require.ErrorContains(t, err, "broadcast unavailable")
	saved, accepted := savedSignerSetAttempt(t, g.dir)
	require.False(t, accepted)
	payer, err := types.Sender(types.LatestSignerForChainID(saved.ChainId()), saved)
	require.NoError(t, err)
	g.chain.With(func(c *vrfake.Chain) {
		c.RejectSend = false
		require.Equal(t, saved.Nonce(), c.Nonces[payer])
		c.ConsumeNonceLocked(payer, common.Hash{0x6c})
	})

	out, err = run("tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "without a tracked receipt")
	require.Contains(t, out, "pass the original --proposal")
	_, err = run("signers", "apply", "--proposal", prop)
	require.ErrorContains(t, err, "a finalized nonce was consumed without a tracked receipt")
	out, err = run("tx", "resolve", "--proposal", prop)
	require.NoError(t, err, out)
	require.Contains(t, out, "a different finalized transaction consumed the nonce and the intended effect is absent")
	require.Equal(t, 1, g.chain.Sends(), "recovery does not rebroadcast the saved apply")

	out, err = run("signers", "apply", "--proposal", prop)
	require.NoError(t, err, out)
	require.Equal(t, 2, g.chain.Sends())
	g.chain.With(func(c *vrfake.Chain) {
		require.Equal(t, next, c.Signers)
		require.Equal(t, saved.Nonce()+2, c.Nonces[payer])
		require.NotContains(t, c.Receipts, saved.Hash())
	})
}

func TestGovernanceSignerSetValidatorConfirmRefused(t *testing.T) {
	g, prop, bundle, _ := signerSetRecoveryFixture(t)
	home := initHome(t, g.url, "--operator-key", g.sender, "--data-dir", g.dir)
	run := func(args ...string) (string, error) {
		return runGov(t, g.args(append(args, "--sender-key", g.sender, "--data-dir", g.dir, "--wait", "100ms")...)...)
	}
	out, err := run("signers", "stage", "--bundle", bundle)
	require.NoError(t, err, out)
	g.chain.With(func(c *vrfake.Chain) {
		c.Progress += 2000
		c.UcTime += 3600
		finalized := c.Head
		c.FinalizedHead = &finalized
		c.AfterSend = func(c *vrfake.Chain, _ []byte) { c.Logs = c.Logs[:len(c.Logs)-1] }
	})
	_, err = run("signers", "apply", "--proposal", prop)
	require.ErrorContains(t, err, "receipt does not prove the expected SignersChanged effect")
	saved, _ := savedSignerSetAttempt(t, g.dir)
	confirm := func() {
		t.Helper()
		out, err := runValidator(t, home, "tx", "resolve", "--confirm-effect", saved.Hash().Hex())
		require.ErrorContains(t, err, "Use ubft governance tx resolve", out)
		require.NotContains(t, out, "confirmed the journaled operation's effect")
	}
	confirm()
	out, err = run("tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "awaiting confirmation")

	g.chain.With(func(c *vrfake.Chain) { c.FinalizedHead = nil })
	out, err = run("tx", "resolve", "--proposal", prop)
	require.NoError(t, err, out)
	require.Contains(t, out, "receipt does not prove the expected SignersChanged effect")
	require.Contains(t, out, "saved evidence in")
	confirm()
	out, err = run("tx", "status")
	require.NoError(t, err, out)
	require.Contains(t, out, "no outstanding transaction")
	require.Contains(t, out, "receipt does not prove the expected SignersChanged effect")
	require.Equal(t, 2, g.chain.Sends())
}

func TestGovernanceSignerSetSupersededApply(t *testing.T) {
	for _, attempted := range []bool{false, true} {
		t.Run(fmt.Sprintf("broadcast-attempted=%t", attempted), func(t *testing.T) {
			g, prop, bundle, next := signerSetRecoveryFixture(t)
			home := initHome(t, g.url, "--operator-key", g.sender, "--data-dir", g.dir)
			run := func(args ...string) (string, error) {
				return runGov(t, g.args(append(args, "--sender-key", g.sender, "--data-dir", g.dir, "--wait", "100ms")...)...)
			}
			out, err := run("signers", "stage", "--bundle", bundle)
			require.NoError(t, err, out)
			other := next
			other[0] = common.HexToAddress("0x43")
			g.chain.With(func(c *vrfake.Chain) {
				c.Progress += 2000
				c.UcTime += 3600
				if attempted {
					c.RejectSend = true
					return
				}
				checks := 0
				c.AfterCall = func(c *vrfake.Chain, target common.Address, data []byte, _ common.Hash) {
					if target == c.Governor && bytes.Equal(data, vrclient.MultisigABI.Methods["nextSigners"].ID) {
						checks++
						if checks == 2 { // Move the head after the signing check pinned it.
							c.RestageSignersLocked(other)
							c.AfterCall = nil
						}
					}
				}
			})
			_, err = run("signers", "apply", "--proposal", prop)
			if attempted {
				require.ErrorContains(t, err, "broadcast unavailable")
				g.chain.With(func(c *vrfake.Chain) {
					c.RejectSend = false
					c.RestageSignersLocked(other)
				})
			} else {
				require.ErrorContains(t, err, "staged signer set does not match")
			}
			out, err = runValidator(t, home, "tx", "status")
			require.NoError(t, err, out)
			require.Contains(t, out, "apply signer set", "the validator uses the same journal")
			if !attempted {
				require.Contains(t, out, "has never been broadcast")
			} else {
				require.NotContains(t, out, "has never been broadcast")
			}
			for _, cap := range [][]string{nil, {"--replacement-fee-cap", "10000000000"}} {
				out, err = runValidator(t, home, append([]string{"tx", "resolve", "--wait", "100ms"}, cap...)...)
				require.ErrorContains(t, err, "requires the governance preflight", out)
			}
			require.Equal(t, 1, g.chain.Sends(), "the validator must never send the saved apply")
			out, err = run("tx", "resolve", "--proposal", prop)
			if attempted {
				require.ErrorContains(t, err, "A broadcast may already have occurred", out)
				out, err = run("tx", "status")
				require.NoError(t, err, out)
				require.Contains(t, out, "apply signer set", "an unacknowledged send still fences the payer")
				require.Equal(t, 1, g.chain.Sends())
				return
			}
			require.NoError(t, err, out)
			require.Contains(t, out, "abandoned superseded apply")
			require.Contains(t, out, "unconsumed at finalized block")
			require.Equal(t, 1, g.chain.Sends(), "abandoning the old set does not apply the new one")
			out, err = run("tx", "status")
			require.NoError(t, err, out)
			require.Contains(t, out, "no outstanding transaction")
			require.Contains(t, out, "abandoned superseded apply")

			cancel := filepath.Join(g.dir, "cancel.json")
			out, err = runGov(t, g.args("signers", "cancel", "--out", cancel)...)
			require.NoError(t, err, out)
			approvals := signerApprovalArgs(t, cancel, g.keys[0], g.keys[1], g.keys[2])
			cancelBundle := cancel + ".bundle"
			out, err = runGov(t, g.args(append(approvals, "--out", cancelBundle)...)...)
			require.NoError(t, err, out)
			out, err = run("signers", "stage", "--bundle", cancelBundle)
			require.NoError(t, err, out)
			require.Contains(t, out, "staged signer set withdrawn")
			require.Equal(t, 2, g.chain.Sends(), "the original payer can send a new governance operation")
		})
	}
}

func signerApprovalArgs(t *testing.T, proposal string, keys ...string) []string {
	t.Helper()
	args := []string{"aggregate", "--proposal", proposal}
	for i, key := range keys {
		path := fmt.Sprintf("%s.approval%d.json", proposal, i+1)
		out, err := runGov(t, "signers", "approve", "--proposal", proposal, "--signer-key", key, "--out", path)
		require.NoError(t, err, out)
		args = append(args, "--approval", path)
	}
	return args
}

func TestGovernanceSignerSetRotationAndJournalResume(t *testing.T) {
	g := newGovNet(t)
	var initial [5]common.Address
	g.chain.With(func(c *vrfake.Chain) { initial = c.Signers })
	replacement, err := ethcrypto.GenerateKey()
	require.NoError(t, err)
	added := ethcrypto.PubkeyToAddress(replacement.PublicKey)
	removed := ethcrypto.PubkeyToAddress(g.keyObjs[0].PublicKey)
	next := initial
	for i := range next {
		if next[i] == removed {
			next[i] = added
		}
	}
	prop, bundle := filepath.Join(g.dir, "signers.json"), filepath.Join(g.dir, "signers.bundle.json")
	propose := append([]string{"signers", "propose", "--out", prop}, signerSetArgs(next)...)
	out, err := runGov(t, g.args(append(propose, "--dry-run")...)...)
	require.NoError(t, err, out)
	require.Contains(t, out, "threshold: 3 of 5")
	require.Contains(t, out, removed.Hex())
	require.Contains(t, out, added.Hex())
	require.NoFileExists(t, prop)
	_, err = runGov(t, g.args(append(propose, "--threshold", "4")...)...)
	require.ErrorContains(t, err, "threshold cannot be changed")
	out, err = runGov(t, g.args(propose...)...)
	require.NoError(t, err, out)
	var p govProposal
	require.NoError(t, readJSON(prop, &p))
	cp, change, err := signerSetProposal(p)
	require.NoError(t, err)
	require.Equal(t, cp.multisig, cp.target)
	require.Contains(t, change.Next, added)
	require.NotContains(t, change.Next, removed)

	unwritten := filepath.Join(g.dir, "dry-approval.json")
	out, err = runGov(t, g.args("signers", "approve", "--proposal", prop, "--signer-key", g.keys[0], "--out", unwritten, "--dry-run")...)
	require.NoError(t, err, out)
	require.NoFileExists(t, unwritten)
	out, err = runGov(t, "sign", "--proposal", prop, "--signer-key", g.keys[0])
	require.ErrorContains(t, err, "signers approve", out)
	agg := signerApprovalArgs(t, prop, g.keys[2], g.keys[0], g.keys[1])
	_, err = runGov(t, g.args(agg[:len(agg)-2]...)...)
	require.ErrorContains(t, err, "needs 3 distinct signers")
	out, err = runGov(t, g.args(append(agg, "--out", bundle)...)...)
	require.NoError(t, err, out)
	var b govBundle
	require.NoError(t, readJSON(bundle, &b))
	b.Approvals = b.Approvals[:2]
	short := filepath.Join(g.dir, "two-approvals.json")
	raw, err := json.Marshal(b)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(short, raw, 0o600))
	_, err = runGov(t, g.args("signers", "stage", "--bundle", short, "--sender-key", g.sender, "--dry-run")...)
	require.ErrorContains(t, err, "needs 3 distinct signers")
	_, err = g.execBundle(bundle, "--dry-run")
	require.ErrorContains(t, err, "signers stage")

	stage := []string{"signers", "stage", "--bundle", bundle, "--sender-key", g.sender, "--data-dir", g.dir}
	out, err = runGov(t, g.args(append(stage, "--dry-run")...)...)
	require.NoError(t, err, out)
	require.Contains(t, out, "dry run: nothing sent")
	require.NoDirExists(t, filepath.Join(g.dir, "vr-transactions"))
	require.Zero(t, g.chain.Sends())
	g.chain.With(func(c *vrfake.Chain) { c.HideReceipts = true })
	out, err = runGov(t, g.args(append(stage, "--wait", "30ms")...)...)
	require.ErrorContains(t, err, "was not mined", out)
	require.Equal(t, 1, g.chain.Sends())
	g.chain.With(func(c *vrfake.Chain) { c.HideReceipts = false })
	// Reconciliation must use the exact saved operation even though the multisig nonce has advanced.
	out, err = runGov(t, g.args(stage...)...)
	require.NoError(t, err, out)
	require.Contains(t, out, "signer set staged")
	require.Equal(t, 1, g.chain.Sends())
	_, err = runGov(t, g.args(stage...)...)
	require.ErrorContains(t, err, "propose again")

	out, err = runGov(t, g.args("list")...)
	require.NoError(t, err, out)
	require.Contains(t, out, "next signers")
	require.Contains(t, out, "applicable after progress")
	apply := []string{"signers", "apply", "--proposal", prop, "--sender-key", g.sender, "--data-dir", g.dir}
	_, err = runGov(t, g.args(append(apply, "--dry-run")...)...)
	require.ErrorContains(t, err, "DelayNotElapsed")
	g.chain.With(func(c *vrfake.Chain) { c.Progress += c.Config.DelayRounds })
	_, err = runGov(t, g.args(append(apply, "--dry-run")...)...)
	require.ErrorContains(t, err, "DelayNotElapsed")
	g.chain.With(func(c *vrfake.Chain) { c.UcTime += c.Config.DelaySeconds })
	out, err = runGov(t, g.args(append(apply, "--dry-run")...)...)
	require.NoError(t, err, out)
	require.Contains(t, out, "dry run: nothing sent")
	require.Equal(t, 1, g.chain.Sends())
	g.chain.With(func(c *vrfake.Chain) {
		c.AfterCall = func(c *vrfake.Chain, target common.Address, data []byte, _ common.Hash) {
			if target == c.Governor && bytes.HasPrefix(data, vrclient.MultisigABI.Methods["nextSigners"].ID) {
				c.MoveHeadLocked(func(c *vrfake.Chain) {
					c.Config.Governor = common.HexToAddress("0x1234")
					c.AfterCall = nil
				})
			}
		}
	})
	out, err = runGov(t, g.args(apply...)...)
	require.ErrorContains(t, err, "VR's governor is", out)
	require.Equal(t, 1, g.chain.Sends(), "a governor transition before broadcast interrupts apply")
	g.chain.With(func(c *vrfake.Chain) { c.Config.Governor = c.Governor })
	out, err = runGov(t, g.args(apply...)...)
	require.NoError(t, err, out)
	require.Contains(t, out, "active signers")
	require.Equal(t, 2, g.chain.Sends())
	g.chain.With(func(c *vrfake.Chain) {
		require.Equal(t, change.Next, c.Signers)
		require.Equal(t, cp.p.Nonce+1, c.MsigNonce, "permissionless apply consumes no approval nonce")
	})

	// The removed key cannot approve online. The replacement can participate
	// in the next stage, and the new threshold can withdraw that stage.
	undo := filepath.Join(g.dir, "undo.json")
	out, err = runGov(t, g.args(append([]string{"signers", "propose", "--out", undo}, signerSetArgs(initial)...)...)...)
	require.NoError(t, err, out)
	out, err = runGov(t, g.args("signers", "approve", "--proposal", undo, "--signer-key", g.keys[0], "--dry-run")...)
	require.ErrorContains(t, err, "is not one of the multisig's signers", out)
	newKey := writeKeyFile(t, g.dir, "replacement.key", replacement)
	restage := func(proposal string) string {
		t.Helper()
		file := proposal + ".bundle"
		args := signerApprovalArgs(t, proposal, newKey, g.keys[1], g.keys[2])
		out, err := runGov(t, g.args(append(args, "--out", file)...)...)
		require.NoError(t, err, out)
		out, err = runGov(t, g.args("signers", "stage", "--bundle", file, "--sender-key", g.sender, "--data-dir", g.dir)...)
		require.NoError(t, err, out)
		return out
	}
	require.Contains(t, restage(undo), "signer set staged")
	_, err = runGov(t, g.args(append(apply, "--dry-run")...)...)
	require.ErrorContains(t, err, "staged signer set does not match")
	cancel := filepath.Join(g.dir, "cancel.json")
	out, err = runGov(t, g.args("signers", "cancel", "--out", cancel)...)
	require.NoError(t, err, out)
	require.Contains(t, restage(cancel), "staged signer set withdrawn")
	_, err = runGov(t, g.args(append(apply, "--dry-run")...)...)
	require.ErrorContains(t, err, "NoPendingSigners")
	g.chain.With(func(c *vrfake.Chain) { require.Equal(t, change.Next, c.Signers) })
}

func TestGovernanceSignerSetE2E(t *testing.T) {
	bin := os.Getenv("UBFT_VALIDATOR_E2E_ANVIL")
	if bin == "" {
		t.Skip("set UBFT_VALIDATOR_E2E_ANVIL to run the signer rotation against the contract bytecode")
	}
	a := startAnvil(t, bin)
	a.load(filepath.Join("testdata", "validator-e2e"))
	dir := t.TempDir()
	sender := writeKeyFile(t, dir, "sender.key", e2eKey(t, "payer"))
	gov := func(args ...string) string {
		t.Helper()
		out, err := runGov(t, append(args, "--rpc", a.url)...)
		require.NoError(t, err, out)
		return out
	}
	var next [5]common.Address
	var keys []string
	for i := range next {
		name := fmt.Sprintf("signer-%d", i+1)
		k := e2eKey(t, name)
		keys = append(keys, writeKeyFile(t, dir, name+".key", k))
		next[i] = ethcrypto.PubkeyToAddress(k.PublicKey)
	}
	removed := next[0]
	next[0] = common.HexToAddress("0x1234")
	prop, bundle := filepath.Join(dir, "proposal.json"), filepath.Join(dir, "bundle.json")
	gov(append([]string{"signers", "propose", "--out", prop}, signerSetArgs(next)...)...)
	gov(append(signerApprovalArgs(t, prop, keys[:3]...), "--out", bundle)...)
	require.Contains(t, gov("signers", "stage", "--bundle", bundle, "--sender-key", sender, "--data-dir", dir), "signer set staged")
	cfg, err := a.vr.Config(t.Context())
	require.NoError(t, err)
	pending, progress, ucTime, err := a.vr.MultisigPendingSigners(t.Context(), cfg.Governor)
	require.NoError(t, err)
	require.True(t, pending)
	a.setClock(progress, ucTime)
	require.Contains(t, gov("signers", "apply", "--proposal", prop, "--sender-key", sender, "--data-dir", dir), "active signers")
	active, err := a.vr.MultisigSigners(t.Context(), cfg.Governor)
	require.NoError(t, err)
	require.Contains(t, active, next[0])
	require.NotContains(t, active, removed)
	ok, _, _, err := a.vr.MultisigPendingSigners(t.Context(), cfg.Governor)
	require.NoError(t, err)
	require.False(t, ok)
}
