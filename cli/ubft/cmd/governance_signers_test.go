package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/vrclient"
	"github.com/unicitynetwork/bft-core/vrclient/vrfake"
)

func signerSetArgs(addrs [vrclient.MultisigSignerCount]common.Address) []string {
	var args []string
	for _, addr := range addrs {
		args = append(args, "--signer", addr.Hex())
	}
	return args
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
