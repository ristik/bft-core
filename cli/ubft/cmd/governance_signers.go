package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func govSignersCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "signers", Short: "Review, approve, stage and apply Foundation signer-set changes"}
	cmd.AddCommand(govSignerSetProposalCmd(false), govSignerSetProposalCmd(true), govApproveCmd(true), govStageSignersCmd(), govApplySignersCmd())
	return cmd
}

func govSignerSetProposalCmd(cancel bool) *cobra.Command {
	var f proposeFlags
	var signers []string
	threshold := vrclient.MultisigThreshold
	cmd := &cobra.Command{
		Use:   "propose",
		Short: "Propose the five addresses that will make up the next signer set",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			change := vrclient.SignerSetChange{Cancel: cancel}
			if !cancel {
				if threshold != vrclient.MultisigThreshold {
					return fmt.Errorf("%w: FoundationMultisig fixes the threshold at %d of %d; the threshold cannot be changed",
						ErrGovernance, vrclient.MultisigThreshold, vrclient.MultisigSignerCount)
				}
				if len(signers) != len(change.Next) {
					return fmt.Errorf("%w: supply all %d signer addresses with --signer", ErrGovernance, len(change.Next))
				}
				for i, signer := range signers {
					if !common.IsHexAddress(signer) {
						return fmt.Errorf("%w: --signer %q is not an address", ErrGovernance, vrclient.Clean(signer))
					}
					change.Next[i] = common.HexToAddress(signer)
				}
				slices.SortFunc(change.Next[:], func(a, b common.Address) int { return bytes.Compare(a[:], b[:]) })
			}
			data, err := change.Calldata()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			gc, err := f.dial(ctx)
			if err != nil {
				return err
			}
			defer gc.close()
			gov := gc.cfg.Governor
			if err := gc.vr.CheckMultisigPolicy(ctx, gov); err != nil {
				return err
			}
			current, err := gc.vr.MultisigSigners(ctx, gov)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "current signers: %v\n", current)
			if cancel {
				next, err := gc.vr.MultisigNextSigners(ctx, gov)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "staged signers: %v\n", next)
			}
			return propose(cmd, &f, gc, gov, data)
		},
	}
	f.add(cmd)
	if cancel {
		cmd.Use = "cancel"
		cmd.Short = "Propose withdrawing the staged signer set"
	} else {
		cmd.Flags().StringSliceVar(&signers, "signer", nil, "one address in the next signer set (repeat for all five)")
		cmd.Flags().IntVar(&threshold, "threshold", threshold, "assert the contract's fixed approval threshold")
	}
	return cmd
}

type signerSetTxFlags struct {
	govFlags
	key     string
	dataDir string
	dryRun  bool
	wait    time.Duration
}

func (f *signerSetTxFlags) add(cmd *cobra.Command) {
	f.addSender(cmd)
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false, "preview and simulate without sending or opening a journal")
}

func (f *signerSetTxFlags) addSender(cmd *cobra.Command) {
	f.govFlags.add(cmd)
	cmd.Flags().StringVar(&f.key, "sender-key", "", "key file for the funded transaction sender (0x-hex)")
	cmd.Flags().StringVar(&f.dataDir, "data-dir", "", "existing private data directory for the sender's transaction journal")
	cmd.Flags().DurationVar(&f.wait, "wait", 2*time.Minute, "how long to wait for the receipt")
	_ = cmd.MarkFlagRequired("sender-key")
}

func (f *signerSetTxFlags) open(ctx context.Context, reconcile bool) (*govChain, vrclient.Sender, func(), error) {
	if !f.dryRun && f.dataDir == "" {
		return nil, vrclient.Sender{}, nil, fmt.Errorf("%w: --data-dir is required for the sender's transaction journal", ErrGovernance)
	}
	key, err := readSignerKey(f.key)
	if err != nil {
		return nil, vrclient.Sender{}, nil, err
	}
	gc, err := f.dial(ctx)
	if err != nil {
		return nil, vrclient.Sender{}, nil, err
	}
	s := vrclient.Sender{RPC: gc.rpc, Key: key, ChainID: gc.chainID, Wait: f.wait, RecoveryCommand: "ubft governance tx"}
	closeTx := func() {
		s.CloseJournal()
		gc.close()
	}
	fail := func(err error) (*govChain, vrclient.Sender, func(), error) {
		closeTx()
		return nil, vrclient.Sender{}, nil, fmt.Errorf("%w: %w", ErrGovernance, err)
	}
	if !f.dryRun {
		network := gc.cfg.Network
		s, err = s.WithJournal(f.dataDir, "vr-transactions", fmt.Sprintf("%x", network))
		if err != nil {
			return fail(err)
		}
		if reconcile {
			if err := s.Reconcile(ctx); err != nil {
				return fail(err)
			}
			// Planning reads a new, pinned head after reconciling under the sender lock.
			if err := gc.refreshSignerSetHead(ctx); err != nil {
				return fail(err)
			}
		}
	}
	return gc, s, closeTx, nil
}

func (gc *govChain) refreshSignerSetHead(ctx context.Context) error {
	head, _, err := gc.vr.PinCanonical(ctx, "latest")
	if err != nil {
		return err
	}
	cfg, err := head.Config(ctx)
	if err != nil {
		return err
	}
	if cfg.Network != gc.cfg.Network {
		return fmt.Errorf("%w: registry network changed while planning the transaction", ErrGovernance)
	}
	gc.vr, gc.cfg = head, cfg
	return nil
}

func signerSetProposal(p govProposal) (*checkedProposal, vrclient.SignerSetChange, error) {
	cp, err := p.check()
	if err != nil {
		return nil, vrclient.SignerSetChange{}, err
	}
	if !cp.isSignerSet() {
		return nil, vrclient.SignerSetChange{}, fmt.Errorf("%w: this file does not propose a signer-set self-call", ErrGovernance)
	}
	change, err := vrclient.DecodeSignerSetChange(cp.data)
	return cp, change, err
}

func (b govBundle) orderedApprovals(cp *checkedProposal) ([]vrclient.Approval, error) {
	var as []vrclient.Approval
	for _, a := range b.Approvals {
		sig, err := hexutil.Decode(a.Signature)
		if err != nil || !common.IsHexAddress(a.Signer) {
			return nil, fmt.Errorf("%w: a malformed approval in the bundle", ErrGovernance)
		}
		as = append(as, vrclient.Approval{Signer: common.HexToAddress(a.Signer), Signature: sig})
	}
	ordered, err := vrclient.OrderApprovals(cp.digest, as)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGovernance, err)
	}
	if len(ordered) < vrclient.MultisigThreshold {
		return nil, fmt.Errorf("%w: %d approvals, the multisig needs %d distinct signers", ErrGovernance, len(ordered), vrclient.MultisigThreshold)
	}
	return ordered, nil
}

func govStageSignersCmd() *cobra.Command {
	var f signerSetTxFlags
	var bundleFile string
	cmd := &cobra.Command{
		Use:   "stage",
		Short: "Submit a threshold-approved signer-set proposal or cancellation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var b govBundle
			if err := readJSON(bundleFile, &b); err != nil {
				return err
			}
			if b.Format != bundleFormat {
				return fmt.Errorf("%w: invalid bundle format %q", ErrGovernance, vrclient.Clean(b.Format))
			}
			cp, change, err := signerSetProposal(b.Proposal)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if err := cp.preview(w); err != nil {
				return err
			}
			approvals, err := b.orderedApprovals(cp)
			if err != nil {
				return err
			}
			data, err := vrclient.ExecuteCalldata(cp.multisig, cp.data, approvals)
			if err != nil {
				return err
			}
			tx := vrclient.Tx{To: cp.multisig, Data: data, Purpose: fmt.Sprintf("%s signer-set approval nonce %d", cp.multisig, cp.p.Nonce)}
			ctx := cmd.Context()
			gc, s, closeTx, err := f.open(ctx, true)
			if err != nil {
				return err
			}
			defer closeTx()
			if err := gc.checkProposalDomain(cp); err != nil {
				return err
			}
			if !s.Journaled(tx) {
				if err := gc.checkProposalCurrent(ctx, cp); err != nil {
					return err
				}
				if err := gc.vr.CheckMultisigPolicy(ctx, cp.multisig); err != nil {
					return err
				}
				if err := gc.checkSigners(ctx, cp.multisig, approvals); err != nil {
					return err
				}
				if _, err := gc.vr.CallRawFrom(ctx, cp.multisig, vrclient.Tx{To: cp.multisig, Data: cp.data}); err != nil {
					return fmt.Errorf("%w: FoundationMultisig would refuse the self-call: %w", ErrGovernance, err)
				}
			}
			for _, approval := range approvals {
				fmt.Fprintf(w, "approval by %s\n", approval.Signer.Hex())
			}
			event, what := "SignersProposed", "stage the approved signer set"
			if change.Cancel {
				event, what = "SignersCancelled", "withdraw the staged signer set"
			}
			return runSignerSetTx(ctx, w, s, f.dryRun, step{what: what, tx: tx}, event, change.Next)
		},
	}
	f.add(cmd)
	cmd.Flags().StringVar(&bundleFile, "bundle", "", "the bundle from governance aggregate")
	_ = cmd.MarkFlagRequired("bundle")
	return cmd
}

func govApplySignersCmd() *cobra.Command {
	var f signerSetTxFlags
	var proposalFile string
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply the expected staged signer set after both governance delays",
		Long:  "Apply a staged signer set after both governance delays. The contract applies the set pending at inclusion. An intervening, separately approved Foundation re-stage can change that set.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var p govProposal
			if err := readJSON(proposalFile, &p); err != nil {
				return err
			}
			cp, change, err := signerSetProposal(p)
			if err != nil {
				return err
			}
			if change.Cancel {
				return fmt.Errorf("%w: --proposal must name the signer set to apply", ErrGovernance)
			}
			w := cmd.OutOrStdout()
			if err := cp.preview(w); err != nil {
				return err
			}
			tx := applySignerSetTx(cp)
			fmt.Fprintln(w, "The contract applies the set pending at inclusion. A separately authorized Foundation re-stage can change that set.")
			ctx := cmd.Context()
			gc, s, closeTx, err := f.open(ctx, true)
			if err != nil {
				return err
			}
			defer closeTx()
			if err := gc.checkProposalDomain(cp); err != nil {
				return err
			}
			if !s.Journaled(tx) {
				if err := checkPendingSignerSet(ctx, w, gc, cp, change); err != nil {
					return err
				}
			}
			s.BeforeSend = func(ctx context.Context, _ vrclient.Tx) error {
				return checkSignerSetSend(ctx, gc, cp, change)
			}
			return runSignerSetTx(ctx, w, s, f.dryRun, step{what: "apply the staged signer set", tx: tx}, "SignersChanged", change.Next)
		},
	}
	f.add(cmd)
	cmd.Flags().StringVar(&proposalFile, "proposal", "", "the proposal file for the expected staged signer set")
	_ = cmd.MarkFlagRequired("proposal")
	return cmd
}

func applySignerSetTx(cp *checkedProposal) vrclient.Tx {
	return vrclient.Tx{To: cp.multisig, Data: vrclient.MultisigABI.Methods["applySigners"].ID,
		Purpose: fmt.Sprintf("%s apply signer set %x", cp.multisig, cp.digest)}
}

func checkSignerSetSend(ctx context.Context, gc *govChain, cp *checkedProposal, change vrclient.SignerSetChange) error {
	if err := gc.refreshSignerSetHead(ctx); err != nil {
		return err
	}
	if err := gc.checkProposalDomain(cp); err != nil {
		return err
	}
	return checkPendingSignerSet(ctx, io.Discard, gc, cp, change)
}

func checkPendingSignerSet(ctx context.Context, w io.Writer, gc *govChain, cp *checkedProposal, change vrclient.SignerSetChange) error {
	gov := cp.multisig
	if err := gc.vr.CheckMultisigPolicy(ctx, gov); err != nil {
		return err
	}
	pending, progress, ucTime, err := gc.vr.MultisigPendingSigners(ctx, gov)
	if err != nil {
		return err
	}
	if !pending {
		return fmt.Errorf("%w: NoPendingSigners: %w", ErrGovernance, vrclient.ErrSignerSetSuperseded)
	}
	next, err := gc.vr.MultisigNextSigners(ctx, gov)
	if err != nil {
		return err
	}
	nonce, err := gc.vr.MultisigNonce(ctx, gov)
	if err != nil {
		return err
	}
	if next != change.Next {
		return fmt.Errorf("%w: the staged signer set does not match the submitted proposal: %w", ErrGovernance, vrclient.ErrSignerSetSuperseded)
	}
	if nonce <= cp.p.Nonce {
		return fmt.Errorf("%w: the staged signer set does not match the submitted proposal", ErrGovernance)
	}
	fmt.Fprintf(w, "staged signer set is applicable after progress %d and UC time %d\n", progress, ucTime)
	clock, err := gc.vr.Clock(ctx)
	if err != nil {
		return err
	}
	if clock.Progress < progress || clock.UcTime < ucTime {
		return fmt.Errorf("%w: DelayNotElapsed: progress %d/%d, UC time %d/%d", ErrGovernance, clock.Progress, progress, clock.UcTime, ucTime)
	}
	return nil
}

func runSignerSetTx(ctx context.Context, w io.Writer, s vrclient.Sender, dryRun bool, st step, event string, signers [vrclient.MultisigSignerCount]common.Address) error {
	after := func(_ int, r *vrclient.Receipt) ([]step, error) {
		progress, ucTime, ok := vrclient.SignerSetReceipt(r, st.tx.To, event, signers)
		if !ok {
			detail := unexpectedSignerSetReceipt(event)
			path, err := s.ArchiveUnexpectedReceipt(ctx, st.tx, detail)
			if err != nil {
				return nil, fmt.Errorf("%w: %s. Use ubft governance tx resolve with the original inputs to reconcile the fenced journal: %w", ErrGovernance, detail, err)
			}
			return nil, fmt.Errorf("%w: %s. The finalized receipt was archived in %s. Verify the active or staged signers before proceeding", ErrGovernance, detail, path)
		}
		switch event {
		case "SignersProposed":
			fmt.Fprintf(w, "signer set staged: applicable after progress %d and UC time %d\n", progress, ucTime)
		case "SignersCancelled":
			fmt.Fprintln(w, "staged signer set withdrawn")
		case "SignersChanged":
			fmt.Fprintf(w, "active signers: %v\n", signers)
		}
		return nil, nil
	}
	st.receiptOnly = true
	return runStepsAs(ctx, ErrGovernance, w, s, dryRun, []step{st}, after)
}

func unexpectedSignerSetReceipt(event string) string {
	return fmt.Sprintf("receipt does not prove the expected %s effect", event)
}
