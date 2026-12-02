package cmd

import (
	"bytes"
	"context"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func govTxCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "tx", Short: "Inspect or recover a governance payer's signer-set transaction"}
	var statusFlags, resolveFlags signerSetTxFlags
	status := &cobra.Command{Use: "status", Short: "Show the saved operation and its signed attempts", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, s, closeTx, err := statusFlags.open(cmd.Context(), false)
			if err != nil {
				return err
			}
			defer closeTx()
			view, err := s.JournalStatus()
			fmt.Fprint(cmd.OutOrStdout(), view)
			return err
		},
	}
	statusFlags.addSender(status)

	var proposal string
	resolve := &cobra.Command{Use: "resolve", Short: "Reconcile the nonce or rebroadcast the exact saved transaction", Args: cobra.NoArgs,
		Long: "Check tracked receipts and the finalized account nonce before rebroadcasting the exact saved bytes. Use the original --proposal for apply recovery.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var cp *checkedProposal
			var change vrclient.SignerSetChange
			if proposal != "" {
				var p govProposal
				if err := readJSON(proposal, &p); err != nil {
					return err
				}
				var err error
				cp, change, err = signerSetProposal(p)
				if err != nil {
					return err
				}
				if change.Cancel {
					return fmt.Errorf("%w: --proposal must name the signer set to apply", ErrGovernance)
				}
			}
			ctx := cmd.Context()
			gc, s, closeTx, err := resolveFlags.open(ctx, false)
			if err != nil {
				return err
			}
			defer closeTx()
			s.BeforeSend = func(ctx context.Context, tx vrclient.Tx) error {
				event, _, err := signerSetRecoveryEffect(tx, cp, change)
				if err != nil {
					return err
				}
				if event == "SignersChanged" {
					return checkSignerSetSend(ctx, gc, cp, change)
				}
				return nil
			}
			s.ExpectedSignerSet = func(tx vrclient.Tx) ([vrclient.MultisigSignerCount]common.Address, error) {
				_, set, err := signerSetRecoveryEffect(tx, cp, change)
				return set, err
			}
			s.ResolveReceipt = func(tx vrclient.Tx, receipt *vrclient.Receipt) (string, error) {
				event, set, err := signerSetRecoveryEffect(tx, cp, change)
				if err != nil {
					return "", err
				}
				if _, _, ok := vrclient.SignerSetReceipt(receipt, tx.To, event, set); !ok {
					return unexpectedSignerSetReceipt(event) + ". Verify the active or staged signers before proceeding", nil
				}
				return "verified the expected " + event + " effect", nil
			}
			view, err := s.ResolveJournal(ctx)
			fmt.Fprint(cmd.OutOrStdout(), view)
			return err
		},
	}
	resolveFlags.addSender(resolve)
	resolve.Flags().StringVar(&proposal, "proposal", "", "the original signer-set proposal for a saved apply")
	cmd.AddCommand(status, resolve)
	return cmd
}

func signerSetRecoveryEffect(tx vrclient.Tx, cp *checkedProposal, change vrclient.SignerSetChange) (string, [vrclient.MultisigSignerCount]common.Address, error) {
	var empty [vrclient.MultisigSignerCount]common.Address
	unsupported := fmt.Errorf("%w: the saved call is outside signer-set governance", ErrGovernance)
	if tx.Value != nil && tx.Value.Sign() != 0 {
		return "", empty, unsupported
	}
	if bytes.Equal(tx.Data, vrclient.MultisigABI.Methods["applySigners"].ID) {
		if cp == nil || tx.To != cp.multisig || tx.Purpose != applySignerSetTx(cp).Purpose {
			return "", empty, fmt.Errorf("%w: pass the original --proposal to resolve this saved apply", ErrGovernance)
		}
		return "SignersChanged", change.Next, nil
	}
	method := vrclient.MultisigABI.Methods["execute"]
	if !bytes.HasPrefix(tx.Data, method.ID) {
		return "", empty, unsupported
	}
	args, err := method.Inputs.Unpack(tx.Data[len(method.ID):])
	if err != nil || args[0].(common.Address) != tx.To {
		return "", empty, unsupported
	}
	inner, err := vrclient.DecodeSignerSetChange(args[1].([]byte))
	if err != nil {
		return "", empty, unsupported
	}
	if inner.Cancel {
		return "SignersCancelled", empty, nil
	}
	return "SignersProposed", inner.Next, nil
}
