package cmd

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/spf13/cobra"
)

func validatorTxCmd(base *baseFlags) *cobra.Command {
	cmd := &cobra.Command{Use: "tx", Short: "Inspect or recover the operator's outstanding validator transaction"}
	statusFlags := &txFlags{validatorFlags: validatorFlags{baseFlags: base}}
	status := &cobra.Command{
		Use: "status", Short: "Show the journaled operation, signed attempts and any successful receipt", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, _, ch, s, err := openTx(cmd, statusFlags)
			if err != nil {
				return err
			}
			defer ch.close()
			view, err := s.JournalStatus()
			if err == nil {
				fmt.Fprint(cmd.OutOrStdout(), view)
			}
			return err
		},
	}
	statusFlags.validatorFlags.add(status)
	resolveFlags := &txFlags{validatorFlags: validatorFlags{baseFlags: base}, explicitResolve: true}
	var cap uint64
	var confirm string
	resolve := &cobra.Command{
		Use: "resolve", Short: "Reconcile the outstanding nonce or explicitly retry the saved operation", Args: cobra.NoArgs,
		Long: "Check tracked receipts and the finalized account nonce before resending. " +
			"By default, resend the latest saved bytes. A sufficient --replacement-fee-cap permits one higher-priced attempt at the same nonce. " +
			"Recheck archived attempts and verify their effects or prove a different finalized transaction used the nonce. " +
			"Review the operation with tx status before retrying. To acknowledge a successful receipt, first verify the operation's intended effect. " +
			"Once a top-up is confirmed the payment is complete. Changing --expected-principal authorizes another payment.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, _, ch, s, err := openTx(cmd, resolveFlags)
			if err != nil {
				return err
			}
			defer ch.close()
			if confirm != "" {
				raw, err := hexutil.Decode(confirm)
				if err != nil || len(raw) != common.HashLength || cap != 0 {
					return fmt.Errorf("%w: --confirm-effect requires a 32-byte transaction hash and cannot be combined with --replacement-fee-cap", ErrValidator)
				}
				if err := s.ConfirmJournalEffect(cmd.Context(), common.BytesToHash(raw)); err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), "confirmed the journaled operation's effect")
				return nil
			}
			s.ReplacementFeeCap = cap
			view, err := s.ResolveJournal(cmd.Context())
			fmt.Fprint(cmd.OutOrStdout(), view)
			return err
		},
	}
	resolveFlags.validatorFlags.add(resolve)
	resolve.Flags().DurationVar(&resolveFlags.Wait, "wait", 0, "how long to wait for a receipt (default 2m)")
	resolve.Flags().Uint64Var(&cap, "replacement-fee-cap", 0, "maximum wei per gas for a same-nonce replacement (0 resends the latest signed bytes)")
	resolve.Flags().StringVar(&confirm, "confirm-effect", "", "acknowledge the successful transaction HASH after verifying its intended effect")
	cmd.AddCommand(status, resolve)
	return cmd
}
