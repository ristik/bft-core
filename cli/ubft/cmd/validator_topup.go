package cmd

import (
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/spf13/cobra"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func validatorTopUpCmd(base *baseFlags) *cobra.Command {
	f := &txFlags{validatorFlags: validatorFlags{baseFlags: base}}
	var amount, expected string
	cmd := &cobra.Command{
		Use:   "top-up --amount N --expected-principal P",
		Short: "PoS: add stake to the operator's open bond",
		Long:  "Use apply --bond to open a bond. A top-up locks funds immediately. Copy the live principal from validator status and check both amounts with --dry-run. After a lost receipt, check validator tx status and use validator tx resolve for the saved payment. Keep the original --expected-principal on any retry. Updating it authorizes another payment.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			value, ok := new(big.Int).SetString(amount, 10)
			if !ok || value.Sign() <= 0 || value.BitLen() > 128 {
				return fmt.Errorf("%w: --amount must be a positive decimal uint128 in base units", ErrValidator)
			}
			principal, ok := new(big.Int).SetString(expected, 10)
			if !ok || principal.Sign() <= 0 || principal.BitLen() > 128 {
				return fmt.Errorf("%w: --expected-principal must be the positive stake before the raise in decimal base units", ErrValidator)
			}
			return validatorTopUp(cmd, f, value, principal)
		},
	}
	f.add(cmd)
	f.addShardRPC(cmd)
	cmd.Flags().StringVar(&amount, "amount", "", "required additional stake in base units (decimal)")
	cmd.Flags().StringVar(&expected, "expected-principal", "", "required live principal before this payment, in base units (decimal)")
	return cmd
}

func stakeAmount(n *big.Int) string {
	uct := new(big.Rat).SetFrac(n, big.NewInt(1e18)).FloatString(18)
	return fmt.Sprintf("%s base units (%s UCT)", n, strings.TrimRight(strings.TrimRight(uct, "0"), "."))
}

func validatorTopUp(cmd *cobra.Command, f *txFlags, amount, expected *big.Int) error {
	ctx, w := cmd.Context(), cmd.OutOrStdout()
	v, _, ch, s, err := openTx(cmd, f)
	if err != nil {
		return err
	}
	defer ch.close()
	// The position, offer and economic policy must describe one deployment at one block.
	view, block, err := ch.vr.PinCanonical(ctx, "finalized")
	if err != nil {
		return err
	}
	module, err := view.ActiveModule(ctx)
	if err != nil {
		return err
	}
	if !ch.isPoS() || module.Module != ch.module.Module || module.Meta.ModuleTag != vrclient.ModuleTagPoS || module.Meta.LiabilityHolder != ch.module.Meta.LiabilityHolder {
		return fmt.Errorf("%w: need the same active PoS deployment at finalized and latest", ErrValidator)
	}
	ch.vr = view
	custody, election, err := ch.posAddrs(ctx)
	if err != nil {
		return err
	}
	var network [32]byte
	if err = view.CallPos(ctx, custody, vrclient.CustodyABI, "network", &network); err != nil {
		return err
	}
	if network != ch.cfg.Network {
		return fmt.Errorf("%w: custody and registry networks differ", ErrValidator)
	}
	var standing bool
	if err = view.CallPos(ctx, view.Registry, vrclient.StandingABI, "standingEnabled", &standing); err != nil {
		return err
	}
	if standing {
		deployment, err := v.applyStandingDeployment(ctx, view, f.ShardRPC, true)
		if err != nil {
			return err
		}
		if err = checkStandingDeployment(deployment, custody, election, network, vrword.U64(ch.chainID.Uint64())); err != nil {
			return err
		}
	}
	id, have, err := findID(ctx, v, ch, s.From())
	if err != nil {
		return err
	}
	if !have {
		return fmt.Errorf("%w: the operator account owns no VR identity", ErrValidator)
	}
	tx, err := topUpPayment(cmd, s, view, custody, id, block, amount, expected)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Stake before %s\nTop-up %s\nStake after %s\n", stakeAmount(expected), stakeAmount(amount), stakeAmount(new(big.Int).Add(expected, amount)))
	fmt.Fprintln(w, "Funds lock immediately and count from the next epoch at the earliest, possibly only partly or later. Votes may stay unchanged.")
	if f.DryRun {
		fmt.Fprintln(w, "Simulation skips the transaction journal. Check validator tx status for any open payment.")
	}
	return runSteps(ctx, w, s, f.DryRun, []step{{what: fmt.Sprintf("top up identity %d", id), tx: tx}}, nil)
}

// topUpPayment resumes the signed expectation even if the RPC already
// shows the increased principal while the receipt is still missing.
func topUpPayment(cmd *cobra.Command, s vrclient.Sender, view *vrclient.Client, custody common.Address, id, block uint64, amount, expected *big.Int) (vrclient.Tx, error) {
	ctx, w := cmd.Context(), cmd.OutOrStdout()
	if tx, _, call, ok := recoveredCall(s, custody, "StakeCustody", "topUp"); ok {
		if call.Args[0].Value != id || tx.Value.Cmp(amount) != 0 || call.Args[2].Value.(*big.Int).Cmp(expected) != 0 {
			return vrclient.Tx{}, fmt.Errorf("%w: the journal holds a different top-up, check validator tx status", ErrValidator)
		}
		return tx, nil
	}
	var pos custodyPosition
	if err := view.CallPosMulti(ctx, custody, vrclient.CustodyABI, "positions", &pos, id); err != nil {
		return vrclient.Tx{}, err
	}
	if pos.Owner != s.From() || pos.OpenLots != 1 || pos.LotCount != 1 || pos.RetirementRequested {
		return vrclient.Tx{}, fmt.Errorf("%w: identity %d needs one open, non-retiring bond owned by this operator", ErrValidator, id)
	}
	offer, err := view.QualityOffer(ctx, id)
	if err != nil {
		return vrclient.Tx{}, err
	}
	if offer == nil || offer.Generation != pos.Generation {
		return vrclient.Tx{}, fmt.Errorf("%w: no matching live stake for identity %d", ErrValidator, id)
	}
	principal, ok := new(big.Int).SetString(offer.Principal, 10)
	if !ok {
		return vrclient.Tx{}, fmt.Errorf("%w: invalid principal", ErrValidator)
	}
	data, err := vrclient.PosCalldata(vrclient.CustodyABI, "topUp", id, pos.Generation, expected)
	if err != nil {
		return vrclient.Tx{}, err
	}
	tx := generationTx(custody, data, custody, id, pos.Generation, false)
	tx.Value = amount
	floor, err := s.PositionFloor(*tx.Generation)
	if err != nil {
		return vrclient.Tx{}, err
	}
	if block < floor.Block || pos.Generation < floor.Generation {
		return vrclient.Tx{}, fmt.Errorf("%w: finalized custody position is older than its confirmed state", ErrValidator)
	}
	if saved, ok := s.SavedCall(tx); ok {
		if !s.Journaled(tx) {
			return vrclient.Tx{}, fmt.Errorf("%w: the saved top-up has a different amount or expected principal, check validator tx status", ErrValidator)
		}
		return saved, nil
	}
	if principal.Cmp(expected) != 0 {
		return vrclient.Tx{}, fmt.Errorf("%w: --expected-principal differs from finalized stake of %s. Check whether the payment already succeeded before authorizing a new one", ErrValidator, stakeAmount(principal))
	}
	if new(big.Int).Add(principal, amount).BitLen() > 128 {
		return vrclient.Tx{}, fmt.Errorf("%w: invalid resulting principal", ErrValidator)
	}
	minimum, err := view.MinTopUp(ctx, custody)
	if err != nil {
		return vrclient.Tx{}, err
	}
	if amount.Cmp(minimum) < 0 {
		return vrclient.Tx{}, fmt.Errorf("%w: minimum top-up is %s base units", ErrValidator, minimum)
	}
	if !offer.Applied || !offer.Eligible {
		fmt.Fprintln(w, "Warning: this stake may remain unlisted. A top-up alone does not complete an application.")
	}
	fmt.Fprintf(w, "Finalized block %d, minimum top-up %s.\n", block, stakeAmount(minimum))
	return tx, nil
}
