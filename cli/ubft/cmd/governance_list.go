package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

type governanceChange struct {
	ID                                                uint64
	Kind, State, Description                          string
	NotBeforeProgress, NotBeforeTime, ActiveRootEpoch uint64
	MatchesProposal                                   bool
}

// Use the same pinned client as the human listing. Compare the actual queued
// bytes with the signed call, including when a receipt was lost.
func listGovernanceJSON(cmd *cobra.Command, gc *govChain, only uint64, proposal string) error {
	ctx, vr, gov := cmd.Context(), gc.vr, gc.cfg.Governor
	if !gc.chainID.IsUint64() {
		return fmt.Errorf("%w: chain ID exceeds uint64", ErrGovernance)
	}
	if err := vr.CheckMultisigPolicy(ctx, gov); err != nil {
		return err
	}
	clock, err := vr.Clock(ctx)
	if err != nil {
		return err
	}
	nonce, err := vr.MultisigNonce(ctx, gov)
	if err != nil {
		return err
	}
	signers, err := vr.MultisigSigners(ctx, gov)
	if err != nil {
		return err
	}
	pending, progress, ucTime, err := vr.MultisigPendingSigners(ctx, gov)
	if err != nil {
		return err
	}
	var next []common.Address
	if pending {
		set, err := vr.MultisigNextSigners(ctx, gov)
		if err != nil {
			return err
		}
		next = set[:]
	}
	members, err := vr.Committee(ctx)
	if err != nil {
		return err
	}
	ids := make([]uint64, len(members))
	for i, m := range members {
		ids[i] = m.Id
	}
	activations, err := vr.Activations(ctx)
	if err != nil {
		return err
	}
	var kind uint8
	var payload []byte
	var reward *rewardState
	var rewardStatus string
	if gc.deployment != "" {
		reward, err = gc.rewards(ctx)
		if err != nil {
			return err
		}
	}
	if proposal != "" {
		cp, err := gc.readProposal(proposal)
		if err != nil {
			return err
		}
		if cp.p.Reward != nil {
			if reward == nil {
				return fmt.Errorf("reward proposal requires --deployment")
			}
			rewardStatus, err = reward.check(cp, false)
			if err != nil {
				return err
			}
		} else {
			call, err := vrclient.DecodeCall(cp.data)
			if err != nil || call.Method != "queue" {
				return fmt.Errorf("%w: expected a queue proposal", ErrGovernance)
			}
			kind, payload = call.Args[0].Value.(uint8), call.Args[1].Value.([]byte)
		}
	}
	timing, err := vr.Parameters(ctx)
	if err != nil {
		return fmt.Errorf("%w: reading the timing record: %w", ErrGovernance, err)
	}
	stakes, err := vr.StakeValues(ctx)
	if err != nil {
		return fmt.Errorf("%w: reading the stake values: %w", ErrGovernance, err)
	}
	changes := []governanceChange{}
	wanted := []uint64{only}
	if only == 0 {
		wanted, err = vr.PendingChanges(ctx)
		if err != nil {
			return err
		}
	}
	for _, id := range wanted {
		ch, err := vr.Change(ctx, id)
		if err != nil {
			return err
		}
		if ch.State == 0 {
			return fmt.Errorf("%w: there is no change %d", ErrGovernance, id)
		}
		changes = append(changes, governanceChange{
			ID: id, Kind: vrclient.ChangeKind(ch.Kind), State: vrclient.ChangeState(ch.State),
			Description:       vrclient.DescribeChange(ch.Kind, ch.Payload),
			NotBeforeProgress: ch.NotBeforeProgress, NotBeforeTime: ch.NotBeforeTime,
			ActiveRootEpoch: ch.ActiveRootEpoch, MatchesProposal: kind == ch.Kind && bytes.Equal(payload, ch.Payload),
		})
	}
	return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
		"chainId": gc.chainID.Uint64(), "registry": vr.Registry, "block": vr.Block,
		"config": gc.cfg, "clock": clock, "nonce": nonce, "signers": signers,
		"nextSigners": next, "signerProgress": progress, "signerTime": ucTime,
		"committee": ids, "activations": activations, "changes": changes, "reward": reward, "rewardStatus": rewardStatus, "timing": timing, "stakeValues": stakes,
	})
}

func (gc *govChain) readProposal(path string) (*checkedProposal, error) {
	var p govProposal
	if err := readJSON(path, &p); err != nil {
		return nil, err
	}
	cp, err := p.check()
	if err != nil {
		return nil, err
	}
	return cp, gc.checkProposalDomain(cp)
}
