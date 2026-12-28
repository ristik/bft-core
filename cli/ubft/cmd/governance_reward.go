package cmd

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"reflect"
	"regexp"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

type rewardReference struct {
	ID    uint32
	Rate  *big.Int
	Nonce uint64
}

type rewardState struct {
	Policy          common.Address
	ID              uint32
	Rate, Available *big.Int
	Next            uint64
	Pending         struct {
		State          uint8
		Nonce          uint64
		Predecessor    [32]byte
		Policy         any
		Rate           *big.Int
		Progress, Time uint64
	}
	snapshot struct {
		Policy         any
		Rate           *big.Int
		Hash           [32]byte
		Progress, Time uint64
	}
}

func (gc *govChain) rewards(ctx context.Context) (*rewardState, error) {
	var d vrDeploymentFile
	if gc.deployment == "" {
		return nil, fmt.Errorf("reward governance requires --deployment from the release")
	}
	if err := readJSON(gc.deployment, &d); err != nil {
		return nil, err
	}
	if d.ChainID != gc.chainID.Uint64() || common.HexToAddress(d.Registry) != gc.vr.Registry || common.HexToAddress(d.Governor) != gc.cfg.Governor {
		return nil, fmt.Errorf("reward deployment differs from chain, registry or governor")
	}
	s := &rewardState{Policy: common.HexToAddress(d.Policy)}
	pool := common.HexToAddress(d.RewardPool)
	for addr, hash := range map[common.Address]string{s.Policy: d.PolicyCodeHash, pool: d.RewardPoolCodeHash} {
		var code hexutil.Bytes
		if err := gc.rpc.CallContext(ctx, &code, "eth_getCode", addr, gc.vr.Block); err != nil {
			return nil, err
		}
		if len(code) == 0 || crypto.Keccak256Hash(code) != common.HexToHash(hash) {
			return nil, fmt.Errorf("deployment code mismatch at %s", addr)
		}
	}
	a := vrclient.RewardPolicyABI
	var authority, governance common.Address
	for _, read := range []struct {
		to     common.Address
		method string
		out    any
	}{
		{s.Policy, "AUTHORITY", &authority}, {pool, "GOVERNANCE", &governance}, {s.Policy, "currentPolicyID", &s.ID},
		{s.Policy, "nextNonce", &s.Next}, {pool, "available", &s.Available}} {
		if err := gc.vr.CallPos(ctx, read.to, a, read.method, read.out); err != nil {
			return nil, err
		}
	}
	if authority != gc.cfg.Governor || governance != s.Policy {
		return nil, fmt.Errorf("reward contracts do not match deployment")
	}
	if err := gc.vr.CallPosMulti(ctx, s.Policy, a, "snapshotAt", &s.snapshot, s.ID); err != nil {
		return nil, err
	}
	s.Rate = s.snapshot.Rate
	if err := gc.vr.CallPosMulti(ctx, s.Policy, a, "pending", &s.Pending); err != nil {
		return nil, err
	}
	return s, nil
}

func parseRewardRate(text string) (*big.Int, error) {
	if regexp.MustCompile(`^[0-9]+(\.[0-9]{1,18})?$`).MatchString(text) {
		rate, _ := new(big.Rat).SetString(text)
		if rate.Cmp(big.NewRat(10, 1)) <= 0 {
			return rate.Mul(rate, big.NewRat(1e18, 1)).Num(), nil
		}
	}
	return nil, fmt.Errorf("rate must be 0 to 10 UCT per 1,000 seconds with at most 18 decimal places")
}

func govRewardCmd(cancel bool) *cobra.Command {
	var f proposeFlags
	var rate string
	var nonce uint64
	cmd := &cobra.Command{Use: "reward-rate", Short: "Change only the reward rate in GovernanceParams", RunE: func(cmd *cobra.Command, _ []string) error {
		var value *big.Int
		var err error
		if !cancel {
			value, err = parseRewardRate(rate)
			if err != nil {
				return err
			}
		}
		ctx := cmd.Context()
		gc, err := f.dial(ctx)
		if err != nil {
			return err
		}
		defer gc.close()
		s, err := gc.rewards(ctx)
		if err != nil {
			return err
		}
		a := vrclient.RewardPolicyABI
		var data []byte
		if cancel {
			data, err = a.Pack("cancel", nonce)
		} else {
			if s.Rate.Cmp(value) == 0 {
				return fmt.Errorf("rate already in effect")
			}
			data, err = a.Pack("queue", s.snapshot.Policy, value, s.snapshot.Hash, s.Next)
		}
		if err != nil {
			return err
		}
		gc.reward = s
		return propose(cmd, &f, gc, s.Policy, data)
	}}
	f.add(cmd)
	if cancel {
		cmd.Use = "cancel-reward"
		cmd.Short = "Cancel a pending GovernanceParams proposal"
		cmd.Flags().Uint64Var(&nonce, "nonce", 0, "pending policy nonce")
		_ = cmd.MarkFlagRequired("nonce")
	} else {
		cmd.Flags().StringVar(&rate, "rate", "", "UCT per 1,000 certified seconds (0 to 10)")
		_ = cmd.MarkFlagRequired("rate")
	}
	return cmd
}

func (c *checkedProposal) rewardCall() (string, []any, error) {
	a := vrclient.RewardPolicyABI
	m, err := a.MethodById(c.data)
	if err != nil || (m.Name != "queue" && m.Name != "cancel") {
		return "", nil, fmt.Errorf("expected GovernanceParams queue or cancel")
	}
	args, err := m.Inputs.Unpack(c.data[4:])
	if err != nil {
		return "", nil, err
	}
	canonical, err := a.Pack(m.Name, args...)
	if err != nil || !bytes.Equal(c.data, canonical) {
		return "", nil, fmt.Errorf("noncanonical GovernanceParams call")
	}
	return m.Name, args, nil
}

func (c *checkedProposal) rewardPreview() (string, error) {
	method, args, err := c.rewardCall()
	if err != nil {
		return "", err
	}
	if method == "cancel" {
		return fmt.Sprintf("GovernanceParams.cancel: policy nonce %d", args[0]), nil
	}
	uct := func(rate *big.Int) string { return new(big.Rat).SetFrac(rate, big.NewInt(1e18)).FloatString(18) }
	return fmt.Sprintf("GovernanceParams.queue: policy nonce %d, predecessor %x, reward %s -> %s UCT per 1,000 seconds; all other fields unchanged",
		args[3], args[2], uct(c.p.Reward.Rate), uct(args[1].(*big.Int))), nil
}

func (s *rewardState) check(c *checkedProposal, signing bool) (string, error) {
	method, args, err := c.rewardCall()
	if err != nil {
		return "", err
	}
	prev, pending := c.p.Reward, s.Pending
	if c.target != s.Policy {
		return "", fmt.Errorf("GovernanceParams address differs from deployment")
	}
	if method == "cancel" {
		if pending.State != 0 && pending.Nonce == args[0].(uint64) {
			return "Pending", nil
		}
		return "", fmt.Errorf("policy nonce is not pending")
	}
	rate, nonce := args[1].(*big.Int), args[3].(uint64)
	if rate.Cmp(new(big.Int).SetUint64(1e19)) > 0 || !reflect.DeepEqual(s.snapshot.Policy, args[0]) {
		return "", fmt.Errorf("rate out of bounds or another policy field changed")
	}
	if prev.Nonce != nonce {
		return "", fmt.Errorf("policy nonce differs")
	}
	if !signing && s.ID == prev.ID+1 && s.Rate.Cmp(rate) == 0 && s.Next == nonce+1 {
		return "Active", nil
	}
	if s.ID != prev.ID || s.Rate.Cmp(prev.Rate) != 0 || s.snapshot.Hash != args[2].([32]byte) {
		return "", fmt.Errorf("reward predecessor differs")
	}
	if signing && pending.State == 0 && nonce == s.Next {
		return "New", nil
	}
	if !signing && pending.State == 0 && nonce < s.Next {
		return "Cancelled", nil
	}
	if !signing && pending.Nonce == nonce && pending.Rate.Cmp(rate) == 0 && pending.Predecessor == s.snapshot.Hash && reflect.DeepEqual(pending.Policy, args[0]) {
		if pending.State == 1 {
			return "Queued", nil
		}
		if pending.State == 2 {
			return "Scheduled", nil
		}
	}
	return "", fmt.Errorf("reward proposal differs from contract state")
}

func executeReward(cmd *cobra.Command, f *executeFlags, gc *govChain, sender vrclient.Sender) error {
	ctx := cmd.Context()
	cp, err := gc.readProposal(f.Reward)
	if err != nil {
		return err
	}
	if cp.p.Reward == nil {
		return fmt.Errorf("expected a reward proposal")
	}
	s, err := gc.rewards(ctx)
	if err != nil {
		return err
	}
	status, err := s.check(cp, false)
	if err != nil {
		return err
	}
	if status != "Queued" {
		return fmt.Errorf("reward change is %s", status)
	}
	data, err := vrclient.RewardPolicyABI.Pack("execute", s.Pending.Nonce)
	if err != nil {
		return err
	}
	return runStepsAs(ctx, ErrGovernance, cmd.OutOrStdout(), sender, f.DryRun, []step{{what: "schedule reward rate for the next election", tx: vrclient.Tx{To: s.Policy, Data: data}}}, nil)
}
