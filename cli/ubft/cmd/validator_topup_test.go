package cmd

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

const originalStake = "1000000000000000000"

func TestValidatorApplyDefaultsToMinimumBond(t *testing.T) {
	chain, home, _ := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) { c.MinBond = big.NewInt(2e18) })
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "bond 2000000000000000000 base units")
}

func topUpNetwork(t *testing.T) (*vrfake.Chain, string, uint64) {
	t.Helper()
	chain, home, _ := standingNetwork(t)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) { c.Pos.Quality = map[uint64]*vrfake.Quality{id: {Applied: true}} })
	return chain, home, id
}

func TestValidatorTopUpResumesOriginalPayment(t *testing.T) {
	chain, home, id := topUpNetwork(t)
	before := chain.Sends()
	args := []string{"top-up", "--expected-principal", originalStake, "--amount", "17", "--wait", "20ms"}
	chain.With(func(c *vrfake.Chain) { c.HideReceipts = true })
	out, err := runValidator(t, home, args...)
	require.ErrorContains(t, err, "was not mined", out)
	require.Contains(t, out, "lock immediately")
	require.Contains(t, out, "next epoch at the earliest")
	require.Equal(t, before+1, chain.Sends())
	out, err = runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", "18")
	require.ErrorContains(t, err, "saved top-up", out)
	out, err = runValidator(t, home, "top-up", "--amount", "17", "--expected-principal", "1000000000000000017")
	require.ErrorContains(t, err, "saved top-up", out)
	out, err = runValidator(t, home, args...)
	require.Error(t, err, out)
	require.Contains(t, out, "waiting for the journaled transaction")
	chain.With(func(c *vrfake.Chain) {
		c.HideReceipts = false
		require.Equal(t, "1000000000000000017", c.Pos.Positions[id].Remaining.String())
	})
	out, err = runValidator(t, home, args...)
	require.NoError(t, err, out)
	require.Contains(t, out, "already mined")
	require.Equal(t, before+1, chain.Sends())
	out, err = runValidator(t, home, args...)
	require.ErrorContains(t, err, "--expected-principal", out)
	require.Equal(t, before+1, chain.Sends())
	args[2] = "1000000000000000017"
	out, err = runValidator(t, home, args...)
	require.NoError(t, err, out)
	require.Equal(t, before+2, chain.Sends())
	chain.With(func(c *vrfake.Chain) { require.Equal(t, "1000000000000000034", c.Pos.Positions[id].Remaining.String()) })
}

func TestValidatorTopUpRepeatAfterResolve(t *testing.T) {
	chain, home, _ := topUpNetwork(t)
	before := chain.Sends()
	args := []string{"top-up", "--amount", "17", "--expected-principal", originalStake, "--wait", "20ms"}
	chain.With(func(c *vrfake.Chain) { c.HideReceipts = true })
	out, err := runValidator(t, home, args...)
	require.ErrorContains(t, err, "was not mined", out)
	chain.With(func(c *vrfake.Chain) { c.HideReceipts = false })
	out, err = runValidator(t, home, "tx", "resolve")
	require.NoError(t, err, out)
	require.Contains(t, out, "confirmed top-up")
	require.Contains(t, out, "Payment complete")
	out, err = runValidator(t, home, args...)
	require.ErrorContains(t, err, "--expected-principal", out)
	require.Equal(t, before+1, chain.Sends())
}

func TestValidatorTopUpChecks(t *testing.T) {
	chain, home, id := topUpNetwork(t)
	before := chain.Sends()
	out, err := runValidator(t, home, "top-up", "--amount", "10")
	require.ErrorContains(t, err, "--expected-principal", out)
	for _, amount := range []string{"", "0", "-1", "1.1", "340282366920938463463374607431768211456", "9"} {
		out, err := runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", amount)
		require.Error(t, err, out)
	}
	var hashes []common.Hash
	chain.With(func(c *vrfake.Chain) {
		c.Pos.Quality[id].Applied = false
		offer, policy := vrword.Keccak([]byte("qualityOffer(uint64)")), vrword.Keccak([]byte("policy()"))
		c.AfterCall = func(_ *vrfake.Chain, _ common.Address, data []byte, hash common.Hash) {
			if bytes.HasPrefix(data, offer[:4]) || bytes.Equal(data, policy[:4]) {
				hashes = append(hashes, hash)
			}
		}
	})
	out, err = runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", "10", "--dry-run")
	require.NoError(t, err, out)
	require.Contains(t, out, "unlisted")
	require.Contains(t, out, "expectedRemainingPrincipal")
	require.Contains(t, out, "Stake before 1000000000000000000 base units (1 UCT)")
	require.Contains(t, out, "Top-up 10 base units (0.00000000000000001 UCT)")
	require.Contains(t, out, "Stake after 1000000000000000010 base units (1.00000000000000001 UCT)")
	require.Contains(t, out, "validator tx status")
	require.Len(t, hashes, 2)
	require.NotZero(t, hashes[0])
	require.Equal(t, hashes[0], hashes[1])
	chain.With(func(c *vrfake.Chain) {
		c.AfterCall = func(c *vrfake.Chain, _ common.Address, data []byte, _ common.Hash) {
			sel := vrword.Keccak([]byte("policy()"))
			if bytes.Equal(data, sel[:4]) {
				c.Pos.Positions[id].Remaining = big.NewInt(30)
			}
		}
	})
	out, err = runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", "10")
	require.ErrorContains(t, err, "StalePrincipal", out)
	chain.With(func(c *vrfake.Chain) {
		c.AfterCall = nil
		c.Pos.Positions[id].Owner = common.Address{1}
	})
	out, err = runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", "10")
	require.ErrorContains(t, err, "owned by this operator", out)
	chain.With(func(c *vrfake.Chain) {
		c.Pos.Positions[id].Owner = common.Address{}
		c.Standing.Election[0]++
	})
	out, err = runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", "10")
	require.ErrorContains(t, err, "standing deployment", out)
	require.Equal(t, before, chain.Sends())
}

func TestValidatorTopUpRequiresExactReceipt(t *testing.T) {
	for i, field := range []string{"emitter", "identity", "generation", "payer", "amount"} {
		t.Run(field, func(t *testing.T) {
			chain, home, _ := topUpNetwork(t)
			before := chain.Sends()
			var log map[string]any
			corrupt := func() {
				switch i {
				case 0:
					address := log["address"].(common.Address)
					address[0] ^= 1
					log["address"] = address
				case 4:
					log["data"].(hexutil.Bytes)[31] ^= 1
				default:
					log["topics"].([]common.Hash)[i][0] ^= 1
				}
			}
			chain.With(func(c *vrfake.Chain) {
				c.AfterSend = func(c *vrfake.Chain, _ []byte) {
					log = c.Logs[len(c.Logs)-1]
					corrupt()
				}
			})
			out, err := runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", "10")
			require.ErrorContains(t, err, "ToppedUp", out)
			chain.With(func(*vrfake.Chain) { corrupt() })
			out, err = runValidator(t, home, "tx", "resolve")
			require.NoError(t, err, out)
			require.Contains(t, out, "confirmed top-up")
			require.Equal(t, before+1, chain.Sends())
		})
	}
}

func TestStakeWaitingReasons(t *testing.T) {
	o := &vrclient.QualityOfferStatus{ID: 1, Generation: 1, Principal: "200", EligibleProgress: "10", EligibleTime: "20"}
	q := &vrclient.QualityOverview{IdentityOffer: o, BondUnit: "100", MaxVotingStake: "200", Now: vrclient.QualityClock{Progress: 10, UCTime: 19},
		Seats: []vrclient.QualityStatusSeat{{ID: 1, Generation: 1, Principal: "100", Weight: 1, RawWeight: 1}}}
	s := identityStake(q, 1)
	require.Contains(t, s.reason(q, false), "service wait")
	q.Now.UCTime++
	require.Contains(t, s.reason(q, false), "incomplete application")
	o.Applied, o.Eligible, o.DeferNext = true, true, true
	require.Contains(t, s.reason(q, false), "deferred")
	o.DeferNext = false
	require.Equal(t, "unknown", s.reason(q, false))
	q.LastAssessment = &vrclient.QualityAssessmentStatus{Mode: "Hold"}
	require.Contains(t, s.reason(q, false), "held")
	q.LastAssessment.Historical = true
	require.Equal(t, "unknown", s.reason(q, false))
	rid := common.Hash{1}
	s.ResultID = &rid
	s.Reserved = &vrclient.QualityStatusSeat{ID: 1, Generation: 1, Principal: "200", Weight: 1, RawWeight: 1}
	require.Contains(t, s.reason(q, false), "unknown")
	s.Reserved.Weight, s.Reserved.RawWeight = 2, 2
	require.Contains(t, s.reason(q, false), "awaits handoff")
	for _, state := range []string{"Invalidated", "Rejected"} {
		s.OutputState = state
		require.Contains(t, s.reason(q, false), state)
		require.NotContains(t, s.reason(q, false), "awaits handoff")
	}
	s.OutputState = "Published"
	q.BondUnit = "10"
	s.Reserved.Weight, s.Reserved.RawWeight = 15, 15
	require.Contains(t, s.reason(q, false), "partial")
	q.BondUnit = "100"
	s.Reserved.Weight, s.Reserved.RawWeight = 2, 2
	s.Live = "300"
	require.Contains(t, s.reason(q, false), "snapshot")
	s.ResultID = nil
	require.Contains(t, s.reason(q, true), "handoff pending")
	s.Installed = s.Reserved
	require.Contains(t, s.reason(q, false), "voting ceiling")
	s.Installed = &q.Seats[0]
	s.Live = "150"
	require.Contains(t, s.reason(q, false), "whole bond unit")

	// four equal seats: a quarter of the total is one equal share, so a raise alone cannot count; a fifth seat makes room
	q.BondUnit = "10"
	q.Seats = nil
	for id := uint64(1); id <= 4; id++ {
		q.Seats = append(q.Seats, vrclient.QualityStatusSeat{ID: id, Generation: 1, Principal: "100", Weight: 10, RawWeight: 10})
	}
	q.LastAssessment = &vrclient.QualityAssessmentStatus{Mode: "Routine", Reason: 2} // NoChange
	s = identityStake(q, 1)
	s.Live, o.Principal = "110", "110"
	require.Contains(t, s.reason(q, false), "quarter limit")
	q.Seats = append(q.Seats, vrclient.QualityStatusSeat{ID: 5, Generation: 1, Principal: "100", Weight: 10, RawWeight: 10})
	require.NotContains(t, s.reason(q, false), "quarter limit")

	// stakes 200, 140, 100, 100, 100 install as 14, 14, 10, 10, 10; at 150 the next election counts the raise of the second (15, 15, ...),
	// because the first seat's full stake is above the limit too
	q.MaxVotingStake = "200"
	q.Seats = nil
	for id, seat := range []struct {
		principal string
		weight    uint64
	}{{"200", 14}, {"140", 14}, {"100", 10}, {"100", 10}, {"100", 10}} {
		q.Seats = append(q.Seats, vrclient.QualityStatusSeat{ID: uint64(id) + 1, Generation: 1, Principal: seat.principal, Weight: seat.weight, RawWeight: seat.weight})
	}
	s = identityStake(q, 2)
	s.Live, o.Principal = "150", "150"
	require.NotContains(t, s.reason(q, false), "quarter limit")
}

func TestStakeExitWaitsForReplacement(t *testing.T) {
	q := &vrclient.QualityOverview{LastAssessment: &vrclient.QualityAssessmentStatus{Mode: "Routine", Reason: 3}}
	q.IdentityOffer = &vrclient.QualityOfferStatus{ID: 7, Generation: 1, ExitPending: true}
	s := &validatorStake{Live: "100", ReservedKnown: true, Installed: &vrclient.QualityStatusSeat{ID: 7, Generation: 1, Weight: 10}}
	text := s.reason(q, false)
	require.Contains(t, text, "the last election found no feasible change") // also true of an election before the request
	require.Contains(t, text, "may have to wait until another validator takes the place")
	require.NotContains(t, text, "could not take the validator out")
	q.LastAssessment.Mode = "EmergencyRepair" // no exit is tried there, a replacement would not help
	require.Equal(t, "exit pending", s.reason(q, false))
	q.LastAssessment.Mode = "Routine"
	require.Contains(t, s.reason(q, true), "handoff pending")
	q.LastAssessment.Historical = true // an election of an earlier committee, before the present one could judge the exit
	require.Equal(t, "exit pending", s.reason(q, false))
	q.LastAssessment.Historical = false
	q.LastAssessment.Reason = 1
	require.Equal(t, "exit pending", s.reason(q, false))
	q.LastAssessment.Reason = 3
	s.Installed = nil
	require.Equal(t, "exit pending", s.reason(q, false))
}
