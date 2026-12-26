package vrclient

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"slices"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// BindingEffect returns the currently staged or installed words matching the
// proposal. The caller chooses a canonical view at or after inclusion.
func (c *Client) BindingEffect(ctx context.Context, id uint64, want Registration) (binding Binding, staged, found bool, err error) {
	idn, err := c.Identity(ctx, id)
	if err != nil {
		return binding, false, false, err
	}
	if idn.StagedRef != ([32]byte{}) && BindingMatches(idn.Staged, want) {
		return idn.Staged, true, true, nil
	}
	if idn.CurrentRef != ([32]byte{}) && BindingMatches(idn.Current, want) {
		return idn.Current, false, true, nil
	}
	return binding, false, false, nil
}

type journalEffect struct {
	present     bool
	detail      string
	recordFloor func() error
}

func (s Sender) topUpTopics(call Call) []common.Hash {
	return []common.Hash{CustodyABI.Events["ToppedUp"].ID,
		common.BigToHash(new(big.Int).SetUint64(call.Args[0].Value.(uint64))),
		common.BigToHash(new(big.Int).SetUint64(call.Args[1].Value.(uint64))), common.BytesToHash(s.From().Bytes())}
}

func (s Sender) receiptEffect(ctx context.Context, view *Client, tx Tx, call Call, r *Receipt) (journalEffect, error) {
	switch call.Contract + "." + call.Method {
	case "StakeCustody.topUp":
		id, generation := call.Args[0].Value.(uint64), call.Args[1].Value.(uint64)
		scope := TxGeneration{Contract: tx.To, ID: id, Number: generation}
		if tx.Generation == nil || *tx.Generation != scope || tx.Value == nil || tx.Value.Sign() <= 0 {
			return journalEffect{}, nil
		}
		topics := s.topUpTopics(call)
		for _, log := range r.Logs {
			if log.Address == tx.To && slices.Equal(log.Topics, topics) && len(log.Data) == 32 && new(big.Int).SetBytes(log.Data).Cmp(tx.Value) == 0 {
				return journalEffect{present: true, detail: fmt.Sprintf("confirmed top-up of %s base units for identity %d generation %d. Payment complete. Changing --expected-principal authorizes another payment.", tx.Value, id, generation),
					recordFloor: func() error { return s.RecordPositionFloor(scope, uint64(r.BlockNumber), true) }}, nil
			}
		}
		return journalEffect{}, nil
	case "StakeCustody.bond":
		scope, err := s.bondEffect(ctx, view, tx, call, r)
		if err != nil || scope == nil {
			return journalEffect{}, err
		}
		return journalEffect{present: true, detail: fmt.Sprintf("confirmed bond of %s wei for identity %d generation %d", tx.Value, scope.ID, scope.Number),
			recordFloor: func() error { return s.RecordPositionFloor(*scope, uint64(r.BlockNumber), true) }}, nil
	case "StakeCustody.claim":
		amount, ok := CustodyClaimedAmount(r, tx.To, s.From(), call.Args[1].Value.(common.Address))
		ok = ok && amount.Cmp(call.Args[0].Value.(*big.Int)) == 0
		detail := "confirmed claim"
		if ok {
			detail = fmt.Sprintf("claimed %s wei to %s", amount, call.Args[1].Value)
		}
		return journalEffect{present: ok, detail: detail}, nil
	case "ValidatorRegistry.register":
		id, ok := RegisteredID(r, tx.To)
		if !ok {
			return journalEffect{}, nil
		}
		got, err := view.Identity(ctx, id)
		want := abi.ConvertType(call.Args[0].Value, new(Registration)).(*Registration)
		return journalEffect{present: got.Owner == s.From() && BindingMatches(got.Current, *want),
			detail: fmt.Sprintf("confirmed registration of identity %d", id)}, err
	case "StakeCustody.register":
		id, ok := CustodyRegisteredID(r, tx.To)
		if !ok {
			return journalEffect{}, nil
		}
		pos, err := custodyPositionAt(ctx, view, tx.To, id)
		return journalEffect{present: pos.Owner == s.From() && pos.Withdrawal == call.Args[2].Value &&
			pos.RootKeyHash == crypto.Keccak256Hash(call.Args[0].Value.([]byte)), detail: fmt.Sprintf("confirmed custody registration of identity %d", id)}, err
	case "StakeCustody.mature":
		// mature reverts atomically if any of the signed lot IDs cannot be released.
		return journalEffect{present: true, detail: "confirmed maturity of the signed lots"}, nil
	default:
		return s.observedEffect(ctx, view, tx, call)
	}
}

// A receipt's exact Bonded event and the pinned custody state must agree.
// Historical generationLots is append-only, so a fully matured lot can still
// prove the old bond without requiring the next bond to have opened a generation.
func (s Sender) bondEffect(ctx context.Context, view *Client, tx Tx, call Call, r *Receipt) (*TxGeneration, error) {
	id := call.Args[0].Value.(uint64)
	generation, lot, ok := CustodyBondedLot(r, tx.To, id, tx.Value)
	scope := TxGeneration{Contract: tx.To, ID: id, Number: generation}
	if !ok || (tx.Generation != nil && *tx.Generation != scope) {
		return nil, nil
	}
	pos, err := custodyPositionAt(ctx, view, tx.To, id)
	if err != nil || pos.Owner != s.From() || pos.Generation < generation {
		return nil, err
	}
	var lots []*big.Int
	if err := view.CallPos(ctx, tx.To, CustodyABI, "generationLots", &lots, id, generation); err != nil {
		return nil, err
	}
	for _, candidate := range lots {
		if candidate.Cmp(lot) == 0 {
			return &scope, nil
		}
	}
	return nil, nil
}

func custodyPositionAt(ctx context.Context, view *Client, custody common.Address, id uint64) (CustodyPosition, error) {
	var pos CustodyPosition
	err := view.CallPosMulti(ctx, custody, CustodyABI, "positions", &pos, id)
	return pos, err
}

func (s Sender) acknowledgeEffect(ctx context.Context, tx Tx, mined *minedTx) (func() error, error) {
	call, err := DecodeCall(tx.Data)
	if err != nil || call.Contract != "StakeCustody" || (call.Method != "bond" && call.Method != "topUp") {
		return nil, nil
	}
	view := New(s.RPC, tx.To)
	view.BlockHash, view.Canonical = mined.Receipt.BlockHash.Hex(), true
	effect, err := s.receiptEffect(ctx, view, tx, call, mined.Receipt)
	if err != nil {
		return nil, err
	}
	if !effect.present {
		if call.Method == "topUp" {
			return nil, fmt.Errorf("the custody receipt does not prove the intended ToppedUp event for this identity, generation, payer and amount")
		}
		return nil, fmt.Errorf("the canonical bond receipt and custody state do not prove the intended lot and generation")
	}
	return effect.recordFloor, nil
}

func (s Sender) observedEffect(ctx context.Context, view *Client, tx Tx, call Call) (journalEffect, error) {
	switch call.Contract + "." + call.Method {
	case "ValidatorRegistry.proposeBinding":
		want := abi.ConvertType(call.Args[1].Value, new(Registration)).(*Registration)
		binding, staged, found, err := view.BindingEffect(ctx, call.Args[0].Value.(uint64), *want)
		detail := fmt.Sprintf("installed binding with payee %s", binding.Payee)
		if staged {
			detail = fmt.Sprintf("staged binding with payee %s", binding.Payee)
		}
		return journalEffect{present: found, detail: detail}, err
	case "ElectionPolicy.admitDelegation":
		want := abi.ConvertType(call.Args[0].Value, new(DelegationRequest)).(*DelegationRequest)
		var got struct {
			Binding     Delegation
			BindingHash [32]byte
			NextNonce   uint64
		}
		err := view.CallPosMulti(ctx, tx.To, PosElectionABI, "delegation", &got, want.Id, want.Generation)
		a, b := got.Binding, want.Binding
		present := a.RootNodeID == b.RootNodeID && a.EvmNodeID == b.EvmNodeID && a.OperatorPayee == b.OperatorPayee &&
			bytes.Equal(a.RootKey, b.RootKey) && bytes.Equal(a.EvmKey, b.EvmKey)
		return journalEffect{present: present, detail: fmt.Sprintf("staged delegation with payee %s", a.OperatorPayee)}, err
	case "StakeCustody.requestRetirement":
		pos, err := custodyPositionAt(ctx, view, tx.To, call.Args[0].Value.(uint64))
		present := pos.RetirementRequested && (tx.Generation == nil || pos.Generation == tx.Generation.Number)
		return journalEffect{present: present, detail: "confirmed retirement request"}, err
	case "StakeCustody.anchorTerm":
		var anchor struct {
			TerminalRoot [32]byte
			HRecordID    [32]byte
			P0           uint64
			T0           uint64
			Anchored     bool
		}
		err := view.CallPosMulti(ctx, tx.To, CustodyTermsABI, "termAnchors", &anchor, call.Args[0].Value)
		return journalEffect{present: anchor.Anchored && anchor.HRecordID == call.Args[1].Value && anchor.TerminalRoot == call.Args[2].Value,
			detail: "confirmed term anchor"}, err
	case "ElectionPolicy.finalizeCandidate":
		record, err := view.Publication(ctx, tx.To, call.Args[0].Value.([32]byte))
		return journalEffect{present: record.Published, detail: "confirmed finalized candidate"}, err
	case "ElectionPolicy.publish":
		out, err := view.Output(ctx, call.Args[0].Value.([32]byte))
		return journalEffect{present: out.State == 2 || (out.State >= 5 && out.State <= 7 && out.OutputCommit != ([32]byte{})),
			detail: "confirmed VR publication"}, err
	case "ElectionPolicy.submitAssignmentPoPs":
		pops := *abi.ConvertType(call.Args[1].Value, new([]PoPInput)).(*[]PoPInput)
		for _, pop := range pops {
			var got [32]byte
			if err := view.CallPos(ctx, tx.To, PosPublishABI, "popHash", &got, call.Args[0].Value, pop.Id); err != nil {
				return journalEffect{}, err
			}
			if got != crypto.Keccak256Hash(pop.Signature) {
				return journalEffect{}, nil
			}
		}
		return journalEffect{present: len(pops) > 0, detail: "confirmed assignment proofs"}, nil
	case "PoaElection.submitApplication", "PoaElection.withdrawApplication", "PoaElection.requestExit", "PoaElection.rejoin":
		state, _, err := view.PoaStatus(ctx, tx.To, call.Args[0].Value.(uint64))
		want := map[string]uint8{MethodSubmitApplication: PoaApplied, MethodWithdrawApplication: PoaNone,
			MethodRequestExit: PoaExitRequested, MethodRejoin: PoaAdmitted}[call.Method]
		return journalEffect{present: state == want, detail: fmt.Sprintf("confirmed PoA state %s", PoaState(state))}, err
	default:
		return journalEffect{}, fmt.Errorf("no effect check for %s.%s", call.Contract, call.Method)
	}
}

// effectAbsent uses the finalized state for persistent effects and canonical
// logs at the nonce transition for effects that can be applied repeatedly.
func (s Sender) effectAbsent(ctx context.Context, view *Client, block *canonicalBlock, tx Tx) (bool, error) {
	call, err := DecodeCall(tx.Data)
	if err != nil {
		return false, err
	}
	view.Registry = tx.To
	switch call.Contract + "." + call.Method {
	case "FoundationMultisig.applySigners":
		if s.ExpectedSignerSet == nil {
			return false, errSignerSetApplyNeedsGovernance
		}
		want, err := s.ExpectedSignerSet(tx)
		if err != nil {
			return false, err
		}
		pending, _, _, err := view.MultisigPendingSigners(ctx, tx.To)
		if err != nil || !pending {
			return false, err
		}
		got, err := view.MultisigNextSigners(ctx, tx.To)
		return got == want, err
	case "StakeCustody.bond":
		pos, err := custodyPositionAt(ctx, view, tx.To, call.Args[0].Value.(uint64))
		if err != nil || pos.Owner != s.From() {
			return false, err
		}
		if tx.Generation != nil && pos.Generation < tx.Generation.Number {
			return true, nil
		}
		return pos.LotCount == 0 && (tx.Generation == nil || pos.Generation == tx.Generation.Number), nil
	case "StakeCustody.topUp":
		logs, err := s.logsAt(ctx, block, tx.To, s.topUpTopics(call)...)
		return len(logs) == 0, err
	case "StakeCustody.claim":
		logs, err := s.logsAt(ctx, block, tx.To, CustodyABI.Events["CreditClaimed"].ID,
			common.BytesToHash(s.From().Bytes()), common.BytesToHash(call.Args[1].Value.(common.Address).Bytes()))
		return len(logs) == 0, err
	case "StakeCustody.mature":
		topic := crypto.Keccak256Hash([]byte("LotMatured(uint256,address,uint256)"))
		logs, err := s.logsAt(ctx, block, tx.To, topic)
		if err != nil {
			return false, err
		}
		for _, l := range logs {
			if len(l.Topics) == 3 && l.Topics[0] == topic {
				for _, id := range call.Args[0].Value.([]*big.Int) {
					if l.Topics[1] == common.BigToHash(id) {
						return false, nil
					}
				}
			}
		}
		return true, nil
	case "ValidatorRegistry.register":
		nonce, err := view.RegistrationNonce(ctx, s.From())
		return nonce == abi.ConvertType(call.Args[0].Value, new(Registration)).(*Registration).Nonce, err
	case "StakeCustody.register":
		logs, err := s.logsAt(ctx, block, tx.To, CustodyABI.Events["Registered"].ID)
		if err != nil {
			return false, err
		}
		for _, l := range logs {
			if len(l.Topics) == 3 && l.Topics[2] == common.BytesToHash(s.From().Bytes()) {
				return false, nil
			}
		}
		return true, nil
	case "ElectionPolicy.submitAssignmentPoPs":
		pops := *abi.ConvertType(call.Args[1].Value, new([]PoPInput)).(*[]PoPInput)
		for _, pop := range pops {
			var got [32]byte
			if err := view.CallPos(ctx, tx.To, PosPublishABI, "popHash", &got, call.Args[0].Value, pop.Id); err != nil || got != ([32]byte{}) {
				return false, err
			}
		}
		return len(pops) > 0, nil
	default:
		effect, err := s.observedEffect(ctx, view, tx, call)
		return !effect.present, err
	}
}

func (s Sender) logsAt(ctx context.Context, block *canonicalBlock, target common.Address, topics ...common.Hash) ([]Log, error) {
	var logs []Log
	err := s.RPC.CallContext(ctx, &logs, "eth_getLogs", map[string]any{"blockHash": block.Hash, "address": target, "topics": topics})
	return logs, err
}
