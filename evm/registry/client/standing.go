package vrclient

// Standing consent (#1511 Part C, contracts src/vr/VRStandingFacet.sol): on a registry with standing consent enabled, VR.register and
// proposeBinding are refused (StandingConsentRequired). The owner allocates an identity id, then offers the binding with the
// four service-key signatures of its standing statement (the owner is msg.sender). On PoS the custody then opens its position against that id
// (StakeCustody.registerStanding) instead of custody.register.

import (
	"context"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

const registrationTuple = `{"name":"r","type":"tuple","components":[{"name":"rootNodeID","type":"string"},{"name":"rootKey","type":"bytes"},` +
	`{"name":"evmNodeID","type":"string"},{"name":"evmKey","type":"bytes"},{"name":"payee","type":"address"},{"name":"nonce","type":"uint64"}]}`

// StandingABI is VRStandingFacet's owner functions and views (served at the registry's address), with the events the CLI reads.
var StandingABI = mustABI(`[
 {"type":"function","name":"standingEnabled","stateMutability":"view","inputs":[],"outputs":[{"name":"","type":"bool"}]},
 {"type":"function","name":"allocateStandingId","stateMutability":"nonpayable","inputs":[{"name":"allocationNonce","type":"uint64"}],"outputs":[{"name":"id","type":"uint64"}]},
 {"type":"function","name":"offerStandingBinding","stateMutability":"nonpayable","inputs":[{"name":"id","type":"uint64"},{"name":"custodyGeneration","type":"uint64"},` +
	registrationTuple + `,{"name":"proofs","type":"tuple","components":[{"name":"root","type":"bytes"},{"name":"evm","type":"bytes"},{"name":"rootTransport","type":"bytes"},{"name":"evmTransport","type":"bytes"}]}],"outputs":[]},
 {"type":"function","name":"standingOffer","stateMutability":"view","inputs":[{"name":"id","type":"uint64"},{"name":"version","type":"uint64"}],"outputs":[{"name":"","type":"tuple","components":[{"name":"bindingRef","type":"bytes32"},{"name":"digest","type":"bytes32"},{"name":"custodyGeneration","type":"uint64"}]}]},
 {"type":"function","name":"standingState","stateMutability":"view","inputs":[{"name":"id","type":"uint64"}],"outputs":[{"name":"","type":"tuple","components":[{"name":"version","type":"uint64"},{"name":"nonce","type":"uint64"},{"name":"current","type":"uint64"},{"name":"staged","type":"uint64"},{"name":"firstEligible","type":"uint64"}]}]},
 {"type":"event","name":"StandingIdAllocated","anonymous":false,"inputs":[{"name":"owner","type":"address","indexed":true},{"name":"allocationNonce","type":"uint64","indexed":true},{"name":"id","type":"uint64","indexed":true}]},
 {"type":"event","name":"StandingBindingOffered","anonymous":false,"inputs":[{"name":"id","type":"uint64","indexed":true},{"name":"version","type":"uint64","indexed":true},{"name":"digest","type":"bytes32","indexed":false}]},
 {"type":"event","name":"StandingBindingPaused","anonymous":false,"inputs":[{"name":"id","type":"uint64","indexed":true},{"name":"version","type":"uint64","indexed":true}]}]`)

// CustodyStandingABI is StakeCustody.registerStanding: custody opens the position of an id VR allocated and admitted.
var CustodyStandingABI = mustABI(`[
 {"type":"function","name":"registerStanding","stateMutability":"nonpayable","inputs":[{"name":"id","type":"uint64"},{"name":"rootKey","type":"bytes"},{"name":"withdrawal","type":"address"}],"outputs":[]}]`)

// StandingProofs is the proofs tuple of offerStandingBinding.
type StandingProofs struct {
	Root          []byte `abi:"root"`
	Evm           []byte `abi:"evm"`
	RootTransport []byte `abi:"rootTransport"`
	EvmTransport  []byte `abi:"evmTransport"`
}

// StandingState is VR.standingState(id): the latest offered version, the identity action nonce, the current and staged versions and the
// first version still eligible.
type StandingState struct {
	Version       uint64 `abi:"version"`
	Nonce         uint64 `abi:"nonce"`
	Current       uint64 `abi:"current"`
	Staged        uint64 `abi:"staged"`
	FirstEligible uint64 `abi:"firstEligible"`
}

// StandingOfferView is VR.standingOffer(id, version): the offered binding, its statement digest and its custody generation.
type StandingOfferView struct {
	BindingRef        [32]byte `abi:"bindingRef"`
	Digest            [32]byte `abi:"digest"`
	CustodyGeneration uint64   `abi:"custodyGeneration"`
}

// StandingOffer reads VR.standingOffer(id, version).
func (c *Client) StandingOffer(ctx context.Context, id, version uint64) (StandingOfferView, error) {
	var out StandingOfferView
	data, err := StandingABI.Pack("standingOffer", id, version)
	if err != nil {
		return out, err
	}
	ret, err := c.CallRaw(ctx, c.Registry, data)
	if err != nil {
		return out, fmt.Errorf("standingOffer(%d, %d): %w", id, version, err)
	}
	vals, err := StandingABI.Methods["standingOffer"].Outputs.Unpack(ret)
	if err != nil || len(vals) != 1 {
		return out, fmt.Errorf("%w: decoding standingOffer(%d, %d): %v", ErrVR, id, version, err)
	}
	return *abi.ConvertType(vals[0], new(StandingOfferView)).(*StandingOfferView), nil
}

// standingLogWindow is the public gateway's eth_getLogs limit, and standingLogPause keeps a long search below its rate limit. A search ends
// after standingLogWindows of them: 46 days of one-second blocks, in about two minutes.
const standingLogWindow = 10000

var (
	standingLogWindows = 400
	standingLogPause   = 250 * time.Millisecond
)

// StandingPaused reports whether the owner or a duty key paused identity id's latest offer, or the current one while a newer one was
// staged. VR's state (st) says only that the consent ended, the same after a pause as after a removal by the network, and only a pause
// leaves a log (StandingBindingPaused). False needs the log of each offer: without them the history is incomplete and the answer an error.
// Only the first offer of a genesis seat never had one, and that is shown by the state of block 0.
func (c *Client) StandingPaused(ctx context.Context, id uint64, st StandingState) (bool, error) {
	paused, offered := StandingABI.Events["StandingBindingPaused"].ID, StandingABI.Events["StandingBindingOffered"].ID
	word := func(v uint64) ethcommon.Hash { return ethcommon.BigToHash(new(big.Int).SetUint64(v)) }
	missing := map[ethcommon.Hash]uint64{word(st.Version): st.Version}
	if st.Current != 0 {
		missing[word(st.Current)] = st.Current
	}
	versions := slices.Collect(maps.Keys(missing))
	var to hexutil.Uint64
	if err := c.RPC.CallContext(ctx, &to, "eth_blockNumber"); err != nil {
		return false, fmt.Errorf("reading the pause log of identity %d: %w", id, err)
	}
	for range standingLogWindows {
		from := to - min(to, standingLogWindow-1)
		var logs []Log
		if err := c.RPC.CallContext(ctx, &logs, "eth_getLogs", map[string]any{"address": c.Registry, "fromBlock": from, "toBlock": to,
			"topics": []any{[]ethcommon.Hash{paused, offered}, word(id), versions}}); err != nil {
			return false, fmt.Errorf("reading the pause log of identity %d in blocks %d to %d: %w", id, from, to, err)
		}
		if logs == nil {
			return false, fmt.Errorf("%w: eth_getLogs answered null for blocks %d to %d", ErrVR, from, to)
		}
		for _, l := range logs {
			if l.Address != c.Registry || len(l.Topics) != 3 || l.Topics[1] != word(id) || !slices.Contains(versions, l.Topics[2]) || (l.Topics[0] != paused && l.Topics[0] != offered) {
				return false, fmt.Errorf("%w: eth_getLogs answered a log other than of identity %d's offers", ErrVR, id)
			}
			if l.Topics[0] == paused {
				return true, nil
			}
			delete(missing, l.Topics[2])
		}
		if len(missing) == 0 {
			return false, nil
		}
		if from == 0 {
			if _, first := missing[word(1)]; first && len(missing) == 1 {
				return false, c.genesisOffer(ctx, id)
			}
			return false, fmt.Errorf("%w: the endpoint has no log of identity %d's offers", ErrVR, id)
		}
		to = from - 1
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(standingLogPause):
		}
	}
	return false, fmt.Errorf("%w: no log of identity %d's offers in the last %d blocks", ErrVR, id, standingLogWindows*standingLogWindow)
}

var (
	delegationAdmitted = vrword.Keccak([]byte("DelegationAdmitted(uint64,bytes32,address,uint64)"))
	liveIndexChanged   = vrword.Keccak([]byte("LiveIndexChanged(uint64,bool)"))
)

// DelegationRenewed reports whether the election already took a delegation of identity id after VR's last event that calls for one: a standing
// offer, or the end of its place among the applicants. The state does not say it: a removal and a refused application look the same there.
func (c *Client) DelegationRenewed(ctx context.Context, election ethcommon.Address, id uint64) (bool, error) {
	subject := ethcommon.BigToHash(new(big.Int).SetUint64(id))
	events := []ethcommon.Hash{StandingABI.Events["StandingBindingOffered"].ID, liveIndexChanged, delegationAdmitted}
	var to hexutil.Uint64
	if err := c.RPC.CallContext(ctx, &to, "eth_blockNumber"); err != nil {
		return false, fmt.Errorf("reading the delegation log of identity %d: %w", id, err)
	}
	for range standingLogWindows {
		from := to - min(to, standingLogWindow-1)
		var logs []Log
		if err := c.RPC.CallContext(ctx, &logs, "eth_getLogs", map[string]any{"address": []ethcommon.Address{c.Registry, election}, "fromBlock": from,
			"toBlock": to, "topics": []any{events, subject}}); err != nil {
			return false, fmt.Errorf("reading the delegation log of identity %d in blocks %d to %d: %w", id, from, to, err)
		}
		for _, l := range slices.Backward(logs) {
			if len(l.Topics) < 2 || l.Topics[1] != subject {
				return false, fmt.Errorf("%w: eth_getLogs answered a log other than of identity %d", ErrVR, id)
			}
			switch {
			case l.Address == election && l.Topics[0] == delegationAdmitted:
				return true, nil
			case l.Address == c.Registry && (l.Topics[0] == events[0] || l.Topics[0] == liveIndexChanged):
				return false, nil
			}
		}
		if from == 0 {
			break
		}
		to = from - 1
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(standingLogPause):
		}
	}
	return false, fmt.Errorf("%w: the endpoint has no log of identity %d's offers or delegations", ErrVR, id)
}

// genesisOffer returns nil when id's first offer is part of the genesis state.
func (c *Client) genesisOffer(ctx context.Context, id uint64) error {
	first, err := c.StandingOffer(ctx, id, 1)
	if err != nil {
		return err
	}
	genesis := *c
	genesis.Block, genesis.BlockHash, genesis.Canonical = "0x0", "", false
	if at0, err := genesis.StandingOffer(ctx, id, 1); err != nil {
		return fmt.Errorf("the endpoint has no log of identity %d's first offer, and whether it is a genesis seat's could not be read: %w", id, err)
	} else if at0 != first || first.Digest == ([32]byte{}) {
		return fmt.Errorf("%w: the endpoint has no log of identity %d's first offer", ErrVR, id)
	}
	return nil
}

// NextStandingOffer is the offer offerStandingBinding derives for id's next binding at custodyGeneration
// (unicity-pos-contracts src/vr/VRStandingFacet.sol offerStandingBinding): the first offer is ENROLL; a later one is RESUME when the
// identity's eligibility was cut (firstEligible past the latest version) or the custody generation moved, REPLACE otherwise. previous is
// the custody generation of the latest offer (ignored for the first). The owner is the transaction's sender.
func NextStandingOffer(owner [20]byte, id, custodyGeneration uint64, st StandingState, previous uint64) (vrregistration.StandingOffer, error) {
	o := vrregistration.StandingOffer{Owner: owner, ID: id, CustodyGeneration: custodyGeneration, Version: st.Version + 1, Nonce: st.Nonce,
		Action: vrregistration.StandingEnroll}
	if st.Version != 0 {
		if custodyGeneration < previous {
			return o, fmt.Errorf("%w: custody generation %d is before the latest offer's %d", ErrVR, custodyGeneration, previous)
		}
		o.Action = vrregistration.StandingReplace
		if st.FirstEligible > st.Version || custodyGeneration != previous {
			o.Action = vrregistration.StandingResume
		}
	}
	return o, nil
}

// StandingEnabled reports whether the registry runs standing consent (VRStandingView.enabled: a registry without the view, or one that
// answers false, does not).
func (c *Client) StandingEnabled(ctx context.Context) (bool, error) {
	data, err := StandingABI.Pack("standingEnabled")
	if err != nil {
		return false, err
	}
	ret, err := c.CallRaw(ctx, c.Registry, data)
	if err != nil || len(ret) != 32 {
		// a reverting call (no such selector on a registry without the facet) is "not enabled", as the contracts read it
		return false, nil
	}
	vals, err := StandingABI.Methods["standingEnabled"].Outputs.Unpack(ret)
	if err != nil {
		return false, fmt.Errorf("%w: decoding standingEnabled: %v", ErrVR, err)
	}
	return vals[0].(bool), nil
}

// StandingState reads VR.standingState(id).
func (c *Client) StandingState(ctx context.Context, id uint64) (StandingState, error) {
	var out StandingState
	data, err := StandingABI.Pack("standingState", id)
	if err != nil {
		return out, err
	}
	ret, err := c.CallRaw(ctx, c.Registry, data)
	if err != nil {
		return out, fmt.Errorf("standingState(%d): %w", id, err)
	}
	vals, err := StandingABI.Methods["standingState"].Outputs.Unpack(ret)
	if err != nil || len(vals) != 1 {
		return out, fmt.Errorf("%w: decoding standingState(%d): %v", ErrVR, id, err)
	}
	return *abi.ConvertType(vals[0], new(StandingState)).(*StandingState), nil
}

// standingDeploymentSlot is the first of the seven words of VRStorage.standing (StandingConsent.Deployment): root network, root genesis,
// network word, chain id, registry, custody, election (vrschema.SlotStandingCustody is the sixth).
const standingDeploymentSlot = vrschema.SlotStandingCustody - 5

// StandingDeployment reads the standing deployment the registry verifies every statement under, from its storage at the client's block.
// The chain answers it; a caller that pinned the deployment elsewhere (its signing authority's start pin, its trust base) compares.
func (c *Client) StandingDeployment(ctx context.Context) (vrregistration.StandingDeployment, error) {
	var d vrregistration.StandingDeployment
	var w [7]vrword.Word
	for i := range w {
		var h ethcommon.Hash
		slot := vrschema.VRSlot(standingDeploymentSlot + uint64(i))
		if err := c.RPC.CallContext(ctx, &h, "eth_getStorageAt", c.Registry, hexutil.Encode(slot[:]), c.blockParam()); err != nil {
			return d, fmt.Errorf("reading the registry's standing deployment: %w", err)
		}
		w[i] = vrword.Word(h)
	}
	if new(big.Int).SetBytes(w[0][:]).IsUint64() {
		d.RootNetwork = new(big.Int).SetBytes(w[0][:]).Uint64()
	}
	d.RootGenesis, d.Network, d.ChainID = w[1], w[2], w[3]
	var err [3]error
	d.Registry, err[0] = vrword.WordAddr(w[4])
	d.Custody, err[1] = vrword.WordAddr(w[5])
	d.Election, err[2] = vrword.WordAddr(w[6])
	if err[0] != nil || err[1] != nil || err[2] != nil || d.RootNetwork == 0 || d.RootGenesis == (vrword.Word{}) || d.Registry != c.Registry {
		return d, fmt.Errorf("%w: the registry's standing deployment is not set or not its own (registry %x)", ErrVR, d.Registry)
	}
	return d, nil
}

// AllocatedStandingID reads the id allocateStandingId's receipt allocated to owner.
func AllocatedStandingID(r *Receipt, registry, owner ethcommon.Address) (uint64, bool) {
	ev := StandingABI.Events["StandingIdAllocated"]
	for _, l := range r.Logs {
		if l.Address == registry && len(l.Topics) == 4 && l.Topics[0] == ev.ID && ethcommon.BytesToAddress(l.Topics[1].Bytes()) == owner {
			return new(big.Int).SetBytes(l.Topics[3].Bytes()).Uint64(), true
		}
	}
	return 0, false
}

// StandingStatement is one standing offer to sign: the registry's deployment, the offer and the binding.
type StandingStatement struct {
	Deployment   vrregistration.StandingDeployment
	Offer        vrregistration.StandingOffer
	Registration Registration
}

// Binding is the statement's registration in the signing package's form.
func (s StandingStatement) Binding() vrregistration.Registration {
	r := s.Registration
	return vrregistration.Registration{RootNodeID: r.RootNodeID, RootKey: r.RootKey, EVMNodeID: r.EvmNodeID, EVMKey: r.EvmKey, Payee: r.Payee, Nonce: r.Nonce}
}

// Digest is StandingConsent.digest of the statement.
func (s StandingStatement) Digest() vrword.Word {
	return vrregistration.StandingDigest(s.Deployment, s.Offer, s.Binding())
}

// Verify checks the proofs as offerStandingBinding does (StandingConsent.verify): the root and EVM keys, and each transport key unless
// it is the signing key of its node.
func (s StandingStatement) Verify(p StandingProofs) error {
	return vrregistration.VerifyStandingService(s.Digest(), s.Binding(), vrregistration.StandingProofs{Root: p.Root, EVM: p.Evm,
		RootTransport: p.RootTransport, EVMTransport: p.EvmTransport})
}

// OfferStandingCalldata packs offerStandingBinding(id, custodyGeneration, r, proofs) for the statement.
func OfferStandingCalldata(s StandingStatement, p StandingProofs) ([]byte, error) {
	if s.Registration.Nonce != s.Offer.Nonce {
		return nil, fmt.Errorf("%w: the registration nonce %d is not the offer's action nonce %d", ErrVR, s.Registration.Nonce, s.Offer.Nonce)
	}
	return StandingABI.Pack("offerStandingBinding", s.Offer.ID, s.Offer.CustodyGeneration, s.Registration, p)
}
