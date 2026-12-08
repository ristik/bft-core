package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/core/signingauthority/service"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-go-base/types"
)

// evmAuthorityConfig selects a signing authority as the holder of the validator's EVM key (VT-10, #1201): the authority's operator socket
// and credential, and the enrolled public identity (the node info `signing-authority node-info` wrote). The registration proof of the EVM
// key is then the authority's SignRegistration; no private EVM key is on this host's disk.
type evmAuthorityConfig struct {
	Socket     string `json:"socket"`
	Credential string `json:"credential"`
	NodeInfo   string `json:"nodeInfo"`
}

// evmAuthority is a loaded evmAuthorityConfig: the enrolled identity and the way to reach the authority.
type evmAuthority struct {
	cfg    evmAuthorityConfig
	nodeID string
	pub    []byte
}

func (c evmAuthorityConfig) validate() error {
	if c.Socket == "" || c.Credential == "" || c.NodeInfo == "" {
		return fmt.Errorf("%w: evmAuthority needs socket, credential and nodeInfo", ErrValidator)
	}
	return nil
}

// loadEVMAuthority reads the enrolled identity from the node info file (paths already resolved).
func loadEVMAuthority(c evmAuthorityConfig) (*evmAuthority, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(c.NodeInfo) // #nosec G304 -- operator supplied local file
	if err != nil {
		return nil, fmt.Errorf("%w: EVM authority node info: %w", ErrValidator, err)
	}
	var ni types.NodeInfo
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&ni); err != nil || ni.NodeID == "" || len(ni.SigKey) != 33 {
		return nil, fmt.Errorf("%w: %s is not a node info naming an EVM node and its 33-byte key (made by `signing-authority node-info`)", ErrValidator, c.NodeInfo)
	}
	return &evmAuthority{cfg: c, nodeID: ni.NodeID, pub: ni.SigKey}, nil
}

// Node and Public are the enrolled identity.
func (a *evmAuthority) Node() string   { return a.nodeID }
func (a *evmAuthority) Public() []byte { return bytes.Clone(a.pub) }

// withOperator dials the authority and reads its enrollment first: it refuses unless the authority is the configured node and key.
func (a *evmAuthority) withOperator(ctx context.Context, f func(context.Context, *service.OperatorClient) error) error {
	op, err := openOperator(a.cfg.Socket, a.cfg.Credential)
	if err != nil {
		return err
	}
	defer func() { _ = op.Close() }()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	enrolled, key, err := op.Enrollment(ctx)
	if err != nil {
		return fmt.Errorf("reading the authority's enrollment: %w", err)
	}
	if enrolled.NodeID != a.nodeID || !bytes.Equal(key, a.pub) {
		return fmt.Errorf("the authority at %s is node %s with another key than the configured EVM identity %s", a.cfg.Socket, enrolled.NodeID, a.nodeID)
	}
	return f(ctx, op)
}

// PosPoP asks the authority for the P85 assignment possession proof of one frozen member (typed fields: the authority's pin names the
// election, chain and network, and its own key and node are the signer).
func (a *evmAuthority) PosPoP(ctx context.Context, req signingauthority.PosPoPRequest) (pop assignment.EVMPoP, err error) {
	err = a.withOperator(ctx, func(ctx context.Context, op *service.OperatorClient) (e error) {
		pop, e = op.SignPosPoP(ctx, req)
		return e
	})
	if err != nil {
		return pop, fmt.Errorf("the signing authority refused the P85 possession proof: %w", err)
	}
	return pop, nil
}

// DelegationPossession asks the authority for the evm possession signature of admitDelegation (the authority recomputes the digest).
func (a *evmAuthority) DelegationPossession(ctx context.Context, req signingauthority.DelegationPossessionRequest) (sig []byte, err error) {
	err = a.withOperator(ctx, func(ctx context.Context, op *service.OperatorClient) (e error) {
		sig, e = op.SignDelegationPossession(ctx, req)
		return e
	})
	if err != nil {
		return nil, fmt.Errorf("the signing authority refused the delegation possession: %w", err)
	}
	return sig, nil
}

// Prove asks the authority for the EVM proof of the registration. The authority computes the digest itself (the request carries typed
// fields, not the digest).
func (a *evmAuthority) Prove(ctx context.Context, req vrclient.ProofRequest) ([]byte, error) {
	var sig []byte
	err := a.withOperator(ctx, func(ctx context.Context, op *service.OperatorClient) error {
		var e error
		sig, e = a.signRegistration(ctx, op, req)
		return e
	})
	return sig, err
}

func (a *evmAuthority) signRegistration(ctx context.Context, op *service.OperatorClient, req vrclient.ProofRequest) ([]byte, error) {
	domain := vrregistration.RegisterDomainText
	if req.Binding {
		domain = vrregistration.BindingDomainText
	}
	r := req.Registration
	return op.SignRegistration(ctx, signingauthority.RegistrationRequest{Domain: domain, Owner: req.Sender, ID: req.ID, Registration: vrregistration.Registration{
		RootNodeID: r.RootNodeID, RootKey: r.RootKey, EVMNodeID: r.EvmNodeID, EVMKey: r.EvmKey, Payee: r.Payee, Nonce: r.Nonce}})
}

// StandingReady asks the authority, read-only, whether it would sign offer o of binding r once the offer is authorized (its standing pin is
// d, its key healthy and unretired, its fence or standing record admits o). Apply asks it before it sends anything; nothing is signed,
// recorded or reloaded, so it is safe in a dry run.
func (a *evmAuthority) StandingReady(ctx context.Context, d vrregistration.StandingDeployment, o vrregistration.StandingOffer, r vrclient.Registration) error {
	err := a.withOperator(ctx, func(ctx context.Context, op *service.OperatorClient) error {
		return op.StandingReady(ctx, d, signingauthority.StandingRequest{Offer: o, Registration: vrregistration.Registration{RootNodeID: r.RootNodeID,
			RootKey: r.RootKey, EVMNodeID: r.EvmNodeID, EVMKey: r.EvmKey, Payee: r.Payee, Nonce: r.Nonce}})
	})
	if err != nil {
		return fmt.Errorf("the signing authority cannot sign this standing statement now (it must run with --registration-policy naming this "+
			"standing deployment, be healthy, and be fenced or hold an open standing record): %w", err)
	}
	return nil
}

// SignStanding asks the authority for its EVM key's signature of a standing statement (#1511 Part C). The operator authorizes exactly this
// offer first (a standing policy reload naming the deployment the statement is for: the authority refuses one that is not its start pin,
// so a statement for another deployment than the operator pinned is never signed), then asks with the typed request; the authority
// recomputes the digest.
func (a *evmAuthority) SignStanding(ctx context.Context, st vrclient.StandingStatement) (sig []byte, err error) {
	r := st.Binding()
	entry := signingauthority.StandingAuthorization{Owner: st.Offer.Owner, ID: st.Offer.ID, CustodyGeneration: st.Offer.CustodyGeneration,
		Version: st.Offer.Version, Nonce: st.Offer.Nonce, Action: st.Offer.Action, RootNodeID: r.RootNodeID, RootKey: r.RootKey, Payee: r.Payee}
	err = a.withOperator(ctx, func(ctx context.Context, op *service.OperatorClient) error {
		if err := op.ReloadStandingPolicy(ctx, st.Deployment, []signingauthority.StandingAuthorization{entry}); err != nil {
			return fmt.Errorf("authorizing the standing offer (the authority must be started with --registration-policy naming this standing deployment): %w", err)
		}
		var e error
		sig, e = op.SignStanding(ctx, signingauthority.StandingRequest{Offer: st.Offer, Registration: r})
		return e
	})
	if err != nil {
		return nil, fmt.Errorf("the signing authority refused the standing statement: %w", err)
	}
	return sig, nil
}

var _ vrclient.Prover = (*evmAuthority)(nil)

// registrationPolicyFile is the JSON of `signing-authority run --registration-policy`.
type registrationPolicyFile struct {
	Network    string `json:"network"`
	ChainID    uint64 `json:"chainId"`
	Registry   string `json:"registry"`
	Authorized []struct {
		Action     string `json:"action"` // "register" or "binding"
		Owner      string `json:"owner"`
		ID         uint64 `json:"id,omitempty"`
		RootNodeID string `json:"rootNodeId"`
		RootKey    string `json:"rootKey"`
		Payee      string `json:"payee"`
	} `json:"authorized"`
	// Standing pins the standing-consent deployment of the same VR deployment (#1511 Part C) and lists the standing offers the authority
	// may sign; absent: it signs none.
	Standing *struct {
		RootNetwork uint64 `json:"rootNetwork"`
		RootGenesis string `json:"rootGenesis"`
		Custody     string `json:"custody"`
		Election    string `json:"election"`
		Authorized  []struct {
			Action            string `json:"action"` // "enroll", "replace" or "resume"
			Owner             string `json:"owner"`
			ID                uint64 `json:"id"`
			CustodyGeneration uint64 `json:"custodyGeneration"`
			Version           uint64 `json:"version"`
			Nonce             uint64 `json:"nonce"`
			RootNodeID        string `json:"rootNodeId"`
			RootKey           string `json:"rootKey"`
			Payee             string `json:"payee"`
		} `json:"authorized"`
	} `json:"standing,omitempty"`
}

var standingActions = map[string]vrregistration.StandingAction{
	"enroll": vrregistration.StandingEnroll, "replace": vrregistration.StandingReplace, "resume": vrregistration.StandingResume,
}

func readRegistrationPolicy(path string) (signingauthority.RegistrationPolicy, error) {
	var p signingauthority.RegistrationPolicy
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return p, err
	}
	var f registrationPolicyFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return p, fmt.Errorf("registration policy %s: %w", path, err)
	}
	if dec.More() {
		return p, fmt.Errorf("registration policy %s: trailing data after the policy object", path)
	}
	nw, err := hexutil.Decode(f.Network)
	if err != nil || len(nw) != 32 || !common.IsHexAddress(f.Registry) {
		return p, fmt.Errorf("registration policy %s: network is 32 bytes of 0x-hex and registry an address", path)
	}
	copy(p.Deployment.Network[:], nw)
	p.Deployment.ChainID = vrword.U64(f.ChainID)
	p.Deployment.Registry = common.HexToAddress(f.Registry)
	for i, x := range f.Authorized {
		a := signingauthority.RegistrationAuthorization{ID: x.ID, RootNodeID: x.RootNodeID}
		switch x.Action {
		case "register":
			a.Domain = vrregistration.RegisterDomainText
		case "binding":
			a.Domain = vrregistration.BindingDomainText
		default:
			return p, fmt.Errorf("registration policy %s: entry %d: action %q is register or binding", path, i, x.Action)
		}
		rk, err := hexutil.Decode(x.RootKey)
		if err != nil || !common.IsHexAddress(x.Owner) || !common.IsHexAddress(x.Payee) {
			return p, fmt.Errorf("registration policy %s: entry %d: owner and payee are addresses, rootKey 0x-hex", path, i)
		}
		a.RootKey = rk
		a.Owner, a.Payee = common.HexToAddress(x.Owner), common.HexToAddress(x.Payee)
		p.Authorized = append(p.Authorized, a)
	}
	if st := f.Standing; st != nil {
		g, err := hexutil.Decode(st.RootGenesis)
		if err != nil || len(g) != 32 || !common.IsHexAddress(st.Custody) || !common.IsHexAddress(st.Election) {
			return p, fmt.Errorf("registration policy %s: standing: rootGenesis is 32 bytes of 0x-hex, custody and election addresses (zero on PoA)", path)
		}
		d := vrregistration.StandingDeployment{RootNetwork: st.RootNetwork, RootGenesis: vrword.Word(g), Network: vrword.Word(p.Deployment.Network),
			ChainID: vrword.Word(p.Deployment.ChainID), Registry: p.Deployment.Registry, Custody: common.HexToAddress(st.Custody), Election: common.HexToAddress(st.Election)}
		p.Standing = &d
		for i, x := range st.Authorized {
			action, ok := standingActions[x.Action]
			rk, err := hexutil.Decode(x.RootKey)
			if !ok || err != nil || !common.IsHexAddress(x.Owner) || !common.IsHexAddress(x.Payee) {
				return p, fmt.Errorf("registration policy %s: standing entry %d: action is enroll, replace or resume; owner and payee addresses; rootKey 0x-hex", path, i)
			}
			p.StandingAuthorized = append(p.StandingAuthorized, signingauthority.StandingAuthorization{Owner: common.HexToAddress(x.Owner), ID: x.ID,
				CustodyGeneration: x.CustodyGeneration, Version: x.Version, Nonce: x.Nonce, Action: action, RootNodeID: x.RootNodeID, RootKey: rk,
				Payee: common.HexToAddress(x.Payee)})
		}
	}
	return p, nil
}

// posPinWait bounds how long apply waits for the authority to verify a pin it cannot verify yet: its execution client may not hold the
// block that registered the id when apply's endpoint already does.
var posPinWait = time.Minute

// PinPosPolicy pins the authority's P85 possession scope (the same pin again is a no-op; another is refused for the authority's lifetime).
// The authority verifies the pin against its own execution client (#1222); a pin it cannot verify yet (signingauthority.ErrPosPending), or
// one it did not take because it was verifying another (ErrPosBusy), is sent again until it is verified or posPinWait has passed.
// PosPolicyStatus asks the authority read-only for its P85 pin and whether it requires one.
func (a *evmAuthority) PosPolicyStatus(ctx context.Context) (st signingauthority.PosPolicyStatus, err error) {
	err = a.withOperator(ctx, func(ctx context.Context, op *service.OperatorClient) error {
		st, err = op.PosPolicyStatus(ctx)
		return err
	})
	return st, err
}

// checkPosScopeBeforeStaging refuses, before anything is staged, a new key's authority whose P85 signing will be refused later: the binding would
// claim the new keys, the offer would land, and only the delegation's possession would fail.
//
// Four rules, all read from the authority's own status:
//
//   - The status must be readable at all. An authority older than the posPolicyStatus operation answers "unavailable" with no scope: whether it
//     holds a pin, and what that pin names, is then unknown, so a template cannot be checked against it, and it is installed only after VR's
//     binding had claimed the new keys. Nothing is staged there, template or not.
//   - An existing pin (verified, or pending and kept) is final for the authority's lifetime: it must already be compatible with the pin this run
//     intends (pin, with identity id; or this deployment and id when no template is given). Otherwise the later pin is ErrPosPolicyConflict,
//     also when a template is supplied.
//   - A signer that requires a verified pin signs no P85 possession without one. That is --require-pos-policy, and also a configured P85 source,
//     which requires it exactly as checkPosScope does. Without a template the authority must already hold a verified pin covering id; with one,
//     the pin is installed after the binding confirms, so nothing more is required here.
//   - An authority built before the status reported its requirement (a status that is readable, and may report the scope, but omits Effective)
//     cannot say whether it will require a pin: a verified pin covering id or a template is required then, since its silence is not "no pin
//     needed".
func checkPosScopeBeforeStaging(ctx context.Context, a *evmAuthority, pin *signingauthority.PosPolicy, id uint64, network [32]byte, chain [32]byte,
	election common.Address) error {
	if a == nil {
		return nil
	}
	st, err := a.PosPolicyStatus(ctx)
	if err != nil {
		return err
	}
	return refusePosScopeBeforeStaging(st, pin, id, network, chain, election)
}

// refusePosScopeBeforeStaging is checkPosScopeBeforeStaging's decision over one status: the rules do not depend on how the status was read, which
// is what lets the preflight for an authority that cannot report its requirement (an older build's status) be checked without one.
func refusePosScopeBeforeStaging(st signingauthority.PosPolicyStatus, pin *signingauthority.PosPolicy, id uint64, network [32]byte, chain [32]byte,
	election common.Address) error {
	intended := signingauthority.PosPolicy{Network: network, ChainID: chain, Election: [20]byte(election), IDs: []uint64{id}}
	if pin != nil {
		intended = *pin
		intended.IDs = []uint64{id}
	}
	// the status has to have been read at all: a build older than the posPolicyStatus operation answers "unavailable" (the client fills that in
	// when the endpoint is not there), and no other value is a state this build knows
	switch st.State {
	case "verified", "pending", "none":
	default:
		// not even the state was read: the pin it may already hold - final for its lifetime - is unknown, so a template is no help before the
		// binding claims the new keys
		return fmt.Errorf("%w: the new key's signing authority does not report its P85 pin status (its build predates the operator endpoint's "+
			"posPolicyStatus operation), so the pin it may already hold, final for its lifetime, cannot be read before staging: a template would "+
			"be refused only after VR's binding had claimed the new keys. Use an authority whose build reports its pin, or pin it before this "+
			"run; nothing is staged", ErrValidator)
	}
	if st.Scope != nil && !st.Scope.Compatible(intended) {
		return fmt.Errorf("%w: the new key's signing authority already holds the P85 pin %s for identities %v, which is not this run's: an authority's first "+
			"pin is final for its lifetime, so it would refuse this pin and the delegation's possession after the binding had claimed the new keys; "+
			"use an authority volume with no pin, or one pinned to this deployment and identity", ErrValidator, describePosPin(*st.Scope), st.Scope.IDs)
	}
	if pin != nil {
		return nil // pinned after VR's binding confirms
	}
	if !st.Effective {
		// an authority built before the status reported Required and Source: its false booleans are "unknown", not "no pin needed"
		if st.State == "verified" && st.Scope != nil && st.Scope.Compatible(intended) {
			return nil // it holds a verified pin covering this identity: it signs the possession
		}
		return fmt.Errorf("%w: the new key's signing authority cannot report whether it requires a P85 pin (it predates the requirement fields of the "+
			"status) and holds no verified pin covering identity %d: any pin it does require would be refused only at the delegation's possession, "+
			"after VR's binding had claimed the new keys. Pass --pin-pos-policy (installed after the binding confirms, so the authority verifies it "+
			"against the new binding), or pin the authority first; nothing is staged", ErrValidator, id)
	}
	if !st.Required && !st.Source {
		return nil // signs P85 possession without a pin
	}
	if st.State == "verified" && st.Scope != nil && st.Scope.Compatible(intended) {
		return nil
	}
	why := "--require-pos-policy"
	if st.Source && !st.Required {
		why = "a configured P85 source"
	}
	return fmt.Errorf("%w: the new key's signing authority requires a P85 pin (%s) and holds none covering identity %d at this election: "+
		"pass --pin-pos-policy, or nothing is staged", ErrValidator, why, id)
}

// describePosPin renders a pin's deployment for a refusal, without its ids.
func describePosPin(p signingauthority.PosPolicy) string {
	return fmt.Sprintf("network %x, chain %s, election %s", p.Network, new(big.Int).SetBytes(p.ChainID[:]), common.Address(p.Election).Hex())
}

func (a *evmAuthority) PinPosPolicy(ctx context.Context, p signingauthority.PosPolicy) error {
	deadline := time.Now().Add(posPinWait)
	for {
		err := a.withOperator(ctx, func(ctx context.Context, op *service.OperatorClient) error {
			return op.SetPosPolicy(ctx, p)
		})
		if err == nil {
			return nil
		}
		retry := errors.Is(err, signingauthority.ErrPosPending) || errors.Is(err, signingauthority.ErrPosBusy)
		if !retry || time.Now().Add(posPolicyRetry).After(deadline) {
			return fmt.Errorf("pinning the signing authority's P85 scope to identities %v: %w", p.IDs, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(posPolicyRetry):
		}
	}
}
