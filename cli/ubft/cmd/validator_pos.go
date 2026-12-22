package cmd

// The PoS prototype's validator lifecycle (VT-04, design 3.5.6): `validator apply` dispatches on VR's active module. On the PoS
// adapter it is the deposit: VR.register, custody.register, custody.bond and ElectionPolicy.admitDelegation (the Ethereum-familiar
// "deposit" then "activation" at the election and the boundary). `exit` is custody.requestRetirement, and `claim` matures the retired
// generation's lots and pulls the credit. The generation's custody is the active module's liability holder.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/spf13/cobra"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func (ch *validatorChain) isPoS() bool { return ch.module.Meta.ModuleTag == vrclient.ModuleTagPoS }

// posAddrs are the generation's custody and election.
func (ch *validatorChain) posAddrs(ctx context.Context) (custody, election common.Address, err error) {
	if !ch.isPoS() {
		return custody, election, fmt.Errorf("%w: VR's active module %s is not the PoS adapter", ErrValidator, ch.module.Module.Hex())
	}
	return ch.vr.PosContracts(ctx, ch.module)
}

// posFlags are the PoS-only flags of apply.
type posFlags struct {
	Bond       string
	Withdrawal string
	// PosPolicy is a P85 pin template (network word, chain id, election; no ids) that apply pins on the signing authority for the identity
	// it registers, just before the delegation possession (#1323): register, bond and delegation then land in one run.
	PosPolicy string
	// ResumePaused confirms the return of an identity whose consent did not end by a removal for poor service (#1741).
	ResumePaused bool
}

func (p *posFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&p.Bond, "bond", "", "PoS: the stake to bond in base units (decimal; default: one bond unit of the generation)")
	cmd.Flags().StringVar(&p.Withdrawal, "withdrawal", "", "PoS: the address that receives the matured principal (default: the operator account)")
	cmd.Flags().StringVar(&p.PosPolicy, "pin-pos-policy", "", "PoS with a signing authority that accepts a late P85 pin: a pin file without ids "+
		"({\"network\":\"0x..\",\"chainId\":N,\"election\":\"0x..\"}); apply pins it on the authority for the identity it registers, just before the "+
		"delegation possession, so registration, bond and delegation land in one run (#1323). It must name the chain's election; the same pin again is a no-op")
	cmd.Flags().BoolVar(&p.ResumePaused, "resume-paused", false, "PoS: offer an identity again whose consent to be elected was paused on purpose (after a removal for poor service apply needs no flag)")
}

// readPosPolicyTemplate reads apply's --pin-pos-policy: a P85 pin without identity ids (apply adds the registered one).
func readPosPolicyTemplate(path string) (signingauthority.PosPolicy, error) {
	p, err := readPosPolicy(path)
	if err != nil {
		return p, err
	}
	if len(p.IDs) != 0 {
		return p, fmt.Errorf("%w: --pin-pos-policy %s lists identity ids: leave them out, apply pins the identity it registers", ErrValidator, path)
	}
	return p, nil
}

// checkPosPolicyTemplate requires the pin template to name the election apply delegates to: the network word custody reports, the chain id
// and the election address. A template from another release would pin the authority (once, for its lifetime) to an election it never signs in.
func checkPosPolicyTemplate(p signingauthority.PosPolicy, network [32]byte, chainID *big.Int, election common.Address) error {
	var chain [32]byte
	chainID.FillBytes(chain[:])
	switch {
	case p.Network != network:
		return fmt.Errorf("%w: --pin-pos-policy names network word %x, custody's is %x", ErrValidator, p.Network, network)
	case p.ChainID != chain:
		return fmt.Errorf("%w: --pin-pos-policy names chain %s, the RPC's is %s", ErrValidator, new(big.Int).SetBytes(p.ChainID[:]), chainID)
	case common.Address(p.Election) != election:
		return fmt.Errorf("%w: --pin-pos-policy names election %s, VR's PoS adapter names %s", ErrValidator, common.Address(p.Election).Hex(), election.Hex())
	}
	return nil
}

func validatorApplyPoS(cmd *cobra.Command, f *txFlags, pf *posFlags, v *loadedValidator, keys *validatorKeys, ch *validatorChain, s vrclient.Sender) error {
	ctx := cmd.Context()
	w := cmd.OutOrStdout()
	if !f.DryRun {
		// an interrupted run may have sent more than it reported: what is missing is decided only once that is mined (#1741)
		if err := s.WaitSent(ctx, w); err != nil {
			return fmt.Errorf("%w: %w", ErrValidator, err)
		}
	}
	custody, election, err := ch.posAddrs(ctx)
	if err != nil {
		return err
	}
	owner := s.From()
	withdrawal := owner
	if pf.Withdrawal != "" {
		if !common.IsHexAddress(pf.Withdrawal) {
			return fmt.Errorf("%w: --withdrawal is not an address", ErrValidator)
		}
		withdrawal = common.HexToAddress(pf.Withdrawal)
	}
	var unit *big.Int
	if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "bondUnit", &unit); err != nil {
		return err
	}
	bond := new(big.Int).Set(unit)
	if pf.Bond != "" {
		var ok bool
		if bond, ok = new(big.Int).SetString(pf.Bond, 10); !ok || bond.Sign() <= 0 {
			return fmt.Errorf("%w: --bond must be a positive decimal", ErrValidator)
		}
	}
	var pin *signingauthority.PosPolicy
	if pf.PosPolicy != "" {
		if keys.EVMAuth == nil {
			return fmt.Errorf("%w: --pin-pos-policy pins a signing authority; this validator has an EVM key file", ErrValidator)
		}
		p, err := readPosPolicyTemplate(pf.PosPolicy)
		if err != nil {
			return err
		}
		pin = &p
	}
	root, evm, payee, err := posKeys(v, keys)
	if err != nil {
		return err
	}
	evmNode, evmPub := keys.evmNodeAndKey(evm)
	id, have, err := findID(ctx, v, ch, owner)
	if err != nil {
		return err
	}
	want := vrclient.Registration{RootNodeID: root.NodeID, RootKey: root.Public(), EvmNodeID: evmNode, EvmKey: evmPub, Payee: payee}
	regTx, regReceipt, registered := recoveredRegistration(s, ch.vr.Registry, want)
	var network [32]byte
	if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "network", &network); err != nil {
		return err
	}
	chainID := ch.chainID
	// #1511 Part C: a registry with standing consent refuses VR.register and custody.register; the identity is allocated, its binding
	// offered with the standing statement of its four service keys, and custody registers against the allocated id
	standing, err := ch.vr.StandingEnabled(ctx)
	if err != nil {
		return err
	}
	if c := keys.RootCustody; c != nil && (c.rootProof == "" || (!standing && c.custodyPoP == "")) {
		// before anything is sent: every root key proof of this apply is a file the custody makes
		need := "--root-proof FILE (the standing statement's root proof)"
		if !standing {
			need = "--root-proof FILE (the VR registration proof) and --custody-pop FILE (the custody registration proof)"
		}
		return fmt.Errorf("%w: the root node's key is in the signer custody of %s: pass %s; apply writes each request next to its file", ErrEnrollmentProof, c.dir, need)
	}
	var standingDeployment vrregistration.StandingDeployment
	generation := uint64(1)       // a first enrollment: custody registration opens generation 1
	var returning *standingReturn // the identity's consent ended: its unchanged binding is offered again first (#1741)
	if standing {
		if standingDeployment, err = v.applyStandingDeployment(ctx, ch.vr, f.ShardRPC, f.followsOnly != nil); err != nil {
			return err
		}
		if err := checkStandingDeployment(standingDeployment, custody, election, network, vrword.U64(chainID.Uint64())); err != nil {
			return err
		}
		// an earlier run's mined allocation or offer is settled in the journal first (its receipt names the id)
		var journaledGeneration uint64
		var journaledOffer *vrclient.Tx // settled only once its generation and the live consent check out (kept for the next run otherwise)
		if tx, r, _, ok := recoveredCall(s, ch.vr.Registry, "ValidatorRegistry", "allocateStandingId"); ok {
			if got, named := vrclient.AllocatedStandingID(r, ch.vr.Registry, owner); named && !have {
				id, have = got, true
			}
			if !f.DryRun {
				if err := s.Confirm(ctx, tx); err != nil {
					return err
				}
			}
		} else if tx, _, call, ok := recoveredCall(s, ch.vr.Registry, "ValidatorRegistry", "offerStandingBinding"); ok {
			// a mined offer settles only as the exact binding this apply enrolls: the configuration may have changed since it was sent
			offered, _ := call.Args[0].Value.(uint64)
			generation, _ := call.Args[1].Value.(uint64)
			journaledGeneration = generation
			if (have && offered != id) || !matchesRegistration(call.Args[2].Value, want) {
				return fmt.Errorf("%w: the journaled standing offer (identity %d) is for another binding than this configuration enrolls: restore the "+
					"configuration it was sent with, or check ubft validator tx status", ErrValidator, offered)
			}
			if !have {
				id, have = offered, true
			}
			journaledOffer = &tx
		}
		if !have {
			if id, have, err = pendingStandingID(ctx, ch, owner); err != nil {
				return err
			}
		}
		var st vrclient.StandingState
		leaving := false
		if have {
			if st, err = ch.vr.StandingState(ctx, id); err != nil {
				return err
			}
			if st.Version != 0 {
				_, pos, _, err := readApplyPosition(ctx, ch, s, custody, id, 0)
				if err != nil {
					return err
				}
				if generation, err = applyGeneration(pos, owner); err != nil {
					return err
				}
				leaving = pos.RetirementRequested && pos.OpenLots != 0
			}
		}
		if have {
			if err := ch.refuseExcluded(ctx, custody, id); err != nil {
				return err
			}
		}
		if journaledGeneration != 0 && journaledGeneration != generation {
			return fmt.Errorf("%w: the journaled standing offer for identity %d is for custody generation %d, apply continues at generation %d",
				ErrValidator, id, journaledGeneration, generation)
		}
		if have && st.Version != 0 {
			// never register custody, admit or bond under consent for another binding or another custody generation than this apply's
			if returning, err = ch.returns(ctx, w, owner, custody, id, st, want, generation, leaving, pf.ResumePaused); err != nil {
				return err
			}
			if returning == nil {
				if err := checkStandingConsent(ctx, ch, id, st, want, generation); err != nil {
					return err
				}
			}
		}
		if journaledOffer != nil && !f.DryRun {
			if err := s.Confirm(ctx, *journaledOffer); err != nil {
				return err
			}
		}
		if !have || st.Version == 0 {
			if have {
				fmt.Fprintf(w, "identity %d was allocated to this operator without a binding: offering it\n", id)
			}
			// every signing precondition before anything is sent: nothing goes on-chain (not even the allocation) that the offer cannot finish
			offer := vrregistration.StandingOffer{Owner: owner, ID: id, CustodyGeneration: generation, Version: 1, Nonce: st.Nonce,
				Action: vrregistration.StandingEnroll}
			if !have {
				offer.ID = 0 // allocated by the first transaction
			}
			if err := keys.standingReady(ctx, standingDeployment, offer, want); err != nil {
				return err
			}
		}
	}
	if have && !standing {
		if err := ch.refuseExcluded(ctx, custody, id); err != nil {
			return err
		}
	}
	if f.followsOnly != nil && returning == nil {
		returned := false
		if have && standing {
			if returned, err = ch.followerReturns(ctx, custody, election, id, want); err != nil {
				return err
			}
		}
		if !returned {
			return f.followsOnly
		}
	}
	if pin != nil {
		// before anything is sent: the pin is fixed for the authority's lifetime
		if err := checkPosPolicyTemplate(*pin, network, chainID, election); err != nil {
			return err
		}
	}
	if have && !f.DryRun {
		if registered {
			if err := rememberRegistration(ctx, v, s, regTx, regReceipt, id); err != nil {
				return err
			}
		} else if err := v.rememberID(id); err != nil {
			return err
		}
	}
	offerStep := func(id uint64) ([]step, error) {
		var st vrclient.StandingState
		if returning != nil {
			st = returning.state // never a later one: a pause that landed meanwhile is not undone (standingReturn.unchanged)
		} else if st, err = ch.vr.StandingState(ctx, id); err != nil || st.Version != 0 {
			return nil, err
		}
		// ENROLL at generation 1 (custody is not registered yet), or RESUME for a returning identity
		offer, err := vrclient.NextStandingOffer(owner, id, generation, st, generation)
		if err != nil {
			return nil, err
		}
		r := want
		r.Nonce = st.Nonce
		stmt := vrclient.StandingStatement{Deployment: standingDeployment, Registration: r, Offer: offer}
		if returning != nil {
			if err := returning.unchanged(ctx); err != nil {
				return nil, err
			}
			if err := keys.standingReady(ctx, standingDeployment, offer, want); err != nil {
				return nil, err
			}
			if f.DryRun && keys.EVMAuth != nil {
				data, err := vrclient.OfferStandingCalldata(stmt, vrclient.StandingProofs{})
				return []step{{what: fmt.Sprintf("offer identity %d's unchanged binding again", id), tx: vrclient.Tx{To: ch.vr.Registry, Data: data},
					note: "a dry run asks the signing authority for no signature: signing reloads its standing authorization"}}, err
			}
		}
		proofs, err := keys.standingProofs(ctx, stmt)
		if err != nil {
			return nil, err
		}
		data, err := vrclient.OfferStandingCalldata(stmt, proofs)
		if err != nil {
			return nil, err
		}
		s := step{what: fmt.Sprintf("offer identity %d's binding with its standing consent (owner, root, EVM and transport keys)", id),
			tx: vrclient.Tx{To: ch.vr.Registry, Data: data}}
		if returning != nil {
			s.guard = returning.unchanged
		}
		return []step{s}, nil
	}
	registerVR := func() ([]step, error) {
		if standing {
			nonce, err := ch.vr.RegistrationNonce(ctx, owner)
			if err != nil {
				return nil, err
			}
			data, err := vrclient.StandingABI.Pack("allocateStandingId", nonce)
			if err != nil {
				return nil, err
			}
			return []step{{what: "allocate a VR identity id for this operator (standing consent)", tx: vrclient.Tx{To: ch.vr.Registry, Data: data}}}, nil
		}
		if registered {
			return []step{{what: "register the validator's keys and payee in VR", tx: regTx}}, nil
		}
		nonce, err := ch.vr.RegistrationNonce(ctx, owner)
		if err != nil {
			return nil, err
		}
		r, rootN, evmN, err := registration(v, keys, nonce)
		if err != nil {
			return nil, err
		}
		signed, err := vrclient.SignWith(ctx, ch.domain(), owner, false, 0, r, rootN, evmN)
		if err != nil {
			return nil, err
		}
		data, err := vrclient.RegisterCalldata(signed)
		if err != nil {
			return nil, err
		}
		return []step{{what: "register the validator's keys and payee in VR", tx: vrclient.Tx{To: ch.vr.Registry, Data: data}}}, nil
	}
	custodyTx, custodyReceipt, custodyCall, custodyRegistered := recoveredCall(s, custody, "StakeCustody", "register")
	custodyRegistered = custodyRegistered && bytes.Equal(custodyCall.Args[0].Value.([]byte), root.Public()) && custodyCall.Args[2].Value == withdrawal
	if standing {
		var call vrclient.Call
		custodyTx, custodyReceipt, call, custodyRegistered = recoveredCall(s, custody, "StakeCustody", "registerStanding")
		custodyRegistered = custodyRegistered && bytes.Equal(call.Args[1].Value.([]byte), root.Public()) && call.Args[2].Value == withdrawal
	}
	custodyRegister := func() ([]step, error) {
		if standing {
			if custodyRegistered {
				return []step{{what: "open custody for the allocated identity (registerStanding)", tx: custodyTx}}, nil
			}
			data, err := vrclient.PosCalldata(vrclient.CustodyStandingABI, "registerStanding", id, root.Public(), withdrawal)
			if err != nil {
				return nil, err
			}
			return []step{{what: fmt.Sprintf("open custody for identity %d with its root key (registerStanding)", id), tx: vrclient.Tx{To: custody, Data: data}}}, nil
		}
		if custodyRegistered {
			return []step{{what: "register the root key in custody (VR id = custody StakingID)", tx: custodyTx}}, nil
		}
		var nonce uint64
		if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "registerNonce", &nonce, owner); err != nil {
			return nil, err
		}
		pop, err := root.custodyRegister(network, chainID, custody, owner, withdrawal, nonce)
		if err != nil {
			return nil, err
		}
		data, err := vrclient.PosCalldata(vrclient.CustodyABI, "register", root.Public(), pop, withdrawal)
		if err != nil {
			return nil, err
		}
		return []step{{what: "register the root key in custody (VR id = custody StakingID)", tx: vrclient.Tx{To: custody, Data: data}}}, nil
	}
	bondStep := func(id uint64) ([]step, error) {
		_, pos, _, err := readApplyPosition(ctx, ch, s, custody, id, 0)
		if err != nil {
			return nil, err
		}
		if pos.Owner != owner {
			return nil, fmt.Errorf("%w: custody's position for identity %d is not visible for this operator", ErrValidator, id)
		}
		if pos.OpenLots != 0 {
			return nil, nil
		}
		generation := pos.Generation
		if pos.RetirementRequested {
			if generation == math.MaxUint64 {
				return nil, fmt.Errorf("%w: custody generation for identity %d is exhausted", ErrValidator, id)
			}
			generation++
		}
		data, err := vrclient.PosCalldata(vrclient.CustodyABI, "bond", id)
		if err != nil {
			return nil, err
		}
		tx := generationTx(custody, data, custody, id, generation, false)
		tx.Value = bond
		return []step{{what: fmt.Sprintf("bond %s base units for identity %d", bond, id), tx: tx}}, nil
	}
	mined := uint64(0) // the block of this run's last transaction: no later decision is made from an older one
	admitStep := func(id uint64) ([]step, error) {
		view, pos, _, err := readApplyPosition(ctx, ch, s, custody, id, mined)
		if err != nil {
			return nil, err
		}
		var d struct {
			Binding     vrclient.Delegation
			BindingHash [32]byte
			NextNonce   uint64
		}
		if err := view.CallPosMulti(ctx, election, vrclient.PosElectionABI, "delegation", &d, id, pos.Generation); err != nil {
			return nil, err
		}
		// #1286: on a bonded identity the delegation must be VR's current or staged binding; other words are rotate's or recover's
		if pos.OpenLots != 0 {
			idn, err := ch.vr.Identity(ctx, id)
			if err != nil {
				return nil, err
			}
			if err := refuseBondedMismatch(idn, id, want); err != nil {
				return nil, err
			}
		}
		req := vrclient.DelegationRequest{Id: id, Generation: pos.Generation, RoleNonce: pos.RoleNonce, DelegationNonce: d.NextNonce, Expiry: math.MaxUint64,
			Binding: vrclient.Delegation{RootNodeID: vrclient.NodeIDWord(root.NodeID), RootKey: root.Public(), EvmNodeID: vrclient.NodeIDWord(evmNode),
				EvmKey: evmPub, OperatorPayee: payee}}
		if tx, ok := recoveredDelegation(s, election, id, pos.Generation, req.Binding); ok {
			if !sameDelegation(d.Binding, req.Binding) {
				return nil, fmt.Errorf("%w: the journaled delegation of identity %d is not staged yet; re-run apply to check its effect", ErrValidator, id)
			}
			if err := s.Confirm(ctx, tx); err != nil {
				return nil, err
			}
		}
		if sameDelegation(d.Binding, req.Binding) {
			// a removal or a higher bid ends the application, not the delegation: the election takes the same words again as a new application
			at := *ch
			at.vr = view // one block for the whole decision
			q, listed, err := at.listed(ctx, id)
			if err != nil {
				return nil, err
			}
			if listed || pos.OpenLots == 0 { // without stake it is not listed: the bond is next, and then this is asked again
				fmt.Fprintf(w, "identity %d's delegation is already staged as configured\n", id)
				return nil, nil
			}
			if err := at.qualified(ctx, custody, q); err != nil {
				return nil, err
			}
			if !standing && keys.EVMAuth != nil && q.Removals > 0 {
				// without standing consent the handoff asks the new member's EVM key for a possession proof, which a retired authority refuses
				return nil, fmt.Errorf("%w: identity %d was removed for poor service, and this registry has no standing consent: it returns with a fresh signing authority (`ubft validator recover`)", ErrValidator, id)
			}
			if err := at.checkReturnWait(ctx, q); err != nil {
				return nil, err
			}
		}
		var digest [32]byte
		if err := ch.vr.CallPos(ctx, election, vrclient.PosElectionABI, "delegationDigest", &digest, req); err != nil {
			return nil, err
		}
		ownerSig, err := vrclient.SignDigest(keys.Operator, digest)
		if err != nil {
			return nil, err
		}
		var evmSig []byte
		if keys.EVMAuth != nil {
			// the EVM key is the signing authority's: it recomputes the digest from the typed payload and its own pin; the digest the
			// election returned must be the one it signs, or the authority and the contracts disagree about the domain
			var chainWord [32]byte
			chainID.FillBytes(chainWord[:])
			dreq := delegationRequestOf(req)
			if want := evmassign.DelegationDigest(network, chainWord, election, dreq); want != digest {
				return nil, fmt.Errorf("%w: the election's delegation digest %x is not the one the authority signs (%x): the deployment's network word or chain differs from custody's", ErrValidator, digest, want)
			}
			if pin != nil && !f.DryRun {
				// #1323: the identity id is known only now (VR assigned it in this run); pinning here keeps register, bond and
				// delegation in one run, with no window in which a bonded identity has no delegation for an election to pass over
				p := *pin
				p.IDs = []uint64{id}
				if err := keys.EVMAuth.PinPosPolicy(ctx, p); err != nil {
					return nil, err
				}
				fmt.Fprintf(w, "  pinned the signing authority's P85 scope to identity %d\n", id)
			}
			evmSig, err = keys.EVMAuth.DelegationPossession(ctx, signingauthority.DelegationPossessionRequest{Network: network, Chain: chainWord, Election: election, Request: dreq.SigningMessage()})
			if f.DryRun && errors.Is(err, signingauthority.ErrPosPolicy) {
				return nil, fmt.Errorf("the authority refused delegation possession: %w. A dry run cannot set the P85 pin. If the authority is unpinned, run apply with --pin-pos-policy and without --dry-run to pin it before admitting the delegation", err)
			}
		} else {
			evmSig, err = vrclient.SignDigest(evm.Key, digest)
		}
		if err != nil {
			return nil, err
		}
		data, err := vrclient.PosCalldata(vrclient.PosElectionABI, "admitDelegation", req, ownerSig, evmSig)
		if err != nil {
			return nil, err
		}
		return []step{{what: fmt.Sprintf("admit identity %d's delegation (the node words, keys and payee the election elects)", id),
			tx: generationTx(election, data, custody, id, pos.Generation, false)}}, nil
	}

	// #1323: the order of the steps. A fresh identity (custody generation 1, never bonded) has its delegation admitted BEFORE its first
	// bond: custody.register already opens generation 1 and the first bond keeps it, and the bond is what puts the identity in the
	// election's live index. So no election can see the identity bonded but without its delegation (a result reserved in that gap
	// passes over it, and its handoff moves the shard epoch the joiner's authority was started for). A retired identity's new bond opens
	// a new generation, so there the delegation still follows the bond.
	const (
		doVRRegister    = iota
		doStandingOffer // standing consent: the allocated id's binding offer
		doCustodyRegister
		doAdmitThenBond // fresh: the delegation, then the first bond
		doBondLast
		doBondThenAdmit // a re-bond after retirement opens a new generation; also when the delegation is staged already
		doAdmitLast
	)
	if returning != nil {
		steps, err := offerStep(id)
		if err != nil {
			return err
		}
		if err := runSteps(ctx, w, s, f.DryRun, steps, func(_ int, r *vrclient.Receipt) ([]step, error) {
			mined = uint64(r.BlockNumber)
			return nil, nil
		}); err != nil {
			return err
		}
		if f.DryRun {
			fmt.Fprintf(w, "then: admit identity %d's delegation again as its new application, if the removal cancelled it: not simulated\n", id)
			return nil
		}
	}
	var steps []step
	stage := doVRRegister
	pendingOffer := false
	if have && standing {
		st, err := ch.vr.StandingState(ctx, id)
		if err != nil {
			return err
		}
		pendingOffer = st.Version == 0
	}
	switch {
	case pendingOffer:
		stage = doStandingOffer
		if !f.DryRun {
			if err := v.rememberID(id); err != nil {
				return err
			}
		}
		if steps, err = offerStep(id); err != nil {
			return err
		}
	case have:
		// already registered in VR: continue from custody (the id must be free there, or already ours)
		if !f.DryRun {
			if tx, _, _, ok := recoveredCall(s, custody, "StakeCustody", "bond"); ok {
				if pf.Bond != "" && tx.Value.Cmp(bond) != 0 {
					return fmt.Errorf("%w: the journaled bond for identity %d is %s wei; check ubft validator tx status or resolve", ErrValidator, id, tx.Value)
				}
				if err := confirmApplyBond(ctx, ch, s, custody, id); err != nil {
					return err
				}
			}
		}
		_, pos, _, err := readApplyPosition(ctx, ch, s, custody, id, 0)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "identity %d is registered in VR\n", id)
		if pf.Bond != "" && pos.OpenLots != 0 {
			fmt.Fprintf(w, "note: identity %d's stake is bonded already: --bond changes nothing\n", id)
		}
		if pos.Owner == owner {
			if custodyRegistered {
				if cid, ok := vrclient.CustodyRegisteredID(custodyReceipt, custody); !ok || cid != id {
					return fmt.Errorf("%w: journaled custody registration does not name identity %d", ErrValidator, id)
				}
				if err := s.Confirm(ctx, custodyTx); err != nil {
					return err
				}
			}
		}
		switch {
		case pos.Owner == (common.Address{}):
			stage = doCustodyRegister
			if steps, err = custodyRegister(); err != nil {
				return err
			}
		case pos.Owner == owner && pos.OpenLots == 0 && pos.RetirementRequested:
			stage = doBondThenAdmit
			if steps, err = bondStep(id); err != nil {
				return err
			}
		case pos.Owner == owner && pos.OpenLots == 0:
			stage = doAdmitThenBond
			if steps, err = admitStep(id); err != nil {
				return err
			}
			if len(steps) == 0 { // the delegation is staged (an interrupted run): the bond is left
				stage = doBondThenAdmit
				if steps, err = bondStep(id); err != nil {
					return err
				}
			}
		case pos.Owner == owner:
			stage = doAdmitLast
			if steps, err = admitStep(id); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: custody's identity %d is owned by %s, not the operator", ErrValidator, id, pos.Owner.Hex())
		}
	default:
		if steps, err = registerVR(); err != nil {
			return err
		}
	}
	// report reads the result at one block, not older than this run's last transaction
	report := func() error {
		view, _, _, err := readApplyPosition(ctx, ch, s, custody, id, mined)
		if err != nil {
			return err
		}
		at := *ch
		at.vr = view
		return at.reportListed(ctx, w, custody, id)
	}
	if len(steps) == 0 {
		if err := report(); err != nil {
			return err
		}
		fmt.Fprintf(w, "identity %d is already registered, bonded and its delegation staged: nothing to do\n", id)
		return nil
	}
	// the chain of steps: each receipt names the next; stage is the step just done
	after := func(i int, r *vrclient.Receipt) ([]step, error) {
		mined = uint64(r.BlockNumber)
		switch stage {
		case doVRRegister:
			if standing {
				newID, ok := vrclient.AllocatedStandingID(r, ch.vr.Registry, owner)
				if !ok {
					return nil, fmt.Errorf("%w: the allocateStandingId receipt has no StandingIdAllocated log for this operator", ErrValidator)
				}
				id = newID
				v.cfg.ID = id
				if err := v.save(); err != nil {
					return nil, err
				}
				fmt.Fprintf(w, "  allocated identity %d in VR (saved to %s)\n", id, v.path)
				stage = doStandingOffer
				return offerStep(id)
			}
			stage = doCustodyRegister
			newID, ok := vrclient.RegisteredID(r, ch.vr.Registry)
			if !ok {
				return nil, fmt.Errorf("%w: the register receipt has no Registered log", ErrValidator)
			}
			id = newID
			v.cfg.ID = id
			if err := v.save(); err != nil {
				return nil, err
			}
			fmt.Fprintf(w, "  registered identity %d in VR (saved to %s)\n", id, v.path)
			return custodyRegister()
		case doStandingOffer:
			if got, ok := vrclient.RegisteredID(r, ch.vr.Registry); !ok || got != id {
				return nil, fmt.Errorf("%w: the standing offer's receipt does not register identity %d", ErrValidator, id)
			}
			fmt.Fprintf(w, "  identity %d's binding is registered with its standing consent\n", id)
			stage = doCustodyRegister
			return custodyRegister()
		case doCustodyRegister:
			cid, ok := vrclient.CustodyRegisteredID(r, custody)
			if !ok || cid != id {
				return nil, fmt.Errorf("%w: custody registered identity %d, VR's is %d: the two registries' ids are out of step (another account registered in between); stop and ask the Foundation", ErrValidator, cid, id)
			}
			stage = doAdmitThenBond
			next, err := admitStep(id)
			if err == nil && len(next) == 0 {
				stage = doBondThenAdmit
				return bondStep(id)
			}
			return next, err
		case doAdmitThenBond:
			stage = doBondLast
			return bondStep(id)
		case doBondLast:
			return nil, confirmApplyBond(ctx, ch, s, custody, id)
		case doBondThenAdmit:
			if err := confirmApplyBond(ctx, ch, s, custody, id); err != nil {
				return nil, err
			}
			stage = doAdmitLast
			return admitStep(id)
		}
		return nil, nil
	}
	if err := runSteps(ctx, w, s, f.DryRun, steps, after); err != nil {
		return err
	}
	if !f.DryRun {
		if err := report(); err != nil {
			return err
		}
		fmt.Fprintf(w, "applied: identity %d is registered, bonded and its delegation admitted; an election can now choose it.\n"+
			"Follow it with `ubft validator status`.\n", id)
	}
	return nil
}

func generationTx(to common.Address, data []byte, source common.Address, id, generation uint64, registry bool) vrclient.Tx {
	return vrclient.Tx{To: to, Data: data, Generation: &vrclient.TxGeneration{Contract: source, ID: id, Number: generation, Registry: registry}}
}

func readApplyPosition(ctx context.Context, ch *validatorChain, s vrclient.Sender, custody common.Address, id, minimum uint64) (*vrclient.Client, custodyPosition, uint64, error) {
	var pos custodyPosition
	floor, err := s.PositionFloor(vrclient.TxGeneration{Contract: custody, ID: id})
	if err != nil {
		return nil, pos, 0, err
	}
	view, block, err := ch.vr.PinCanonical(ctx, "latest")
	if err != nil {
		return nil, pos, 0, err
	}
	if required := max(minimum, floor.Block); block < required {
		return nil, pos, 0, fmt.Errorf("%w: custody view at block %d is older than required block %d; retry apply", ErrValidator, block, required)
	}
	if err := view.CallPosMulti(ctx, custody, vrclient.CustodyABI, "positions", &pos, id); err != nil {
		return nil, pos, 0, err
	}
	if pos.Generation < floor.Generation || (floor.BondedGeneration != 0 && pos.Generation == floor.BondedGeneration && pos.OpenLots == 0 && !pos.RetirementRequested) {
		return nil, pos, 0, fmt.Errorf("%w: custody position for identity %d is older than its confirmed state; retry apply", ErrValidator, id)
	}
	return view, pos, block, nil
}

func confirmApplyBond(ctx context.Context, ch *validatorChain, s vrclient.Sender, custody common.Address, id uint64) error {
	tx, receipt, call, ok := recoveredCall(s, custody, "StakeCustody", "bond")
	if !ok || call.Args[0].Value != id {
		return fmt.Errorf("%w: the saved bond receipt does not name identity %d", ErrValidator, id)
	}
	generation, lot, ok := vrclient.CustodyBondedLot(receipt, custody, id, tx.Value)
	if !ok || (tx.Generation != nil && tx.Generation.Number != generation) {
		return fmt.Errorf("%w: the saved bond receipt does not prove the intended lot and generation for identity %d", ErrValidator, id)
	}
	view, pos, _, err := readApplyPosition(ctx, ch, s, custody, id, uint64(receipt.BlockNumber))
	if err != nil {
		return err
	}
	if pos.Owner != s.From() || pos.Generation != generation || pos.OpenLots == 0 {
		return fmt.Errorf("%w: the bonded lot for identity %d generation %d is not visible yet; retry apply", ErrValidator, id, generation)
	}
	var lots []*big.Int
	if err := view.CallPos(ctx, custody, vrclient.CustodyABI, "generationLots", &lots, id, generation); err != nil {
		return err
	}
	for _, visible := range lots {
		if visible.Cmp(lot) == 0 {
			return s.ConfirmBond(ctx, tx, vrclient.TxGeneration{Contract: custody, ID: id, Number: generation})
		}
	}
	return fmt.Errorf("%w: bond lot %s for identity %d generation %d is not visible yet; retry apply", ErrValidator, lot, id, generation)
}

// posKeys are the operator's node keys and payee.
func posKeys(v *loadedValidator, keys *validatorKeys) (root rootKeys, evm vrclient.NodeKeys, payee common.Address, err error) {
	var e1, e2, e3 error
	root, e1 = keys.rootNode()
	if keys.EVMAuth == nil { // a signing authority holds the EVM key: there is no key file to load
		evm, e2 = nodeKeys(keys.EVM)
	}
	payee, e3 = v.payee()
	return root, evm, payee, errors.Join(e1, e2, e3)
}

// validatorExitPoS is the PoS voluntary exit: custody.requestRetirement(id). The identity is excluded at the next election, the
// HolderRetirement follows its closure, then `validator claim`.
func validatorExitPoS(cmd *cobra.Command, f *txFlags, v *loadedValidator, ch *validatorChain, s vrclient.Sender) error {
	ctx := cmd.Context()
	w := cmd.OutOrStdout()
	custody, _, err := ch.posAddrs(ctx)
	if err != nil {
		return err
	}
	id, have, err := findID(ctx, v, ch, s.From())
	if err != nil {
		return err
	}
	if !have {
		return fmt.Errorf("%w: the operator account %s owns no VR identity", ErrValidator, s.From().Hex())
	}
	var pos custodyPosition
	if err := ch.vr.CallPosMulti(ctx, custody, vrclient.CustodyABI, "positions", &pos, id); err != nil {
		return err
	}
	data, err := vrclient.PosCalldata(vrclient.CustodyABI, "requestRetirement", id)
	if err != nil {
		return err
	}
	if err := runSteps(ctx, w, s, f.DryRun, []step{{what: fmt.Sprintf("request the retirement of identity %d (it is excluded at the next election)", id),
		tx: generationTx(custody, data, custody, id, pos.Generation, false)}}, nil); err != nil {
		return err
	}
	if !f.DryRun {
		fmt.Fprintf(w, "retirement requested: keep the nodes running until the closure; then `ubft validator claim`, and stop them when `ubft validator exit --check-stop` succeeds.\n")
	}
	return nil
}

func validatorClaimCmd(base *baseFlags) *cobra.Command {
	f := &txFlags{validatorFlags: validatorFlags{baseFlags: base}}
	cmd := &cobra.Command{
		Use:   "claim",
		Short: "PoS: mature the retired generation's lots and withdraw the credit (custody.mature, custody.claim)",
		Long: `After the identity's retirement was requested, excluded by an election, closed and authorized by a HolderRetirement record,
custody releases the principal in two steps: mature the lots (the protection gates must have passed), then claim the credit. The credit
goes to the address that received it (the withdrawal address); this command claims it for the operator account.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			w := cmd.OutOrStdout()
			v, _, ch, s, err := openTx(cmd, f)
			if err != nil {
				return err
			}
			defer ch.close()
			custody, _, err := ch.posAddrs(ctx)
			if err != nil {
				return err
			}
			id, have, err := findID(ctx, v, ch, s.From())
			if err != nil {
				return err
			}
			if !have {
				return fmt.Errorf("%w: the operator account owns no VR identity", ErrValidator)
			}
			if tx, r, call, ok := recoveredCall(s, custody, "StakeCustody", "claim"); ok && call.Args[1].Value == s.From() {
				if err := reportClaim(w, r, custody, s.From()); err != nil {
					return err
				}
				return s.Confirm(ctx, tx)
			}
			var generation custodyPosition
			if err := ch.vr.CallPosMulti(ctx, custody, vrclient.CustodyABI, "positions", &generation, id); err != nil {
				return err
			}
			var lots []*big.Int
			if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "generationLots", &lots, id, generation.Generation); err != nil {
				return err
			}
			var steps []step
			maturing := generation.OpenLots != 0 && len(lots) > 0
			matureTx, _, _, recoveredMaturity := recoveredCall(s, custody, "StakeCustody", "mature")
			anchoredInDryRun := false
			if recoveredMaturity {
				// Receipt success confirms the original lots were matured. If the credit
				// read still lags, keep the receipt so the next run can retry that check.
				maturing = true
				steps = []step{{what: fmt.Sprintf("confirm maturity for identity %d", id), tx: matureTx}}
			} else if maturing {
				// #1297/#1298: custody refuses mature while a closed term of the lots has no report anchors (TermAnchorPending). anchorTerm
				// is permissionless (no keeper or relay): the exit sends it first for each closed term its own lots back, with the words of the
				// term's Closure record. Each is previewed: one that is not anchorable yet (its successor epoch is not installed) or that
				// another party anchors meanwhile is skipped, not an error.
				if anchoredInDryRun, err = anchorTerms(ctx, w, ch, s, custody, lots, f.DryRun); err != nil {
					return err
				}
				data, err := vrclient.PosCalldata(vrclient.CustodyABI, "mature", lots)
				if err != nil {
					return err
				}
				ms := step{what: fmt.Sprintf("mature identity %d's %d lot(s)", id, len(lots)), tx: generationTx(custody, data, custody, id, generation.Generation, false)}
				if anchoredInDryRun {
					ms.note = "it can be simulated once the term anchors are included"
				}
				steps = append(steps, ms)
			}
			if !maturing {
				steps, err = claimStep(ctx, ch, custody, s)
				if err != nil {
					return err
				}
			}
			after := func(i int, r *vrclient.Receipt) ([]step, error) {
				if maturing && i == 0 {
					return claimStep(ctx, ch, custody, s)
				}
				return nil, reportClaim(w, r, custody, s.From())
			}
			return runSteps(ctx, w, s, f.DryRun, steps, after)
		},
	}
	f.add(cmd)
	return cmd
}

// anchorTerms previews and (unless dry) sends a permissionless anchorTerm for every closed, unanchored term the lots back. A term whose preview
// reverts (not anchorable yet, or anchored meanwhile) is reported and skipped; a send that fails is accepted when the term turns out anchored
// (a concurrent anchor). planned reports, for a dry run, whether any anchor was planned (mature cannot be simulated before it lands).
func anchorTerms(ctx context.Context, w io.Writer, ch *validatorChain, s vrclient.Sender, custody common.Address, lots []*big.Int, dry bool) (planned bool, err error) {
	if tx, _, call, ok := recoveredCall(s, custody, "StakeCustody", "anchorTerm"); ok {
		anchored, err := ch.vr.TermAnchored(ctx, custody, call.Args[0].Value.([32]byte))
		if err != nil {
			return false, err
		}
		if anchored {
			if err := s.Confirm(ctx, tx); err != nil {
				return false, err
			}
		}
	}
	terms, _, err := ch.vr.PendingTerms(ctx, custody, lots)
	if err != nil {
		return false, err
	}
	for _, t := range terms {
		data, err := vrclient.PosCalldata(vrclient.CustodyTermsABI, "anchorTerm", t.AssignmentID, t.HRecordID, t.TerminalRoot)
		if err != nil {
			return false, err
		}
		what := fmt.Sprintf("anchor closed term %s (permissionless; the words of its Closure record)", hexutil.Encode(t.AssignmentID[:]))
		p, err := s.Plan(ctx, vrclient.Tx{To: custody, Data: data})
		if err != nil {
			return false, fmt.Errorf("%w: %s: %w", ErrValidator, what, err)
		}
		if p.SimErr != nil {
			fmt.Fprintf(w, "skip: %s: not anchorable now (%v); it may be anchored already, or its successor epoch is not installed yet: claim again later\n", what, p.SimErr)
			continue
		}
		fmt.Fprintf(w, "[anchor] %s\n", what)
		fmt.Fprint(w, p.String())
		if dry {
			planned = true
			continue
		}
		h, r, err := s.Send(ctx, p)
		if err != nil {
			if done, cerr := ch.vr.TermAnchored(ctx, custody, t.AssignmentID); cerr == nil && done {
				fmt.Fprintf(w, "  anchored meanwhile by another party\n")
				continue
			}
			return false, fmt.Errorf("%w: %s: %w", ErrValidator, what, err)
		}
		fmt.Fprintf(w, "  sent: %s, included in block %d (gas used %d)\n", h.Hex(), r.BlockNumber, r.GasUsed)
		if err := s.Confirm(ctx, p.Tx); err != nil {
			return false, err
		}
	}
	return planned, nil
}

func reportClaim(w io.Writer, r *vrclient.Receipt, custody, owner common.Address) error {
	amount, ok := vrclient.CustodyClaimedAmount(r, custody, owner, owner)
	if !ok {
		return fmt.Errorf("%w: claim transaction confirmed, but its receipt has no unique valid CreditClaimed event", ErrValidator)
	}
	fmt.Fprintf(w, "claimed %s base units to %s\n", amount, owner.Hex())
	return nil
}

func claimStep(ctx context.Context, ch *validatorChain, custody common.Address, s vrclient.Sender) ([]step, error) {
	var credit *big.Int
	if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "credit", &credit, s.From()); err != nil {
		return nil, err
	}
	if credit.Sign() == 0 {
		return nil, fmt.Errorf("%w: the operator account has no credit to claim", ErrValidator)
	}
	data, err := vrclient.PosCalldata(vrclient.CustodyABI, "claim", credit, s.From())
	if err != nil {
		return nil, err
	}
	return []step{{what: fmt.Sprintf("claim %s base units to %s", credit, s.From().Hex()), tx: vrclient.Tx{To: custody, Data: data}}}, nil
}

var _ = ethcrypto.Keccak256

// validatorPosPublishCmd is the development relayer of the PoS lane: the result a hook reserved becomes Ready once every frozen member's
// possession proof is in and `finalizeCandidate` has published it; then anyone publishes it in VR. Proofs are permissionless to relay, so a
// lane that holds every member's EVM key (SIGNING=local) submits them all here. Production members submit their own.
func validatorPosPublishCmd(base *baseFlags) *cobra.Command {
	f := &txFlags{validatorFlags: validatorFlags{baseFlags: base}}
	var keyArgs, authArgs []string
	var ownProof, participate bool
	var expectedResult string
	var memberID uint64
	var finalizerStep time.Duration
	cmd := &cobra.Command{
		Use:   "pos-publish",
		Short: "Submit P85 possession proofs or finalize and publish an election result",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			w := cmd.OutOrStdout()
			asParticipant := participate && !ownProof
			f.explicitResolve = asParticipant
			v, keys, ch, s, err := openTx(cmd, f)
			if err != nil {
				return err
			}
			defer ch.close()
			_, election, err := ch.posAddrs(ctx)
			if err != nil {
				return err
			}
			rid, err := ch.vr.OpenResult(ctx, election)
			if err != nil {
				return err
			}
			if participate && expectedResult == "" {
				return fmt.Errorf("%w: --participate requires a certified --result", ErrValidator)
			}
			if expectedResult != "" && !strings.EqualFold(common.Hash(rid).Hex(), expectedResult) {
				return fmt.Errorf("%w: the open result differs from expected %s", ErrValidator, expectedResult)
			}
			// #1511 Part C: under standing consent the election takes no possession proofs and no finalizeCandidate (both revert,
			// ElectionPolicy BadPossession(0)); the elected roster is published from the standing consents, so there is nothing to send
			if standing, err := ch.vr.StandingEnabled(ctx); err != nil {
				return err
			} else if standing {
				fmt.Fprintln(w, "no election transactions: the registry runs standing consent, whose elections are published without possession proofs")
				return nil
			}
			if asParticipant {
				if memberID == 0 {
					memberID, _, err = findID(ctx, v, ch, s.From())
					if err != nil {
						return err
					}
				}
				if rid != ([32]byte{}) {
					gate, err := readPosParticipation(ctx, ch, memberID)
					if err != nil {
						return err
					}
					if gate.Reason != "" {
						fmt.Fprintf(w, "no election transactions: %s\n", gate.Reason)
						return nil
					}
				}
				s, err = s.ResumeParticipation(ctx, ch.vr, election, memberID, rid)
				if err != nil || rid == ([32]byte{}) {
					return err
				}
			}
			if rid == ([32]byte{}) {
				return fmt.Errorf("%w: the election has no open result (no election has been reserved)", ErrValidator)
			}
			members, err := ch.vr.FrozenMembers(ctx, election, rid)
			if err != nil {
				return err
			}
			if ownProof {
				return publishOwnPosProof(ctx, w, v, keys, ch, s, election, rid, members, f.DryRun)
			}
			if participate {
				for _, member := range members {
					if member.Id == memberID {
						if err := submitMemberProof(ctx, w, keys, ch, s, election, rid, member, f.DryRun); err != nil {
							return err
						}
						break
					}
				}
				reader := posPublishReader{ch, election}
				return publishReadyResult(ctx, w, posPublishRun{Election: election, Registry: ch.vr.Registry,
					Rid: rid, Members: members, Chain: reader, Sender: s, DryRun: f.DryRun,
					Order: &finalizerOrder{ID: memberID, Step: finalizerStep, Clock: reader}})
			}
			return runPosPublish(ctx, w, posPublishRun{Election: election, Registry: ch.vr.Registry, Rid: rid, Members: members, Chain: posPublishReader{ch, election},
				Sender: s, DryRun: f.DryRun, Pops: func(ctx context.Context) ([]vrclient.PoPInput, error) {
					keys := map[uint64]*KeyConf{}
					for _, a := range keyArgs {
						var id uint64
						var path string
						if i := strings.Index(a, "="); i > 0 {
							if _, err := fmt.Sscanf(a[:i], "%d", &id); err != nil {
								return nil, fmt.Errorf("%w: --evm-keys %q is not id=path", ErrValidator, a)
							}
							path = a[i+1:]
						}
						kc, err := readKeyConf(path)
						if err != nil {
							return nil, err
						}
						keys[id] = kc
					}
					auths := map[uint64]*evmAuthority{}
					for _, a := range authArgs {
						id, ea, err := parseEVMAuthorityArg(a)
						if err != nil {
							return nil, err
						}
						auths[id] = ea
					}
					var rec vrclient.ResultRecord
					if len(auths) > 0 {
						var err error
						if rec, err = ch.vr.Result(ctx, election, rid); err != nil {
							return nil, err
						}
					}
					var pops []vrclient.PoPInput
					for _, m := range members {
						if ea := auths[m.Id]; ea != nil {
							if keys[m.Id] != nil {
								return nil, fmt.Errorf("%w: member %d has both --evm-keys and --evm-authority", ErrValidator, m.Id)
							}
							proof, err := authorityPosProof(ctx, ch, election, rid, rec, m, ea)
							if err != nil {
								return nil, err
							}
							pops = append(pops, proof)
							continue
						}
						kc := keys[m.Id]
						if kc == nil {
							return nil, fmt.Errorf("%w: no EVM key file for member %d (--evm-keys %d=path or --evm-authority %d=socket,credential,nodeInfo)", ErrValidator, m.Id, m.Id, m.Id)
						}
						nk, err := nodeKeys(kc)
						if err != nil {
							return nil, err
						}
						pub := nk.Public()
						d, err := ch.vr.PopDigest(ctx, election, rid, m.Id, [32]byte(ethcrypto.Keccak256(pub)))
						if err != nil {
							return nil, err
						}
						sig, err := vrclient.SignDigest(nk.Key, d)
						if err != nil {
							return nil, err
						}
						pops = append(pops, vrclient.PoPInput{Id: m.Id, EvmKey: pub, Signature: sig})
					}
					return pops, nil
				}})
		},
	}
	f.add(cmd)
	cmd.Flags().BoolVar(&ownProof, "own-proof", false, "submit only the configured validator's authority-held proof; leave finalization to a relayer")
	cmd.Flags().BoolVar(&participate, "participate", false, "the member mode: submit only this node's own proof and permissionlessly publish when every proof is "+
		"recorded, in the finalizer order (--finalizer-step). It sends nothing for an operator that owns no bonded, active identity (#1316): a pure relayer runs without it")
	cmd.Flags().DurationVar(&finalizerStep, "finalizer-step", defaultFinalizerStep, "--participate: the chain time between finalizer turns (#1323). The lowest "+
		"frozen identity finalizes and publishes a ready result at once; the member of rank k only k steps after the block that made it ready (at most "+
		fmt.Sprint(finalizerMaxRank)+" steps), if nobody has by then. 0: every member at once")
	cmd.Flags().Uint64Var(&memberID, "proof-member", 0, "the local authority's member ID for --participate, when the gas payer is separate")
	cmd.Flags().StringVar(&expectedResult, "result", "", "restrict this call to the exact open result id")
	cmd.Flags().StringArrayVar(&authArgs, "evm-authority", nil, "id=socket,credential,nodeInfo of the signing authority that holds a member's EVM key (repeat per member; instead of --evm-keys)")
	cmd.Flags().StringArrayVar(&keyArgs, "evm-keys", nil, "id=path of a member's EVM shard node key file (repeat per member)")
	cmd.MarkFlagsMutuallyExclusive("own-proof", "evm-authority")
	cmd.MarkFlagsMutuallyExclusive("own-proof", "evm-keys")
	cmd.MarkFlagsMutuallyExclusive("participate", "own-proof")
	cmd.MarkFlagsMutuallyExclusive("participate", "evm-authority")
	cmd.MarkFlagsMutuallyExclusive("participate", "evm-keys")
	return cmd
}

// posParticipationState is what the election-participation gate decides from, read at the certified block: custody's position of the
// identity and whether evidence excluded it.
type posParticipationState struct {
	ID       uint64
	Position custodyPosition
	Excluded bool
}

// posParticipation is the gate of `pos-publish --participate` (#1316): Reason is empty when the identity still takes part in the
// elections (its own possession proof when it is a frozen member of the open result, and the permissionless finalization and VR
// publication of a result whose proofs are all in), and names why it sends nothing otherwise.
type posParticipation struct {
	Reason string
}

// planPosParticipation applies the P85 rules to an identity's state:
//   - an identity that requested retirement is excluded at the next election, and a result that froze it cannot be finalized
//     (finalizeCandidate requires every member covered, and custody's coverage refuses a retiring member): its proof is useless and its
//     finalization can only revert; the other members relay every result it is not part of;
//   - an identity excluded by evidence is not covered either;
//   - an identity custody does not know, or with no open lots (never bonded, or matured), is no member of any result.
//
// What a leaving identity keeps is outside the election: its custody steps (`validator claim`: the permissionless anchorTerm, then
// mature and claim), which this gate does not touch.
func planPosParticipation(st posParticipationState) posParticipation {
	switch {
	case st.Position.Owner == (common.Address{}):
		return posParticipation{Reason: fmt.Sprintf("custody knows no identity %d", st.ID)}
	case st.Position.RetirementRequested:
		return posParticipation{Reason: fmt.Sprintf("identity %d requested retirement (generation %d): it takes no part in the elections from the request on, "+
			"and the remaining members publish the results", st.ID, st.Position.Generation)}
	case st.Excluded:
		return posParticipation{Reason: fmt.Sprintf("identity %d is excluded by evidence", st.ID)}
	case st.Position.OpenLots == 0:
		return posParticipation{Reason: fmt.Sprintf("identity %d has no open lots (not bonded, or its bond matured)", st.ID)}
	}
	return posParticipation{}
}

// readPosParticipation reads the gate's state at the RPC's certified (finalized) block and applies it.
func readPosParticipation(ctx context.Context, ch *validatorChain, id uint64) (posParticipation, error) {
	if id == 0 {
		return posParticipation{Reason: "the operator account owns no identity"}, nil
	}
	custody, _, err := ch.posAddrs(ctx)
	if err != nil {
		return posParticipation{}, err
	}
	c, _, err := ch.certifiedClient(ctx)
	if err != nil {
		return posParticipation{}, err
	}
	st := posParticipationState{ID: id}
	if err := c.CallPosMulti(ctx, custody, vrclient.CustodyABI, "positions", &st.Position, id); err != nil {
		return posParticipation{}, err
	}
	if st.Excluded, err = excludedByEvidence(ctx, c, custody, id); err != nil {
		return posParticipation{}, err
	}
	return planPosParticipation(st), nil
}

func publishOwnPosProof(ctx context.Context, w io.Writer, v *loadedValidator, keys *validatorKeys, ch *validatorChain, sender vrclient.Sender,
	election common.Address, result [32]byte, members []vrclient.FrozenMember, dryRun bool) error {
	id, found, err := findID(ctx, v, ch, sender.From())
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: apply before submitting an assignment proof", ErrValidator)
	}
	for _, member := range members {
		if member.Id != id {
			continue
		}
		return submitMemberProof(ctx, w, keys, ch, sender, election, result, member, dryRun)
	}
	return fmt.Errorf("%w: identity %d is not a frozen member of result %x", ErrValidator, id, result)
}

func submitMemberProof(ctx context.Context, w io.Writer, keys *validatorKeys, ch *validatorChain, sender vrclient.Sender,
	election common.Address, result [32]byte, member vrclient.FrozenMember, dryRun bool) error {
	tx := vrclient.Tx{To: election, Purpose: fmt.Sprintf("%s/%x/pos-proof/%d", election, result, member.Id)}
	saved, journaled := sender.SavedCall(tx)
	if journaled {
		tx = saved
	}
	recorded := func() (bool, error) {
		var accepted [32]byte
		err := ch.vr.CallPos(ctx, election, vrclient.PosPublishABI, "popHash", &accepted, result, member.Id)
		return accepted != ([32]byte{}), err
	}
	if hasProof, err := recorded(); err != nil {
		return err
	} else if hasProof {
		return sender.Confirm(ctx, tx)
	}
	verify := func(_ int, _ *vrclient.Receipt) ([]step, error) {
		hasProof, err := recorded()
		if err == nil && !hasProof {
			err = fmt.Errorf("%w: the election has not recorded identity %d's possession proof", ErrValidator, member.Id)
		}
		return nil, err
	}
	proofStep := step{what: fmt.Sprintf("submit identity %d's possession proof for result %x", member.Id, result), tx: tx}
	if journaled {
		return runSteps(ctx, w, sender, dryRun, []step{proofStep}, verify)
	}
	if keys.EVMAuth == nil {
		return fmt.Errorf("%w: publishing a member proof requires its configured signing authority", ErrValidator)
	}
	record, err := ch.vr.Result(ctx, election, result)
	if err != nil {
		return err
	}
	proof, err := authorityPosProof(ctx, ch, election, result, record, member, keys.EVMAuth)
	if err != nil {
		return err
	}
	data, err := vrclient.PosCalldata(vrclient.PosPublishABI, "submitAssignmentPoPs", result, []vrclient.PoPInput{proof})
	if err != nil {
		return err
	}
	proofStep.tx.Data = data
	err = runSteps(ctx, w, sender, dryRun, []step{proofStep}, verify)
	if err != nil {
		if accepted, checkErr := recorded(); checkErr == nil && accepted {
			return sender.Confirm(ctx, proofStep.tx)
		}
	}
	return err
}

func authorityPosProof(ctx context.Context, ch *validatorChain, election common.Address, result [32]byte,
	record vrclient.ResultRecord, member vrclient.FrozenMember, authority *evmAuthority) (vrclient.PoPInput, error) {
	proof, err := authority.PosPoP(ctx, signingauthority.PosPoPRequest{ResultID: result, AssignmentID: record.AssignmentID, Snapshot: record.SnapshotDigest,
		Attempt: record.Attempt, ID: member.Id, Generation: member.Generation})
	if err != nil {
		return vrclient.PoPInput{}, err
	}
	digest, err := ch.vr.PopDigest(ctx, election, result, member.Id, [32]byte(ethcrypto.Keccak256(proof.EVMKey)))
	if err != nil {
		return vrclient.PoPInput{}, err
	}
	if err := checkRecovers(digest, proof.Signature, proof.EVMKey); err != nil {
		return vrclient.PoPInput{}, fmt.Errorf("%w: member %d: the authority's proof does not verify against the election's popDigest: %w", ErrValidator, member.Id, err)
	}
	return vrclient.PoPInput{Id: member.Id, EvmKey: proof.EVMKey, Signature: proof.Signature}, nil
}

// planPosPublish says which of the relayer's three steps (submit the possession proofs, finalize the candidate, publish in VR) are still to do,
// from what the election and VR already hold, so an interrupted run resumes at the first unfinished step. The election refuses proofs once the
// candidate is published, and VR refuses a second publication, so the finished steps must not be sent again. A VR output past Reserved
// (state 2, or Acknowledged, Recovered, Closed) means the result is published; Invalidated and Rejected are refusals, never success.
func planPosPublish(members int, popCount uint32, candidatePublished bool, out vrclient.OutputView) ([3]bool, error) {
	switch out.State {
	case 0, 1: // None, Reserved: not published in VR yet
		finalize := !candidatePublished
		return [3]bool{finalize && int(popCount) < members, finalize, true}, nil
	case 2: // Published
		return [3]bool{}, nil
	case 5, 6, 7: // Acknowledged, Recovered, Closed: published before, but only if VR holds the publication commitment (a reservation that expired
		// before publication also ends Closed)
		if out.OutputCommit != ([32]byte{}) {
			return [3]bool{}, nil
		}
	}
	// Invalidated (3, a member lost its coverage), Rejected (4), or a closure that never held a publication: VR will not publish this result
	return [3]bool{}, fmt.Errorf("%w: VR's output of this result is %s%s: it cannot be published; wait for the next election", ErrValidator, vrOutputState(out.State), noCommitNote(out))
}

// noCommitNote says why a Closed, Acknowledged or Recovered output is not a publication.
func noCommitNote(out vrclient.OutputView) string {
	if out.State >= 5 && out.OutputCommit == ([32]byte{}) {
		return " without a publication commitment (it was never published)"
	}
	return ""
}

func vrOutputState(s uint8) string {
	names := []string{"None", "Reserved", "Published", "Invalidated", "Rejected", "Acknowledged", "Recovered", "Closed"}
	if int(s) < len(names) {
		return names[s]
	}
	return fmt.Sprintf("state %d", s)
}

// sameDelegation reports whether two delegation bindings are the same node words, keys and payee.
func recoveredDelegation(s vrclient.Sender, election common.Address, id, generation uint64, want vrclient.Delegation) (vrclient.Tx, bool) {
	tx, _, call, ok := recoveredCall(s, election, "ElectionPolicy", "admitDelegation")
	if !ok {
		return vrclient.Tx{}, false
	}
	req := abi.ConvertType(call.Args[0].Value, new(vrclient.DelegationRequest)).(*vrclient.DelegationRequest)
	return tx, req.Id == id && req.Generation == generation && sameDelegation(req.Binding, want)
}

func sameDelegation(a, b vrclient.Delegation) bool {
	return a.RootNodeID == b.RootNodeID && a.EvmNodeID == b.EvmNodeID && a.OperatorPayee == b.OperatorPayee &&
		bytes.Equal(a.RootKey, b.RootKey) && bytes.Equal(a.EvmKey, b.EvmKey)
}

// verifyPosPublishEffect re-reads the election and VR after one of pos-publish's transactions (kind 0 submit proofs, 1 finalize, 2 VR publish) and
// requires its intended effect, naming the state found otherwise.
func verifyPosPublishEffect(ctx context.Context, chain posPublishChain, rid [32]byte, kind, members int) error {
	switch kind {
	case 0:
		p, err := chain.Publication(ctx, rid)
		if err != nil {
			return err
		}
		if int(p.PopCount) != members {
			return fmt.Errorf("%w: after submitting the possession proofs the election stores %d of %d", ErrValidator, p.PopCount, members)
		}
	case 1:
		p, err := chain.Publication(ctx, rid)
		if err != nil {
			return err
		}
		if !p.Published {
			return fmt.Errorf("%w: after finalizeCandidate the candidate is not published in the election (lost coverage: %t)", ErrValidator, p.Lost)
		}
	case 2:
		out, err := chain.Output(ctx, rid)
		if err != nil {
			return err
		}
		if err := requireVRPublished(out); err != nil {
			return err
		}
	}
	return nil
}

// requireVRPublished accepts only a VR output that is Published (or past it); every other state is named in the refusal.
func requireVRPublished(out vrclient.OutputView) error {
	switch out.State {
	case 2:
		return nil
	case 5, 6, 7: // beyond Published only counts when VR holds the publication commitment
		if out.OutputCommit != ([32]byte{}) {
			return nil
		}
	}
	return fmt.Errorf("%w: after VR.publish the result's output is %s%s, not Published (VR.publish returns a status without reverting when it cannot publish)", ErrValidator, vrOutputState(out.State), noCommitNote(out))
}

// posPublishChain is what the relayer reads from the election and VR.
type posPublishChain interface {
	Publication(ctx context.Context, rid [32]byte) (vrclient.PublicationRecord, error)
	Output(ctx context.Context, rid [32]byte) (vrclient.OutputView, error)
}

type posPublishReader struct {
	ch       *validatorChain
	election common.Address
}

func (r posPublishReader) Publication(ctx context.Context, rid [32]byte) (vrclient.PublicationRecord, error) {
	return r.ch.vr.Publication(ctx, r.election, rid)
}

func (r posPublishReader) Output(ctx context.Context, rid [32]byte) (vrclient.OutputView, error) {
	return r.ch.vr.Output(ctx, rid)
}

// posPublishRun is one relayer run: the open result and its frozen members, how to read the chain, the sender, and Pops, which collects the
// members' possession proofs and is called only when they must still be submitted.
type posPublishRun struct {
	Election, Registry common.Address
	Rid                [32]byte
	Members            []vrclient.FrozenMember
	Chain              posPublishChain
	Pops               func(ctx context.Context) ([]vrclient.PoPInput, error)
	Sender             vrclient.Sender
	DryRun             bool
	// Order is --participate's finalizer order (#1323): nil lets this run finalize at once
	Order *finalizerOrder
}

func publishReadyResult(ctx context.Context, w io.Writer, r posPublishRun) error {
	view, err := r.Chain.Publication(ctx, r.Rid)
	if err != nil {
		return err
	}
	if len(r.Members) == 0 || int(view.PopCount) != len(r.Members) || view.Lost {
		return nil
	}
	if view.Published {
		// finalized in P85: done once VR holds the publication too (quietly: every member polls until the result activates)
		if out, err := r.Chain.Output(ctx, r.Rid); err == nil && requireVRPublished(out) == nil {
			return confirmPublishedResult(ctx, r)
		}
	}
	if due, err := awaitFinalizerTurn(ctx, w, r.Order, r.Rid, r.Members); err != nil || !due {
		return err
	}
	// No peer credentials are accepted. Publication is safe to repeat or race.
	r.Pops = func(context.Context) ([]vrclient.PoPInput, error) {
		return nil, fmt.Errorf("%w: the result no longer has all its frozen proofs", ErrValidator)
	}
	err = runPosPublish(ctx, w, r)
	if err != nil {
		if out, readErr := r.Chain.Output(ctx, r.Rid); readErr == nil && requireVRPublished(out) == nil {
			return confirmPublishedResult(ctx, r)
		}
	}
	return err
}

func posPublishSteps(r posPublishRun) ([]step, error) {
	fin, err := vrclient.PosCalldata(vrclient.PosPublishABI, "finalizeCandidate", r.Rid)
	if err != nil {
		return nil, err
	}
	pub, err := vrclient.PosCalldata(vrclient.PosPublishABI, "publish", r.Rid)
	if err != nil {
		return nil, err
	}
	return []step{
		{what: "submit every frozen member's possession proof", tx: vrclient.Tx{To: r.Election, Purpose: fmt.Sprintf("%s/%x/pos-proof-batch", r.Election, r.Rid)}},
		{what: "finalize the candidate (publish it in P85)", tx: vrclient.Tx{To: r.Election, Data: fin}},
		{what: "publish the result in VR", tx: vrclient.Tx{To: r.Registry, Data: pub}},
	}, nil
}

func confirmPublishedResult(ctx context.Context, r posPublishRun) error {
	steps, err := posPublishSteps(r)
	if err != nil {
		return err
	}
	for _, step := range steps {
		if saved, ok := r.Sender.SavedCall(step.tx); ok && len(step.tx.Data) == 0 {
			step.tx = saved
		}
		if err := r.Sender.Confirm(ctx, step.tx); err != nil {
			return err
		}
	}
	return nil
}

// runPosPublish plans from the chain's state, sends the unfinished steps and, after each mined transaction, reads the state again and requires
// its intended effect: a successful receipt is not enough (VR.publish returns a status without reverting when the result was invalidated).
func runPosPublish(ctx context.Context, w io.Writer, r posPublishRun) error {
	if err := r.Sender.Reconcile(ctx); err != nil {
		return err
	}
	pubRec, err := r.Chain.Publication(ctx, r.Rid)
	if err != nil {
		return err
	}
	out, err := r.Chain.Output(ctx, r.Rid)
	if err != nil {
		return err
	}
	plan, err := planPosPublish(len(r.Members), pubRec.PopCount, pubRec.Published, out)
	if err != nil {
		return err
	}
	all, err := posPublishSteps(r)
	if err != nil {
		return err
	}
	if saved, ok := r.Sender.SavedCall(all[0].tx); ok {
		all[0].tx = saved
	} else if plan[0] { // holders are read only when proofs must still be submitted
		pops, err := r.Pops(ctx)
		if err != nil {
			return err
		}
		all[0].tx.Data, err = vrclient.PosCalldata(vrclient.PosPublishABI, "submitAssignmentPoPs", r.Rid, pops)
		if err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "result %x with %d members\n", r.Rid, len(r.Members))
	var steps []step
	var kinds []int
	for i, st := range all {
		if plan[i] {
			steps = append(steps, st)
			kinds = append(kinds, i)
		} else {
			if err := r.Sender.Confirm(ctx, st.tx); err != nil {
				return err
			}
			fmt.Fprintf(w, "already done: %s\n", st.what)
		}
	}
	if len(steps) == 0 {
		fmt.Fprintln(w, "nothing to do: the result is published in VR")
		return nil
	}
	// runSteps replaces the steps after i with the callback's result: the effect check hands the remaining steps back unchanged
	verify := func(i int, _ *vrclient.Receipt) ([]step, error) {
		if err := verifyPosPublishEffect(ctx, r.Chain, r.Rid, kinds[i], len(r.Members)); err != nil {
			return nil, err
		}
		return append([]step(nil), steps[i+1:]...), nil
	}
	return runSteps(ctx, w, r.Sender, r.DryRun, steps, verify)
}

// evmNodeAndKey is the EVM node id and 33-byte public key: the authority's enrolled identity, or the loaded key file's.
func (k *validatorKeys) evmNodeAndKey(file vrclient.NodeKeys) (string, []byte) {
	if k.EVMAuth != nil {
		return k.EVMAuth.Node(), k.EVMAuth.Public()
	}
	return file.NodeID, file.Public()
}

// delegationRequestOf is the admitDelegation payload in the form the authority and evmassign take.
func delegationRequestOf(r vrclient.DelegationRequest) evmassign.DelegationRequest {
	return evmassign.DelegationRequest{Id: r.Id, Generation: r.Generation, RoleNonce: r.RoleNonce, DelegationNonce: r.DelegationNonce, Expiry: r.Expiry,
		Binding: evmassign.DelegationBinding{RootNodeID: r.Binding.RootNodeID, RootKey: r.Binding.RootKey, EvmNodeID: r.Binding.EvmNodeID,
			EvmKey: r.Binding.EvmKey, OperatorPayee: r.Binding.OperatorPayee}}
}

// parseEVMAuthorityArg reads one --evm-authority value: id=socket,credential,nodeInfo.
func parseEVMAuthorityArg(a string) (uint64, *evmAuthority, error) {
	i := strings.Index(a, "=")
	if i <= 0 {
		return 0, nil, fmt.Errorf("%w: --evm-authority %q is not id=socket,credential,nodeInfo", ErrValidator, a)
	}
	id, perr := strconv.ParseUint(a[:i], 10, 64)
	if perr != nil || id == 0 {
		return 0, nil, fmt.Errorf("%w: --evm-authority %q: the identity is a positive number", ErrValidator, a)
	}
	parts := strings.Split(a[i+1:], ",")
	if len(parts) != 3 {
		return 0, nil, fmt.Errorf("%w: --evm-authority %q is not id=socket,credential,nodeInfo", ErrValidator, a)
	}
	ea, err := loadEVMAuthority(evmAuthorityConfig{Socket: parts[0], Credential: parts[1], NodeInfo: parts[2]})
	return id, ea, err
}

// checkRecovers verifies a contracts-form signature (v 27/28) over digest against the compressed key.
func checkRecovers(digest [32]byte, sig, pub []byte) error {
	if len(sig) != 65 {
		return fmt.Errorf("a %d-byte signature", len(sig))
	}
	rec := bytes.Clone(sig)
	rec[64] -= 27
	got, err := ethcrypto.SigToPub(digest[:], rec)
	if err != nil {
		return err
	}
	if !bytes.Equal(ethcrypto.CompressPubkey(got), pub) {
		return errors.New("the signature recovers to another key")
	}
	return nil
}

// rememberID saves the identity id findID verified (the owner's registered one) into the validator configuration when it is not there yet.
func (v *loadedValidator) rememberID(id uint64) error {
	if v.cfg.ID == id {
		return nil
	}
	v.cfg.ID = id
	return v.save()
}
