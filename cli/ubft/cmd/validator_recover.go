package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/spf13/cobra"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

// authorityLifetimeMarker is the fail-stop marker the validator container writes into an authority volume before the authority process
// first starts (deploy/testnet/validator-container/validator.py): a volume carrying it never runs an authority again.
const authorityLifetimeMarker = "lifetime"

type custodyPosition = vrclient.CustodyPosition

// posBindingState is what a PoS key change decides from: custody's position and exclusion, the election's delegation at custody's
// generation and its open result, and VR's identity (current and staged bindings) and standing state, all read at one block.
type posBindingState struct {
	ID              uint64
	Position        custodyPosition
	Excluded        bool
	Delegation      vrclient.Delegation
	DelegationNonce uint64
	Identity        vrclient.IdentityView
	OpenResult      [32]byte
	Frozen          []vrclient.FrozenMember
	// Standing is VR's standing state at the same block and StandingGeneration the custody generation of the offer it counts as previous.
	// A new offer is bound to them (#1558 review): a stage that lands between this read and the send leaves the offer stale, so the registry
	// refuses it instead of replacing the binding that stage wrote.
	Standing           vrclient.StandingState
	StandingGeneration uint64
}

// posKeyChange is the plan: which of the two transactions are still to send.
type posKeyChange struct {
	Admit bool // admitDelegation of the new words at custody's generation
	Stage bool // VR.proposeBinding of the same words
}

// delegationOf is a registration's words as the election's delegation binding.
func delegationOf(r vrclient.Registration) vrclient.Delegation {
	return vrclient.Delegation{RootNodeID: vrclient.NodeIDWord(r.RootNodeID), RootKey: bytes.Clone(r.RootKey), EvmNodeID: vrclient.NodeIDWord(r.EvmNodeID),
		EvmKey: bytes.Clone(r.EvmKey), OperatorPayee: r.Payee}
}

// delegationOfBinding is a stored VR binding's words as a delegation binding.
func delegationOfBinding(b vrclient.Binding) vrclient.Delegation {
	return vrclient.Delegation{RootNodeID: b.RootNodeWord, RootKey: bytes.Clone(b.RootKey), EvmNodeID: b.EvmNodeWord, EvmKey: bytes.Clone(b.EvmKey),
		OperatorPayee: b.Payee}
}

// delegationBindingHash is ElectionPolicy's binding hash of (id, generation, binding): the hash a frozen member records.
func delegationBindingHash(id, generation uint64, d vrclient.Delegation) [32]byte {
	wid, wgen := vrword.U64(id), vrword.U64(generation)
	return [32]byte(ethcrypto.Keccak256(vrElectionBindingDomain[:], wid[:], wgen[:], d.RootNodeID[:], ethcrypto.Keccak256(d.RootKey),
		d.EvmNodeID[:], ethcrypto.Keccak256(d.EvmKey), common.LeftPadBytes(d.OperatorPayee[:], 32)))
}

// planPosKeyChange checks a PoS key change of identity st.ID by operator to the words want and returns the transactions still to send.
// evmOnly (recover) also refuses a payee change. consent is false when the registry runs standing consent and holds no live consent for
// want at custody's current generation: matching words in VR are then not enough, a new offer stages them for that generation. A staged
// binding of other words is an unfinished change: it is replaced only when replaceStaged says so. Nothing to send is an empty plan, not
// an error.
func planPosKeyChange(st posBindingState, operator common.Address, want vrclient.Registration, evmOnly, consent, replaceStaged bool) (posKeyChange, error) {
	var p posKeyChange
	pos, idn := st.Position, st.Identity
	switch {
	case pos.Owner != operator:
		return p, fmt.Errorf("%w: custody's identity %d is owned by %s, not the operator %s", ErrValidator, st.ID, pos.Owner.Hex(), operator.Hex())
	case !idn.Known():
		return p, fmt.Errorf("%w: VR knows no identity %d", ErrValidator, st.ID)
	case pos.OpenLots == 0:
		return p, fmt.Errorf("%w: identity %d has no open lots (not bonded): there is no seat to recover; `ubft validator apply` bonds and delegates the configured keys", ErrValidator, st.ID)
	case pos.RetirementRequested:
		return p, fmt.Errorf("%w: identity %d requested retirement: finish the exit (`validator claim`), then re-bond and `apply` at the next generation", ErrValidator, st.ID)
	case st.Excluded:
		return p, fmt.Errorf("%w: identity %d is excluded by evidence: it takes the exit path, not a key change", ErrValidator, st.ID)
	}
	// the root key is never changed here (root-key loss takes the exit path): the configured root key is custody's and VR's current one
	if [32]byte(ethcrypto.Keccak256(want.RootKey)) != pos.RootKeyHash || !bytes.Equal(want.RootKey, idn.Current.RootKey) || want.RootNodeID != idn.Current.RootNodeID {
		return p, fmt.Errorf("%w: the configured root key or root node is not identity %d's current one: a root-key change is refused (root-key loss takes the exit path: `validator exit`, claim, then a fresh identity)", ErrValidator, st.ID)
	}
	if evmOnly && want.Payee != idn.Current.Payee {
		return p, fmt.Errorf("%w: recover changes the EVM key only; the configured payee %s is not identity %d's %s (use `validator rotate --new-payee` once recovered)",
			ErrValidator, want.Payee.Hex(), st.ID, idn.Current.Payee.Hex())
	}
	installed := vrclient.BindingMatches(idn.Current, want)
	if evmOnly && installed && consent && sameDelegation(st.Delegation, delegationOf(want)) {
		return p, nil // done: VR's current binding and the delegation are the new words
	}
	if evmOnly && bytes.Equal(want.EvmKey, idn.Current.EvmKey) && !installed {
		return p, fmt.Errorf("%w: the new EVM key is identity %d's current one with other words: pass a fresh authority's key", ErrValidator, st.ID)
	}
	// a new EVM key is a new EVM node identity (the shard node's signer is bound to its node id): a fresh shard node key, a fresh
	// authority and an empty shard data directory, which join through the joiner path
	if !installed && !bytes.Equal(want.EvmKey, idn.Current.EvmKey) && want.EvmNodeID == idn.Current.EvmNodeID {
		return p, fmt.Errorf("%w: the new EVM key keeps identity %d's EVM node id %s: a new EVM key is a new EVM node identity (a fresh shard node key, a fresh authority volume and an empty shard data directory)",
			ErrValidator, st.ID, want.EvmNodeID)
	}
	staged := idn.StagedRef != ([32]byte{})
	p.Admit = !sameDelegation(st.Delegation, delegationOf(want))
	stagedMatches := staged && vrclient.BindingMatches(idn.Staged, want)
	p.Stage = (!installed && !stagedMatches) || !consent
	// any offer that supersedes a staged binding must not overwrite one a live frozen result captured (the adapter serves the frozen hash), also when
	// the offer only re-states the same words for a new custody generation
	if p.Stage {
		if err := frozenStagedError(st); err != nil {
			return posKeyChange{}, err
		}
	}
	if p.Stage && staged && !stagedMatches && !replaceStaged {
		return posKeyChange{}, fmt.Errorf("%w: identity %d has a staged binding of other words (%x), an unfinished key change: finish it with the keys it names, "+
			"or pass --replace-staged to replace it with this configuration's", ErrValidator, st.ID, idn.StagedRef)
	}
	return p, nil
}

// frozenStagedError refuses replacing a staged binding that a live frozen result captured: the adapter serves the frozen binding hash, so the
// member would become unservable. The check runs when the plan is made and again right before the replacement is sent (step.guard): the registry
// checks the owner of the flag but not the frozen result when it writes stagedRef, so a freeze that lands after the plan must still stop the send.
func frozenStagedError(st posBindingState) error {
	if st.OpenResult == ([32]byte{}) || st.Identity.StagedRef == ([32]byte{}) {
		return nil
	}
	sh := delegationBindingHash(st.ID, st.Position.Generation, delegationOfBinding(st.Identity.Staged))
	for _, f := range st.Frozen {
		if f.Id == st.ID && f.BindingHash == sh {
			return fmt.Errorf("%w: the open result %x froze identity %d's staged binding %x: replacing it would make that member unservable; "+
				"wait until the result is published and acknowledged, rejected or recovered", ErrValidator, st.OpenResult, st.ID, st.Identity.StagedRef)
		}
	}
	return nil
}

// certifiedClient reads at the RPC's finalized block (the certified state), pinned by hash.
func (ch *validatorChain) certifiedClient(ctx context.Context) (*vrclient.Client, uint64, error) {
	var b struct {
		Hash   common.Hash    `json:"hash"`
		Number hexutil.Uint64 `json:"number"`
	}
	if err := ch.rpc.CallContext(ctx, &b, "eth_getBlockByNumber", "finalized", false); err != nil {
		return nil, 0, fmt.Errorf("%w: reading the finalized (certified) block: %w", ErrValidator, err)
	}
	if b.Hash == (common.Hash{}) {
		return nil, 0, fmt.Errorf("%w: the RPC serves no finalized (certified) block", ErrValidator)
	}
	c := *ch.vr
	c.Block, c.BlockHash, c.Canonical = "", b.Hash.Hex(), true
	return &c, uint64(b.Number), nil
}

// latestSnapshot reads the state a key change decides from at one fresh block: the head's hash, named (EIP-1898, requireCanonical) in
// every read of custody, the election and VR, so the custody generation, the delegation and VR's bindings are one block's and never a
// pair that did not coexist (sol's round 3 on #1328).
func (r *posKeyChangeRun) latestSnapshot(ctx context.Context) (posBindingState, error) {
	var b struct {
		Hash common.Hash `json:"hash"`
	}
	if err := r.ch.rpc.CallContext(ctx, &b, "eth_getBlockByNumber", "latest", false); err != nil {
		return posBindingState{}, fmt.Errorf("%w: reading the head block: %w", ErrValidator, err)
	}
	if b.Hash == (common.Hash{}) {
		return posBindingState{}, fmt.Errorf("%w: the RPC's head block has no hash", ErrValidator)
	}
	c := *r.ch.vr
	c.Block, c.BlockHash, c.Canonical = "", b.Hash.Hex(), true
	return readPosBindingState(ctx, &c, r.custody, r.election, r.id, r.standing)
}

// readPosBindingState reads the state a key change decides from, through c (certified, or latest after a confirmed transaction). standing
// also reads VR's standing state and the generation of the offer it counts as previous, at the same pinned block, because the offer a key
// change builds must be bound to them.
func readPosBindingState(ctx context.Context, c *vrclient.Client, custody, election common.Address, id uint64, standing bool) (posBindingState, error) {
	st := posBindingState{ID: id}
	if err := c.CallPosMulti(ctx, custody, vrclient.CustodyABI, "positions", &st.Position, id); err != nil {
		return st, err
	}
	var evidence common.Address
	if err := c.CallPos(ctx, custody, vrclient.CustodyABI, "evidence", &evidence); err != nil {
		return st, err
	}
	if evidence == (common.Address{}) {
		return st, fmt.Errorf("%w: custody %s names no evidence contract", ErrValidator, custody.Hex())
	}
	if err := c.CallPos(ctx, evidence, vrclient.EvidenceABI, "excluded", &st.Excluded, id); err != nil {
		return st, err
	}
	var d struct {
		Binding     vrclient.Delegation
		BindingHash [32]byte
		NextNonce   uint64
	}
	if err := c.CallPosMulti(ctx, election, vrclient.PosElectionABI, "delegation", &d, id, st.Position.Generation); err != nil {
		return st, err
	}
	st.Delegation, st.DelegationNonce = d.Binding, d.NextNonce
	var err error
	if st.Identity, err = c.Identity(ctx, id); err != nil {
		return st, err
	}
	if standing {
		if st.Standing, err = c.StandingState(ctx, id); err != nil {
			return st, err
		}
		if st.Standing.Version != 0 {
			prev, err := c.StandingOffer(ctx, id, st.Standing.Version)
			if err != nil {
				return st, err
			}
			st.StandingGeneration = prev.CustodyGeneration
		}
	}
	if st.OpenResult, err = c.OpenResult(ctx, election); err != nil {
		return st, err
	}
	if st.OpenResult != ([32]byte{}) {
		if st.Frozen, err = c.FrozenMembers(ctx, election, st.OpenResult); err != nil {
			return st, err
		}
	}
	return st, nil
}

// posKeyChangeRun is one PoS key change: the chain, the operator, the new keys (EVM key holder: next.EVMAuth or next.EVM) and the words.
type posKeyChangeRun struct {
	ch                *validatorChain
	v                 *loadedValidator
	next              *validatorKeys
	sender            vrclient.Sender
	custody, election common.Address
	id                uint64
	want              vrclient.Registration
	evmOnly           bool
	dry               bool
	// pin, when set, is the P85 pin template (no ids) the new key's authority is pinned with for this identity, after VR's binding confirms
	pin *signingauthority.PosPolicy
	// standing: the registry runs standing consent (#1511 Part C), so the binding is staged by a standing offer, not proposeBinding
	standing bool
	// replaceStaged: a staged binding of other words (an unfinished change) may be replaced by this one (--replace-staged)
	replaceStaged bool
}

// consent reports whether VR holds a live standing consent for the new words at st's custody generation; always true off standing
// consent. A matching binding without it is not done: the election skips a delegation whose consent is not live.
func (r *posKeyChangeRun) consent(ctx context.Context, st posBindingState) (bool, error) {
	if !r.standing {
		return true, nil
	}
	return standingConsentLive(ctx, r.ch, r.id, r.want, st.Position.Generation)
}

// requireConsent is consent as a precondition: VR must hold the new words with a live consent at st's custody generation.
func (r *posKeyChangeRun) requireConsent(ctx context.Context, st posBindingState, after string) error {
	live, err := r.consent(ctx, st)
	if err != nil || live {
		return err
	}
	return fmt.Errorf("%w: %s VR holds no live standing consent for identity %d's new binding at custody generation %d: stop and re-run",
		ErrValidator, after, r.id, st.Position.Generation)
}

// run plans from the certified state, then sends VR's binding (confirmed and re-read) before the delegation (confirmed and re-read). In
// between, the new key's authority is pinned to the identity (#1222): it verifies the pin against its own execution client, where VR's
// confirmed binding now names its node and key, and signs the delegation possession only then.
func (r *posKeyChangeRun) run(ctx context.Context, w io.Writer) error {
	cert, height, err := r.ch.certifiedClient(ctx)
	if err != nil {
		return err
	}
	st, err := readPosBindingState(ctx, cert, r.custody, r.election, r.id, r.standing)
	if err != nil {
		return err
	}
	operator := r.sender.From()
	live, err := r.consent(ctx, st)
	if err != nil {
		return err
	}
	plan, err := planPosKeyChange(st, operator, r.want, r.evmOnly, live, r.replaceStaged)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "identity %d: custody generation %d, %d open lot(s), certified at block %d; new EVM node %s\n", r.id, st.Position.Generation,
		st.Position.OpenLots, height, r.want.EvmNodeID)
	// the certified state is the preflight (its refusals stand); the steps are decided from a fresh read of the latest state only: a step is
	// skipped only when the latest state holds its words at custody's current generation, never because the certified view says so
	latest, err := r.latestSnapshot(ctx)
	if err != nil {
		return err
	}
	if live, err = r.consent(ctx, latest); err != nil {
		return err
	}
	if plan, err = planPosKeyChange(latest, operator, r.want, r.evmOnly, live, r.replaceStaged); err != nil {
		return err
	}
	if plan.Admit {
		// the election refuses a removed identity's delegation, whatever its keys, until the waiting period has passed (#1741)
		q, err := r.ch.qualityOffer(ctx, r.id)
		if err != nil {
			return err
		}
		if q.Cancelled() {
			if err := r.ch.checkReturnWait(ctx, q); err != nil {
				return err
			}
		}
	}
	// a journaled standing offer is this change's only at custody's current generation; it is confirmed below only once the plan, which
	// requires the live consent, says the binding is staged
	proposalTx, recoveredProposal := recoveredBindingProposal(r.sender, r.ch.vr.Registry, r.id, r.want, latest.Position.Generation)
	delegateTx, recoveredAdmit := recoveredDelegation(r.sender, r.election, r.id, latest.Position.Generation, delegationOf(r.want))
	if !plan.Stage {
		if recoveredProposal {
			if err := r.sender.Confirm(ctx, proposalTx); err != nil {
				return err
			}
		}
		fmt.Fprintf(w, "already done: VR's binding of identity %d is the new words\n", r.id)
	}
	if !plan.Admit {
		if recoveredAdmit {
			if err := r.sender.Confirm(ctx, delegateTx); err != nil {
				return err
			}
		}
		fmt.Fprintf(w, "already done: identity %d's delegation at generation %d is the new words\n", r.id, latest.Position.Generation)
	}
	if !plan.Admit && !plan.Stage {
		fmt.Fprintln(w, "nothing to do: VR's binding and the delegation are the new words")
		return nil
	}
	// admit pins the new key's authority (when asked; the pin may wait for the authority's verification), then re-reads both contracts and
	// builds the delegation from that read: skipped when the latest state already holds it, refused unless VR's binding is the new words,
	// and signed (op 108) for custody's current generation and nonces only
	vrHolds := func(st posBindingState) bool {
		return vrclient.BindingMatches(st.Identity.Current, r.want) || (st.Identity.StagedRef != ([32]byte{}) && vrclient.BindingMatches(st.Identity.Staged, r.want))
	}
	delegated := func(st posBindingState) bool { return sameDelegation(st.Delegation, delegationOf(r.want)) }
	// pair checks a fresh read for success: VR's binding must be the new words (else stop), and it reports whether the delegation at
	// custody's current generation is them too (a confirmed pair: nothing more to sign or send)
	pair := func(st posBindingState) (bool, error) {
		if !vrHolds(st) {
			return false, fmt.Errorf("%w: VR's bindings of identity %d are not the new words: stop and re-run", ErrValidator, r.id)
		}
		if err := r.requireConsent(ctx, st, "before the delegation"); err != nil {
			return false, err
		}
		return delegated(st), nil
	}
	// admit runs once VR's binding is in place: a fresh read that already holds the pair skips everything; otherwise it pins the new key's
	// authority (when asked; the pin may wait for the authority's verification), reads both contracts again, skips a pair that landed
	// meanwhile, and builds the delegation from that read: signed (op 108) for custody's current generation and nonces only
	// signsPos says whether admitStep asks the new key for its signature: a dry run asks a signing authority for none (that request can verify and
	// install its pending P85 pin, and reloads its authorization), while a plain key file signs locally; the preview says it was not simulated
	signsPos := !r.dry || r.next.EVMAuth == nil
	admit := func() ([]step, error) {
		now, err := r.latestSnapshot(ctx)
		if err != nil {
			return nil, err
		}
		if done, err := pair(now); err != nil || done {
			if done {
				fmt.Fprintf(w, "already done: VR's binding and identity %d's delegation at generation %d are the new words\n", r.id, now.Position.Generation)
			}
			return nil, err
		}
		if recoveredAdmit && now.Position.Generation == latest.Position.Generation {
			return []step{{what: fmt.Sprintf("confirm the delegation of identity %d", r.id), tx: delegateTx}}, nil
		}
		if r.pin != nil && !r.dry {
			p := *r.pin
			p.IDs = []uint64{r.id}
			if err := r.next.EVMAuth.PinPosPolicy(ctx, p); err != nil {
				return nil, err
			}
			fmt.Fprintf(w, "  pinned the new signing authority's P85 scope to identity %d (verified against VR's binding)\n", r.id)
		}
		if now, err = r.latestSnapshot(ctx); err != nil {
			return nil, err
		}
		// VR must still hold the new words with a live consent (pair) before the custody refusals are re-checked: a staged binding that
		// changed meanwhile stops this run, it is never replaced from here
		if done, err := pair(now); err != nil || done {
			if done {
				fmt.Fprintf(w, "already done: VR's binding and identity %d's delegation at generation %d are the new words\n", r.id, now.Position.Generation)
			}
			return nil, err
		}
		if _, err := planPosKeyChange(now, operator, r.want, r.evmOnly, true, r.replaceStaged); err != nil {
			return nil, err
		}
		s, err := r.admitStep(ctx, now, signsPos)
		if err != nil {
			return nil, err
		}
		return []step{s}, nil
	}
	var steps []step
	switch {
	case plan.Stage:
		if recoveredProposal {
			steps = append(steps, step{what: fmt.Sprintf("confirm the binding proposal for identity %d", r.id), tx: proposalTx})
		} else {
			s, err := r.stageStep(ctx, latest)
			if err != nil {
				return err
			}
			steps = append(steps, s)
		}
		if plan.Admit && r.dry {
			defer fmt.Fprintf(w, "then: admit identity %d's delegation to the new EVM key at custody's current generation, after VR's binding confirms "+
				"(the new key's authority signs its possession only once it verifies that binding): not simulated\n", r.id)
		}
	default:
		more, err := admit()
		if err != nil {
			return err
		}
		if len(more) == 0 {
			return nil
		}
		steps = append(steps, more...)
	}
	// the receipts arrive in order: the binding's (when planned) first, then the delegation's
	stagePending := plan.Stage
	after := func(_ int, _ *vrclient.Receipt) ([]step, error) {
		now, err := r.latestSnapshot(ctx)
		if err != nil {
			return nil, err
		}
		if stagePending {
			stagePending = false
			if !(vrclient.BindingMatches(now.Identity.Current, r.want) || (now.Identity.StagedRef != ([32]byte{}) && vrclient.BindingMatches(now.Identity.Staged, r.want))) {
				return nil, fmt.Errorf("%w: after the confirmed proposeBinding VR's bindings of identity %d are not the new words: stop and re-run", ErrValidator, r.id)
			}
			if err := r.requireConsent(ctx, now, "after the confirmed offer"); err != nil {
				return nil, err
			}
			fmt.Fprintf(w, "  confirmed: VR stages identity %d's new binding\n", r.id)
			// decided from the state read now, never from the plan made before the binding was sent
			return admit()
		}
		if !delegated(now) {
			return nil, fmt.Errorf("%w: after the confirmed delegation the election stages other words for identity %d: stop and re-run", ErrValidator, r.id)
		}
		if !vrHolds(now) {
			return nil, fmt.Errorf("%w: after the confirmed delegation VR's bindings of identity %d are not the new words: stop and re-run", ErrValidator, r.id)
		}
		if err := r.requireConsent(ctx, now, "after the confirmed delegation"); err != nil {
			return nil, err
		}
		fmt.Fprintf(w, "  confirmed: identity %d's delegation at generation %d is the new words, equal to VR's binding (the old key is fenced from later snapshots)\n",
			r.id, now.Position.Generation)
		return nil, nil
	}
	if r.dry {
		after = nil
	}
	return runSteps(ctx, w, r.sender, r.dry, steps, after)
}

// admitStep is ElectionPolicy.admitDelegation of the new words at custody's generation, signed by the operator and the new EVM key. sign false is
// a dry run: the digest is read and the operator's local signature made, but the new EVM key is asked for nothing, and the step is displayed
// without a simulation (empty possession signature).
func (r *posKeyChangeRun) admitStep(ctx context.Context, st posBindingState, sign bool) (step, error) {
	var network [32]byte
	if err := r.ch.vr.CallPos(ctx, r.custody, vrclient.CustodyABI, "network", &network); err != nil {
		return step{}, err
	}
	req := vrclient.DelegationRequest{Id: r.id, Generation: st.Position.Generation, RoleNonce: st.Position.RoleNonce, DelegationNonce: st.DelegationNonce,
		Expiry: math.MaxUint64, Binding: delegationOf(r.want)}
	var digest [32]byte
	if err := r.ch.vr.CallPos(ctx, r.election, vrclient.PosElectionABI, "delegationDigest", &digest, req); err != nil {
		return step{}, err
	}
	ownerSig, evmSig, err := signDelegation(ctx, r.ch, r.election, network, r.next, req, digest, sign)
	if err != nil {
		return step{}, err
	}
	data, err := vrclient.PosCalldata(vrclient.PosElectionABI, "admitDelegation", req, ownerSig, evmSig)
	if err != nil {
		return step{}, err
	}
	s := step{what: fmt.Sprintf("admit identity %d's delegation to the new EVM key at custody generation %d (it fences the old key)", r.id, req.Generation),
		tx: generationTx(r.election, data, r.custody, r.id, req.Generation, false)}
	if !sign {
		s.note = "a dry run asks the new signing authority for no possession signature: that request can verify and install its pending P85 pin, " +
			"so the delegation is read and the operator key signs, and the transaction is not simulated"
	}
	return s, nil
}

// signDelegation signs an admitDelegation request: the operator key, and the EVM key (the authority recomputes the digest and must agree).
func signDelegation(ctx context.Context, ch *validatorChain, election common.Address, network [32]byte, keys *validatorKeys, req vrclient.DelegationRequest,
	digest [32]byte, sign bool) (ownerSig, evmSig []byte, err error) {
	if ownerSig, err = vrclient.SignDigest(keys.Operator, digest); err != nil {
		return nil, nil, err
	}
	if !sign {
		return ownerSig, nil, nil // a dry run asks the new key for nothing
	}
	if keys.EVMAuth != nil {
		var chainWord [32]byte
		ch.chainID.FillBytes(chainWord[:])
		dreq := delegationRequestOf(req)
		if want := evmassign.DelegationDigest(network, chainWord, election, dreq); want != digest {
			return nil, nil, fmt.Errorf("%w: the election's delegation digest %x is not the one the authority signs (%x): the deployment's network word or chain differs from custody's", ErrValidator, digest, want)
		}
		evmSig, err = keys.EVMAuth.DelegationPossession(ctx, signingauthority.DelegationPossessionRequest{Network: network, Chain: chainWord, Election: election, Request: dreq.SigningMessage()})
		return ownerSig, evmSig, err
	}
	evm, err := nodeKeys(keys.EVM)
	if err != nil {
		return nil, nil, err
	}
	evmSig, err = vrclient.SignDigest(evm.Key, digest)
	return ownerSig, evmSig, err
}

// stageStep is VR.proposeBinding of the new words, bound to the binding nonce and the staged binding of the snapshot the plan was made from,
// or (under standing consent) a standing offer bound to that snapshot's standing state. Either way the transaction is bound to a read the plan
// made, so a proposal another workflow lands meanwhile makes it stale: the registry refuses it instead of this one overwriting that one.
func (r *posKeyChangeRun) stageStep(ctx context.Context, snapshot posBindingState) (step, error) {
	generation := snapshot.Position.Generation
	if r.standing {
		// a dry run signs with local key files only (and simulates the offer): an authority's signature reloads its standing authorization
		sign := !r.dry || r.next.EVMAuth == nil
		data, st, err := standingOfferData(ctx, r.ch, r.next, r.sender.From(), r.custody, r.election, r.id, generation,
			snapshot.Standing, snapshot.StandingGeneration, r.want, sign)
		if err != nil {
			return step{}, err
		}
		s := step{what: fmt.Sprintf("stage the identical binding for identity %d in VR by a standing %s offer (version %d, nonce %d; root, EVM and transport keys of the new binding)",
			r.id, standingActionName(st.Offer.Action), st.Offer.Version, st.Offer.Nonce),
			tx: generationTx(r.ch.vr.Registry, data, r.custody, r.id, generation, false)}
		if !sign {
			s.note = "a dry run checks read-only that every key would sign (the authority's readiness, the transport key file) and asks the authority for no signature: signing reloads its standing authorization"
		}
		// the registry checks no frozen result when it writes stagedRef, so an offer that supersedes a staged binding is guarded again at the send
		// (#1558 review)
		if snapshot.Identity.StagedRef != ([32]byte{}) {
			s.guard = r.replaceGuard(snapshot)
		}
		return s, nil
	}
	// the nonce is the planned snapshot's, never a fresh read: a proposal by the same owner that lands between the plan and the send would
	// otherwise be overwritten by this one (the guard below refuses it before the send, and the registry refuses the stale nonce)
	reg, root, evm, err := registration(r.v, r.next, snapshot.Identity.BindingNonce)
	if err != nil {
		return step{}, err
	}
	reg.Payee = r.want.Payee
	if !vrclient.BindingMatches(vrclient.Binding{RootNodeID: reg.RootNodeID, RootKey: reg.RootKey, EvmNodeID: reg.EvmNodeID, EvmKey: reg.EvmKey, Payee: reg.Payee}, r.want) {
		return step{}, fmt.Errorf("%w: the binding to stage is not the words to delegate", ErrValidator)
	}
	signed, err := vrclient.SignWith(ctx, r.ch.domain(), r.sender.From(), true, r.id, reg, root, evm)
	if err != nil {
		return step{}, err
	}
	data, err := vrclient.ProposeBindingCalldata(r.id, signed)
	if err != nil {
		return step{}, err
	}
	s := step{what: fmt.Sprintf("stage the identical binding for identity %d in VR (binding nonce %d)", r.id, snapshot.Identity.BindingNonce),
		tx: generationTx(r.ch.vr.Registry, data, r.custody, r.id, generation, false)}
	// the same send guard as the standing offer: an open result that froze the staged binding after the plan stops the replacement, and a
	// proposal that landed meanwhile (the nonce moved) stops this one before it is sent
	s.guard = r.replaceGuard(snapshot)
	return s, nil
}

// replaceGuard is the execution-time half of the replacement and proposal rules: immediately before the transaction is sent it reads the latest state
// again and refuses if the staged binding is frozen now, or if a proposal or offer landed since the snapshot the transaction was built from (the
// nonce moved, or the standing state did). Nothing else is guarded: a proposal or offer that lands later leaves this one stale, which the registry
// refuses.
// The frozen check is the last one the CLI can make on its side of the boundary, on both paths: the registry does not consult the frozen result when
// it writes stagedRef, so this is a pre-send check and a freeze mined between it and the transaction's inclusion is not excluded (no contract change
// is made for it). A freeze already visible here stops the send.
func (r *posKeyChangeRun) replaceGuard(snapshot posBindingState) func(context.Context) error {
	return func(ctx context.Context) error {
		now, err := r.latestSnapshot(ctx)
		if err != nil {
			return err
		}
		if r.standing {
			if now.Standing.Version != snapshot.Standing.Version || now.Standing.Nonce != snapshot.Standing.Nonce {
				return fmt.Errorf("%w: VR's standing state changed after this offer was built (version %d, nonce %d; the offer is for version %d, nonce %d): "+
					"another offer landed meanwhile, so stop and re-run", ErrValidator, now.Standing.Version, now.Standing.Nonce,
					snapshot.Standing.Version, snapshot.Standing.Nonce)
			}
			return frozenStagedError(now)
		}
		if err := frozenStagedError(now); err != nil {
			return err
		}
		if now.Identity.BindingNonce != snapshot.Identity.BindingNonce {
			return fmt.Errorf("%w: VR's binding nonce of identity %d moved from %d to %d after this proposal was built: another proposal landed "+
				"meanwhile, so this one was not sent; stop and re-run", ErrValidator, r.id, snapshot.Identity.BindingNonce, now.Identity.BindingNonce)
		}
		return nil
	}
}

// ---- recover -----------------------------------------------------------------------------------------------------------------------------

type recoverFlags struct {
	txFlags
	EVMKeys                string
	EVMAuthoritySocket     string
	EVMAuthorityCredential string
	EVMNodeInfo            string
	OldAuthorityHome       string
	PinPosPolicy           string
	EVMTransportKeys       string
	ReplaceStaged          bool
}

func validatorRecoverCmd(base *baseFlags) *cobra.Command {
	f := &recoverFlags{txFlags: txFlags{validatorFlags: validatorFlags{baseFlags: base}, enrollsRootKey: true}}
	cmd := &cobra.Command{
		Use:   "recover",
		Short: "PoS: move a bonded identity whose EVM signing authority is lost to a fresh EVM key (VR's binding first, then the delegation)",
		Long: `For a bonded PoS identity whose EVM key is gone with its signing authority (#1286). The root key, root node and payee stay; only
the EVM node and key change: a new EVM key is a new EVM node identity (a fresh shard node key, a fresh authority volume, an empty
shard data directory) that joins through the joiner path, at custody's current generation, so the bond stays in its lots. Preflight from the certified (finalized)
state: the custody owner is the operator, the identity has open lots, no retirement request and no exclusion. --old-authority-home
names the old authority's preserved volume: it must carry the fail-stop marker (written before that authority first started, so the
volume never runs an authority again), and the new authority may not live inside it. A configured authority that still answers and
holds its key is refused. These checks do not prove the key is lost: confirm the old authority process is gone before recovering.
Then VR.proposeBinding stages the new words for the next election; after it confirms, --pin-pos-policy pins the fresh authority to the
identity (the authority verifies that VR's binding names its node and key), and ElectionPolicy.admitDelegation of the identical words,
confirmed, fences the old key from later snapshots. Until then an election can still freeze the old key: keep the old authority stopped.
The fresh authority must accept the pin: one running with a configured P85 source needs --pin-pos-policy exactly as --require-pos-policy
does, and one whose existing pin names another deployment or identity is refused before anything is sent (its first pin is final). An
authority built before it reported whether it requires a pin needs --pin-pos-policy too, or a verified pin covering the identity: its
silence is not "no pin needed". One that does not report its pin status at all is refused, template or not: the pin it may already hold
cannot be read, and a template would be checked only after the binding had claimed the new keys.
A re-run re-reads both contracts and skips what is confirmed. A staged binding that an open result froze is not replaced, also when the
freeze lands after the plan: the replacement is checked again just before it is sent. That is a pre-send check: the registry does not
consult the frozen result when it writes stagedRef, so a freeze mined between the check and the transaction's inclusion is not excluded
(no contract change is made for it). The proposal is signed for the binding nonce of the state it was planned from, so a proposal another
workflow lands meanwhile makes this one stale: it is refused instead of overwriting that one, and the check before the send reports it.
Root-key loss is refused: take the exit path. Start the node on the new authority, then follow the election and the boundary.`,
		RunE: func(cmd *cobra.Command, _ []string) error { return validatorRecover(cmd, f) },
	}
	f.txFlags.add(cmd)
	f.addShardRPC(cmd)
	cmd.Flags().StringVar(&f.EVMKeys, "new-evm-keys", "", "the EVM shard node's new key file (instead of --new-evm-authority-*)")
	cmd.Flags().StringVar(&f.EVMAuthoritySocket, "new-evm-authority-socket", "", "the fresh signing authority holding the new EVM key: its operator socket, relative to the validator home (needs --new-evm-authority-credential and --new-evm-node-info)")
	cmd.Flags().StringVar(&f.EVMAuthorityCredential, "new-evm-authority-credential", "", "the operator credential of the fresh authority")
	cmd.Flags().StringVar(&f.EVMNodeInfo, "new-evm-node-info", "", "the node info of the fresh authority (`signing-authority node-info`)")
	cmd.Flags().StringVar(&f.EVMTransportKeys, "new-evm-transport-keys", "", newEVMTransportUsage)
	cmd.Flags().BoolVar(&f.ReplaceStaged, "replace-staged", false, replaceStagedUsage)
	cmd.Flags().StringVar(&f.OldAuthorityHome, "old-authority-home", "", "the old authority's preserved volume, holding its fail-stop marker (required; relative to the validator home); it is never reused")
	cmd.Flags().StringVar(&f.PinPosPolicy, "pin-pos-policy", "", pinPosPolicyKeyChangeUsage)
	return cmd
}

const replaceStagedUsage = "replace a staged binding of other words (an unfinished key change) with this one; without it such a change is refused before anything is sent"

const newEVMTransportUsage = "with --new-evm-authority-*: the new EVM shard node's key file, read for its transport key only (a registry with standing consent needs its signature on the new binding's statement); relative to the validator home"

// checkFailStop requires the lost authority's fail-stop marker in its preserved volume, and refuses a new authority inside that volume.
func checkFailStop(oldHome, newSocket string) error {
	if oldHome == "" {
		return fmt.Errorf("%w: --old-authority-home is required: the old authority's preserved volume with its fail-stop marker", ErrValidator)
	}
	raw, err := os.ReadFile(filepath.Join(oldHome, authorityLifetimeMarker)) // #nosec G304 -- operator supplied local directory
	if err != nil || !strings.HasPrefix(string(raw), "fail-stop") {
		return fmt.Errorf("%w: no fail-stop marker in %s (%s): recover needs the old authority's preserved volume and marker", ErrValidator, oldHome, authorityLifetimeMarker)
	}
	if newSocket != "" {
		oh, err1 := filepath.Abs(oldHome)
		ns, err2 := filepath.Abs(newSocket)
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		if rel, err := filepath.Rel(oh, ns); err == nil && !strings.HasPrefix(rel, "..") {
			return fmt.Errorf("%w: the new authority's socket %s is in the marked volume %s: use a fresh authority volume", ErrValidator, newSocket, oldHome)
		}
	}
	return nil
}

// checkOldAuthorityGone refuses when the configured (old) authority still answers and holds its key: that is a live authority, use rotate. It asks
// the endpoint with the surviving credential and needs no node info for it, so a broken volume whose node info was lost is still probed: the
// fail-stop marker is written before the authority starts, so a missing node info says nothing about the key being gone.
func checkOldAuthorityGone(ctx context.Context, old *evmAuthorityConfig) error {
	if old == nil {
		return nil
	}
	op, err := openOperator(old.Socket, old.Credential)
	if err != nil {
		return nil // unreachable: the marker decides
	}
	defer func() { _ = op.Close() }()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := op.Status(ctx)
	if err != nil || st.KeyLost || st.Faulted {
		return nil
	}
	return fmt.Errorf("%w: the configured authority at %s still answers and holds its key: this is not an authority loss (use `validator rotate`)", ErrValidator, old.Socket)
}

func validatorRecover(cmd *cobra.Command, f *recoverFlags) error {
	ctx := cmd.Context()
	w := cmd.OutOrStdout()
	newAuth := f.EVMAuthoritySocket != "" || f.EVMAuthorityCredential != "" || f.EVMNodeInfo != ""
	if newAuth == (f.EVMKeys != "") {
		return fmt.Errorf("%w: pass the new EVM key: --new-evm-keys or --new-evm-authority-* (one of them)", ErrValidator)
	}
	lv, err := f.load()
	if err != nil {
		return err
	}
	if err := f.checkEnrollment(ctx, cmd.ErrOrStderr(), lv, false); err != nil {
		return err
	}
	f.lostEVM = true // nothing of the old EVM side signs in a recovery: its files may be gone
	v, keys, ch, s, err := openTx(cmd, &f.txFlags)
	if err != nil {
		return err
	}
	defer ch.close()
	if !ch.isPoS() {
		return fmt.Errorf("%w: recover is the PoS adapter's: VR's active module %s is not it", ErrValidator, ch.module.Module.Hex())
	}
	socket := ""
	if newAuth {
		socket = v.abs(f.EVMAuthoritySocket)
	}
	if err := checkFailStop(v.abs(f.OldAuthorityHome), socket); err != nil {
		return err
	}
	if err := checkOldAuthorityGone(ctx, keys.OldAuthority); err != nil {
		return err
	}
	next := *keys
	if f.EVMKeys != "" {
		if next.EVM, err = readKeyConf(f.EVMKeys); err != nil {
			return fmt.Errorf("%w: new EVM keys: %w", ErrValidator, err)
		}
		next.EVMAuth = nil
	} else {
		if next.EVMAuth, err = loadEVMAuthority(evmAuthorityConfig{Socket: socket, Credential: v.abs(f.EVMAuthorityCredential), NodeInfo: v.abs(f.EVMNodeInfo)}); err != nil {
			return err
		}
		next.EVM = nil
	}
	if err := newEVMTransport(v, keys, &next, f.EVMTransportKeys, newAuth); err != nil {
		return err
	}
	if err := next.distinct(); err != nil {
		return err
	}
	return runPosKeyChange(ctx, w, v, &next, ch, s, f.DryRun, true, f.PinPosPolicy, f.ReplaceStaged)
}

// runPosKeyChange finds the operator's identity and runs the two-transaction key change to the words of next.
func runPosKeyChange(ctx context.Context, w io.Writer, v *loadedValidator, next *validatorKeys, ch *validatorChain, s vrclient.Sender, dry, evmOnly bool,
	pinFile string, replaceStaged bool) error {
	custody, election, err := ch.posAddrs(ctx)
	if err != nil {
		return err
	}
	var pin *signingauthority.PosPolicy
	if pinFile != "" {
		if next.EVMAuth == nil {
			return fmt.Errorf("%w: --pin-pos-policy pins the new key's signing authority; the new EVM key is a key file", ErrValidator)
		}
		p, err := readPosPolicyTemplate(pinFile)
		if err != nil {
			return err
		}
		var network [32]byte
		if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "network", &network); err != nil {
			return err
		}
		// before anything is sent: the pin is fixed for the authority's lifetime
		if err := checkPosPolicyTemplate(p, network, ch.chainID, election); err != nil {
			return err
		}
		pin = &p
	}
	id, have, err := findID(ctx, v, ch, s.From())
	if err != nil {
		return err
	}
	if !have {
		return fmt.Errorf("%w: the operator account owns no VR identity (run `ubft validator apply`)", ErrValidator)
	}
	// the authority's P85 scope is checked before anything is staged, with and without a pin template: a pin its own (final) pin conflicts with, or a
	// required pin it does not hold, would only surface at the delegation's possession, after the binding had claimed the new keys
	if next.EVMAuth != nil {
		var network [32]byte
		if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "network", &network); err != nil {
			return err
		}
		if err := checkPosScopeBeforeStaging(ctx, next.EVMAuth, pin, id, network, vrword.U64(ch.chainID.Uint64()), election); err != nil {
			return err
		}
	}
	want, _, _, err := registration(v, next, 0)
	if err != nil {
		return err
	}
	standing, err := ch.vr.StandingEnabled(ctx)
	if err != nil {
		return err
	}
	r := &posKeyChangeRun{ch: ch, v: v, next: next, sender: s, custody: custody, election: election, id: id, want: want, evmOnly: evmOnly, dry: dry, pin: pin,
		standing: standing, replaceStaged: replaceStaged}
	if err := r.run(ctx, w); err != nil {
		return err
	}
	if !dry {
		fmt.Fprintln(w, "VR's staged binding and the delegation are the new words: run the nodes on the new EVM key (validator init --force with the new key or authority);"+
			" the next election selects it and the boundary installs it (`validator status`)")
	}
	return nil
}

// refuseBondedMismatch is apply's guard on a bonded PoS identity (#1286): the delegation it would admit must be VR's current or staged binding;
// other words are a key change, which is `rotate` or `recover` (delegation and VR binding together).
func refuseBondedMismatch(idn vrclient.IdentityView, id uint64, want vrclient.Registration) error {
	if vrclient.BindingMatches(idn.Current, want) || (idn.StagedRef != ([32]byte{}) && vrclient.BindingMatches(idn.Staged, want)) {
		return nil
	}
	return fmt.Errorf("%w: identity %d is bonded and the configured keys or payee are not its VR binding: changing them is `ubft validator rotate` (or `validator recover` after an authority loss), which moves the delegation and VR's binding together", ErrValidator, id)
}

const pinPosPolicyKeyChangeUsage = "the new EVM key's signing authority accepts a late P85 pin: a pin file without ids ({\"network\":\"0x..\",\"chainId\":N,\"election\":\"0x..\"}); " +
	"after VR's binding confirms, the authority is pinned to this identity (it verifies the binding names its node and key) and then signs the delegation possession (#1222). " +
	"It must name the chain's election; the same pin again is a no-op"
