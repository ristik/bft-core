package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

// txWaitContext, when set (tests), supplies the bounded wait context of Sender commands instead of a wall-clock deadline.
var txWaitContext func(context.Context, time.Duration) (context.Context, context.CancelFunc)

// validatorChain is an open connection to the public RPC with VR's domain read from it.
type validatorChain struct {
	rpc     *rpc.Client
	vr      *vrclient.Client
	chainID *big.Int
	cfg     vrclient.ConfigView
	module  vrclient.ModuleView
	head    uint64 // the block vr reads at, when the chain was dialled pinned
	closeTx func()
}

func (v *loadedValidator) dial(ctx context.Context) (*validatorChain, error) {
	return v.dialWith(ctx, false, false)
}

// dialWith dials the public RPC. pinned reads VR's configuration and module at one block (ch.vr then reads that block throughout, ch.head is its number), so a
// boundary cannot split what one status combines; bounded bounds each response (the exporter's and status's polls).
func (v *loadedValidator) dialWith(ctx context.Context, pinned, bounded bool) (*validatorChain, error) {
	if v.cfg.RPC == "" {
		return nil, fmt.Errorf("%w: no RPC endpoint (validator.json \"rpc\" or --rpc)", ErrValidator)
	}
	dial := rpc.DialContext
	if bounded {
		dial = dialBounded
	}
	c, err := dial(ctx, v.cfg.RPC)
	if err != nil {
		return nil, fmt.Errorf("%w: dialing %s: %w", ErrValidator, v.cfg.RPC, err)
	}
	reg, err := v.registry()
	if err != nil {
		c.Close()
		return nil, err
	}
	ch := &validatorChain{rpc: c, vr: vrclient.New(c, reg)}
	var id hexutil.Big
	if err := c.CallContext(ctx, &id, "eth_chainId"); err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: eth_chainId at %s: %w", ErrValidator, v.cfg.RPC, err)
	}
	ch.chainID = id.ToInt()
	if v.cfg.ChainID != 0 && ch.chainID.Cmp(new(big.Int).SetUint64(v.cfg.ChainID)) != 0 {
		c.Close()
		return nil, fmt.Errorf("%w: the RPC serves chain %s, the config expects %d", ErrValidator, ch.chainID, v.cfg.ChainID)
	}
	if pinned {
		if ch.vr, ch.head, err = ch.vr.Pin(ctx); err != nil {
			c.Close()
			return nil, fmt.Errorf("%w: pinning the head at %s: %w", ErrValidator, v.cfg.RPC, err)
		}
	}
	if ch.cfg, err = ch.vr.Config(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: reading VR at %s: %w", ErrValidator, reg.Hex(), err)
	}
	if ch.module, err = ch.vr.ActiveModule(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: reading VR's active module: %w", ErrValidator, err)
	}
	return ch, nil
}

func (ch *validatorChain) close() {
	if ch.closeTx != nil {
		ch.closeTx()
	}
	ch.rpc.Close()
}

// poa refuses a module that is not PoaElection: the lifecycle commands are PoA's (design 3.7.1).
func (ch *validatorChain) poa() (common.Address, error) {
	if ch.module.Meta.ModuleTag != vrclient.ModuleTagPoA {
		return common.Address{}, fmt.Errorf("%w: VR's active module %s is not PoaElection v1 (tag %x); this CLI drives the PoA lifecycle only",
			ErrValidator, ch.module.Module.Hex(), ch.module.Meta.ModuleTag)
	}
	return ch.module.Module, nil
}

func (ch *validatorChain) domain() vrclient.Domain {
	return vrclient.Domain{Network: ch.cfg.Network, ChainID: ch.chainID, Registry: ch.vr.Registry}
}

// txFlags are the state-changing commands' flags.
type txFlags struct {
	// RootRPC is this validator's own root (apply's connection test)
	RootRPC string
	validatorFlags
	DryRun bool
	Wait   time.Duration
	// Explicit resolution scans active and archived attempts itself, including reverts.
	explicitResolve bool
	// waitsSent (apply on PoS): an interrupted run may have sent more than it reported, so openTx waits, at most Wait, until that is mined (#1741)
	waitsSent bool
	// RetiredRootKeys is the release's published list of earlier root histories' root key hashes (#1297): a configured root key on it is refused.
	// enrollsRootKey (apply, rotate) reads the release's shipped list by default (release/retired-root-keys.json under the validator home) when
	// RetiredRootKeys is empty; NoRetiredRootKeys opts out of that default.
	RetiredRootKeys   string
	NoRetiredRootKeys bool
	enrollsRootKey    bool
	// lostEVM (recover): the old EVM key, shard node key and authority files may be gone (see loadKeys)
	lostEVM bool
	// ShardRPC overrides the config's shardRpc (see checkEnrollment). takesShardDuty (apply, rejoin) makes openTx ask before anything is sent.
	ShardRPC       string
	takesShardDuty bool
	// FollowsUntilElected (apply) lets a removed identity apply while its shard node only follows; followsOnly keeps that refusal for every
	// other case, because only the chain says whether the identity returns (#1741).
	FollowsUntilElected bool
	followsOnly         error
	// RootProof and CustodyPoP are the proof files of a signer custody home's root key (apply): see rootCustody.
	RootProof, CustodyPoP string
}

// addRootProofs is the flags of the root key proofs that a signer custody home hands over as files.
func (f *txFlags) addRootProofs(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.RootProof, "root-proof", "", "signer custody home only: the root key's proof file for the standing statement or the VR registration "+
		"(missing or stale: the request is written to FILE.request.json for `ubft root-node signer-custody sign-enrollment`)")
	cmd.Flags().StringVar(&f.CustodyPoP, "custody-pop", "", "signer custody home only: the root key's proof file for StakeCustody.register (as --root-proof)")
}

// addShardRPC is the flag of the commands that give this validator's shard node duty.
func (f *txFlags) addShardRPC(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.ShardRPC, "shard-rpc", "", "the shard node that will validate (its --rpc-server-address as an http URL; overrides the config's shardRpc). A certified-base node must pass the validator readiness checks and run with its authority")
}

// checkEnrollment refuses to enroll a validator whose shard node cannot vote (checkShardDuty). With mustAnswer a configured node that does not
// answer is refused as well; without it, for a key change whose new node may not run yet, that is only reported. Without an address nothing is
// asked. Neither gives the node weight: the root asks its paired shard node again, and needs the answer, before the possession proof and the
// readiness that do (vrShardDuty).
func (f *txFlags) checkEnrollment(ctx context.Context, w io.Writer, v *loadedValidator, mustAnswer bool) error {
	base := f.ShardRPC
	if base == "" {
		base = v.cfg.ShardRPC
	}
	if base == "" {
		fmt.Fprintln(w, "note: no shard node address (shardRpc in the config, or --shard-rpc): whether it can vote is checked only by the root node, before its readiness")
		return nil
	}
	err := checkShardDuty(ctx, base)
	if err == nil {
		return nil
	}
	if !mustAnswer && !errors.Is(err, ErrShardFollowOnly) {
		fmt.Fprintf(w, "note: %v; the root node asks again before its readiness\n", err)
		return nil
	}
	return fmt.Errorf("%w: nothing was sent: %w", ErrValidator, err)
}

func (f *txFlags) add(cmd *cobra.Command) {
	f.validatorFlags.add(cmd)
	cmd.Flags().BoolVar(&f.DryRun, "dry-run", false, "build, decode and simulate the transactions, send nothing (a step that would ask a signing authority for a signature "+
		"that can change its policy is shown without a simulation)")
	cmd.Flags().DurationVar(&f.Wait, "wait", 2*time.Minute, "how long to wait for each receipt (with `exit --check-stop`: keep asking for this long; the flag is not passed, one check)")
	cmd.Flags().StringVar(&f.RetiredRootKeys, "retired-root-keys", "", "the release's published retired-root-keys.json: refuse a root signing key of an earlier root history (a root key signs one root history only, #1297); apply and rotate default to "+releaseRetiredRootKeys+" under the validator home when it exists")
	cmd.Flags().BoolVar(&f.NoRetiredRootKeys, "no-retired-root-keys", false, "apply and rotate: do not read the release's shipped retired-root-keys list (an explicit --retired-root-keys is still checked)")
}

// step is one transaction of a command, with its plan built lazily (the second transaction of apply depends on the first's id).
type step struct {
	what string
	tx   vrclient.Tx
	// note explains a step that cannot be simulated yet (it depends on an earlier step).
	note string
	// guard, when set, is checked once more right before the step is sent: a rule that a contract does not enforce itself (a frozen result the
	// replacement must not overwrite) is read again at the latest state the CLI can see, not only when the plan was made.
	guard func(context.Context) error
	// receiptOnly: what follows the step reads only its receipt and adds no steps, so an unconfirmed node state does not matter to it.
	receiptOnly bool
}

// runSteps previews each step and, unless dry, sends it. after is called with each receipt (apply reads the new id from it) and may
// return the next steps.
func runSteps(ctx context.Context, w io.Writer, s vrclient.Sender, dry bool, steps []step, after func(i int, r *vrclient.Receipt) ([]step, error)) error {
	return runStepsAs(ctx, ErrValidator, w, s, dry, steps, after)
}

// runStepsAs is runSteps with the command group's own error (`ubft governance` has its own).
func runStepsAs(ctx context.Context, base error, w io.Writer, s vrclient.Sender, dry bool, steps []step, after func(i int, r *vrclient.Receipt) ([]step, error)) error {
	for i := 0; i < len(steps); i++ {
		st := steps[i]
		fmt.Fprintf(w, "[%d] %s\n", i+1, st.what)
		if st.note != "" {
			call, err := vrclient.DecodeCall(st.tx.Data)
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "  from: %s\n  to:   %s\n  call: %s\n  simulation: not run: %s\n", s.From().Hex(), st.tx.To.Hex(),
				strings.ReplaceAll(call.String(), "\n", "\n  "), st.note)
			continue
		}
		p, err := s.Plan(ctx, st.tx)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", base, st.what, err)
		}
		fmt.Fprint(w, p.String())
		if p.SimErr != nil {
			return fmt.Errorf("%w: %s would be refused: %w", base, st.what, p.SimErr)
		}
		if dry {
			continue
		}
		if st.guard != nil {
			if err := st.guard(ctx); err != nil {
				return fmt.Errorf("%w: %s: %w", base, st.what, err)
			}
		}
		h, r, err := s.Send(ctx, p)
		var unconfirmed *vrclient.UnconfirmedError
		if err != nil && !errors.As(err, &unconfirmed) {
			return fmt.Errorf("%w: %s: %w", base, st.what, err)
		}
		fmt.Fprintf(w, "  sent: %s, included in block %d (gas used %d)\n", h.Hex(), r.BlockNumber, r.GasUsed)
		if unconfirmed != nil {
			// whatever follows reads the node's state: only a last step that nothing follows goes on
			if i != len(steps)-1 || (after != nil && !st.receiptOnly) {
				return fmt.Errorf("%w: %s: %w. It is mined; run again to continue", base, st.what, err)
			}
			fmt.Fprintf(w, "  warning: %v\n", unconfirmed)
		}
		if after != nil {
			more, err := after(i, r)
			if err != nil {
				return err
			}
			steps = append(steps[:i+1], more...)
		}
		if err := s.Confirm(ctx, st.tx); err != nil {
			return fmt.Errorf("%w: %s: confirming the journaled effect: %w", base, st.what, err)
		}
	}
	if dry {
		fmt.Fprintln(w, "dry run: nothing sent")
	}
	return nil
}

// openTx loads the config, the keys and the chain for a state-changing command.
func openTx(cmd *cobra.Command, f *txFlags) (*loadedValidator, *validatorKeys, *validatorChain, vrclient.Sender, error) {
	v, err := f.load()
	if err != nil {
		return nil, nil, nil, vrclient.Sender{}, err
	}
	// before any transaction: apply records the id in the config, which must not share a file with a key
	if err := v.checkPaths(); err != nil {
		return nil, nil, nil, vrclient.Sender{}, err
	}
	keys, err := v.loadKeys(f.lostEVM)
	if err != nil {
		return nil, nil, nil, vrclient.Sender{}, err
	}
	if c := keys.RootCustody; c != nil {
		c.rootProof, c.custodyPoP = f.RootProof, f.CustodyPoP
	} else if f.RootProof != "" || f.CustodyPoP != "" {
		return nil, nil, nil, vrclient.Sender{}, fmt.Errorf("%w: --root-proof and --custody-pop are for a signer custody home; this root node's keys.json holds its consensus key", ErrValidator)
	}
	if f.takesShardDuty {
		err := f.checkEnrollment(cmd.Context(), cmd.ErrOrStderr(), v, true)
		if f.FollowsUntilElected && errors.Is(err, ErrShardFollowOnly) {
			f.followsOnly, err = err, nil
		}
		if err != nil {
			return nil, nil, nil, vrclient.Sender{}, err
		}
	}
	// enrollment and rotation use the configured root key: never one of an earlier root history
	if list := f.retiredRootKeys(v); list != "" {
		root, err := keys.rootNode()
		if err != nil {
			return nil, nil, nil, vrclient.Sender{}, err
		}
		if err := checkRetiredRootKey(list, root.Public()); err != nil {
			return nil, nil, nil, vrclient.Sender{}, err
		}
	}
	ch, err := v.dial(cmd.Context())
	if err != nil {
		return nil, nil, nil, vrclient.Sender{}, err
	}
	s := vrclient.Sender{RPC: ch.rpc, Key: keys.Operator, ChainID: ch.chainID, Wait: f.Wait, WaitContext: txWaitContext}
	if !f.DryRun {
		dataDir := v.abs(v.cfg.DataDir)
		if dataDir == "" {
			dataDir = v.home
		}
		s, err = s.WithJournal(dataDir, "vr-transactions", fmt.Sprintf("%x", ch.cfg.Network))
		if err == nil {
			ch.closeTx = s.CloseJournal
			if f.waitsSent && ch.isPoS() {
				err = s.WaitSent(cmd.Context(), cmd.OutOrStdout())
			} else if !f.explicitResolve {
				err = s.Reconcile(cmd.Context())
			}
		}
		if err != nil {
			ch.close()
			return nil, nil, nil, vrclient.Sender{}, fmt.Errorf("%w: %w", ErrValidator, err)
		}
	}
	return v, keys, ch, s, nil
}

// findID returns the identity this operator owns: the configured id (checked to be the operator's), else the operator's only
// registered identity found in VR's logs. ok is false when the operator has none.
func findID(ctx context.Context, v *loadedValidator, ch *validatorChain, owner common.Address) (uint64, bool, error) {
	if v.cfg.ID != 0 {
		o, err := ch.vr.OwnerOf(ctx, v.cfg.ID)
		if err != nil {
			return 0, false, err
		}
		if o != owner {
			return 0, false, fmt.Errorf("%w: identity %d is owned by %s, not by the operator account %s", ErrValidator, v.cfg.ID, o.Hex(), owner.Hex())
		}
		return v.cfg.ID, true, nil
	}
	ids, err := ch.vr.IdentitiesOf(ctx, owner)
	if err != nil {
		return 0, false, fmt.Errorf("%w: looking up the operator's identities in VR's logs (pass --id if the endpoint refuses log queries): %w", ErrValidator, err)
	}
	// the logs name candidates; VR's ownerOf decides (an identity's owner never changes in VR v1, but the answer is the endpoint's)
	var owned []uint64
	for _, id := range ids {
		o, err := ch.vr.OwnerOf(ctx, id)
		if err != nil {
			return 0, false, fmt.Errorf("%w: checking the owner of identity %d (pass --id to skip the log lookup): %w", ErrValidator, id, err)
		}
		if o != owner {
			return 0, false, fmt.Errorf("%w: VR's logs name identity %d for %s, but VR says its owner is %s", ErrValidator, id, owner.Hex(), o.Hex())
		}
		owned = append(owned, id)
	}
	switch len(owned) {
	case 0:
		return 0, false, nil
	case 1:
		return owned[0], true, nil
	}
	return 0, false, fmt.Errorf("%w: the operator account owns identities %v; pass --id", ErrValidator, owned)
}

// registration is this validator's registration from its keys and payee.
func registration(v *loadedValidator, keys *validatorKeys, nonce uint64) (vrclient.Registration, rootKeys, vrclient.Prover, error) {
	root, err1 := keys.rootNode()
	var evm vrclient.Prover
	var err2 error
	if keys.EVMAuth != nil {
		evm = keys.EVMAuth
	} else {
		var nk vrclient.NodeKeys
		nk, err2 = nodeKeys(keys.EVM)
		evm = nk
	}
	payee, err3 := v.payee()
	if err := errors.Join(err1, err2, err3); err != nil {
		return vrclient.Registration{}, root, evm, err
	}
	r, err := vrclient.NewRegistration(root, evm, payee, nonce)
	return r, root, evm, err
}

// recoveredRegistration matches the original registration's binding before using its receipt.
func recoveredRegistration(s vrclient.Sender, registry common.Address, want vrclient.Registration) (vrclient.Tx, *vrclient.Receipt, bool) {
	tx, receipt, call, ok := recoveredCall(s, registry, "ValidatorRegistry", "register")
	if !ok {
		return vrclient.Tx{}, nil, false
	}
	return tx, receipt, matchesRegistration(call.Args[0].Value, want)
}

// recoveredBindingProposal is the journaled operation that stages want for identity id: proposeBinding, or under standing consent
// (#1511 Part C) offerStandingBinding at custody generation generation (an offer for another generation is not this change's).
func recoveredBindingProposal(s vrclient.Sender, registry common.Address, id uint64, want vrclient.Registration, generation uint64) (vrclient.Tx, bool) {
	if tx, _, call, ok := recoveredCall(s, registry, "ValidatorRegistry", "offerStandingBinding"); ok {
		return tx, call.Args[0].Value == id && call.Args[1].Value == generation && matchesRegistration(call.Args[2].Value, want)
	}
	tx, _, call, ok := recoveredCall(s, registry, "ValidatorRegistry", "proposeBinding")
	return tx, ok && call.Args[0].Value == id && matchesRegistration(call.Args[1].Value, want)
}

func matchesRegistration(arg any, want vrclient.Registration) bool {
	got := abi.ConvertType(arg, new(vrclient.Registration)).(*vrclient.Registration)
	binding := vrclient.Binding{RootNodeID: got.RootNodeID, RootKey: got.RootKey, EvmNodeID: got.EvmNodeID, EvmKey: got.EvmKey, Payee: got.Payee}
	return vrclient.BindingMatches(binding, want)
}

func recoveredCall(s vrclient.Sender, to common.Address, contract, method string) (vrclient.Tx, *vrclient.Receipt, vrclient.Call, bool) {
	tx, receipt, ok := s.ReconciledCall(to)
	if !ok {
		return vrclient.Tx{}, nil, vrclient.Call{}, false
	}
	call, err := vrclient.DecodeCall(tx.Data)
	return tx, receipt, call, err == nil && call.Contract == contract && call.Method == method
}

func rememberRegistration(ctx context.Context, v *loadedValidator, s vrclient.Sender, tx vrclient.Tx, receipt *vrclient.Receipt, id uint64) error {
	registered, ok := vrclient.RegisteredID(receipt, tx.To)
	if !ok || registered != id {
		return fmt.Errorf("%w: journaled register receipt does not name identity %d", ErrValidator, id)
	}
	if err := v.rememberID(id); err != nil {
		return err
	}
	return s.Confirm(ctx, tx)
}

// warnUnreachable tests the direct connections to the current committee before anything is bonded, and warns. It never stops the command.
func warnUnreachable(ctx context.Context, w io.Writer, src linkSources, ch *validatorChain) {
	committee, err := ch.vr.Committee(ctx)
	if err != nil {
		fmt.Fprintln(w, "note: the connections to the committee were not tested: the registry cannot be read")
		return
	}
	r := readLinks(ctx, src, ch.vr, committee)
	if r == nil {
		return
	}
	for _, n := range r.NotChecked {
		fmt.Fprintf(w, "note: direct connections not tested, %s\n", n)
	}
	warned := false
	for _, l := range r.Missing {
		now := time.Now()
		if !l.warns(now) {
			fmt.Fprintf(w, "note: %s\n", l.message(now))
			continue
		}
		warned = true
		fmt.Fprintf(w, "WARNING: %s\n", l.message(now))
	}
	if warned {
		fmt.Fprintln(w, "WARNING: a validator that cannot reach a member directly slows the network down. Applying goes on; fix the connection "+
			"(`ubft validator doctor` repeats the test)")
	}
}

// ---- apply ---------------------------------------------------------------------------------------------------------------------------

func validatorApplyCmd(base *baseFlags) *cobra.Command {
	f := &txFlags{validatorFlags: validatorFlags{baseFlags: base}, enrollsRootKey: true, takesShardDuty: true, waitsSent: true}
	pf := &posFlags{}
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Register the validator in VR and apply to the PoA committee (VR.register + PoaElection.submitApplication)",
		Long: `The deposit step: VR.register binds the root node and the EVM shard node keys (each signs a proof of possession) and the payee
to a new identity owned by the operator account; PoaElection.submitApplication(id) applies it to the committee. An identity this
operator already registered with exactly these keys is reused, so a second apply only applies. After applying, the Foundation
multisig admits the validator (ModuleAction Admit), and it joins at a later boundary.

On a PoS generation apply also brings back a validator the network removed for poor service, with its identity, keys and stake: once the
waiting period has passed it offers the unchanged binding again and renews the application. Before that it sends nothing and says from
when it can.`,
		RunE: func(cmd *cobra.Command, _ []string) error { return validatorApply(cmd, f, pf) },
	}
	f.add(cmd)
	f.addShardRPC(cmd)
	f.addRootProofs(cmd)
	pf.add(cmd)
	cmd.Flags().StringVar(&f.RootRPC, "root-rpc", "", "this validator's own root RPC (or the config's rootRpc), to test the connections to the committee before applying")
	cmd.Flags().BoolVar(&f.FollowsUntilElected, "follower-until-elected", false, "a removed validator's return only: its shard node follows now, and is restarted as a validator once "+
		"it is elected (the validator container does that)")
	return cmd
}

func validatorApply(cmd *cobra.Command, f *txFlags, pf *posFlags) error {
	ctx := cmd.Context()
	w := cmd.OutOrStdout()
	v, keys, ch, s, err := openTx(cmd, f)
	if err != nil {
		return err
	}
	defer ch.close()
	warnUnreachable(ctx, w, v.linkSources(f.RootRPC, ""), ch)
	if ch.isPoS() { // the PoS adapter: register, bond and admit the delegation (design 3.5.6)
		return validatorApplyPoS(cmd, f, pf, v, keys, ch, s)
	}
	if f.followsOnly != nil {
		return f.followsOnly
	}
	module, err := ch.poa()
	if err != nil {
		return err
	}
	if c := keys.RootCustody; c != nil && c.rootProof == "" {
		return fmt.Errorf("%w: the root node's key is in the signer custody of %s: pass --root-proof FILE (the VR registration proof); apply writes the request next to it", ErrEnrollmentProof, c.dir)
	}
	owner := s.From()
	id, have, err := findID(ctx, v, ch, owner)
	if err != nil {
		return err
	}
	var steps []step
	want, _, _, err := registration(v, keys, 0)
	if err != nil {
		return err
	}
	recovered, receipt, haveReceipt := recoveredRegistration(s, ch.vr.Registry, want)
	if have {
		idn, err := ch.vr.Identity(ctx, id)
		if err != nil {
			return err
		}
		if !vrclient.BindingMatches(idn.Current, want) && !(idn.StagedRef != [32]byte{} && vrclient.BindingMatches(idn.Staged, want)) {
			return fmt.Errorf("%w: identity %d is registered with other keys or another payee; use `ubft validator rotate` to change them", ErrValidator, id)
		}
		state, _, err := ch.vr.PoaStatus(ctx, module, id)
		if err != nil {
			return err
		}
		if haveReceipt {
			if err := rememberRegistration(ctx, v, s, recovered, receipt, id); err != nil {
				return err
			}
		}
		data, err := vrclient.PoaCalldata(vrclient.MethodSubmitApplication, id)
		if err != nil {
			return err
		}
		tx := generationTx(module, data, ch.vr.Registry, id, idn.Generation, true)
		if state != vrclient.PoaNone && state != vrclient.PoaExited && !s.Reconciled(tx) {
			return fmt.Errorf("%w: identity %d is %s; apply needs None or Exited", ErrValidator, id, vrclient.PoaState(state))
		}
		fmt.Fprintf(w, "identity %d is already registered with these keys: applying only\n", id)
		steps = append(steps, step{what: fmt.Sprintf("apply identity %d to the PoA committee", id), tx: tx})
	} else if haveReceipt {
		steps = []step{{what: "register the validator's keys and payee in VR", tx: recovered}}
	} else {
		nonce, err := ch.vr.RegistrationNonce(ctx, owner)
		if err != nil {
			return err
		}
		r, root, evm, err := registration(v, keys, nonce)
		if err != nil {
			return err
		}
		signed, err := vrclient.SignWith(ctx, ch.domain(), owner, false, 0, r, root, evm)
		if err != nil {
			return err
		}
		data, err := vrclient.RegisterCalldata(signed)
		if err != nil {
			return err
		}
		regTx := vrclient.Tx{To: ch.vr.Registry, Data: data}
		// the id register would return, simulated at the head
		predicted := uint64(0)
		if ret, err := ch.vr.CallRawFrom(ctx, owner, regTx); err == nil {
			if vals, err := vrclient.VRABI.Methods["register"].Outputs.Unpack(ret); err == nil && len(vals) == 1 {
				predicted, _ = vals[0].(uint64)
			}
		}
		apply, err := vrclient.PoaCalldata(vrclient.MethodSubmitApplication, predicted)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "registration digest %x, signed by the root node key and the EVM shard node key%s\n", signed.Digest, viaAuthority(keys))
		steps = append(steps,
			step{what: "register the validator's keys and payee in VR", tx: regTx},
			step{what: fmt.Sprintf("apply identity %d (predicted) to the PoA committee", predicted), tx: vrclient.Tx{To: module, Data: apply},
				note: "it applies the identity the registration creates"})
	}
	after := func(i int, r *vrclient.Receipt) ([]step, error) {
		if have || i != 0 {
			return nil, nil
		}
		newID, ok := vrclient.RegisteredID(r, ch.vr.Registry)
		if !ok {
			return nil, fmt.Errorf("%w: the register receipt has no Registered log", ErrValidator)
		}
		id = newID
		v.cfg.ID = id
		if err := v.save(); err != nil {
			return nil, err
		}
		fmt.Fprintf(w, "  registered identity %d (saved to %s)\n", id, v.path)
		data, err := vrclient.PoaCalldata(vrclient.MethodSubmitApplication, id)
		if err != nil {
			return nil, err
		}
		idn, err := ch.vr.Identity(ctx, id)
		if err != nil {
			return nil, err
		}
		return []step{{what: fmt.Sprintf("apply identity %d to the PoA committee", id), tx: generationTx(module, data, ch.vr.Registry, id, idn.Generation, true)}}, nil
	}
	if err := runSteps(ctx, w, s, f.DryRun, steps, after); err != nil {
		return err
	}
	if !f.DryRun {
		if have && v.cfg.ID != id {
			v.cfg.ID = id
			if err := v.save(); err != nil {
				return err
			}
		}
		fmt.Fprintf(w, "applied: identity %d is Applied; the Foundation multisig admits it (ModuleAction Admit), and it joins at a later boundary.\n"+
			"Follow it with `ubft validator status`.\n", id)
	}
	return nil
}

// ---- exit, rejoin --------------------------------------------------------------------------------------------------------------------

// ownerAction is exit or rejoin: one PoA owner transaction chosen from the identity's state.
func ownerAction(cmd *cobra.Command, f *txFlags, choose func(id uint64, state uint8) (method, what string, err error)) error {
	ctx := cmd.Context()
	w := cmd.OutOrStdout()
	v, _, ch, s, err := openTx(cmd, f)
	if err != nil {
		return err
	}
	defer ch.close()
	if ch.isPoS() && cmd.Name() == "exit" {
		return validatorExitPoS(cmd, f, v, ch, s)
	}
	module, err := ch.poa()
	if err != nil {
		return err
	}
	id, have, err := findID(ctx, v, ch, s.From())
	if err != nil {
		return err
	}
	if !have {
		return fmt.Errorf("%w: the operator account %s owns no VR identity (run `ubft validator apply`)", ErrValidator, s.From().Hex())
	}
	state, since, err := ch.vr.PoaStatus(ctx, module, id)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "identity %d is %s (since progress %d)\n", id, vrclient.PoaState(state), since)
	idn, err := ch.vr.Identity(ctx, id)
	if err != nil {
		return err
	}
	methods := []string{vrclient.MethodRejoin}
	if cmd.Name() == "exit" {
		methods = []string{vrclient.MethodRequestExit, vrclient.MethodWithdrawApplication}
	}
	for _, method := range methods {
		data, err := vrclient.PoaCalldata(method, id)
		if err != nil {
			return err
		}
		tx := generationTx(module, data, ch.vr.Registry, id, idn.Generation, true)
		if s.Reconciled(tx) {
			return runSteps(ctx, w, s, f.DryRun, []step{{what: fmt.Sprintf("confirm %s for identity %d", method, id), tx: tx}}, nil)
		}
	}
	method, what, err := choose(id, state)
	if err != nil {
		return err
	}
	data, err := vrclient.PoaCalldata(method, id)
	if err != nil {
		return err
	}
	return runSteps(ctx, w, s, f.DryRun, []step{{what: what, tx: generationTx(module, data, ch.vr.Registry, id, idn.Generation, true)}}, nil)
}

func validatorExitCmd(base *baseFlags) *cobra.Command {
	f := &txFlags{validatorFlags: validatorFlags{baseFlags: base}}
	var check bool
	var stop stopFlags
	cmd := &cobra.Command{
		Use:   "exit",
		Short: "Leave the committee (PoaElection.requestExit), or withdraw an application not yet admitted (withdrawApplication)",
		Long: `The voluntary exit: an Active validator requests its exit; the Foundation multisig confirms it (ModuleAction ConfirmExit), and the
validator leaves at a later boundary. Keep the nodes running until status shows Exited and exit --check-stop succeeds: the next committee
may still need this root's package. The check sends no transaction. An application that is not admitted yet is
withdrawn instead. Other states cannot be left by the owner: an Admitted, Joining or Parked validator leaves through the Foundation
(ModuleAction Remove).`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if check {
				// one check unless the operator asks to keep looking: `exit --wait` is the receipts' bound otherwise
				var wait time.Duration
				if cmd.Flags().Changed("wait") {
					wait = f.Wait
				}
				return stopReport(cmd, &f.validatorFlags, stop, wait)
			}
			return ownerAction(cmd, f, func(id uint64, state uint8) (string, string, error) {
				switch state {
				case vrclient.PoaActive:
					return vrclient.MethodRequestExit, fmt.Sprintf("request the exit of identity %d", id), nil
				case vrclient.PoaApplied:
					return vrclient.MethodWithdrawApplication, fmt.Sprintf("withdraw the application of identity %d", id), nil
				case vrclient.PoaExitRequested:
					return "", "", fmt.Errorf("%w: the exit is already requested; the Foundation confirms it (ModuleAction ConfirmExit)", ErrValidator)
				case vrclient.PoaRemoving, vrclient.PoaLeaving:
					return "", "", fmt.Errorf("%w: identity %d is already leaving (%s): it leaves at a boundary; keep the nodes running until it is Exited",
						ErrValidator, id, vrclient.PoaState(state))
				case vrclient.PoaNone, vrclient.PoaExited:
					return "", "", fmt.Errorf("%w: identity %d is %s: nothing to leave", ErrValidator, id, vrclient.PoaState(state))
				}
				return "", "", fmt.Errorf("%w: identity %d is %s: the owner cannot leave from this state; ask the Foundation for ModuleAction Remove",
					ErrValidator, id, vrclient.PoaState(state))
			})
		},
	}
	f.add(cmd)
	cmd.Flags().BoolVar(&check, "check-stop", false, "send nothing: report whether this validator may stop, or what it is waiting for; needs --root-rpc, --execution and --trust-base (or the config's rootRpc, executionRpc and trustBase), and the public `rpc` with this validator's identity for its join record. The answer is \"safe\" only when the validator has left the installed root and shard committees (its VR registration names the ids the decision used, and the certified configuration lists neither of its two bindings), the successor epoch is certified (its first root QC, and a shard round under the successor configuration), and no duty of this validator is open")
	cmd.Flags().StringVar(&stop.RootRPC, "root-rpc", "", "with --check-stop: this validator's own root RPC (or the config's rootRpc)")
	cmd.Flags().StringVar(&stop.ExecutionRPC, "execution", "", "with --check-stop: this validator's own execution RPC (or the config's executionRpc)")
	cmd.Flags().StringVar(&stop.TrustBase, "trust-base", "", "with --check-stop: the trust base file this validator was installed with; every later epoch's trust base is derived from it and verified rung by rung, so no endpoint can substitute the certificate's trust (or the config's trustBase)")
	cmd.Flags().StringVar(&stop.ShardNode, "shard-node", "", "with --check-stop: this validator's shard node id, only to confirm the configured EVM key's node (a different id is refused: the certified configuration is not asked about an id the validator does not own)")
	return cmd
}

func validatorRejoinCmd(base *baseFlags) *cobra.Command {
	f := &txFlags{validatorFlags: validatorFlags{baseFlags: base}, takesShardDuty: true}
	cmd := &cobra.Command{
		Use:   "rejoin",
		Short: "Return a parked joiner to Admitted now (PoaElection.rejoin)",
		Long: `A joiner that was not ready when its output expired is Parked (design 3.7.4): a retry, not a penalty. It returns to Admitted by
itself after PARK_PERIOD; rejoin returns it at once, for the next election. Make sure both nodes are synced first.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return ownerAction(cmd, f, func(id uint64, state uint8) (string, string, error) {
				if state != vrclient.PoaParked {
					return "", "", fmt.Errorf("%w: identity %d is %s; rejoin needs Parked", ErrValidator, id, vrclient.PoaState(state))
				}
				return vrclient.MethodRejoin, fmt.Sprintf("rejoin identity %d", id), nil
			})
		},
	}
	f.add(cmd)
	f.addShardRPC(cmd)
	return cmd
}

// ---- rotate --------------------------------------------------------------------------------------------------------------------------

type rotateFlags struct {
	txFlags
	RootKeys string
	EVMKeys  string
	Payee    string
	// the new EVM key held by a signing authority (instead of --new-evm-keys)
	EVMAuthoritySocket, EVMAuthorityCredential, EVMNodeInfo string
	PinPosPolicy                                            string
	EVMTransportKeys                                        string
	ReplaceStaged                                           bool
}

// viaAuthority notes that the EVM proof came from a signing authority.
func viaAuthority(k *validatorKeys) string {
	if k.EVMAuth != nil {
		return " (held by the signing authority)"
	}
	return ""
}

func validatorRotateCmd(base *baseFlags) *cobra.Command {
	f := &rotateFlags{txFlags: txFlags{validatorFlags: validatorFlags{baseFlags: base}, enrollsRootKey: true}}
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Stage new node keys or a new payee for the identity (VR.proposeBinding), effective at the next boundary",
		Long: `Owner key rotation without multisig approval (design 3.1, 14): VR stages the new binding, and the next output that captures it
installs it at its boundary. Each new key signs a proof of possession. A new proposal replaces a staged one. Keys are tombstoned for
good: a key another identity or role ever used is refused. Pass the new key files (made with root-node init / shard-node init in a
new directory) and/or a new payee; what is not passed stays. Run the nodes with the new keys once status shows the binding installed.
On the PoS adapter (#1286) the key change is two transactions at custody's current generation: ElectionPolicy.admitDelegation of the new
words first (confirmed), then VR.proposeBinding of the identical words; a re-run skips what is done, a staged binding an open result
froze is not replaced, and a root-key change is refused (exit path). After an authority loss use ` + "`validator recover`" + `.`,
		RunE: func(cmd *cobra.Command, _ []string) error { return validatorRotate(cmd, f) },
	}
	f.txFlags.add(cmd)
	f.addShardRPC(cmd)
	cmd.Flags().StringVar(&f.RootKeys, "new-root-keys", "", "the root node's new key file")
	cmd.Flags().StringVar(&f.EVMKeys, "new-evm-keys", "", "the EVM shard node's new key file")
	cmd.Flags().StringVar(&f.EVMTransportKeys, "new-evm-transport-keys", "", newEVMTransportUsage)
	cmd.Flags().BoolVar(&f.ReplaceStaged, "replace-staged", false, replaceStagedUsage)
	cmd.Flags().StringVar(&f.EVMAuthoritySocket, "new-evm-authority-socket", "", "the new EVM key is held by a signing authority: its operator socket, relative to the validator home (instead of --new-evm-keys; needs --new-evm-authority-credential and --new-evm-node-info)")
	cmd.Flags().StringVar(&f.EVMAuthorityCredential, "new-evm-authority-credential", "", "the operator credential of the new EVM key's authority")
	cmd.Flags().StringVar(&f.EVMNodeInfo, "new-evm-node-info", "", "the node info of the new EVM key's authority (`signing-authority node-info`)")
	cmd.Flags().StringVar(&f.Payee, "new-payee", "", "the new payee address")
	cmd.Flags().StringVar(&f.PinPosPolicy, "pin-pos-policy", "", "PoS: "+pinPosPolicyKeyChangeUsage)
	return cmd
}

func validatorRotate(cmd *cobra.Command, f *rotateFlags) error {
	newAuth := f.EVMAuthoritySocket != "" || f.EVMAuthorityCredential != "" || f.EVMNodeInfo != ""
	if f.RootKeys == "" && f.EVMKeys == "" && f.Payee == "" && !newAuth {
		return fmt.Errorf("%w: pass --new-root-keys, --new-evm-keys (or --new-evm-authority-*) and/or --new-payee", ErrValidator)
	}
	if newAuth && f.EVMKeys != "" {
		return fmt.Errorf("%w: --new-evm-keys and --new-evm-authority-* are two holders of the new EVM key: give one", ErrValidator)
	}
	if newAuth || f.EVMKeys != "" { // the new key is a new shard node identity; a new payee or root key leaves the shard node as it is
		v, err := f.load()
		if err != nil {
			return err
		}
		if err := f.checkEnrollment(cmd.Context(), cmd.ErrOrStderr(), v, false); err != nil {
			return err
		}
	}
	ctx := cmd.Context()
	w := cmd.OutOrStdout()
	v, keys, ch, s, err := openTx(cmd, &f.txFlags)
	if err != nil {
		return err
	}
	defer ch.close()
	if ch.isPoS() && f.RootKeys != "" {
		return fmt.Errorf("%w: on the PoS adapter the root key is custody's and is not rotated here: root-key loss or change takes the exit path (`validator exit`, claim, then a fresh identity)", ErrValidator)
	}
	id, have, err := findID(ctx, v, ch, s.From())
	if err != nil {
		return err
	}
	if !have {
		return fmt.Errorf("%w: the operator account owns no VR identity (run `ubft validator apply`)", ErrValidator)
	}
	idn, err := ch.vr.Identity(ctx, id)
	if err != nil {
		return err
	}
	next := *keys
	if f.RootKeys != "" {
		if next.Root, err = readKeyConf(f.RootKeys); err != nil {
			return fmt.Errorf("%w: new root keys: %w", ErrValidator, err)
		}
		// #1297: the key rotated to must not be one of an earlier root history (the same list and opt-out as the configured key in openTx)
		if list := f.retiredRootKeys(v); list != "" {
			nk, err := nodeKeys(next.Root)
			if err != nil {
				return fmt.Errorf("%w: new root keys: %w", ErrValidator, err)
			}
			if err := checkRetiredRootKey(list, nk.Public()); err != nil {
				return err
			}
		}
	}
	if f.EVMKeys != "" {
		if next.EVM, err = readKeyConf(f.EVMKeys); err != nil {
			return fmt.Errorf("%w: new EVM keys: %w", ErrValidator, err)
		}
		next.EVMAuth = nil
	}
	if newAuth {
		if next.EVMAuth, err = loadEVMAuthority(evmAuthorityConfig{Socket: v.abs(f.EVMAuthoritySocket), Credential: v.abs(f.EVMAuthorityCredential), NodeInfo: v.abs(f.EVMNodeInfo)}); err != nil {
			return err
		}
		next.EVM = nil
	}
	if f.EVMKeys != "" && f.EVMTransportKeys != "" {
		return fmt.Errorf("%w: --new-evm-transport-keys goes with --new-evm-authority-*: a new EVM key file holds its transport key", ErrValidator)
	}
	if f.EVMKeys == "" {
		if err := newEVMTransport(v, keys, &next, f.EVMTransportKeys, newAuth); err != nil {
			return err
		}
	} else {
		next.EVMTransport = nil
	}
	if err := next.distinct(); err != nil {
		return err
	}
	nv := *v
	if f.Payee != "" {
		nv.cfg.Payee = f.Payee
	}
	if ch.isPoS() {
		// #1286, #1222: on PoS VR's binding and the delegation move together, VR's binding first, at custody's generation
		return runPosKeyChange(ctx, w, &nv, &next, ch, s, f.DryRun, false, f.PinPosPolicy, f.ReplaceStaged)
	}
	if f.PinPosPolicy != "" {
		return fmt.Errorf("%w: --pin-pos-policy is for the PoS adapter", ErrValidator)
	}
	if standing, err := ch.vr.StandingEnabled(ctx); err != nil {
		return err
	} else if standing {
		return fmt.Errorf("%w: the registry runs standing consent: a binding change outside the PoS adapter is not supported by this CLI", ErrValidator)
	}
	r, root, evm, err := registration(&nv, &next, idn.BindingNonce)
	if err != nil {
		return err
	}
	var confirmed vrclient.Binding
	var staged bool
	verify := func(_ int, receipt *vrclient.Receipt) ([]step, error) {
		view, height, err := ch.vr.PinCanonical(ctx, "latest")
		if err != nil {
			return nil, err
		}
		if height < uint64(receipt.BlockNumber) {
			return nil, fmt.Errorf("%w: binding view at block %d is older than the receipt block %d; re-run rotate", ErrValidator, height, receipt.BlockNumber)
		}
		var found bool
		confirmed, staged, found, err = view.BindingEffect(ctx, id, r)
		if err == nil && !found {
			err = fmt.Errorf("%w: the journaled binding proposal for identity %d is not visible yet; re-run rotate to check its effect", ErrValidator, id)
		}
		return nil, err
	}
	var action step
	if tx, ok := recoveredBindingProposal(s, ch.vr.Registry, id, r, 0); ok { // outside the PoS adapter (no custody generation; a standing registry was refused above)
		action = step{what: fmt.Sprintf("confirm the binding proposal for identity %d", id), tx: tx}
	} else {
		if vrclient.BindingMatches(idn.Current, r) {
			return fmt.Errorf("%w: the proposed binding is identity %d's current one", ErrValidator, id)
		}
		signed, err := vrclient.SignWith(ctx, ch.domain(), s.From(), true, id, r, root, evm)
		if err != nil {
			return err
		}
		data, err := vrclient.ProposeBindingCalldata(id, signed)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "identity %d, generation %d; binding nonce %d; digest %x\n", id, idn.Generation, idn.BindingNonce, signed.Digest)
		if idn.StagedRef != ([32]byte{}) {
			fmt.Fprintf(w, "note: a staged binding %x is replaced\n", idn.StagedRef)
		}
		action = step{what: fmt.Sprintf("stage a new binding for identity %d", id),
			tx: generationTx(ch.vr.Registry, data, ch.vr.Registry, id, idn.Generation, true)}
	}
	if err := runSteps(ctx, w, s, f.DryRun, []step{action}, verify); err != nil {
		return err
	}
	if !f.DryRun {
		if staged {
			fmt.Fprintf(w, "staged: root node %s, EVM node %s, payee %s; switch the nodes after status shows the binding installed at a boundary\n",
				confirmed.RootNodeID, confirmed.EvmNodeID, confirmed.Payee)
		} else {
			fmt.Fprintf(w, "installed: root node %s, EVM node %s, payee %s\n", confirmed.RootNodeID, confirmed.EvmNodeID, confirmed.Payee)
		}
	}
	return nil
}

// operatorAddress is the operator account's address.
func operatorAddress(k *validatorKeys) common.Address {
	return ethcrypto.PubkeyToAddress(k.Operator.PublicKey)
}
