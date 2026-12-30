package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	archivewiring "github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

// Standing consent (#1511 Part C) in `ubft validator apply`: on a registry that runs it, VR.register is refused. A joiner's owner then
// allocates an identity id (allocateStandingId), offers its binding with the standing statement signed by the four service keys
// (offerStandingBinding; the owner is the transaction's sender), and custody opens the position against that id
// (StakeCustody.registerStanding). Each key signs where it already lives: the root signing and transport keys and the EVM transport key
// from their node key files, the EVM key in its file or inside its signing authority.

// applyStandingDeployment reads the registry's private storage slots at the paired shard's
// certified tip. Only a manual installation without either local endpoint uses the public RPC.
func (v *loadedValidator) applyStandingDeployment(ctx context.Context, public *vrclient.Client, shardRPC string, follower bool) (vrregistration.StandingDeployment, error) {
	var deployment vrregistration.StandingDeployment
	_, err := os.Stat(filepath.Join(v.home, "checkpoint-start.json"))
	checkpoint := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return deployment, err
	}
	if shardRPC == "" {
		shardRPC = v.cfg.ShardRPC
	}
	if !checkpoint && shardRPC == "" && v.cfg.LocalRPC == "" {
		deployment, err = public.StandingDeployment(ctx)
		if err != nil {
			return deployment, fmt.Errorf("%w: configure loopback shardRpc and localRpc in validator.json or use an RPC that serves the registry's eth_getStorageAt reads: %w", ErrValidator, err)
		}
		return deployment, nil
	}
	if validateCheckpointDutyURL(shardRPC) != nil || validateCheckpointDutyURL(v.cfg.LocalRPC) != nil {
		return deployment, fmt.Errorf("%w: standing deployment needs loopback HTTP shardRpc and localRpc in validator.json (manual installations using a full RPC can leave both empty, including --local-rpc= at init)", ErrValidator)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	status, err := fetchShardNodeStatus(ctx, shardRPC)
	if err != nil {
		return deployment, err
	}
	tip := status.CertifiedTip
	// A full history can begin at genesis or be rebuilt by replaying an archive.
	fullHistory := status.StartedFrom == archivewiring.StartedFromGenesis || status.StartedFrom == archivewiring.StartedFromReplay
	if (checkpoint && status.StartedFrom != archivewiring.StartedFromCertifiedBase) || (!checkpoint && !fullHistory) ||
		(status.FollowOnly && !follower) || !status.CertifiedTipVerified ||
		status.CurrentRootEpoch == 0 || status.UTBEpoch != status.CurrentRootEpoch || tip == nil {
		return deployment, fmt.Errorf("%w: standing deployment needs a verified certified tip", ErrValidator)
	}
	hash, err := hexutil.Decode(tip.Hash)
	if err != nil || len(hash) != common.HashLength || common.BytesToHash(hash) == (common.Hash{}) {
		return deployment, fmt.Errorf("%w: standing deployment has an invalid certified tip hash", ErrValidator)
	}
	execution, err := dialBounded(ctx, v.cfg.LocalRPC)
	if err != nil {
		return deployment, err
	}
	defer execution.Close()
	registry := vrclient.New(execution, public.Registry)
	registry.BlockHash, registry.Canonical = common.BytesToHash(hash).Hex(), true
	return registry.StandingDeployment(ctx)
}

// transportSigner is a node's libp2p authentication key as the standing statement needs it: its compressed public key and a signer.
func transportSigner(kc *KeyConf) ([]byte, func(vrword.Word) ([]byte, error), error) {
	priv, err := p2pcrypto.UnmarshalSecp256k1PrivateKey(kc.AuthKey.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	pub, err := priv.GetPublic().Raw()
	if err != nil {
		return nil, nil, err
	}
	raw, err := priv.Raw()
	if err != nil {
		return nil, nil, err
	}
	key, err := ethcrypto.ToECDSA(raw)
	if err != nil {
		return nil, nil, err
	}
	return pub, func(d vrword.Word) ([]byte, error) { return vrclient.SignDigest(key, d) }, nil
}

// standingProofs signs the statement with this validator's four service keys and checks the result as the registry will. A transport
// signature is left empty when the transport key is its node's signing key (StandingConsent.verify skips it then).
func (k *validatorKeys) standingProofs(ctx context.Context, st vrclient.StandingStatement) (vrclient.StandingProofs, error) {
	var p vrclient.StandingProofs
	digest := st.Digest()
	r := st.Registration
	root, err := k.rootNode()
	if err != nil {
		return p, err
	}
	if root.NodeID != r.RootNodeID || !bytes.Equal(root.Public(), r.RootKey) {
		return p, fmt.Errorf("%w: the statement names another root node or key than this validator's", ErrValidator)
	}
	if p.Root, err = root.standing(st); err != nil {
		return p, err
	}
	rootTransport, signRootTransport, err := transportSigner(k.Root)
	if err != nil {
		return p, fmt.Errorf("root node transport key: %w", err)
	}
	if !bytes.Equal(rootTransport, r.RootKey) {
		if p.RootTransport, err = signRootTransport(digest); err != nil {
			return p, err
		}
	}
	evmTransportKeys := k.EVM
	switch {
	case k.EVMAuth != nil:
		if p.Evm, err = k.EVMAuth.SignStanding(ctx, st); err != nil {
			return p, err
		}
		evmTransportKeys = k.EVMTransport
	default:
		evm, err := nodeKeys(k.EVM)
		if err != nil {
			return p, err
		}
		if p.Evm, err = vrclient.SignDigest(evm.Key, digest); err != nil {
			return p, err
		}
	}
	// the EVM node's transport key is the one its node id carries; it signs unless it is the EVM key itself
	evmTransport, err := vrregistration.StandingPeerKey(r.EvmNodeID)
	if err != nil {
		return p, fmt.Errorf("%w: the EVM node id: %w", ErrValidator, err)
	}
	if !bytes.Equal(evmTransport, r.EvmKey) {
		if evmTransportKeys == nil {
			return p, fmt.Errorf("%w: the standing statement needs the EVM shard node's transport signature: set evmTransportKeys (validator init --evm-transport-keys) to the shard node's key file", ErrValidator)
		}
		pub, sign, err := transportSigner(evmTransportKeys)
		if err != nil {
			return p, fmt.Errorf("EVM shard node transport key: %w", err)
		}
		if !bytes.Equal(pub, evmTransport) {
			return p, fmt.Errorf("%w: the EVM shard node key file is not node %s's transport key", ErrValidator, r.EvmNodeID)
		}
		if p.EvmTransport, err = sign(digest); err != nil {
			return p, err
		}
	}
	if err := st.Verify(p); err != nil {
		return p, fmt.Errorf("%w: the assembled standing statement does not verify as the registry checks it: %w", ErrValidator, err)
	}
	return p, nil
}

// checkStandingDeployment compares the registry's standing deployment with the custody, election, network word and chain the rest of
// apply uses: a statement is signed only for the deployment the transactions go to.
func checkStandingDeployment(d vrregistration.StandingDeployment, custody, election common.Address, network [32]byte, chain vrword.Word) error {
	switch {
	case common.Address(d.Custody) != custody || common.Address(d.Election) != election:
		return fmt.Errorf("%w: the registry's standing deployment names custody %x and election %x, apply uses %s and %s", ErrValidator, d.Custody, d.Election, custody.Hex(), election.Hex())
	case d.Network != vrword.Word(network) || d.ChainID != chain:
		return fmt.Errorf("%w: the registry's standing deployment names another network word or chain than custody and the endpoint", ErrValidator)
	}
	return nil
}

// pendingStandingID finds an id this owner allocated and has not offered a binding for yet (an apply interrupted between the two
// transactions): allocateStandingId(n) returns the id already allocated for nonce n, so a simulation for the last nonce reads it.
func pendingStandingID(ctx context.Context, ch *validatorChain, owner common.Address) (uint64, bool, error) {
	n, err := ch.vr.RegistrationNonce(ctx, owner)
	if err != nil || n == 0 {
		return 0, false, err
	}
	data, err := vrclient.StandingABI.Pack("allocateStandingId", n-1)
	if err != nil {
		return 0, false, err
	}
	ret, err := ch.vr.CallRawFrom(ctx, owner, vrclient.Tx{To: ch.vr.Registry, Data: data})
	var refused *vrclient.RevertError
	if errors.As(err, &refused) && refused.Name == "RegistrationRefused" && len(refused.Args) == 1 && refused.Args[0] == uint8(5) {
		return 0, false, nil // definitive: the owner's last nonce was not an allocation (a plain registration took it)
	}
	if err != nil {
		return 0, false, fmt.Errorf("looking up the owner's last standing allocation: %w", err)
	}
	vals, err := vrclient.StandingABI.Methods["allocateStandingId"].Outputs.Unpack(ret)
	if err != nil || len(vals) != 1 {
		return 0, false, fmt.Errorf("%w: decoding the owner's last standing allocation: %v", ErrValidator, err)
	}
	id, _ := vals[0].(uint64)
	if id == 0 {
		return 0, false, fmt.Errorf("%w: the registry answers identity 0 for the owner's last standing allocation", ErrValidator)
	}
	st, err1 := ch.vr.StandingState(ctx, id)
	o, err2 := ch.vr.OwnerOf(ctx, id)
	if err := errors.Join(err1, err2); err != nil {
		return 0, false, err
	}
	return id, st.Version == 0 && o == owner, nil
}

// checkStandingConsent requires a live standing consent of identity id for exactly binding want at custody generation generation, the
// generation apply registers, admits or bonds at (applyGeneration). It reads VR as the election's check does (VRShared._liveStanding): the
// staged or the current offer, eligible (not before firstEligible), at that custody generation, naming that binding. Apply checks it before
// custody registration, the delegation or a bond; the election skips a position whose delegation has no matching live consent.
func checkStandingConsent(ctx context.Context, ch *validatorChain, id uint64, st vrclient.StandingState, want vrclient.Registration, generation uint64) error {
	idn, err := ch.vr.Identity(ctx, id)
	if err != nil {
		return err
	}
	var found []string
	for _, c := range []struct {
		name    string
		version uint64
		ref     [32]byte
		words   vrclient.Binding
	}{{"staged", st.Staged, idn.StagedRef, idn.Staged}, {"current", st.Current, idn.CurrentRef, idn.Current}} {
		if c.version == 0 || c.ref == ([32]byte{}) {
			continue
		}
		offer, err := ch.vr.StandingOffer(ctx, id, c.version)
		if err != nil {
			return err
		}
		switch {
		case offer.BindingRef != c.ref || !vrclient.BindingMatches(c.words, want):
			found = append(found, fmt.Sprintf("the %s offer (version %d) is for another binding than this configuration's", c.name, c.version))
		case c.version < st.FirstEligible:
			found = append(found, fmt.Sprintf("the %s offer (version %d) is paused", c.name, c.version))
		case offer.CustodyGeneration != generation:
			found = append(found, fmt.Sprintf("the %s offer (version %d) is for custody generation %d", c.name, c.version, offer.CustodyGeneration))
		default:
			return nil
		}
	}
	if len(found) == 0 {
		found = append(found, "it has no current or staged offer")
	}
	return fmt.Errorf("%w: %w for this configuration's binding at custody generation %d, the generation apply "+
		"continues at (%s): keys or payee changed since the offer (`ubft validator rotate` or `recover` changes keys), or the binding needs a new offer for that generation", ErrValidator,
		&noStandingConsentError{id: id}, generation, strings.Join(found, "; "))
}

// noStandingConsentError is checkStandingConsent's answer when VR holds no live consent (as opposed to a failed read).
type noStandingConsentError struct{ id uint64 }

func (e *noStandingConsentError) Error() string {
	return fmt.Sprintf("identity %d has no live standing consent", e.id)
}

// standingConsentLive is checkStandingConsent as a decision: false when VR holds no live consent for want at generation, an error only
// when the registry could not be read.
func standingConsentLive(ctx context.Context, ch *validatorChain, id uint64, want vrclient.Registration, generation uint64) (bool, error) {
	st, err := ch.vr.StandingState(ctx, id)
	if err != nil {
		return false, err
	}
	err = checkStandingConsent(ctx, ch, id, st, want, generation)
	var none *noStandingConsentError
	if errors.As(err, &none) {
		return false, nil
	}
	return err == nil, err
}

// applyGeneration is the custody generation apply's next custody step is for: 1 before custody registration (a first enrollment), the next
// generation when the position retired and holds no lot (the bond opens it), the position's generation otherwise. The same choice as
// bondStep's.
func applyGeneration(pos custodyPosition, owner common.Address) (uint64, error) {
	switch {
	case pos.Owner == (common.Address{}):
		return 1, nil
	case pos.Owner == owner && pos.OpenLots == 0 && pos.RetirementRequested:
		if pos.Generation == math.MaxUint64 {
			return 0, fmt.Errorf("%w: the custody generation is exhausted", ErrValidator)
		}
		return pos.Generation + 1, nil
	}
	return pos.Generation, nil
}

// standingReady checks, before anything is sent, everything the statement of offer o for binding r needs to be signed: the root key and
// its transport key are this validator's; the EVM key is the configured file's, or the authority's, which answers read-only that it would
// sign o once authorized (its standing pin is the registry's deployment, its key healthy, its fence or standing record admits o; o.ID is 0
// before the allocation); and the EVM node's transport key is at hand when it is not the EVM key.
func (k *validatorKeys) standingReady(ctx context.Context, d vrregistration.StandingDeployment, o vrregistration.StandingOffer, r vrclient.Registration) error {
	root, err := k.rootNode()
	if err != nil {
		return err
	}
	if root.NodeID != r.RootNodeID || !bytes.Equal(root.Public(), r.RootKey) {
		return fmt.Errorf("%w: the binding names another root node or key than this validator's", ErrValidator)
	}
	if _, _, err := transportSigner(k.Root); err != nil {
		return fmt.Errorf("root node transport key: %w", err)
	}
	transportKeys := k.EVM
	if k.EVMAuth != nil {
		if k.EVMAuth.nodeID != r.EvmNodeID || !bytes.Equal(k.EVMAuth.pub, r.EvmKey) {
			return fmt.Errorf("%w: the binding names another EVM node or key than the signing authority's", ErrValidator)
		}
		if err := k.EVMAuth.StandingReady(ctx, d, o, r); err != nil {
			return err
		}
		transportKeys = k.EVMTransport
	} else {
		evm, err := nodeKeys(k.EVM)
		if err != nil {
			return err
		}
		if evm.NodeID != r.EvmNodeID || !bytes.Equal(evm.Public(), r.EvmKey) {
			return fmt.Errorf("%w: the binding names another EVM node or key than this validator's", ErrValidator)
		}
	}
	peer, err := vrregistration.StandingPeerKey(r.EvmNodeID)
	if err != nil {
		return fmt.Errorf("%w: the EVM node id: %w", ErrValidator, err)
	}
	if bytes.Equal(peer, r.EvmKey) {
		return nil
	}
	if transportKeys == nil {
		return fmt.Errorf("%w: the standing statement needs the EVM shard node's transport signature: set evmTransportKeys (validator init --evm-transport-keys) to the shard node's key file", ErrValidator)
	}
	pub, _, err := transportSigner(transportKeys)
	if err != nil {
		return fmt.Errorf("EVM shard node transport key: %w", err)
	}
	if !bytes.Equal(pub, peer) {
		return fmt.Errorf("%w: the EVM shard node key file is not node %s's transport key", ErrValidator, r.EvmNodeID)
	}
	return nil
}

// standingOfferData builds offerStandingBinding for identity id's next binding r at custodyGeneration (#1511 Part C): the offer is the one
// the registry derives (vrclient.NextStandingOffer: REPLACE, or RESUME after a cut eligibility or a new custody generation), r carries the
// identity's action nonce, and the four service keys of r sign the statement (standingProofs). The owner's consent is the sender: no
// signature of the old binding's keys is involved, so a recovery does not need the lost EVM key.
//
// Everything a signature needs is checked read-only first (standingReady: the authority's answer, the transport key file). Only sign asks
// for the signatures; an authority's signature reloads its standing authorization, so a dry run against one passes sign false and gets the
// calldata with empty proofs, for display only.
//
// state and previous are VR's standing state and the generation of the offer it counts as previous, read by the caller at the same block as the
// decision to replace a staged binding: the offer is derived from exactly that state, so a stage that lands after it makes the offer stale and
// the registry refuses it, instead of replacing the binding that stage wrote (#1558 review).
func standingOfferData(ctx context.Context, ch *validatorChain, keys *validatorKeys, owner, custody, election common.Address, id, custodyGeneration uint64,
	state vrclient.StandingState, previous uint64, r vrclient.Registration, sign bool) ([]byte, vrclient.StandingStatement, error) {
	var st vrclient.StandingStatement
	d, err := ch.vr.StandingDeployment(ctx)
	if err != nil {
		return nil, st, err
	}
	var network [32]byte
	if err := ch.vr.CallPos(ctx, custody, vrclient.CustodyABI, "network", &network); err != nil {
		return nil, st, err
	}
	if err := checkStandingDeployment(d, custody, election, network, vrword.U64(ch.chainID.Uint64())); err != nil {
		return nil, st, err
	}
	offer, err := vrclient.NextStandingOffer(owner, id, custodyGeneration, state, previous)
	if err != nil {
		return nil, st, err
	}
	r.Nonce = state.Nonce
	st = vrclient.StandingStatement{Deployment: d, Offer: offer, Registration: r}
	if err := keys.standingReady(ctx, d, offer, r); err != nil {
		return nil, st, err
	}
	if !sign {
		data, err := vrclient.OfferStandingCalldata(st, vrclient.StandingProofs{})
		return data, st, err
	}
	proofs, err := keys.standingProofs(ctx, st)
	if err != nil {
		return nil, st, err
	}
	data, err := vrclient.OfferStandingCalldata(st, proofs)
	return data, st, err
}

// standingActionName names an offer's action for the operator.
func standingActionName(a vrregistration.StandingAction) string {
	switch a {
	case vrregistration.StandingEnroll:
		return "enroll"
	case vrregistration.StandingReplace:
		return "replace"
	case vrregistration.StandingResume:
		return "resume"
	}
	return fmt.Sprint(uint8(a))
}

// newEVMTransport is the transport key file of a key change's new EVM node: with a new EVM key file the file holds it; with a new authority
// it is --new-evm-transport-keys (none: a standing registry refuses the change when the statement needs it); with the EVM key unchanged,
// the configured one.
func newEVMTransport(v *loadedValidator, keys *validatorKeys, next *validatorKeys, path string, newAuth bool) error {
	switch {
	case path != "" && !newAuth:
		return fmt.Errorf("%w: --new-evm-transport-keys goes with --new-evm-authority-*: a new EVM key file holds its transport key", ErrValidator)
	case newAuth:
		next.EVMTransport = nil
		if path == "" {
			return nil
		}
		kc, err := readTransportKeyConf(v.abs(path))
		if err != nil {
			return fmt.Errorf("%w: new EVM shard node transport key: %w", ErrValidator, err)
		}
		if id, _ := kc.NodeID(); id.String() != next.EVMAuth.nodeID {
			return fmt.Errorf("%w: the new EVM transport key %s is node %s, the new authority's node is %s", ErrValidator, path, id, next.EVMAuth.nodeID)
		}
		next.EVMTransport = kc
	default:
		next.EVMTransport = keys.EVMTransport
	}
	return nil
}
