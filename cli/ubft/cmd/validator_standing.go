package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

// Standing consent (#1511 Part C) in `ubft validator apply`: on a registry that runs it, VR.register is refused. A joiner's owner then
// allocates an identity id (allocateStandingId), offers its binding with the standing statement signed by the four service keys
// (offerStandingBinding; the owner is the transaction's sender), and custody opens the position against that id
// (StakeCustody.registerStanding). Each key signs where it already lives: the root signing and transport keys and the EVM transport key
// from their node key files, the EVM key in its file or inside its signing authority.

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
	root, err := nodeKeys(k.Root)
	if err != nil {
		return p, err
	}
	if root.NodeID != r.RootNodeID || !bytes.Equal(root.Public(), r.RootKey) {
		return p, fmt.Errorf("%w: the statement names another root node or key than this validator's", ErrValidator)
	}
	if p.Root, err = vrclient.SignDigest(root.Key, digest); err != nil {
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

// checkStandingConsent requires the identity's live standing consent to be this configuration's binding: its latest offer is eligible, is
// the current or staged binding, names exactly want, and is at custody generation 1 (a first enrollment's). Apply checks it before custody
// registration, the delegation or a bond; the election skips a position whose delegation has no matching live consent.
func checkStandingConsent(ctx context.Context, ch *validatorChain, id uint64, st vrclient.StandingState, want vrclient.Registration) error {
	idn, err := ch.vr.Identity(ctx, id)
	if err != nil {
		return err
	}
	offer, err := ch.vr.StandingOffer(ctx, id, st.Version)
	if err != nil {
		return err
	}
	var words vrclient.Binding
	switch {
	case st.Version == st.Current:
		words = idn.Current
	case st.Version == st.Staged && idn.StagedRef != ([32]byte{}):
		words = idn.Staged
	default:
		return fmt.Errorf("%w: identity %d's latest standing offer (version %d) is neither its current nor its staged binding", ErrValidator, id, st.Version)
	}
	switch {
	case st.Version < st.FirstEligible:
		return fmt.Errorf("%w: identity %d's standing consent (version %d) is paused or not yet eligible", ErrValidator, id, st.Version)
	case !vrclient.BindingMatches(words, want):
		return fmt.Errorf("%w: identity %d's standing consent is for another binding than this configuration's (keys or payee changed since it was offered)",
			ErrValidator, id)
	case offer.CustodyGeneration != 1:
		return fmt.Errorf("%w: identity %d's standing consent is for custody generation %d, apply enrolls generation 1", ErrValidator, id, offer.CustodyGeneration)
	}
	return nil
}

// standingReady checks, before anything is sent, everything the statement of binding r needs to be signed: the root key and its transport
// key are this validator's; the EVM key is the configured file's or the authority's (enrolled as this node and key, its standing pin the
// registry's deployment); and the EVM node's transport key is at hand when it is not the EVM key.
func (k *validatorKeys) standingReady(ctx context.Context, d vrregistration.StandingDeployment, r vrclient.Registration) error {
	root, err := nodeKeys(k.Root)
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
		if err := k.EVMAuth.CheckStandingPin(ctx, d); err != nil {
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
