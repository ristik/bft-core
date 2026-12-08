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
	if err != nil {
		return 0, false, nil
	}
	vals, err := vrclient.StandingABI.Methods["allocateStandingId"].Outputs.Unpack(ret)
	if err != nil || len(vals) != 1 {
		return 0, false, nil
	}
	id, _ := vals[0].(uint64)
	if id == 0 {
		return 0, false, nil
	}
	st, err1 := ch.vr.StandingState(ctx, id)
	o, err2 := ch.vr.OwnerOf(ctx, id)
	if err := errors.Join(err1, err2); err != nil {
		return 0, false, err
	}
	return id, st.Version == 0 && o == owner, nil
}
