package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
)

// A signer custody home (`ubft root-node signer-custody`) holds the root node's consensus key only in its key fence: keys.json carries the
// transport key alone. The enrollment commands then never read a root signing key. Each root-key proof they need is made by the fence
// (`root-node signer-custody sign-enrollment`, typed and journaled) and handed over as a file: the command writes the typed request next to
// the proof file the operator names, stops, and on the next run takes the proof, checked against the statement it computes again.

// rootCustody is the root key of a signer custody home as the validator commands see it: the home, its node and public key, and the proof
// files given on the command line.
type rootCustody struct {
	dir        string
	nodeID     string
	pub        []byte
	rootProof  string // --root-proof: the standing statement's or the registration's root proof
	custodyPoP string // --custody-pop: the custody registration proof
}

// loadRootCustody reads a custody home's root key: keys.json without a consensus key next to a key fence. ok is false for an ordinary home
// (keys.json holds the consensus key) and for a key file that is neither.
func loadRootCustody(keysPath string) (kc *KeyConf, c *rootCustody, ok bool, err error) {
	holds, err := holdsConsensusKey(keysPath)
	if err != nil || holds {
		return nil, nil, false, err
	}
	dir := filepath.Dir(keysPath)
	if _, err := os.Stat(filepath.Join(dir, signerjournal.FenceFile)); err != nil {
		return nil, nil, false, nil
	}
	if kc, err = readTransportKeyConf(keysPath); err != nil {
		return nil, nil, true, err
	}
	id, err := kc.NodeID()
	if err != nil {
		return nil, nil, true, err
	}
	h, err := signerjournal.ReadHeader(dir)
	if err != nil {
		return nil, nil, true, fmt.Errorf("the root node's signer custody in %s (stop the root node: a running root holds it): %w", dir, err)
	}
	if err := h.Usable(); err != nil {
		return nil, nil, true, fmt.Errorf("the root node's signer custody in %s: %w", dir, err)
	}
	if h.Binding.NodeID != id.String() {
		return nil, nil, true, fmt.Errorf("%w: the signer custody in %s is node %s, keys.json is node %s", ErrValidator, dir, h.Binding.NodeID, id)
	}
	return kc, &rootCustody{dir: dir, nodeID: id.String(), pub: bytes.Clone(h.Binding.Key)}, true, nil
}

// rootKeys is the root node's VR binding keys: the key in this process (an ordinary home) or in the home's signer custody.
type rootKeys struct {
	vrclient.NodeKeys
	custody *rootCustody
}

func (r rootKeys) Node() string { return r.NodeID }

func (r rootKeys) Public() []byte {
	if r.custody != nil {
		return bytes.Clone(r.custody.pub)
	}
	return r.NodeKeys.Public()
}

// Prove is the root key's registration proof (VR.register, VR.proposeBinding).
func (r rootKeys) Prove(ctx context.Context, req vrclient.ProofRequest) ([]byte, error) {
	if r.custody == nil {
		return r.NodeKeys.Prove(ctx, req)
	}
	if req.Domain.ChainID == nil || req.Domain.ChainID.Sign() < 0 || req.Domain.ChainID.BitLen() > 256 {
		return nil, fmt.Errorf("%w: chain id", ErrValidator)
	}
	var chain vrword.Word
	req.Domain.ChainID.FillBytes(chain[:])
	e := signerjournal.RegistrationEnrollment{Binding: req.Binding, Network: req.Domain.Network, ChainID: chain, Registry: req.Domain.Registry,
		Sender: req.Sender, ID: req.ID, Registration: signerjournal.RegistrationOf(registrationSchema(req.Registration))}
	return r.custody.proof(r.custody.rootProof, "--root-proof", e, req.Digest)
}

// standing is the root key's proof of a standing statement.
func (r rootKeys) standing(st vrclient.StandingStatement) ([]byte, error) {
	digest := st.Digest()
	if r.custody == nil {
		return vrclient.SignDigest(r.Key, digest)
	}
	e := signerjournal.StandingOf(st.Deployment, st.Offer, st.Binding())
	return r.custody.proof(r.custody.rootProof, "--root-proof", e, digest)
}

// custodyRegister is the root key's proof of StakeCustody.register.
func (r rootKeys) custodyRegister(network [32]byte, chainID *big.Int, custody, owner, withdrawal common.Address, nonce uint64) ([]byte, error) {
	digest, err := vrclient.CustodyRegisterDigest(network, chainID, custody, owner, withdrawal, r.Public(), nonce)
	if err != nil {
		return nil, err
	}
	if r.custody == nil {
		return vrclient.SignDigest(r.Key, digest)
	}
	var chain vrword.Word
	chainID.FillBytes(chain[:])
	e := signerjournal.CustodyRegisterEnrollment{Network: network, ChainID: chain, Custody: custody, Owner: owner, Withdrawal: withdrawal, Nonce: nonce}
	return r.custody.proof(r.custody.custodyPoP, "--custody-pop", e, digest)
}

func registrationSchema(r vrclient.Registration) vrregistration.Registration {
	return vrregistration.Registration{RootNodeID: r.RootNodeID, RootKey: r.RootKey, EVMNodeID: r.EvmNodeID, EVMKey: r.EvmKey, Payee: r.Payee, Nonce: r.Nonce}
}

// rootNode is the root node's VR binding keys.
func (k *validatorKeys) rootNode() (rootKeys, error) {
	if k.RootCustody != nil {
		return rootKeys{NodeKeys: vrclient.NodeKeys{NodeID: k.RootCustody.nodeID}, custody: k.RootCustody}, nil
	}
	nk, err := nodeKeys(k.Root)
	return rootKeys{NodeKeys: nk}, err
}

// enrollmentFile is an enrollment request (no signature) or proof: the typed statement in its canonical encoding, the contract digest and
// the key that signs it. Summary describes the statement for the operator; it is not read back.
type enrollmentFile struct {
	Kind      string         `json:"kind"`
	Statement hexutil.Bytes  `json:"statement"`
	Digest    hexutil.Bytes  `json:"digest"`
	Key       hexutil.Bytes  `json:"key"`
	Signature hexutil.Bytes  `json:"signature,omitempty"`
	Summary   map[string]any `json:"summary,omitempty"`
}

// ErrEnrollmentProof stops a command that needs a proof of the root key in signer custody which it does not have yet.
var ErrEnrollmentProof = errors.New("a root key proof from the signer custody is needed")

func enrollmentRequestPath(proof string) string { return proof + ".request.json" }

// proof is the custody's proof of statement e (whose contract digest the command computed): the proof file at path when it is the proof
// of exactly this statement by this key. Otherwise the request is written next to it and the command stops.
func (c *rootCustody) proof(path, flag string, e signerjournal.Enrollment, digest [32]byte) ([]byte, error) {
	kind := signerjournal.KindOf(e)
	if path == "" {
		return nil, fmt.Errorf("%w: the root node's key is in the signer custody of %s, and this step needs its %s proof: pass %s FILE", ErrEnrollmentProof, c.dir, kind, flag)
	}
	statement, err := signerjournal.EncodeEnrollment(e)
	if err != nil {
		return nil, err
	}
	req := enrollmentFile{Kind: kind.String(), Statement: statement, Digest: digest[:], Key: c.pub, Summary: enrollmentSummary(e)}
	stale := ""
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	switch {
	case err == nil:
		var have enrollmentFile
		if err := json.Unmarshal(raw, &have); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if have.Kind == req.Kind && bytes.Equal(have.Statement, statement) && bytes.Equal(have.Digest, digest[:]) && bytes.Equal(have.Key, c.pub) {
			if err := vrclient.VerifyProof(digest, c.pub, have.Signature); err != nil {
				return nil, fmt.Errorf("%w: %s: %w", ErrValidator, path, err)
			}
			return bytes.Clone(have.Signature), nil
		}
		stale = fmt.Sprintf(" (%s is the proof of another statement: the chain moved on since it was requested)", path)
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	out, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return nil, err
	}
	reqPath := enrollmentRequestPath(path)
	if err := writeFileAtomic(reqPath, append(out, '\n'), true); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w%s: the %s request is in %s. With the root node stopped, run `ubft root-node signer-custody sign-enrollment --home %s --utb-genesis-id <generation> --request %s --out %s`, then run this command again",
		ErrEnrollmentProof, stale, kind, reqPath, c.dir, reqPath, path)
}

func hexWord(w [32]byte) string { return hexutil.Encode(w[:]) }
func hexAddr(a [20]byte) string { return common.Address(a).Hex() }
func hexKey(k []byte) string    { return hexutil.Encode(k) }
func describeReg(r signerjournal.EnrollmentRegistration) map[string]any {
	return map[string]any{"rootNodeId": r.RootNodeID, "rootKey": hexKey(r.RootKey), "evmNodeId": r.EVMNodeID, "evmKey": hexKey(r.EVMKey),
		"payee": hexAddr(r.Payee), "nonce": r.Nonce}
}

// enrollmentSummary describes a statement for the operator who signs it.
func enrollmentSummary(e signerjournal.Enrollment) map[string]any {
	switch s := e.(type) {
	case signerjournal.StandingEnrollment:
		d, o := s.Deployment, s.Offer
		return map[string]any{"rootNetwork": d.RootNetwork, "rootGenesis": hexWord(d.RootGenesis), "network": hexWord(d.Network), "chainId": hexWord(d.ChainID),
			"registry": hexAddr(d.Registry), "custody": hexAddr(d.Custody), "election": hexAddr(d.Election), "owner": hexAddr(o.Owner), "id": o.ID,
			"custodyGeneration": o.CustodyGeneration, "version": o.Version, "nonce": o.Nonce, "action": standingActionName(o.Action), "binding": describeReg(s.Registration)}
	case signerjournal.RegistrationEnrollment:
		what := "register"
		if s.Binding {
			what = "proposeBinding"
		}
		return map[string]any{"call": what, "network": hexWord(s.Network), "chainId": hexWord(s.ChainID), "registry": hexAddr(s.Registry), "sender": hexAddr(s.Sender),
			"id": s.ID, "binding": describeReg(s.Registration)}
	case signerjournal.CustodyRegisterEnrollment:
		return map[string]any{"network": hexWord(s.Network), "chainId": hexWord(s.ChainID), "custody": hexAddr(s.Custody), "owner": hexAddr(s.Owner),
			"withdrawal": hexAddr(s.Withdrawal), "nonce": s.Nonce}
	}
	return nil
}
