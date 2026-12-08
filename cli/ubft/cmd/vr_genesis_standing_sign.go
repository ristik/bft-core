package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/spf13/cobra"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The genesis standing consent of a VR generation (#1511 Part C, spec section 3): every genesis seat's owner and its four service keys
// sign the standing statement of its exact binding before launch. The statements are derived once (standing-request) from the planned
// contracts input, the genesis trust base and the deployment addresses; each holder signs with the key it already holds: the generator's
// owner, root and transport keys here (standing-sign), the EVM key inside its signing authority (`signing-authority sign-standing`).
// No key is copied and no key file is written.

const standingRequestsFormat = "unicity.vr.standing-requests/v1"

type standingDeploymentFile struct {
	RootNetwork uint64 `json:"rootNetwork"`
	RootGenesis string `json:"rootGenesis"`
	Network     string `json:"network"`
	ChainID     uint64 `json:"chainId"`
	Registry    string `json:"registry"`
	Custody     string `json:"custody"`
	Election    string `json:"election"`
}

type standingOfferFile struct {
	ID                uint64 `json:"id"`
	Owner             string `json:"owner"`
	CustodyGeneration uint64 `json:"custodyGeneration"`
	Version           uint64 `json:"version"`
	Nonce             uint64 `json:"nonce"`
	Action            uint8  `json:"action"`
	RootNodeID        string `json:"rootNodeID"`
	RootKey           string `json:"rootKey"`
	EVMNodeID         string `json:"evmNodeID"`
	EVMKey            string `json:"evmKey"`
	Payee             string `json:"payee"`
	Digest            string `json:"digest"`
}

// standingRequests is the file standing-request writes and both signers read.
type standingRequests struct {
	Format     string                 `json:"format"`
	Deployment standingDeploymentFile `json:"deployment"`
	Offers     []standingOfferFile    `json:"offers"`
}

// standingEVMProof is one authority's answer (`signing-authority sign-standing`).
type standingEVMProof struct {
	ID        uint64        `json:"id"`
	EVMNodeID string        `json:"evmNodeID"`
	Signature hexutil.Bytes `json:"signature"`
}

func (d standingDeploymentFile) parse() (vrregistration.StandingDeployment, error) {
	var out vrregistration.StandingDeployment
	g, err1 := vrHex("root genesis", d.RootGenesis, 32)
	n, err2 := vrHex("network", d.Network, 32)
	r, err3 := vrAddress("registry", d.Registry)
	c, err4 := vrAddress("custody", d.Custody)
	e, err5 := vrAddress("election", d.Election)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		return out, err
	}
	if d.RootNetwork == 0 || d.ChainID == 0 || r != common.Address(vrschema.ValidatorRegistry) || (c == common.Address{}) != (e == common.Address{}) {
		return out, fmt.Errorf("%w: the standing deployment names a root network, a chain, VR at %s, and both or neither of custody and election", ErrVRGenesis, lowerHex(vrschema.ValidatorRegistry[:]))
	}
	out = vrregistration.StandingDeployment{RootNetwork: d.RootNetwork, RootGenesis: vrword.Word(g), Network: vrword.Word(n),
		ChainID: vrword.U64(d.ChainID), Registry: r, Custody: c, Election: e}
	return out, nil
}

func (o standingOfferFile) parse() (vrregistration.StandingOffer, vrregistration.Registration, error) {
	owner, err1 := vrAddress("owner", o.Owner)
	payee, err2 := vrAddress("payee", o.Payee)
	rk, err3 := vrHex("root key", o.RootKey, 33)
	ek, err4 := vrHex("EVM key", o.EVMKey, 33)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return vrregistration.StandingOffer{}, vrregistration.Registration{}, err
	}
	return vrregistration.StandingOffer{Owner: owner, ID: o.ID, CustodyGeneration: o.CustodyGeneration, Version: o.Version, Nonce: o.Nonce,
			Action: vrregistration.StandingAction(o.Action)},
		vrregistration.Registration{RootNodeID: o.RootNodeID, RootKey: rk, EVMNodeID: o.EVMNodeID, EVMKey: ek, Payee: payee}, nil
}

// readStandingRequests reads the requests and recomputes every digest: a file whose digest is not the statement of its own fields is
// refused, so no signer signs a digest it did not derive.
func readStandingRequests(path string) (standingRequests, vrregistration.StandingDeployment, error) {
	var f standingRequests
	if err := vrStrictJSON(path, &f); err != nil {
		return f, vrregistration.StandingDeployment{}, err
	}
	if f.Format != standingRequestsFormat || len(f.Offers) == 0 {
		return f, vrregistration.StandingDeployment{}, fmt.Errorf("%w: %s is not a standing-requests file with offers", ErrVRGenesis, path)
	}
	d, err := f.Deployment.parse()
	if err != nil {
		return f, d, err
	}
	for i, o := range f.Offers {
		off, r, err := o.parse()
		if err != nil {
			return f, d, fmt.Errorf("offer %d: %w", i, err)
		}
		if digest := vrregistration.StandingDigest(d, off, r); !strings.EqualFold(o.Digest, lowerHex(digest[:])) {
			return f, d, fmt.Errorf("%w: offer %d (id %d): the digest is not the statement of its fields", ErrVRGenesis, i, o.ID)
		}
	}
	return f, d, nil
}

// vrStandingRequests derives the genesis statements: every planned identity enrolls at version 1, nonce 0, custody generation 1 on PoS
// (0 on PoA), under the deployment of the genesis trust base, the planned VR network word and chain, and the deployment's custody and
// election.
func vrStandingRequests(in vrGenesisInput, trust *types.RootTrustBaseV1, custody, election string) (standingRequests, error) {
	var out standingRequests
	cfg, err := q3format.ConfigOf(trust, q3format.Q3ConfigCheckpointConsent)
	if err != nil {
		return out, err
	}
	var generation uint64
	if in.Pos != nil {
		generation = 1
		if in.Pos.RootNetwork != cfg.Network || in.Pos.RootGenesis != lowerHex(cfg.Genesis[:]) {
			return out, fmt.Errorf("%w: the plan's PoS root genesis is not the genesis trust base's", ErrVRGenesis)
		}
		if custody == "" || election == "" {
			return out, fmt.Errorf("%w: a PoS plan's statements name its custody and election", ErrVRGenesis)
		}
	} else if custody != "" || election != "" {
		return out, fmt.Errorf("%w: a PoA plan's statements name no custody or election", ErrVRGenesis)
	}
	zero := lowerHex(make([]byte, 20))
	if custody == "" {
		custody, election = zero, zero
	}
	out = standingRequests{Format: standingRequestsFormat, Deployment: standingDeploymentFile{RootNetwork: cfg.Network, RootGenesis: lowerHex(cfg.Genesis[:]),
		Network: in.Network, ChainID: in.ChainID, Registry: lowerHex(vrschema.ValidatorRegistry[:]), Custody: strings.ToLower(custody),
		Election: strings.ToLower(election)}}
	d, err := out.Deployment.parse()
	if err != nil {
		return out, err
	}
	for _, id := range in.Identities {
		o := standingOfferFile{ID: id.ID, Owner: id.Owner, CustodyGeneration: generation, Version: 1, Action: uint8(vrregistration.StandingEnroll),
			RootNodeID: id.RootNodeID, RootKey: id.RootKey, EVMNodeID: id.EVMNodeID, EVMKey: id.EVMKey, Payee: id.Payee}
		off, r, err := o.parse()
		if err != nil {
			return out, fmt.Errorf("identity %d: %w", id.ID, err)
		}
		digest := vrregistration.StandingDigest(d, off, r)
		o.Digest = lowerHex(digest[:])
		out.Offers = append(out.Offers, o)
	}
	return out, nil
}

// standingSign signs a digest with a raw secp256k1 private key: 65-byte low-s r||s||v, v in {27, 28} (vrregistration.VerifyStandingOwner).
func standingSign(digest vrword.Word, priv []byte) ([]byte, error) {
	key, err := ethcrypto.ToECDSA(priv)
	if err != nil {
		return nil, err
	}
	sig, err := ethcrypto.Sign(digest[:], key)
	if err != nil {
		return nil, err
	}
	sig[64] += 27
	return sig, nil
}

func readKeyConfFile(path string) (*KeyConf, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return nil, err
	}
	var k KeyConf
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &k, nil
}

// standingHome is one node home's keys: its node id, its signing key and its transport key.
type standingHome struct {
	node              string
	sigPub, sigPriv   []byte
	authPub, authPriv []byte
}

func loadStandingHome(home string) (standingHome, error) {
	k, err := readKeyConfFile(filepath.Join(home, keyConfFileName))
	if err != nil {
		return standingHome{}, err
	}
	id, err := k.NodeID()
	if err != nil {
		return standingHome{}, err
	}
	// an EVM shard node home whose signing key lives in its authority has no usable sigKey: only its transport key signs here
	var sigPub []byte
	if len(k.SigKey.PrivateKey) > 0 {
		signer, err := k.Signer()
		if err != nil {
			return standingHome{}, err
		}
		v, err := signer.Verifier()
		if err != nil {
			return standingHome{}, err
		}
		if sigPub, err = v.MarshalPublicKey(); err != nil {
			return standingHome{}, err
		}
	}
	auth, err := p2pcrypto.UnmarshalSecp256k1PrivateKey(k.AuthKey.PrivateKey)
	if err != nil {
		return standingHome{}, err
	}
	authPub, err := auth.GetPublic().Raw()
	if err != nil {
		return standingHome{}, err
	}
	authPriv, err := auth.Raw()
	if err != nil {
		return standingHome{}, err
	}
	return standingHome{node: id.String(), sigPub: sigPub, sigPriv: k.SigKey.PrivateKey, authPub: authPub, authPriv: authPriv}, nil
}

// devOwnerKeys reads the owner keys of a development generation (deploy/testnet/vr_dev_keys.py keys.json: {owners: [{address, privateKey}]}).
func devOwnerKeys(path string) (map[common.Address][]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return nil, err
	}
	var f struct {
		Owners []struct {
			Address    string `json:"address"`
			PrivateKey string `json:"privateKey"`
		} `json:"owners"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("owner keys %s: %w", path, err)
	}
	out := map[common.Address][]byte{}
	for i, o := range f.Owners {
		priv, err := hexutil.Decode(o.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("owner keys %s: entry %d: the private key is not 0x-hex", path, i)
		}
		key, err := ethcrypto.ToECDSA(priv)
		if err != nil || ethcrypto.PubkeyToAddress(key.PublicKey) != common.HexToAddress(o.Address) {
			return nil, fmt.Errorf("owner keys %s: entry %d: the private key is not the address's", path, i)
		}
		out[common.HexToAddress(o.Address)] = priv
	}
	return out, nil
}

// vrStandingSign assembles the genesis standing consent: the EVM proofs the authorities made, and the owner, root and transport
// signatures made here, each checked with the registry's own verification before anything is written.
func vrStandingSign(f standingRequests, d vrregistration.StandingDeployment, owners map[common.Address][]byte, homes []standingHome,
	evm map[string][]byte) (vrInputStandingConsent, error) {
	out := vrInputStandingConsent{RootNetwork: d.RootNetwork, RootGenesis: lowerHex(d.RootGenesis[:])}
	byNode := map[string]standingHome{}
	for _, h := range homes {
		byNode[h.node] = h
	}
	for _, o := range f.Offers {
		off, r, err := o.parse()
		if err != nil {
			return out, err
		}
		digest := vrregistration.StandingDigest(d, off, r)
		root, okRoot := byNode[r.RootNodeID]
		evmHome, okEVM := byNode[r.EVMNodeID]
		ownerKey, okOwner := owners[off.Owner]
		evmSig, okProof := evm[r.EVMNodeID]
		switch {
		case !okOwner:
			return out, fmt.Errorf("%w: id %d: no key of owner %s", ErrVRGenesis, o.ID, o.Owner)
		case !okRoot || !bytes.Equal(root.sigPub, r.RootKey):
			return out, fmt.Errorf("%w: id %d: no root home of node %s with its root key", ErrVRGenesis, o.ID, r.RootNodeID)
		case !okEVM:
			return out, fmt.Errorf("%w: id %d: no EVM shard home of node %s (its transport key)", ErrVRGenesis, o.ID, r.EVMNodeID)
		case !okProof:
			return out, fmt.Errorf("%w: id %d: no EVM key proof of node %s", ErrVRGenesis, o.ID, r.EVMNodeID)
		}
		p := vrStandingProof{EVM: evmSig}
		var errs [4]error
		p.Owner, errs[0] = standingSign(digest, ownerKey)
		p.Root, errs[1] = standingSign(digest, root.sigPriv)
		if !bytes.Equal(root.authPub, r.RootKey) {
			p.RootTransport, errs[2] = standingSign(digest, root.authPriv)
		}
		if !bytes.Equal(evmHome.authPub, r.EVMKey) {
			p.EVMTransport, errs[3] = standingSign(digest, evmHome.authPriv)
		}
		if err := errors.Join(errs[:]...); err != nil {
			return out, err
		}
		if err := errors.Join(vrregistration.VerifyStandingOwner(digest, off.Owner, p.Owner),
			vrregistration.VerifyStandingService(digest, r, vrregistration.StandingProofs{Root: p.Root, EVM: p.EVM, RootTransport: p.RootTransport, EVMTransport: p.EVMTransport})); err != nil {
			return out, fmt.Errorf("%w: id %d: the assembled statement does not verify: %w", ErrVRGenesis, o.ID, err)
		}
		out.Proofs = append(out.Proofs, p)
	}
	return out, nil
}

func newVRGenesisStandingRequestCmd() *cobra.Command {
	var inputFile, trustBaseFile, deploymentFile, outFile string
	cmd := &cobra.Command{Use: "standing-request", Short: "Derive the genesis standing-consent statements of a planned VR generation",
		Long: "Reads the planned contracts input (vr-genesis plan --out-input), the genesis trust base and, on PoS, a contracts deployment report\n" +
			"naming the custody and election (their addresses are constants of the contracts build), and writes one statement per identity:\n" +
			"enroll at version 1, nonce 0. The owner, root, EVM and transport keys then sign it where they live (standing-sign, signing-authority sign-standing).",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var in vrGenesisInput
			if err := vrStrictJSON(inputFile, &in); err != nil {
				return err
			}
			tb, err := readTrustBase(trustBaseFile)
			if err != nil {
				return err
			}
			var custody, election string
			if deploymentFile != "" {
				raw, err := os.ReadFile(deploymentFile) // #nosec G304 -- operator supplied local file
				if err != nil {
					return err
				}
				var dep vrDeploymentFile
				if err := json.Unmarshal(raw, &dep); err != nil {
					return fmt.Errorf("deployment report %s: %w", deploymentFile, err)
				}
				custody, election = dep.Custody, dep.Election
			}
			req, err := vrStandingRequests(in, tb, custody, election)
			if err != nil {
				return err
			}
			if err := writeJSONFile(outFile, req); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %d standing statements to %s\n", len(req.Offers), outFile)
			return nil
		}}
	f := cmd.Flags()
	f.StringVar(&inputFile, "input", "", "the planned contracts input (vr-genesis plan --out-input)")
	f.StringVar(&trustBaseFile, "trust-base", "", "the genesis root trust base")
	f.StringVar(&deploymentFile, "deployment", "", "PoS: a contracts deployment report naming custody and election")
	f.StringVar(&outFile, "out", "", "the standing-requests file to write")
	for _, n := range []string{"input", "trust-base", "out"} {
		if err := cmd.MarkFlagRequired(n); err != nil {
			panic(err)
		}
	}
	return cmd
}

func newVRGenesisStandingSignCmd() *cobra.Command {
	var requestsFile, ownerKeys, outFile string
	var homes, evmProofs []string
	cmd := &cobra.Command{Use: "standing-sign", Short: "Sign and assemble the genesis standing consent (vr-genesis plan --standing-consent)",
		Long: "Signs every statement of the requests file with the owner key (the development owner keys), the root signing key and the root and\n" +
			"EVM transport keys of the node homes, takes each EVM key's signature from its authority's proof file (signing-authority sign-standing),\n" +
			"verifies all five as the registry does and writes the standing consent in identity order.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			f, d, err := readStandingRequests(requestsFile)
			if err != nil {
				return err
			}
			owners, err := devOwnerKeys(ownerKeys)
			if err != nil {
				return err
			}
			var hs []standingHome
			for _, h := range homes {
				x, err := loadStandingHome(h)
				if err != nil {
					return fmt.Errorf("node home %s: %w", h, err)
				}
				hs = append(hs, x)
			}
			evm := map[string][]byte{}
			for _, path := range evmProofs {
				var p standingEVMProof
				if err := vrStrictJSON(path, &p); err != nil {
					return err
				}
				if _, dup := evm[p.EVMNodeID]; dup {
					return fmt.Errorf("%w: two EVM proofs of node %s", ErrVRGenesis, p.EVMNodeID)
				}
				evm[p.EVMNodeID] = p.Signature
			}
			consent, err := vrStandingSign(f, d, owners, hs, evm)
			if err != nil {
				return err
			}
			if err := writeJSONFile(outFile, consent); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote the standing consent of %d identities to %s\n", len(consent.Proofs), outFile)
			return nil
		}}
	fl := cmd.Flags()
	fl.StringVar(&requestsFile, "requests", "", "the standing-requests file (vr-genesis standing-request)")
	fl.StringVar(&ownerKeys, "owner-keys", "", "the development owner keys (deploy/testnet/vr_dev_keys.py keys.json)")
	fl.StringArrayVar(&homes, "home", nil, "a root or EVM shard node home holding keys.json (repeat: every root and every EVM shard node)")
	fl.StringArrayVar(&evmProofs, "evm-proof", nil, "an EVM key proof file (signing-authority sign-standing --out; repeat: one per identity)")
	fl.StringVar(&outFile, "out", "", "the standing consent to write")
	for _, n := range []string{"requests", "owner-keys", "out"} {
		if err := cmd.MarkFlagRequired(n); err != nil {
			panic(err)
		}
	}
	return cmd
}

// signingAuthoritySignStandingCmd asks a running authority for its EVM key's signature of the one statement that names its node.
func signingAuthoritySignStandingCmd(baseFlags *baseFlags) *cobra.Command {
	flags := &signingAuthorityOperatorFlags{baseFlags: baseFlags}
	var requestsFile, outFile string
	cmd := &cobra.Command{
		Use:   "sign-standing",
		Short: "Sign the standing-consent statement that names this authority's EVM node (#1511 Part C)",
		Long: `Reads a standing-requests file (vr-genesis standing-request), picks the one statement whose EVM node is this authority's enrolled node,
and asks the authority to sign it. The request carries the typed fields; the authority recomputes the digest from its pinned standing
deployment and signs only an offer its standing policy authorizes. Writes the proof for vr-genesis standing-sign --evm-proof.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f, _, err := readStandingRequests(requestsFile)
			if err != nil {
				return err
			}
			operator, err := flags.operator()
			if err != nil {
				return err
			}
			defer func() { _ = operator.Close() }()
			ctx, cancel := context.WithTimeout(cmd.Context(), flags.Timeout)
			defer cancel()
			enrolled, _, err := operator.Enrollment(ctx)
			if err != nil {
				return fmt.Errorf("reading the authority's enrollment: %w", err)
			}
			var mine []standingOfferFile
			for _, o := range f.Offers {
				if o.EVMNodeID == enrolled.NodeID {
					mine = append(mine, o)
				}
			}
			if len(mine) != 1 {
				return fmt.Errorf("%w: %d statements name this authority's EVM node %s, need exactly one", ErrVRGenesis, len(mine), enrolled.NodeID)
			}
			off, r, err := mine[0].parse()
			if err != nil {
				return err
			}
			sig, err := operator.SignStanding(ctx, signingauthority.StandingRequest{Offer: off, Registration: r})
			if err != nil {
				return fmt.Errorf("the signing authority refused the standing statement: %w", err)
			}
			if err := writeJSONFile(outFile, standingEVMProof{ID: off.ID, EVMNodeID: r.EVMNodeID, Signature: sig}); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "signed the standing statement of id %d for EVM node %s\n", off.ID, r.EVMNodeID)
			return nil
		},
	}
	flags.addOperatorFlags(cmd)
	cmd.Flags().StringVar(&requestsFile, "requests", "", "the standing-requests file (vr-genesis standing-request)")
	cmd.Flags().StringVar(&outFile, "out", "", "the proof file to write")
	for _, n := range []string{"requests", "out"} {
		if err := cmd.MarkFlagRequired(n); err != nil {
			panic(err)
		}
	}
	return cmd
}
