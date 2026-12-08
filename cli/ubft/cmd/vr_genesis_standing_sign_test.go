package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
)

// standingCeremony is a four-seat PoA genesis whose keys the test holds: root and EVM shard homes on disk, the EVM keys standing in for
// their authorities, and the development owner keys.
type standingCeremony struct {
	in        vrGenesisInput
	homes     []string
	ownerFile string
	evmKeys   map[string][]byte // EVM node id -> EVM signing key (inside the authority in a real generation)
}

func newStandingCeremony(t *testing.T) *standingCeremony {
	t.Helper()
	dir := t.TempDir()
	c := &standingCeremony{evmKeys: map[string][]byte{}}
	var owners []map[string]string
	c.in = vrGenesisInput{Network: "0xd1107b7c43481532e097e0b51aa2d8cf378410b4de56f0efd888eec7facb02a9", ChainID: 3}
	writeHome := func(name string, k *KeyConf) string {
		home := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(home, 0o700))
		require.NoError(t, writeJSONFile(filepath.Join(home, keyConfFileName), k))
		c.homes = append(c.homes, home)
		return home
	}
	for i := 1; i <= 4; i++ {
		root, err := generateKeys()
		require.NoError(t, err)
		evm, err := generateKeys()
		require.NoError(t, err)
		rootHome, err := loadStandingHome(writeHome("root"+string(rune('0'+i)), root))
		require.NoError(t, err)
		// the EVM home keeps only its transport key; its signing key lives in the authority
		evmSig := evm.SigKey.PrivateKey
		evm.SigKey = Key{}
		evmHome, err := loadStandingHome(writeHome("evm"+string(rune('0'+i)), evm))
		require.NoError(t, err)
		ek, err := ethcrypto.ToECDSA(evmSig)
		require.NoError(t, err)
		c.evmKeys[evmHome.node] = evmSig
		owner, err := ethcrypto.GenerateKey()
		require.NoError(t, err)
		addr := ethcrypto.PubkeyToAddress(owner.PublicKey)
		owners = append(owners, map[string]string{"address": addr.Hex(), "privateKey": "0x" + common.Bytes2Hex(ethcrypto.FromECDSA(owner))})
		c.in.Identities = append(c.in.Identities, vrInputIdentity{ID: uint64(i), Owner: strings.ToLower(addr.Hex()), RootNodeID: rootHome.node,
			RootKey: lowerHex(rootHome.sigPub), EVMNodeID: evmHome.node, EVMKey: lowerHex(ethcrypto.CompressPubkey(&ek.PublicKey)),
			Payee: lowerHex(common.Address{0xbb, byte(i)}.Bytes()), RawWeight: 1})
	}
	c.ownerFile = filepath.Join(dir, "owner-keys.json")
	require.NoError(t, writeJSONFile(c.ownerFile, map[string]any{"owners": owners}))
	return c
}

// requests derives and writes the statements against the testdata genesis trust base.
func (c *standingCeremony) requests(t *testing.T) string {
	t.Helper()
	tb, err := readTrustBase(filepath.Join("testdata", "vr-genesis", "trust-base.json"))
	require.NoError(t, err)
	req, err := vrStandingRequests(c.in, tb, "", "")
	require.NoError(t, err)
	require.Len(t, req.Offers, 4)
	path := filepath.Join(t.TempDir(), "standing-requests.json")
	require.NoError(t, writeJSONFile(path, req))
	return path
}

// evmProofs plays the authorities: each EVM key signs the statement that names its node.
func (c *standingCeremony) evmProofs(t *testing.T, f standingRequests, d vrregistration.StandingDeployment) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, o := range f.Offers {
		off, r, err := o.parse()
		require.NoError(t, err)
		sig, err := standingSign(vrregistration.StandingDigest(d, off, r), c.evmKeys[o.EVMNodeID])
		require.NoError(t, err)
		out[o.EVMNodeID] = sig
	}
	return out
}

func (c *standingCeremony) sign(t *testing.T, path string) (standingRequests, vrregistration.StandingDeployment, vrInputStandingConsent, error) {
	t.Helper()
	f, d, err := readStandingRequests(path)
	require.NoError(t, err)
	owners, err := devOwnerKeys(c.ownerFile)
	require.NoError(t, err)
	var hs []standingHome
	for _, h := range c.homes {
		x, err := loadStandingHome(h)
		require.NoError(t, err)
		hs = append(hs, x)
	}
	consent, err := vrStandingSign(f, d, owners, hs, c.evmProofs(t, f, d))
	return f, d, consent, err
}

// seat runs the genesis verification (vr-genesis plan --standing-consent) on one seat's proof.
func (c *standingCeremony) seat(d vrregistration.StandingDeployment, i int, p vrStandingProof) error {
	return vrGenesisStandingSeat(vrStorage{}, d, c.in.Identities[i], p, 0)
}

// The ceremony's consent passes the genesis verification of every seat, with all five signatures present (no transport key equals its
// signing key here, so none may be skipped).
func TestStandingCeremonyVerifiesAtGenesis(t *testing.T) {
	c := newStandingCeremony(t)
	_, d, consent, err := c.sign(t, c.requests(t))
	require.NoError(t, err)
	require.Len(t, consent.Proofs, 4)
	require.Equal(t, d.RootNetwork, consent.RootNetwork)
	require.Equal(t, lowerHex(d.RootGenesis[:]), consent.RootGenesis)
	for i, p := range consent.Proofs {
		for _, sig := range [][]byte{p.Owner, p.Root, p.EVM, p.RootTransport, p.EVMTransport} {
			require.Len(t, sig, 65)
		}
		require.NoError(t, c.seat(d, i, p), "seat %d", i+1)
	}
}

// Negative: a requests file whose digest is not the statement of its fields is refused before anyone signs; a proof made over another
// digest (another version of the same offer) fails both assembly and the genesis verification.
func TestStandingCeremonyRefusesAWrongDigest(t *testing.T) {
	c := newStandingCeremony(t)
	path := c.requests(t)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var f standingRequests
	require.NoError(t, json.Unmarshal(raw, &f))
	f.Offers[2].Digest = f.Offers[1].Digest
	bad := filepath.Join(t.TempDir(), "bad.json")
	require.NoError(t, writeJSONFile(bad, f))
	_, _, err = readStandingRequests(bad)
	require.ErrorIs(t, err, ErrVRGenesis)
	require.Contains(t, err.Error(), "the digest is not the statement of its fields")

	good, d, err := readStandingRequests(path)
	require.NoError(t, err)
	owners, err := devOwnerKeys(c.ownerFile)
	require.NoError(t, err)
	var hs []standingHome
	for _, h := range c.homes {
		x, err := loadStandingHome(h)
		require.NoError(t, err)
		hs = append(hs, x)
	}
	evm := c.evmProofs(t, good, d)
	off, r, err := good.Offers[0].parse()
	require.NoError(t, err)
	off.Version = 2
	evm[r.EVMNodeID], err = standingSign(vrregistration.StandingDigest(d, off, r), c.evmKeys[r.EVMNodeID])
	require.NoError(t, err)
	_, err = vrStandingSign(good, d, owners, hs, evm)
	require.ErrorContains(t, err, "id 1: the assembled statement does not verify")

	_, _, consent, err := c.sign(t, path)
	require.NoError(t, err)
	p := consent.Proofs[0]
	p.EVM = evm[r.EVMNodeID]
	require.Error(t, c.seat(d, 0, p), "an EVM signature over another digest")
}

// Negative: a proof is not portable. Seat 1's complete proof does not enroll seat 2, and a consent made for another root genesis (the same
// keys, another network) does not verify on this one.
func TestStandingCeremonyRefusesAReplayForAnotherBinding(t *testing.T) {
	c := newStandingCeremony(t)
	_, d, consent, err := c.sign(t, c.requests(t))
	require.NoError(t, err)
	require.Error(t, c.seat(d, 1, consent.Proofs[0]), "seat 1's proof on seat 2")

	// the same seat with another payee is another binding
	moved := *c
	moved.in.Identities = append([]vrInputIdentity(nil), c.in.Identities...)
	moved.in.Identities[0].Payee = lowerHex(common.Address{0xcc}.Bytes())
	require.Error(t, moved.seat(d, 0, consent.Proofs[0]), "another payee")

	other := d
	other.RootGenesis[0] ^= 1
	require.Error(t, c.seat(other, 0, consent.Proofs[0]), "another root genesis")
	other = d
	other.ChainID[31] ^= 1
	require.Error(t, c.seat(other, 0, consent.Proofs[0]), "another chain")
}

// Negative: every one of the five signatures is required; a seat missing any one (or carrying another key's in its place) is refused.
func TestStandingCeremonyRefusesAMissingSignature(t *testing.T) {
	c := newStandingCeremony(t)
	_, d, consent, err := c.sign(t, c.requests(t))
	require.NoError(t, err)
	for name, drop := range map[string]func(*vrStandingProof){
		"owner":          func(p *vrStandingProof) { p.Owner = nil },
		"root":           func(p *vrStandingProof) { p.Root = nil },
		"EVM":            func(p *vrStandingProof) { p.EVM = nil },
		"root transport": func(p *vrStandingProof) { p.RootTransport = nil },
		"EVM transport":  func(p *vrStandingProof) { p.EVMTransport = nil },
		"root as owner":  func(p *vrStandingProof) { p.Owner = p.Root },
		"owner as EVM":   func(p *vrStandingProof) { p.EVM = p.Owner },
		// every slot holds its own key's signature: swapping in any other of the seat's five (or two slots for each other) is refused
		"owner as root":                     func(p *vrStandingProof) { p.Root = p.Owner },
		"EVM as root":                       func(p *vrStandingProof) { p.Root = p.EVM },
		"root transport as root":            func(p *vrStandingProof) { p.Root = p.RootTransport },
		"root as root transport":            func(p *vrStandingProof) { p.RootTransport = p.Root },
		"EVM transport as root transport":   func(p *vrStandingProof) { p.RootTransport = p.EVMTransport },
		"EVM as EVM transport":              func(p *vrStandingProof) { p.EVMTransport = p.EVM },
		"root transport as EVM transport":   func(p *vrStandingProof) { p.EVMTransport = p.RootTransport },
		"root and root transport exchanged": func(p *vrStandingProof) { p.Root, p.RootTransport = p.RootTransport, p.Root },
		"the two transports exchanged":      func(p *vrStandingProof) { p.RootTransport, p.EVMTransport = p.EVMTransport, p.RootTransport },
		"EVM and EVM transport exchanged":   func(p *vrStandingProof) { p.EVM, p.EVMTransport = p.EVMTransport, p.EVM },
	} {
		p := consent.Proofs[3]
		drop(&p)
		require.Error(t, c.seat(d, 3, p), name)
	}
	// and the assembly refuses to proceed without a holder: no EVM proof of a node, no owner key
	f, d2, err := readStandingRequests(c.requests(t))
	require.NoError(t, err)
	owners, err := devOwnerKeys(c.ownerFile)
	require.NoError(t, err)
	var hs []standingHome
	for _, h := range c.homes {
		x, err := loadStandingHome(h)
		require.NoError(t, err)
		hs = append(hs, x)
	}
	evm := c.evmProofs(t, f, d2)
	delete(evm, f.Offers[3].EVMNodeID)
	_, err = vrStandingSign(f, d2, owners, hs, evm)
	require.ErrorContains(t, err, "id 4: no EVM key proof")
	evm = c.evmProofs(t, f, d2)
	delete(owners, common.HexToAddress(f.Offers[2].Owner))
	_, err = vrStandingSign(f, d2, owners, hs, evm)
	require.ErrorContains(t, err, "id 3: no key of owner")
	_, err = vrStandingSign(f, d2, nil, hs[:2], evm)
	require.Error(t, err)
}

// A PoS plan's statements name custody and election and custody generation 1; a PoA plan's name neither.
func TestStandingRequestsBindTheBuild(t *testing.T) {
	c := newStandingCeremony(t)
	tb, err := readTrustBase(filepath.Join("testdata", "vr-genesis", "trust-base.json"))
	require.NoError(t, err)
	_, err = vrStandingRequests(c.in, tb, "0x00000000000000000000000000000000000000c1", "0x00000000000000000000000000000000000000e1")
	require.ErrorContains(t, err, "PoA plan")
	poa, err := vrStandingRequests(c.in, tb, "", "")
	require.NoError(t, err)
	pos := c.in
	pos.Pos = &vrInputPos{RootNetwork: poa.Deployment.RootNetwork, RootGenesis: poa.Deployment.RootGenesis}
	_, err = vrStandingRequests(pos, tb, "", "")
	require.ErrorContains(t, err, "custody and election")
	req, err := vrStandingRequests(pos, tb, "0x00000000000000000000000000000000000000c1", "0x00000000000000000000000000000000000000e1")
	require.NoError(t, err)
	for i, o := range req.Offers {
		require.EqualValues(t, 1, o.CustodyGeneration)
		require.NotEqual(t, poa.Offers[i].Digest, o.Digest)
	}
	pos.Pos.RootGenesis = lowerHex(make([]byte, 32))
	_, err = vrStandingRequests(pos, tb, "0x00000000000000000000000000000000000000c1", "0x00000000000000000000000000000000000000e1")
	require.ErrorContains(t, err, "PoS root genesis")
}
