package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

// custodyRootHome turns a validator home's root node directory into a first-use signer custody home: keys.json keeps its transport key
// only, and the key fence generates the consensus key (`root-node signer-custody init-first-use`).
func custodyRootHome(t *testing.T, home string) (string, custodyGen, []byte) {
	t.Helper()
	keysPath := filepath.Join(home, readConfig(t, home).RootKeys)
	kc, err := readKeyConf(keysPath)
	require.NoError(t, err)
	g := newCustodyGen(t, kc)
	dir := newCustodyHomeIn(t, filepath.Dir(keysPath), kc, g, custodyOpts{kind: homeFollower})
	statement := filepath.Join(t.TempDir(), "statement.txt")
	require.NoError(t, os.WriteFile(statement, []byte("enrollment of a new validator key"), 0o600))
	out, err := custody(t, dir, "init-first-use", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--statement", statement)
	require.NoError(t, err, out)
	key, err := hex.DecodeString(strings.TrimPrefix(custodyReportOf(t, out)["key"].(string), "0x"))
	require.NoError(t, err)
	return dir, g, key
}

func signEnrollment(t *testing.T, dir string, g custodyGen, proof string) (string, error) {
	t.Helper()
	return custody(t, dir, "sign-enrollment", "--utb-genesis-id", g.id, "--request", enrollmentRequestPath(proof), "--out", proof)
}

func requireNoConsensusKey(t *testing.T, dir string) {
	t.Helper()
	holds, err := holdsConsensusKey(filepath.Join(dir, keyConfFileName))
	require.NoError(t, err)
	require.False(t, holds, "a custody home's keys.json never holds the consensus key")
}

// A first-use custody key enrolls through `validator apply` on a registry with standing consent: apply never reads a root signing key
// (keys.json has none), it writes the standing statement's request for the custody, the custody signs it as a journaled decision, and
// the registry accepts the proof of the fenced key.
func TestValidatorApplyWithTheRootKeyInSignerCustody(t *testing.T) {
	chain, home, _ := standingNetwork(t)
	dir, g, key := custodyRootHome(t, home)
	chain.With(func(c *vrfake.Chain) { c.Standing.RootNetwork = uint64(g.tb.NetworkID) }) // the deployment of this root network
	requireNoConsensusKey(t, dir)
	proof := filepath.Join(t.TempDir(), "root-proof.json")

	// the proof file is required before anything is sent
	out, err := runValidator(t, home, "apply")
	require.ErrorIs(t, err, ErrEnrollmentProof, out)
	require.ErrorContains(t, err, "--root-proof")
	require.Zero(t, chain.Sends())

	// the identity is allocated, then the statement is requested from the custody
	out, err = runValidator(t, home, "apply", "--root-proof", proof)
	require.ErrorIs(t, err, ErrEnrollmentProof, out)
	require.Equal(t, 1, chain.Sends(), "only the allocation")
	raw, err := os.ReadFile(enrollmentRequestPath(proof))
	require.NoError(t, err)
	var req enrollmentFile
	require.NoError(t, json.Unmarshal(raw, &req))
	require.Equal(t, "standing", req.Kind)
	require.Equal(t, key, []byte(req.Key))
	require.Empty(t, req.Signature)

	// a request whose digest is not its statement's is refused
	bad := req
	bad.Digest = make([]byte, 32)
	badRaw, err := json.Marshal(bad)
	require.NoError(t, err)
	badProof := filepath.Join(t.TempDir(), "bad.json")
	require.NoError(t, os.WriteFile(enrollmentRequestPath(badProof), badRaw, 0o600))
	_, err = signEnrollment(t, dir, g, badProof)
	require.ErrorIs(t, err, signerjournal.ErrEnrollment)

	// a running root holds the custody: it is refused, not waited on past the open's bound
	transport, err := readTransportKeyConf(filepath.Join(dir, keyConfFileName))
	require.NoError(t, err)
	nodeID, err := transport.NodeID()
	require.NoError(t, err)
	b := signerjournal.Binding{Network: g.tb.NetworkID, NodeID: nodeID.String()}
	b.Generation, err = parseCustodyHash("g", g.id)
	require.NoError(t, err)
	held, err := signerjournal.Open(dir, b)
	require.NoError(t, err)
	_, err = signEnrollment(t, dir, g, proof)
	require.ErrorIs(t, err, signerjournal.ErrLocked)
	require.NoError(t, held.Close())

	out, err = signEnrollment(t, dir, g, proof)
	require.NoError(t, err, out)
	out, err = runValidator(t, home, "apply", "--root-proof", proof)
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 5, out)
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID, selector(c.Sent[1]))
		require.Equal(t, key, c.Identities[id].Current.RootKey, "the registry holds the fenced key")
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
	})
	// the signature is the journal's decision: the same request again gets it back
	first, err := os.ReadFile(proof)
	require.NoError(t, err)
	_, err = signEnrollment(t, dir, g, proof)
	require.NoError(t, err)
	second, err := os.ReadFile(proof)
	require.NoError(t, err)
	require.Equal(t, first, second)
	requireNoConsensusKey(t, dir)

	sent := chain.Sends()
	out, err = runValidator(t, home, "apply", "--root-proof", proof)
	require.NoError(t, err, out)
	require.Equal(t, sent, chain.Sends(), "a rerun sends nothing")
}

// Without standing consent apply needs two root key proofs: the VR registration and the custody registration. Each is requested and
// handed over as its own file; a proof for a statement the chain no longer asks for is set aside and requested again.
func TestValidatorApplyPoSWithTheRootKeyInSignerCustody(t *testing.T) {
	chain, url := fakeNetwork(t)
	home := initHome(t, url)
	_, keys := loadHome(t, home)
	owner := ethcrypto.PubkeyToAddress(keys.Operator.PublicKey)
	chain.Fund(owner, new(big.Int).Mul(big.NewInt(2), big.NewInt(1e18)))
	chain.With(func(c *vrfake.Chain) {
		c.Tag, c.Custody, c.Election, c.Evidence = vrclient.ModuleTagPoS, common.Address{0xc1}, common.Address{0xe1}, common.Address{0xe2}
		c.Pos = vrfake.NewPos()
	})
	dir, g, key := custodyRootHome(t, home)
	rootProof, pop := filepath.Join(t.TempDir(), "root-proof.json"), filepath.Join(t.TempDir(), "custody-pop.json")

	out, err := runValidator(t, home, "apply", "--root-proof", rootProof)
	require.ErrorContains(t, err, "--custody-pop", out)
	require.Zero(t, chain.Sends())
	args := []string{"apply", "--root-proof", rootProof, "--custody-pop", pop}
	_, err = runValidator(t, home, args...)
	require.ErrorIs(t, err, ErrEnrollmentProof)
	require.Zero(t, chain.Sends(), "the registration is the first step")
	// a stale proof (another nonce) is set aside: apply writes the request again
	out, err = signEnrollment(t, dir, g, rootProof)
	require.NoError(t, err, out)
	stale, err := os.ReadFile(rootProof)
	require.NoError(t, err)
	var f enrollmentFile
	require.NoError(t, json.Unmarshal(stale, &f))
	f.Statement = append(bytes.Clone(f.Statement[:len(f.Statement)-1]), f.Statement[len(f.Statement)-1]^1)
	tampered, err := json.Marshal(f)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rootProof, tampered, 0o600))
	_, err = runValidator(t, home, args...)
	require.ErrorContains(t, err, "the proof of another statement")
	require.NoError(t, os.WriteFile(rootProof, stale, 0o600))

	_, err = runValidator(t, home, args...)
	require.ErrorIs(t, err, ErrEnrollmentProof, "registered; the custody registration proof is requested next")
	require.Equal(t, 1, chain.Sends())
	raw, err := os.ReadFile(enrollmentRequestPath(pop))
	require.NoError(t, err)
	require.Contains(t, string(raw), `"kind": "custody-register"`)
	out, err = signEnrollment(t, dir, g, pop)
	require.NoError(t, err, out)
	out, err = runValidator(t, home, args...)
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) {
		require.Equal(t, key, c.Identities[id].Current.RootKey)
		require.NotNil(t, c.Pos.Positions[id], "custody accepted the fenced key's proof")
	})
	requireNoConsensusKey(t, dir)
}

// An ordinary home's keys.json holds the consensus key: the proof flags are refused there, and apply signs in process as before.
func TestValidatorApplyProofFlagsAreForCustodyHomes(t *testing.T) {
	_, home, _ := standingNetwork(t)
	out, err := runValidator(t, home, "apply", "--root-proof", filepath.Join(t.TempDir(), "p.json"))
	require.ErrorContains(t, err, "are for a signer custody home", out)
}

// The custody key signs an enrollment only for a home whose admission finished and that is bound to its root store (#1611 round 7): a valid
// request is refused for a home with no binding, an unfinished admission or another home's store, with no journal decision and no proof file.
// The voting gate is not needed; opening it needs the same binding, closing it never does.
func TestSignEnrollmentNeedsAFinishedCustodyBinding(t *testing.T) {
	chain, home, _ := standingNetwork(t)
	dir, g, _ := custodyRootHome(t, home)
	chain.With(func(c *vrfake.Chain) { c.Standing.RootNetwork = uint64(g.tb.NetworkID) })
	proof := filepath.Join(t.TempDir(), "root-proof.json")
	out, err := runValidator(t, home, "apply", "--root-proof", proof)
	require.ErrorIs(t, err, ErrEnrollmentProof, out)
	require.FileExists(t, enrollmentRequestPath(proof), "a valid request")
	transport, err := readTransportKeyConf(filepath.Join(dir, keyConfFileName))
	require.NoError(t, err)
	nodeID, err := transport.NodeID()
	require.NoError(t, err)
	b := signerjournal.Binding{Network: g.tb.NetworkID, NodeID: nodeID.String()}
	b.Generation, err = parseCustodyHash("g", g.id)
	require.NoError(t, err)
	decisions := func() int {
		t.Helper()
		j, err := signerjournal.Open(dir, b)
		require.NoError(t, err)
		defer j.Close()
		recorded, err := j.Enrollments()
		require.NoError(t, err)
		return len(recorded)
	}
	before := decisions()
	require.Zero(t, before)
	refused := func(contains string, extra ...string) {
		t.Helper()
		args := append([]string{"sign-enrollment", "--utb-genesis-id", g.id, "--request", enrollmentRequestPath(proof), "--out", proof}, extra...)
		_, err := custody(t, dir, args...)
		require.ErrorIs(t, err, ErrCustodyStoreBinding)
		require.ErrorContains(t, err, contains)
		require.NoFileExists(t, proof, "no proof")
		require.Equal(t, before, decisions(), "no journal decision")
	}

	binding := filepath.Join(dir, custodyStoreFile)
	kept, err := os.ReadFile(binding)
	require.NoError(t, err)
	var bound custodyStoreBinding
	require.NoError(t, json.Unmarshal(kept, &bound))
	require.Equal(t, custodyStoreBound, bound.State)

	require.NoError(t, os.Remove(binding))
	refused("records no root store")
	_, err = custody(t, dir, "gate", "--utb-genesis-id", g.id, "--enable")
	require.ErrorIs(t, err, ErrCustodyStoreBinding, "opening the gate needs the binding")
	_, err = custody(t, dir, "gate", "--utb-genesis-id", g.id, "--disable")
	require.NoError(t, err, "closing it does not")

	require.NoError(t, writeCustodyStore(dir, custodyStoreBinding{SigningStore: bound.SigningStore, State: custodyStoreAdmitting}))
	refused("did not finish")
	_, err = custody(t, dir, "gate", "--utb-genesis-id", g.id, "--enable")
	require.ErrorContains(t, err, "did not finish")

	require.NoError(t, os.WriteFile(binding, kept, 0o600))
	twin := newCustodyHome(t, testKeys(t), g, custodyOpts{kind: homeFollower})
	twinDB := filepath.Join(twin, rootDBFileName)
	ran, err := storage.OpenRootBoltStorage(twinDB)
	require.NoError(t, err)
	require.NoError(t, ran.Close())
	refused("is the root store", "--root-db", twinDB)

	out, err = signEnrollment(t, dir, g, proof)
	require.NoError(t, err, out)
	require.FileExists(t, proof)
	require.Equal(t, before+1, decisions(), "with its binding the custody signs, as a journal decision")
	_, err = custody(t, dir, "gate", "--utb-genesis-id", g.id, "--enable")
	require.ErrorContains(t, err, "does not permit", "and opening the gate goes on to the build's permit")
}
