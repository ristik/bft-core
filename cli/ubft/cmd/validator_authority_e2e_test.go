package cmd

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/core/signingauthority/service"
	testobserve "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type staticTrustBases struct{ tb *types.RootTrustBaseV1 }

func (s staticTrustBases) GetByEpoch(context.Context, uint64) (*types.RootTrustBaseV1, error) {
	return s.tb, nil
}

// startAuthority runs an authority in this process (enrolled as node "16Uiu2HAmEkEEXAbhdmDpNxDcuJGgGsvD67igxrxYsQbJFFN8KaKi") with a registration policy, and returns its operator
// socket, its operator credential file and its node info file.
func startAuthority(t *testing.T, policy signingauthority.RegistrationPolicy, opts ...signingauthority.Option) (socket, credFile, infoFile string) {
	t.Helper()
	return startAuthorityOn(t, newAuthorityTrustBase(t), "16Uiu2HAmEkEEXAbhdmDpNxDcuJGgGsvD67igxrxYsQbJFFN8KaKi", policy, opts...)
}

func newAuthorityTrustBase(t *testing.T) *types.RootTrustBaseV1 {
	t.Helper()
	rootSigner, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	tb, ok := trustbase.NewTrustBase(t, rootSigner).(*types.RootTrustBaseV1)
	require.True(t, ok)
	return tb
}

// startAuthorityOn is startAuthority with the authority's trust base and enrolled node.
func startAuthorityOn(t *testing.T, tb *types.RootTrustBaseV1, node string, policy signingauthority.RegistrationPolicy,
	opts ...signingauthority.Option) (socket, credFile, infoFile string) {
	t.Helper()
	_, socket, credFile, infoFile = startAuthorityHandle(t, tb, node, policy, opts...)
	return socket, credFile, infoFile
}

// startAuthorityHandle is startAuthorityOn that also returns the authority.
func startAuthorityHandle(t *testing.T, tb *types.RootTrustBaseV1, node string, policy signingauthority.RegistrationPolicy,
	opts ...signingauthority.Option) (a *signingauthority.Authority, socket, credFile, infoFile string) {
	t.Helper()
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8}
	confHash, err := pdr.Hash(crypto.SHA256)
	require.NoError(t, err)
	a, err = signingauthority.New(signingauthority.Enrollment{AuthorityID: "e2e", NodeID: node, NetworkID: 5, PartitionID: 8, ShardID: types.ShardID{},
		RootEpoch: signingauthority.PinRootEpoch(1), ShardConfHash: confHash, Profile: signingauthority.ProfileLegacyBCRv1},
		staticTrustBases{tb}, append([]signingauthority.Option{signingauthority.WithRegistrationPolicy(policy)}, opts...)...)
	require.NoError(t, err)
	t.Cleanup(a.Close)
	cred, err := service.NewCredential()
	require.NoError(t, err)
	srv, err := service.NewServer(a, service.Config{OperatorCredential: cred})
	require.NoError(t, err)
	t.Cleanup(srv.Close)
	dir, err := os.MkdirTemp("/tmp", "e2e-sa-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket = filepath.Join(dir, "op.sock")
	l, err := service.ListenUnix(socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = srv.Serve(l, service.OperatorEndpoint) }()
	credFile = filepath.Join(dir, "operator.cred")
	require.NoError(t, writeCredentialFile(credFile, cred, false))
	pub, err := a.SigningPublicKey()
	require.NoError(t, err)
	infoFile = filepath.Join(dir, "node-info.json")
	b, err := json.Marshal(&types.NodeInfo{NodeID: node, SigKey: pub, Stake: 1})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(infoFile, b, 0o600))
	return a, socket, credFile, infoFile
}

func TestValidatorE2EAuthority(t *testing.T) {
	bin := os.Getenv("UBFT_VALIDATOR_E2E_ANVIL")
	if bin == "" {
		t.Skip("set UBFT_VALIDATOR_E2E_ANVIL to the anvil binary to run the end-to-end check")
	}
	a := startAnvil(t, bin)
	a.load(filepath.Join("testdata", "validator-e2e"))
	ctx := context.Background()
	cfg, err := a.vr.Config(ctx)
	require.NoError(t, err)

	home := initHome(t, a.url)
	v, keys := loadHome(t, home)
	operator := ethcrypto.PubkeyToAddress(keys.Operator.PublicKey)
	a.fund(operator)
	root, err := nodeKeys(keys.Root)
	require.NoError(t, err)
	payee, err := v.payee()
	require.NoError(t, err)
	newPayee := ethcommon.HexToAddress("0x00000000000000000000000000000000000000c7")
	chain := vrword.U64(3)

	// the operator authorizes the registration of this owner, root binding and payee only: the identity id is not known yet
	regEntry := signingauthority.RegistrationAuthorization{Domain: vrregistration.RegisterDomainText, Owner: operator, RootNodeID: root.NodeID, RootKey: root.Public(), Payee: payee}
	policy := signingauthority.RegistrationPolicy{Deployment: signingauthority.RegistrationDeployment{Network: cfg.Network, ChainID: chain, Registry: a.vr.Registry},
		Authorized: []signingauthority.RegistrationAuthorization{regEntry}}
	socket, cred, info := startAuthority(t, policy)

	// the validator config selects the authority and its enrolled identity; there is no EVM key file on this host
	c := readConfig(t, home)
	c.EVMAuthority = &evmAuthorityConfig{Socket: socket, Credential: cred, NodeInfo: info}
	c.EVMKeys = ""
	b, err := configBytes(c)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, validatorConfigFile), b, 0o600))
	require.NoError(t, os.RemoveAll(filepath.Join(home, "evm")))

	// doctor checks the authority's node info, credential and socket instead of a local EVM key file
	out, err := runValidator(t, home, "doctor")
	require.Contains(t, out, "EVM authority node info")
	require.Contains(t, out, "enrollment matches the node info")
	require.NotContains(t, out, "EVM keys")

	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "held by the signing authority")
	require.Equal(t, uint64(5), readConfig(t, home).ID)
	_, k := loadHome(t, home)
	idn, err := a.vr.Identity(ctx, 5)
	require.NoError(t, err)
	require.Equal(t, k.EVMAuth.pub, idn.Current.EvmKey, "VR's KeyLib accepted the authority's registration proof; the binding names its key")
	require.Equal(t, "16Uiu2HAmEkEEXAbhdmDpNxDcuJGgGsvD67igxrxYsQbJFFN8KaKi", idn.Current.EvmNodeID)

	// before the rotation is authorized the authority refuses it, by name
	out, err = runValidator(t, home, "rotate", "--new-payee", newPayee.Hex())
	require.Error(t, err)
	require.Contains(t, err.Error()+out, "signing-registration-unauthorized")

	// the operator reloads the policy of the same running authority with the id VR assigned and the new payee: same key, same pin
	id := readConfig(t, home).ID
	policyFile := filepath.Join(t.TempDir(), "policy.json")
	pf, err := json.Marshal(map[string]any{"network": hexutil.Encode(cfg.Network[:]), "chainId": 3, "registry": a.vr.Registry.Hex(), "authorized": []map[string]any{
		{"action": "register", "owner": operator.Hex(), "rootNodeId": root.NodeID, "rootKey": hexutil.Encode(root.Public()), "payee": payee.Hex()},
		{"action": "binding", "owner": operator.Hex(), "id": id, "rootNodeId": root.NodeID, "rootKey": hexutil.Encode(root.Public()), "payee": newPayee.Hex()}}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(policyFile, pf, 0o600))
	reload := New(testobserve.NewFactory(t))
	var rout bytes.Buffer
	reload.baseCmd.SetOut(&rout)
	reload.baseCmd.SetErr(&rout)
	reload.baseCmd.SetArgs([]string{"signing-authority", "registration-policy", "--operator-socket", socket, "--operator-credential", cred, "--policy", policyFile})
	require.NoError(t, reload.Execute(ctx), rout.String())
	require.Contains(t, rout.String(), "2 authorized")

	// rotation to an authorized payee: the authority signs the binding domain; VR stages it
	out, err = runValidator(t, home, "rotate", "--new-payee", newPayee.Hex())
	require.NoError(t, err, out)
	idn, err = a.vr.Identity(ctx, 5)
	require.NoError(t, err)
	require.NotEqual(t, [32]byte{}, idn.StagedRef)

	// a rotation the operator did not authorize is refused by the authority, by name
	out, err = runValidator(t, home, "rotate", "--new-payee", "0x00000000000000000000000000000000000000d8")
	require.Error(t, err)
	require.Contains(t, err.Error()+out, "signing-registration-unauthorized")
}
