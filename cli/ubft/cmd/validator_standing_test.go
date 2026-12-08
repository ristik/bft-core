package cmd

import (
	"bytes"
	"crypto"
	"fmt"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

// standingNetwork is a PoS deployment with standing consent (#1511 Part C) and a funded validator home with its keys in files.
func standingNetwork(t *testing.T) (*vrfake.Chain, string, common.Address) {
	t.Helper()
	chain, url := fakeNetwork(t)
	home := initHome(t, url)
	_, keys := loadHome(t, home)
	owner := ethcrypto.PubkeyToAddress(keys.Operator.PublicKey)
	chain.Fund(owner, new(big.Int).Mul(big.NewInt(2), big.NewInt(1e18)))
	chain.With(func(c *vrfake.Chain) {
		c.Tag, c.Custody, c.Election, c.Evidence = vrclient.ModuleTagPoS, common.Address{0xc1}, common.Address{0xe1}, common.Address{0xe2}
		c.Pos = vrfake.NewPos()
	})
	chain.EnableStanding(3, vrword.Keccak([]byte("root genesis")))
	return chain, home, owner
}

// On a registry with standing consent apply allocates the identity, offers its binding with the statement signed by the root, EVM and both
// transport keys (the registry verifies all four; the owner is the sender), opens custody for the allocated id, then delegates and bonds.
func TestValidatorApplyEnrollsWithStandingConsent(t *testing.T) {
	chain, home, owner := standingNetwork(t)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	require.EqualValues(t, 5, id, out)
	chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 5, out)
		require.Equal(t, vrclient.StandingABI.Methods["allocateStandingId"].ID, selector(c.Sent[0]))
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID, selector(c.Sent[1]))
		require.Equal(t, vrclient.CustodyStandingABI.Methods["registerStanding"].ID, selector(c.Sent[2]))
		require.Equal(t, vrclient.PosElectionABI.Methods["admitDelegation"].ID, selector(c.Sent[3]))
		require.Equal(t, vrclient.CustodyABI.Methods["bond"].ID, selector(c.Sent[4]))
		require.Equal(t, owner, c.Identities[id].Owner)
		require.EqualValues(t, 1, c.StandingStates[id].Version)
		require.EqualValues(t, 1, c.Pos.Positions[id].OpenLots)
	})
	// a rerun finds everything done and sends nothing
	sent := chain.Sends()
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Equal(t, sent, chain.Sends(), out)
}

// The EVM key held by a signing authority: apply authorizes exactly the allocated id's offer in the authority (a standing reload within its
// pinned deployment) and takes the EVM signature from it; the EVM shard node's transport key signs from the node's key file
// (--evm-transport-keys). The authority's standing pin is its own root lineage, which is the registry's standing root.
func TestValidatorApplyWithStandingConsentThroughTheAuthority(t *testing.T) {
	chain, url := fakeNetwork(t)
	home := initHome(t, url)
	v, keys := loadHome(t, home)
	owner := ethcrypto.PubkeyToAddress(keys.Operator.PublicKey)
	chain.Fund(owner, new(big.Int).Mul(big.NewInt(2), big.NewInt(1e18)))
	custody, election := common.Address{0xc1}, common.Address{0xe1}
	chain.With(func(c *vrfake.Chain) {
		c.Tag, c.Custody, c.Election, c.Evidence = vrclient.ModuleTagPoS, custody, election, common.Address{0xe2}
		c.Pos = vrfake.NewPos()
	})
	tb := newAuthorityTrustBase(t)
	rootGenesis, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	chain.EnableStanding(uint64(tb.NetworkID), vrword.Word(rootGenesis))
	var depl vrregistration.StandingDeployment
	chain.With(func(c *vrfake.Chain) { depl = *c.Standing })
	evmNode, err := nodeKeys(keys.EVM)
	require.NoError(t, err)
	src := &chainPosSource{chain: chain, view: signingauthority.PosDeploymentView{Network: chain.Network, ChainID: vrword.U64(3), Election: election}}
	socket, cred, info := startAuthorityOn(t, tb, evmNode.NodeID, signingauthority.RegistrationPolicy{
		Deployment: signingauthority.RegistrationDeployment{Network: chain.Network, ChainID: vrword.U64(3), Registry: chain.Registry},
		Standing:   &depl,
	}, signingauthority.WithLineage(tb, false), signingauthority.WithPosSource(src, 3), signingauthority.WithRequirePosPolicy())
	v.cfg.EVMAuthority = &evmAuthorityConfig{Socket: socket, Credential: cred, NodeInfo: info}
	v.cfg.EVMTransportKeys, v.cfg.EVMKeys = v.cfg.EVMKeys, ""
	require.NoError(t, v.save())

	// without the transport key file the statement cannot be completed: nothing is offered
	v.cfg.EVMTransportKeys = ""
	require.NoError(t, v.save())
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "EVM shard node's transport signature", out)
	chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 1, "only the allocation went out")
		require.Equal(t, vrclient.StandingABI.Methods["allocateStandingId"].ID, selector(c.Sent[0]))
	})
	v.cfg.EVMTransportKeys = "evm/keys.json"
	require.NoError(t, v.save())

	pin := writePin(t, fmt.Sprintf(`{"network":"0x%x","chainId":3,"election":"%s"}`, chain.Network, election.Hex()))
	out, err = runValidator(t, home, "apply", "--pin-pos-policy", pin)
	require.NoError(t, err, out)
	require.Contains(t, out, "allocated to this operator without a binding", "the rerun resumes at the offer of the id it allocated")
	id := readConfig(t, home).ID
	require.EqualValues(t, 5, id)
	chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 5, out)
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID, selector(c.Sent[1]))
		require.Equal(t, vrclient.CustodyStandingABI.Methods["registerStanding"].ID, selector(c.Sent[2]))
		require.Equal(t, evmNode.NodeID, c.Identities[id].Current.EvmNodeID)
		require.Equal(t, 1, len(c.Pos.Delegations))
	})
}

// offeredStatement decodes the offerStandingBinding apply sent and rebuilds the statement the registry verified.
func offeredStatement(t *testing.T, c *vrfake.Chain, owner common.Address) (vrclient.StandingStatement, vrclient.StandingProofs) {
	t.Helper()
	var data []byte
	for _, d := range c.Sent {
		if bytes.Equal(selector(d), vrclient.StandingABI.Methods["offerStandingBinding"].ID) {
			data = d
		}
	}
	require.NotNil(t, data)
	in, err := vrclient.StandingABI.Methods["offerStandingBinding"].Inputs.Unpack(data[4:])
	require.NoError(t, err)
	r := *abi.ConvertType(in[2], new(vrclient.Registration)).(*vrclient.Registration)
	p := *abi.ConvertType(in[3], new(vrclient.StandingProofs)).(*vrclient.StandingProofs)
	st := vrclient.StandingStatement{Deployment: *c.Standing, Registration: r, Offer: vrregistration.StandingOffer{Owner: owner, ID: in[0].(uint64),
		CustodyGeneration: in[1].(uint64), Version: 1, Nonce: r.Nonce, Action: vrregistration.StandingEnroll}}
	return st, p
}

// Negatives for the joiner's statement: the proofs apply sends are bound to the registry's deployment (another root genesis is another
// digest), to this binding (another id, payee or EVM node is another statement), and every one of the four service signatures is required;
// the owner's consent is the sender, so the same calldata from another account is refused.
func TestStandingJoinerProofsAreBound(t *testing.T) {
	chain, home, owner := standingNetwork(t)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	chain.With(func(c *vrfake.Chain) {
		st, p := offeredStatement(t, c, owner)
		require.NoError(t, st.Verify(p))

		wrong := st
		wrong.Deployment.RootGenesis[0] ^= 1
		require.Error(t, wrong.Verify(p), "wrong digest: another root genesis")
		wrong = st
		wrong.Deployment.ChainID = vrword.U64(4)
		require.Error(t, wrong.Verify(p), "wrong digest: another chain")
		wrong = st
		wrong.Offer.Version = 2
		require.Error(t, wrong.Verify(p), "wrong digest: another version")

		replay := st
		replay.Offer.ID++
		require.Error(t, replay.Verify(p), "replay for another identity")
		replay = st
		replay.Registration.Payee[0] ^= 1
		require.Error(t, replay.Verify(p), "replay for another payee")
		replay = st
		replay.Offer.Owner[0] ^= 1
		require.Error(t, replay.Verify(p), "replay for another owner")

		for name, drop := range map[string]func(*vrclient.StandingProofs){
			"root":                   func(q *vrclient.StandingProofs) { q.Root = nil },
			"EVM":                    func(q *vrclient.StandingProofs) { q.Evm = nil },
			"root transport":         func(q *vrclient.StandingProofs) { q.RootTransport = nil },
			"EVM transport":          func(q *vrclient.StandingProofs) { q.EvmTransport = nil },
			"root as EVM":            func(q *vrclient.StandingProofs) { q.Evm = q.Root },
			"transports exchanged":   func(q *vrclient.StandingProofs) { q.RootTransport, q.EvmTransport = q.EvmTransport, q.RootTransport },
			"EVM as EVM transport":   func(q *vrclient.StandingProofs) { q.EvmTransport = q.Evm },
			"root as root transport": func(q *vrclient.StandingProofs) { q.RootTransport = q.Root },
		} {
			q := p
			drop(&q)
			require.Error(t, st.Verify(q), name)
		}
	})
	// the registry refuses the same offer from another sender (the owner's consent is msg.sender) and a second offer for the id
	var data []byte
	chain.With(func(c *vrfake.Chain) { data = c.Sent[1] })
	other, err := ethcrypto.GenerateKey()
	require.NoError(t, err)
	_, rerr := chain.Simulate(ethcrypto.PubkeyToAddress(other.PublicKey), chain.Registry, data)
	require.Error(t, rerr)
	_, rerr = chain.Simulate(owner, chain.Registry, data)
	require.Error(t, rerr, "the offer was taken; this is no longer its nonce")
}

// The statement is signed only for the deployment apply sends to: a registry whose standing deployment names another custody is refused
// before anything is sent.
func TestApplyRefusesAStandingDeploymentForAnotherCustody(t *testing.T) {
	chain, home, _ := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) { c.Standing.Custody[0] ^= 1 })
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "standing deployment names custody", out)
	require.Zero(t, chain.Sends())
}
