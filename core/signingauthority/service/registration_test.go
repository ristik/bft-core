package service

import (
	"context"
	gocrypto "crypto"
	"testing"

	dcrsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/internal/testutils/signingfixture"

	"github.com/unicitynetwork/bft-go-base/types"
)

func registrationFixture(t *testing.T) (*fixture, signingauthority.RegistrationRequest, signingauthority.RegistrationDeployment) {
	rk, err := dcrsecp.GeneratePrivateKey()
	require.NoError(t, err)
	rootKey := rk.PubKey().SerializeCompressed()
	owner, payee := [20]byte{0xaa}, [20]byte{0xbb}
	depl := signingauthority.RegistrationDeployment{Network: vrword.Keccak([]byte("n")), ChainID: vrword.U64(3), Registry: [20]byte{0: 0xff, 19: 3}}
	f := newFixtureWith(t, nil, func(*types.RootTrustBaseV1) []signingauthority.Option {
		return []signingauthority.Option{signingauthority.WithRegistrationPolicy(signingauthority.RegistrationPolicy{Deployment: depl,
			Authorized: []signingauthority.RegistrationAuthorization{{Domain: vrregistration.RegisterDomainText, Owner: owner, RootNodeID: "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ", RootKey: rootKey, Payee: payee}}})}
	})
	_, pub, err := f.operator.Enrollment(context.Background())
	require.NoError(t, err)
	return f, signingauthority.RegistrationRequest{Domain: vrregistration.RegisterDomainText, Owner: owner,
		Registration: vrregistration.Registration{RootNodeID: "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ", RootKey: rootKey, EVMNodeID: "16Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLgv", EVMKey: pub, Payee: payee, Nonce: 2}}, depl
}

// The operator channel signs the registration digest the authority computed, and its refusals keep their names across the wire.
func TestTheOperatorChannelSignsARegistrationAndRefusesByName(t *testing.T) {
	f, req, depl := registrationFixture(t)
	sig, err := f.operator.SignRegistration(context.Background(), req)
	require.NoError(t, err)
	d := vrregistration.RegistrationDigest(false, depl.Network, depl.ChainID, depl.Registry, req.Owner, 0, req.Registration)
	got, err := signingfixture.RecoverPublicKey(d[:], append(append([]byte(nil), sig[:64]...), sig[64]-27))
	require.NoError(t, err)
	require.Equal(t, req.Registration.EVMKey, got)

	bad := req
	bad.Domain = "UNICITY_H3_EVM_ASSIGNMENT_POP"
	_, err = f.operator.SignRegistration(context.Background(), bad)
	require.ErrorIs(t, err, signingauthority.ErrRegistrationDomain)
	bad = req
	bad.Registration.EVMNodeID = "16Uiu2HAkuu73o5uUd4euEixc7rfcx7ZvRwxcEGyF47xNKpAdwjJv"
	_, err = f.operator.SignRegistration(context.Background(), bad)
	require.ErrorIs(t, err, signingauthority.ErrContextMismatch)
	bad = req
	bad.Owner = [20]byte{1}
	_, err = f.operator.SignRegistration(context.Background(), bad)
	require.ErrorIs(t, err, signingauthority.ErrRegistrationUnauthorized)
}

// Neither the shard node's client channel nor the member's possession-proof channel serves it.
func TestRegistrationSigningIsOperatorOnly(t *testing.T) {
	f, _, _ := registrationFixture(t)
	client := f.admit(t)
	_, has := reflectMethods(client)["SignRegistration"]
	require.False(t, has)
	answer, err := rawCall(t, f.clientDir, wireRequest{Version: protocolVersion, Op: uint64(opSignRegistration), Credential: client.ex.credential})
	require.NoError(t, err)
	require.Equal(t, errWrongEndpoint.Error(), answer.Refusal)
	require.Empty(t, answer.Payload)
}

// The operator reloads the authorizations over its channel: afterwards a registration the start did not authorize is signed, with the same
// key; the client channel does not serve the reload.
func TestTheOperatorReloadsTheRegistrationPolicyOverTheWire(t *testing.T) {
	f, req, depl := registrationFixture(t)
	ctx := context.Background()
	require.NoError(t, f.operator.ReloadRegistrationPolicy(ctx, depl, nil))
	_, err := f.operator.SignRegistration(ctx, req)
	require.ErrorIs(t, err, signingauthority.ErrRegistrationUnauthorized)
	entry := signingauthority.RegistrationAuthorization{Domain: vrregistration.RegisterDomainText, Owner: req.Owner, RootNodeID: req.Registration.RootNodeID,
		RootKey: req.Registration.RootKey, Payee: req.Registration.Payee}
	require.NoError(t, f.operator.ReloadRegistrationPolicy(ctx, depl, []signingauthority.RegistrationAuthorization{entry}))
	_, err = f.operator.SignRegistration(ctx, req)
	require.NoError(t, err)
	other := depl
	other.Registry[0] ^= 1
	require.ErrorIs(t, f.operator.ReloadRegistrationPolicy(ctx, other, nil), signingauthority.ErrRegistrationDeployment, "a policy for another deployment is refused over the wire")
	_, err = f.operator.SignRegistration(ctx, req)
	require.NoError(t, err, "and what was authorized stays")
	_, key, err := f.operator.Enrollment(ctx)
	require.NoError(t, err)
	require.Equal(t, req.Registration.EVMKey, key)
	client := f.admit(t)
	answer, err := rawCall(t, f.clientDir, wireRequest{Version: protocolVersion, Op: uint64(opReloadRegistrationPolicy), Credential: client.ex.credential})
	require.NoError(t, err)
	require.Equal(t, errWrongEndpoint.Error(), answer.Refusal)
}

// The operator channel signs the standing statement the authority derived from its pinned standing deployment, reloads the standing
// offers, and keeps the refusals' names; the client channel serves neither op.
func TestTheOperatorChannelSignsAStandingStatement(t *testing.T) {
	rk, err := dcrsecp.GeneratePrivateKey()
	require.NoError(t, err)
	rootKey := rk.PubKey().SerializeCompressed()
	owner, payee := [20]byte{0xaa}, [20]byte{0xbb}
	root := "16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ"
	depl := signingauthority.RegistrationDeployment{Network: vrword.Keccak([]byte("n")), ChainID: vrword.U64(3), Registry: [20]byte{0: 0xff, 19: 3}}
	standing := vrregistration.StandingDeployment{Network: vrword.Word(depl.Network),
		ChainID: vrword.Word(depl.ChainID), Registry: depl.Registry, Custody: [20]byte{0xc1}, Election: [20]byte{0xe1}}
	entry := signingauthority.StandingAuthorization{Owner: owner, ID: 2, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll,
		RootNodeID: root, RootKey: rootKey, Payee: payee}
	f := newFixtureWith(t, nil, func(tb *types.RootTrustBaseV1) []signingauthority.Option {
		// the standing pin names the authority's own root lineage
		id, err := tb.Hash(gocrypto.SHA256)
		require.NoError(t, err)
		standing.RootNetwork, standing.RootGenesis = uint64(tb.NetworkID), vrword.Word(id)
		return []signingauthority.Option{signingauthority.WithLineage(tb, false), signingauthority.WithRegistrationPolicy(signingauthority.RegistrationPolicy{Deployment: depl, Standing: &standing,
			StandingAuthorized: []signingauthority.StandingAuthorization{entry}})}
	})
	ctx := context.Background()
	enrolled, pub, err := f.operator.Enrollment(ctx)
	require.NoError(t, err)
	req := signingauthority.StandingRequest{
		Offer:        vrregistration.StandingOffer{Owner: owner, ID: 2, CustodyGeneration: 1, Version: 1, Action: vrregistration.StandingEnroll},
		Registration: vrregistration.Registration{RootNodeID: root, RootKey: rootKey, EVMNodeID: enrolled.NodeID, EVMKey: pub, Payee: payee},
	}
	sig, err := f.operator.SignStanding(ctx, req)
	require.NoError(t, err)
	d := vrregistration.StandingDigest(standing, req.Offer, req.Registration)
	got, err := signingfixture.RecoverPublicKey(d[:], append(append([]byte(nil), sig[:64]...), sig[64]-27))
	require.NoError(t, err)
	require.Equal(t, pub, got)

	bad := req
	bad.Offer.Nonce = 1
	_, err = f.operator.SignStanding(ctx, bad)
	require.ErrorIs(t, err, signingauthority.ErrRegistrationUnauthorized)
	bad = req
	bad.Registration.EVMNodeID = "16Uiu2HAkuu73o5uUd4euEixc7rfcx7ZvRwxcEGyF47xNKpAdwjJv"
	_, err = f.operator.SignStanding(ctx, bad)
	require.ErrorIs(t, err, signingauthority.ErrContextMismatch)

	next := entry
	next.Nonce = 1
	other := standing
	other.Election[0] ^= 1
	require.ErrorIs(t, f.operator.ReloadStandingPolicy(ctx, other, nil), signingauthority.ErrRegistrationDeployment)
	require.NoError(t, f.operator.ReloadStandingPolicy(ctx, standing, []signingauthority.StandingAuthorization{next}))
	bad = req
	bad.Offer.Nonce = 1
	_, err = f.operator.SignStanding(ctx, bad)
	require.NoError(t, err)
	_, err = f.operator.SignStanding(ctx, req)
	require.ErrorIs(t, err, signingauthority.ErrRegistrationUnauthorized, "the reload replaced the list")

	// #1555 review: the read-only readiness check over the operator channel
	require.NoError(t, f.operator.StandingReady(ctx, standing, bad))
	require.ErrorIs(t, f.operator.StandingReady(ctx, other, bad), signingauthority.ErrRegistrationDeployment)

	client := f.admit(t)
	for _, o := range []op{opSignStanding, opReloadStandingPolicy, opStandingReady} {
		answer, err := rawCall(t, f.clientDir, wireRequest{Version: protocolVersion, Op: uint64(o), Credential: client.ex.credential})
		require.NoError(t, err)
		require.Equal(t, errWrongEndpoint.Error(), answer.Refusal, o.String())
	}
}
