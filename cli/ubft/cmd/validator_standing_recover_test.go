package cmd

import (
	"bytes"
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

// standingRecoverFixture is recoverFixture on a registry with standing consent: the identity is a genesis seat (its ENROLL offer is version
// 1, consumed and current).
func standingRecoverFixture(t *testing.T) *recoverFixture {
	t.Helper()
	f := newRecoverFixture(t)
	f.chain.EnableStanding(3, vrword.Keccak([]byte("root genesis")))
	f.chain.StandMember(f.id)
	return f
}

// sentOffer decodes the last offerStandingBinding sent.
func sentOffer(t *testing.T, c *vrfake.Chain) (data []byte, id, generation uint64, r vrclient.Registration, p vrclient.StandingProofs) {
	t.Helper()
	for _, d := range c.Sent {
		if string(selector(d)) == string(vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4]) {
			data = d
		}
	}
	require.NotNil(t, data, "an offerStandingBinding was sent")
	in, err := vrclient.StandingABI.Methods["offerStandingBinding"].Inputs.Unpack(data[4:])
	require.NoError(t, err)
	r = *abi.ConvertType(in[2], new(vrclient.Registration)).(*vrclient.Registration)
	p = *abi.ConvertType(in[3], new(vrclient.StandingProofs)).(*vrclient.StandingProofs)
	return data, in[0].(uint64), in[1].(uint64), r, p
}

// Recover under standing consent stages the new binding by a REPLACE offer (version 2, the identity's action nonce 1), signed by the new
// binding's root, EVM and transport keys only (the lost EVM key signs nothing; the owner is the sender), then admits the delegation; a
// re-run sends nothing.
func TestValidatorRecoverUnderStandingConsentReplacesTheBinding(t *testing.T) {
	f := standingRecoverFixture(t)
	out, err := f.recover(t)
	require.NoError(t, err, out)
	require.Contains(t, out, "standing replace offer (version 2, nonce 1")
	f.chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 2, out)
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4], selector(c.Sent[0]))
		require.Equal(t, vrclient.PosElectionABI.Methods["admitDelegation"].ID[:4], selector(c.Sent[1]))
		st := c.StandingStates[f.id]
		require.EqualValues(t, 2, st.Version)
		require.EqualValues(t, 2, st.Staged)
		require.EqualValues(t, 1, st.Current)
		require.EqualValues(t, 2, st.Nonce)
		require.Equal(t, f.want.EvmKey, c.Identities[f.id].Staged.EvmKey)
		_, _, gen, r, _ := sentOffer(t, c)
		require.EqualValues(t, 1, gen)
		require.EqualValues(t, 1, r.Nonce)
	})
	require.True(t, sameDelegation(f.delegation(), delegationOf(f.want)))
	out, err = f.recover(t)
	require.NoError(t, err, out)
	require.Equal(t, 2, f.chain.Sends(), "a re-run sends nothing")
}

// Negatives for the REPLACE statement: a stale version or nonce, another identity, a replay of the identity's ENROLL statement as a
// REPLACE, another deployment, and each missing or swapped service signature are refused; so is the offer from another sender.
func TestStandingReplaceProofsAreBound(t *testing.T) {
	f := standingRecoverFixture(t)
	out, err := f.recover(t)
	require.NoError(t, err, out)
	var data []byte
	f.chain.With(func(c *vrfake.Chain) {
		var id, gen uint64
		var r vrclient.Registration
		var p vrclient.StandingProofs
		data, id, gen, r, p = sentOffer(t, c)
		owner := c.Identities[id].Owner
		st := vrclient.StandingStatement{Deployment: *c.Standing, Registration: r, Offer: vrregistration.StandingOffer{Owner: owner, ID: id,
			CustodyGeneration: gen, Version: 2, Nonce: 1, Action: vrregistration.StandingReplace}}
		require.NoError(t, st.Verify(p), "the statement the registry derived")
		for name, mutate := range map[string]func(*vrclient.StandingStatement){
			"stale version":    func(s *vrclient.StandingStatement) { s.Offer.Version = 1 },
			"stale nonce":      func(s *vrclient.StandingStatement) { s.Offer.Nonce, s.Registration.Nonce = 0, 0 },
			"another identity": func(s *vrclient.StandingStatement) { s.Offer.ID++ },
			"the ENROLL statement replayed": func(s *vrclient.StandingStatement) {
				s.Offer.Version, s.Offer.Nonce, s.Offer.Action, s.Registration.Nonce = 1, 0, vrregistration.StandingEnroll, 0
			},
			"resume, not replace":        func(s *vrclient.StandingStatement) { s.Offer.Action = vrregistration.StandingResume },
			"another custody generation": func(s *vrclient.StandingStatement) { s.Offer.CustodyGeneration++ },
			"another root genesis":       func(s *vrclient.StandingStatement) { s.Deployment.RootGenesis[0] ^= 1 },
			"another owner":              func(s *vrclient.StandingStatement) { s.Offer.Owner[0] ^= 1 },
		} {
			x := st
			mutate(&x)
			require.Error(t, x.Verify(p), name)
		}
		for name, drop := range map[string]func(*vrclient.StandingProofs){
			"root":                   func(q *vrclient.StandingProofs) { q.Root = nil },
			"EVM":                    func(q *vrclient.StandingProofs) { q.Evm = nil },
			"root transport":         func(q *vrclient.StandingProofs) { q.RootTransport = nil },
			"EVM transport":          func(q *vrclient.StandingProofs) { q.EvmTransport = nil },
			"root as EVM":            func(q *vrclient.StandingProofs) { q.Evm = q.Root },
			"transports exchanged":   func(q *vrclient.StandingProofs) { q.RootTransport, q.EvmTransport = q.EvmTransport, q.RootTransport },
			"root as root transport": func(q *vrclient.StandingProofs) { q.RootTransport = q.Root },
		} {
			q := p
			drop(&q)
			require.Error(t, st.Verify(q), name)
		}
	})
	// the registry: the same offer again is a stale version and nonce; from another sender it is not the owner's
	_, err = f.chain.Simulate(f.chain.Registry, f.chain.Registry, data)
	require.Error(t, err)
	var owner ethcommon.Address
	f.chain.With(func(c *vrfake.Chain) { owner = c.Identities[f.id].Owner })
	_, err = f.chain.Simulate(owner, f.chain.Registry, data)
	require.ErrorContains(t, err, refused(5), "a replayed REPLACE carries a stale action nonce")
	// at the nonce it was signed for, the registry derives version 3 now, which the proofs do not sign
	f.chain.With(func(c *vrfake.Chain) { c.StandingStates[f.id].Nonce = 1 })
	_, err = f.chain.Simulate(owner, f.chain.Registry, data)
	require.ErrorContains(t, err, refused(7), "a replayed REPLACE is another version's statement")
}

// refused is VR's RegistrationRefused(code) revert data as the fake reports it.
func refused(code uint8) string {
	e := vrclient.VRABI.Errors["RegistrationRefused"]
	args, err := e.Inputs.Pack(code)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", append(append([]byte(nil), e.ID[:4]...), args...))
}

// freshStandingAuthority is a recover fixture on a standing registry with a fresh signing authority for the new EVM key that requires a P85
// pin; args is recover onto it, without --pin-pos-policy, which pin names.
type freshStandingAuthority struct {
	*recoverFixture
	a      *signingauthority.Authority
	nodeID string
	depl   vrregistration.StandingDeployment
	args   []string
	pin    string
	socket string
	cred   string
	info   string
}

func newFreshStandingAuthority(t *testing.T, extra ...signingauthority.Option) *freshStandingAuthority {
	t.Helper()
	f := newRecoverFixture(t)
	tb := newAuthorityTrustBase(t)
	genesis, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	f.chain.EnableStanding(uint64(tb.NetworkID), vrword.Word(genesis))
	f.chain.StandMember(f.id)
	var depl vrregistration.StandingDeployment
	var network [32]byte
	var election ethcommon.Address
	f.chain.With(func(c *vrfake.Chain) { depl, network, election = *c.Standing, c.Network, c.Election })
	kc, err := readKeyConf(f.newEVM)
	require.NoError(t, err)
	nk, err := nodeKeys(kc)
	require.NoError(t, err)
	src := &chainPosSource{chain: f.chain, view: signingauthority.PosDeploymentView{Network: network, ChainID: vrword.U64(3), Election: [20]byte(election)}}
	a, socket, cred, info := startAuthorityHandle(t, tb, nk.NodeID, signingauthority.RegistrationPolicy{
		Deployment: signingauthority.RegistrationDeployment{Network: network, ChainID: vrword.U64(3), Registry: vrclient.DefaultRegistry}, Standing: &depl,
	}, append([]signingauthority.Option{signingauthority.WithLineage(tb, false), signingauthority.WithPosSource(src, 3)}, extra...)...)
	pin := writePin(t, fmt.Sprintf(`{"network":"0x%x","chainId":3,"election":"%s"}`, network, election.Hex()))
	args := []string{"recover", "--id", fmt.Sprint(f.id), "--old-authority-home", f.marker, "--new-evm-authority-socket", socket,
		"--new-evm-authority-credential", cred, "--new-evm-node-info", info}
	return &freshStandingAuthority{recoverFixture: f, a: a, nodeID: nk.NodeID, depl: depl, args: args, pin: pin, socket: socket, cred: cred, info: info}
}

// Recover onto a fresh signing authority under standing consent: the authority's EVM signature (an exact per-offer standing reload within
// its pinned deployment) and the new shard node's transport key from --new-evm-transport-keys; without that file nothing is sent.
func TestValidatorRecoverOntoAFreshAuthorityUnderStandingConsent(t *testing.T) {
	g := newFreshStandingAuthority(t, signingauthority.WithRequirePosPolicy())
	f, nk := g.recoverFixture, struct{ NodeID string }{g.nodeID}
	socket, cred, info := g.socket, g.cred, g.info
	args := append(g.args, "--pin-pos-policy", g.pin)

	out, err := runValidator(t, f.home, args...)
	require.ErrorContains(t, err, "EVM shard node's transport signature", out)
	require.Zero(t, f.chain.Sends())

	out, err = runValidator(t, f.home, append(args, "--new-evm-transport-keys", f.newEVM)...)
	require.NoError(t, err, out)
	f.chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 2, out)
		require.Equal(t, nk.NodeID, c.Identities[f.id].Staged.EvmNodeID)
		require.EqualValues(t, 2, c.StandingStates[f.id].Version)
	})
	a, err := loadEVMAuthority(evmAuthorityConfig{Socket: socket, Credential: cred, NodeInfo: info})
	require.NoError(t, err)
	require.Equal(t, a.Public(), f.chain.Identity(f.id).Staged.EvmKey)
}

// rotate on the PoS adapter takes the same standing REPLACE path; outside it a standing registry is refused before anything is sent.
func TestValidatorRotateUnderStandingConsent(t *testing.T) {
	f := standingRecoverFixture(t)
	out, err := runValidator(t, f.home, "rotate", "--id", fmt.Sprint(f.id), "--new-evm-keys", f.newEVM)
	require.NoError(t, err, out)
	f.chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 2, out)
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4], selector(c.Sent[0]))
		require.Equal(t, f.want.EvmKey, c.Identities[f.id].Staged.EvmKey)
	})
	out, err = runValidator(t, f.home, "rotate", "--id", fmt.Sprint(f.id), "--new-evm-keys", f.newEVM, "--new-evm-transport-keys", f.newEVM)
	require.ErrorContains(t, err, "goes with --new-evm-authority", out)

	g := standingRecoverFixture(t)
	g.chain.With(func(c *vrfake.Chain) { c.Tag = vrclient.ModuleTagPoA })
	out, err = runValidator(t, g.home, "rotate", "--id", fmt.Sprint(g.id), "--new-evm-keys", g.newEVM)
	require.ErrorContains(t, err, "standing consent", out)
	require.Zero(t, g.chain.Sends())
}

// #1558 review: a new key's authority that requires a P85 pin (--require-pos-policy) refuses the delegation's possession without one; recover
// finds that out before the offer stages anything (the offer would claim the new keys for good).
func TestValidatorRecoverRefusesAMissingRequiredPinBeforeStaging(t *testing.T) {
	g := newFreshStandingAuthority(t, signingauthority.WithRequirePosPolicy())
	out, err := runValidator(t, g.home, append(g.args, "--new-evm-transport-keys", g.newEVM)...)
	require.ErrorContains(t, err, "requires a P85 pin (--require-pos-policy)", out)
	require.Zero(t, g.chain.Sends())
}

// #1558 review, P3: a dry run against a signing authority asks it for no standing signature, so it reloads no standing authorization: an
// authorization loaded beforehand still signs afterwards. A missing transport key is found read-only, before the authority is asked.
func TestValidatorRecoverDryRunLeavesTheAuthorityPolicy(t *testing.T) {
	g := newFreshStandingAuthority(t, signingauthority.WithRequirePosPolicy())
	sa, err := loadEVMAuthority(evmAuthorityConfig{Socket: g.socket, Credential: g.cred, NodeInfo: g.info})
	require.NoError(t, err)
	r := vrregistration.Registration{RootNodeID: g.want.RootNodeID, RootKey: g.want.RootKey, EVMNodeID: g.nodeID, EVMKey: sa.Public(), Payee: g.want.Payee}
	o := vrregistration.StandingOffer{Owner: [20]byte{0x77}, ID: 99, CustodyGeneration: 7, Version: 5, Nonce: 4, Action: vrregistration.StandingReplace}
	r.Nonce = o.Nonce
	require.NoError(t, g.a.ReloadStandingAuthorizations(g.depl, []signingauthority.StandingAuthorization{{Owner: o.Owner, ID: o.ID,
		CustodyGeneration: o.CustodyGeneration, Version: o.Version, Nonce: o.Nonce, Action: o.Action, RootNodeID: r.RootNodeID, RootKey: r.RootKey, Payee: r.Payee}}))
	sentinel := signingauthority.StandingRequest{Offer: o, Registration: r}
	_, err = g.a.SignStanding(sentinel)
	require.NoError(t, err, "the sentinel authorization signs")

	args := append(g.args, "--pin-pos-policy", g.pin, "--dry-run")
	out, err := runValidator(t, g.home, args...)
	require.ErrorContains(t, err, "EVM shard node's transport signature", out)
	out, err = runValidator(t, g.home, append(args, "--new-evm-transport-keys", g.newEVM)...)
	require.NoError(t, err, out)
	require.Contains(t, out, "simulation: not run: a dry run checks read-only")
	require.Zero(t, g.chain.Sends())
	_, err = g.a.SignStanding(sentinel)
	require.NoError(t, err, "no dry run replaced the authority's standing authorizations")
}

// #1558 review, P2: VR holding the new words is not enough under standing consent. After a completed recovery custody moves to a new
// generation: the staged offer is for the old one, so its consent is not live and the election would skip the delegation. The re-run offers
// the binding again for the current generation before it admits the delegation there.
func TestValidatorRecoverOffersAgainForANewCustodyGeneration(t *testing.T) {
	f := standingRecoverFixture(t)
	out, err := f.recover(t)
	require.NoError(t, err, out)
	require.Equal(t, 2, f.chain.Sends(), out)
	f.chain.With(func(c *vrfake.Chain) { c.Pos.Positions[f.id].Generation = 2 })
	out, err = f.recover(t)
	require.NoError(t, err, out)
	f.chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 4, out)
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4], selector(c.Sent[2]))
		require.Equal(t, vrclient.PosElectionABI.Methods["admitDelegation"].ID[:4], selector(c.Sent[3]))
		_, _, gen, _, _ := sentOffer(t, c)
		require.EqualValues(t, 2, gen)
		st := c.StandingStates[f.id]
		require.EqualValues(t, 2, c.StandingOffers[f.id][st.Staged].CustodyGeneration)
		require.NotNil(t, c.Pos.Delegations[[2]uint64{f.id, 2}])
	})
	out, err = f.recover(t)
	require.NoError(t, err, out)
	require.Equal(t, 4, f.chain.Sends(), "a re-run sends nothing")
}

// #1558 review, P2: a staged binding of other words is an unfinished change (its offer mined, its delegation not yet). A re-run with other
// replacement keys refuses before anything is sent; --replace-staged replaces it on purpose.
func TestValidatorRecoverKeepsAnUnfinishedStandingChange(t *testing.T) {
	f := standingRecoverFixture(t)
	other := filepath.Join(t.TempDir(), "keys.json")
	_, _, err := ensureKeyConf(other)
	require.NoError(t, err)
	f.chain.With(func(c *vrfake.Chain) {
		c.AfterSend = func(c *vrfake.Chain, data []byte) {
			if string(selector(data)) == string(vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4]) {
				// the delegation's simulation fails (a role nonce read that the election does not accept): the change stops after its
				// confirmed offer, with nothing in the journal
				c.Pos.PositionView = func(_ uint64, p vrfake.Position) vrfake.Position { p.RoleNonce++; return p }
			}
		}
	})
	out, err := runValidator(t, f.home, "recover", "--id", fmt.Sprint(f.id), "--new-evm-keys", other, "--old-authority-home", f.marker)
	require.ErrorContains(t, err, "would be refused", out)
	require.Equal(t, 1, f.chain.Sends(), out)
	f.chain.With(func(c *vrfake.Chain) { c.Pos.PositionView, c.AfterSend = nil, nil })
	status, err := runValidator(t, f.home, "tx", "status")
	require.NoError(t, err, status)
	require.NotContains(t, status, "offerStandingBinding", "the offer is settled: the journal no longer names the change")

	out, err = f.recover(t)
	require.ErrorContains(t, err, "an unfinished key change", out)
	require.Equal(t, 1, f.chain.Sends(), "refused before anything is sent")

	out, err = f.recover(t, "--replace-staged")
	require.NoError(t, err, out)
	f.chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 3, out)
		require.Equal(t, f.want.EvmKey, c.Identities[f.id].Staged.EvmKey)
	})
	require.True(t, sameDelegation(f.delegation(), delegationOf(f.want)))
}

// #1558 review, P2: recovery needs neither the old EVM key file nor anything else of the lost EVM side: the root and operator keys and the
// replacement are enough.
func TestValidatorRecoverWithoutTheOldEVMKeyFile(t *testing.T) {
	f := standingRecoverFixture(t)
	v, _ := loadHome(t, f.home)
	require.NoError(t, os.Remove(v.abs(v.cfg.EVMKeys)))
	out, err := f.recover(t)
	require.NoError(t, err, out)
	require.Equal(t, 2, f.chain.Sends(), out)
	out, err = runValidator(t, f.home, "rotate", "--id", fmt.Sprint(f.id), "--new-evm-keys", f.newEVM)
	require.ErrorContains(t, err, "EVM shard node keys", out, "outside recovery the configured keys are still required")
}

// #1558 review, P2: the offer is bound to the standing state of the snapshot the replacement guard checked. Another workflow's offer mining after that
// read leaves this offer stale, and the registry refuses it; an offer built from a fresh nonce would replace the binding that other offer wrote.
func TestValidatorRecoverBindsTheOfferToTheCheckedSnapshot(t *testing.T) {
	f := standingRecoverFixture(t)
	var snapshots int
	f.chain.With(func(c *vrfake.Chain) {
		c.AfterCall = func(c *vrfake.Chain, to ethcommon.Address, data []byte, _ ethcommon.Hash) {
			if to != c.Election || !bytes.HasPrefix(data, vrclient.PosPublishABI.Methods["openResult"].ID) {
				return
			}
			// the certified preflight's snapshot reads first, the plan's latest snapshot second; the concurrent offer lands right after the plan
			// has read the standing state it will build the offer from
			if snapshots++; snapshots != 2 {
				return
			}
			c.MoveHeadLocked(func(c *vrfake.Chain) {
				c.StandingStates[f.id] = &vrclient.StandingState{Version: 2, Nonce: 2, Current: 1, Staged: 2, FirstEligible: 1}
				c.StandingOffers[f.id][2] = vrclient.StandingOfferView{CustodyGeneration: 1}
			})
		}
	})
	out, err := f.recover(t)
	require.ErrorContains(t, err, "would be refused", out)
	require.Zero(t, f.chain.Sends(), "the stale offer was not sent")
}

// #1558 review, P2: the registry does not consult the frozen result when it writes stagedRef, so the exclusion is enforced again at the send. A freeze
// of exactly the staged binding that lands after the plan stops the replacement before it is sent, so the frozen member stays servable.
func TestValidatorRecoverRechecksTheFrozenStagedBindingBeforeTheSend(t *testing.T) {
	f := standingRecoverFixture(t)
	other := filepath.Join(t.TempDir(), "keys.json")
	_, _, err := ensureKeyConf(other)
	require.NoError(t, err)
	// an interrupted run leaves a staged binding of other words: its offer mined, its delegation not
	f.chain.With(func(c *vrfake.Chain) {
		c.AfterSend = func(c *vrfake.Chain, data []byte) {
			if string(selector(data)) == string(vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4]) {
				c.Pos.PositionView = func(_ uint64, p vrfake.Position) vrfake.Position { p.RoleNonce++; return p }
			}
		}
	})
	out, err := runValidator(t, f.home, "recover", "--id", fmt.Sprint(f.id), "--new-evm-keys", other, "--old-authority-home", f.marker)
	require.ErrorContains(t, err, "would be refused", out)
	require.Equal(t, 1, f.chain.Sends(), out)
	f.chain.With(func(c *vrfake.Chain) { c.Pos.PositionView, c.AfterSend = nil, nil })

	// the plan sees no open result; a freeze of the staged binding lands after it, before the replacement is sent
	var openResults int
	f.chain.With(func(c *vrfake.Chain) {
		c.AfterCall = func(c *vrfake.Chain, to ethcommon.Address, data []byte, _ ethcommon.Hash) {
			if to != c.Election || !bytes.HasPrefix(data, vrclient.PosPublishABI.Methods["openResult"].ID) {
				return
			}
			if openResults++; openResults != 2 { // the certified preflight, then the plan
				return
			}
			c.MoveHeadLocked(func(c *vrfake.Chain) {
				staged := *c.Identities[f.id].Staged
				c.Pos.OpenResult = [32]byte{0x9}
				c.Pos.Frozen = []vrclient.FrozenMember{{Id: f.id, BindingHash: delegationBindingHash(f.id, 1, delegationOf(staged))}}
			})
		}
	})
	out, err = f.recover(t, "--replace-staged")
	require.ErrorContains(t, err, "froze identity", out)
	require.Equal(t, 1, f.chain.Sends(), "the replacement was refused at the send, not after it")
}

// #1558 review, P2: a configured P85 source requires a verified pin exactly as --require-pos-policy does, so recover refuses before the offer instead of
// claiming the new keys and then failing the delegation's possession.
func TestValidatorRecoverRefusesAMissingPinForAConfiguredSource(t *testing.T) {
	g := newFreshStandingAuthority(t) // a P85 source, no WithRequirePosPolicy
	out, err := runValidator(t, g.home, append(g.args, "--new-evm-transport-keys", g.newEVM)...)
	require.ErrorContains(t, err, "a configured P85 source", out)
	require.Zero(t, g.chain.Sends())
}

// #1558 review, P2: an authority's first pin is final for its lifetime, so a conflicting existing pin is refused before anything is staged, also when
// this run supplies a template: otherwise the pin is only refused after the offer had claimed the new keys.
func TestValidatorRecoverRefusesAConflictingPinBeforeStaging(t *testing.T) {
	g := newFreshStandingAuthority(t, signingauthority.WithPosPolicy(signingauthority.PosPolicy{Election: [20]byte{0xee}, IDs: []uint64{999}}))
	out, err := runValidator(t, g.home, append(g.args, "--pin-pos-policy", g.pin, "--new-evm-transport-keys", g.newEVM)...)
	require.ErrorContains(t, err, "already holds the P85 pin", out)
	require.Zero(t, g.chain.Sends())
}
