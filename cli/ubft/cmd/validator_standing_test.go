package cmd

import (
	"bytes"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	archivewiring "github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

// standingNetwork is a PoS deployment with standing consent (#1511 Part C) and a funded validator home with its keys in files.
func standingNetwork(t *testing.T) (*vrfake.Chain, string, common.Address) {
	t.Helper()
	chain, url := fakeNetwork(t)
	home := t.TempDir()
	out, err := runValidator(t, home, "init", "--rpc", url)
	require.NoError(t, err, out)
	v, keys := loadHome(t, home)
	require.Equal(t, "http://127.0.0.1:8545", v.cfg.LocalRPC)
	require.Empty(t, v.cfg.ShardRPC)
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

func TestApplyReadsStandingConsentAtTheVerifiedLocalBlock(t *testing.T) {
	// Use the deployed policy so a new public read must also work through the gateway.
	var methods []string
	if python, err := exec.LookPath("python3"); err == nil {
		policy := exec.Command(python, "-B", "-c", "import gateway, json; print(json.dumps(sorted(gateway.PUBLIC)))")
		policy.Dir = "../../../deploy/testnet"
		output, err := policy.Output()
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(output, &methods))
	} else {
		t.Log("python3 unavailable, checking storage routing without the gateway method list")
	}
	for _, start := range []string{archivewiring.StartedFromGenesis, archivewiring.StartedFromReplay, archivewiring.StartedFromCertifiedBase} {
		t.Run(start, func(t *testing.T) {
			testCertifiedStandingReads(t, start, methods)
		})
	}
}

func testCertifiedStandingReads(t *testing.T, start string, methods []string) {
	chain, home, _ := standingNetwork(t)
	v, _ := loadHome(t, home)
	checkpoint := start == archivewiring.StartedFromCertifiedBase
	if checkpoint {
		require.NoError(t, os.WriteFile(filepath.Join(home, "checkpoint-start.json"), []byte("{}"), 0o600))
	}
	hash := common.Hash{1}.Hex()
	var verified atomic.Bool
	var utbEpoch atomic.Uint64
	utbEpoch.Store(3)
	var localReads atomic.Int32
	backend := chain.Serve()
	t.Cleanup(backend.Close)
	endpoint := func(local bool) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var call struct {
				Method string            `json:"method"`
				Params []json.RawMessage `json:"params"`
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || json.Unmarshal(body, &call) != nil {
				http.Error(w, "invalid JSON-RPC call", http.StatusBadRequest)
				return
			}
			if !local && call.Method == "eth_getStorageAt" {
				http.Error(w, "eth_getStorageAt: params must be exactly [B1 registry, imported tip slot, {blockHash, requireCanonical: true}]", http.StatusBadRequest)
				return
			}
			if !local && methods != nil && !slices.Contains(methods, call.Method) {
				t.Errorf("public gateway refuses %s", call.Method)
				http.Error(w, "method refused", http.StatusBadRequest)
				return
			}
			if local && call.Method != "eth_getStorageAt" {
				http.Error(w, "only storage is local", http.StatusBadRequest)
				return
			}
			if local {
				var pin map[string]any
				if len(call.Params) != 3 || json.Unmarshal(call.Params[2], &pin) != nil ||
					len(pin) != 2 || pin["blockHash"] != hash || pin["requireCanonical"] != true {
					http.Error(w, "expected the certified canonical hash", http.StatusBadRequest)
					return
				}
				localReads.Add(1)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			backend.Config.Handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	mux := http.NewServeMux()
	binding := shardnode.Binding{NodeID: "pending", ShardEpoch: 2, ShardConfHash: "conf", History: []shardnode.HistoryEntry{{Epoch: 3}}}
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(shardnode.Snapshot{CertifiedBase: checkpoint, Binding: &binding})
	})
	mux.HandleFunc("GET /api/v1/checkpoint-duty", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(checkpointDutyReport{NodeID: binding.NodeID, RootEpoch: 3, ShardEpoch: binding.ShardEpoch,
			ShardConfHash: binding.ShardConfHash, AuthorityFingerprint: "first-use"})
	})
	mux.HandleFunc("GET /api/v1/operator/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(archivewiring.OperatorStatus{StartedFrom: start,
			CurrentRootEpoch: 3, UTBEpoch: utbEpoch.Load(), CertifiedTipVerified: verified.Load(), CertifiedTip: &archivewiring.BlockPin{Height: 200, Hash: hash}})
	})
	shard := httptest.NewServer(mux)
	t.Cleanup(shard.Close)
	v.cfg.RPC = endpoint(false)
	require.NoError(t, v.save())
	out, err := runValidator(t, home, "apply")
	if checkpoint {
		require.ErrorContains(t, err, "needs loopback HTTP shardRpc and localRpc", out)
	} else {
		require.ErrorContains(t, err, "configure loopback shardRpc and localRpc", out)
		require.ErrorContains(t, err, "eth_getStorageAt: params must be exactly", out)
	}
	require.Zero(t, localReads.Load())
	require.Zero(t, chain.Sends())

	v.cfg.LocalRPC, v.cfg.ShardRPC = endpoint(true), shard.URL
	require.NoError(t, v.save())

	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "needs a verified certified tip", out)
	require.Zero(t, localReads.Load())
	require.Zero(t, chain.Sends())

	verified.Store(true)
	utbEpoch.Store(2)
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "needs a verified certified tip", out)
	require.Zero(t, localReads.Load())
	require.Zero(t, chain.Sends())

	utbEpoch.Store(3)
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.EqualValues(t, 7, localReads.Load())
	require.EqualValues(t, 5, chain.Sends())

	chain.With(func(c *vrfake.Chain) {
		c.Pos.Quality = map[uint64]*vrfake.Quality{readConfig(t, home).ID: {Applied: true}}
	})
	out, err = runValidator(t, home, "top-up", "--expected-principal", originalStake, "--amount", "10", "--dry-run")
	require.NoError(t, err, out)
	require.EqualValues(t, 14, localReads.Load())
	require.EqualValues(t, 5, chain.Sends())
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

	// #1555 review: without the transport key file the statement cannot be completed, so nothing is sent, not even the allocation
	v.cfg.EVMTransportKeys = ""
	require.NoError(t, v.save())
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "EVM shard node's transport signature", out)
	require.Zero(t, chain.Sends(), "nothing on-chain that the offer cannot finish")
	v.cfg.EVMTransportKeys = "evm/keys.json"
	require.NoError(t, v.save())

	pin := writePin(t, fmt.Sprintf(`{"network":"0x%x","chainId":3,"election":"%s"}`, chain.Network, election.Hex()))
	out, err = runValidator(t, home, "apply", "--pin-pos-policy", pin)
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	require.EqualValues(t, 5, id)
	chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 5, out)
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID, selector(c.Sent[1]))
		require.Equal(t, vrclient.CustodyStandingABI.Methods["registerStanding"].ID, selector(c.Sent[2]))
		require.Equal(t, evmNode.NodeID, c.Identities[id].Current.EvmNodeID)
		require.Equal(t, 1, len(c.Pos.Delegations))
		c.Pos.Quality = map[uint64]*vrfake.Quality{}
	})

	// #1741: removed for poor service, it returns under the same key, which the authority alone holds
	chain.RemoveForPoorService(id, 0, 0)
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	chain.With(func(c *vrfake.Chain) {
		require.Len(t, c.Sent, 7, out)
		require.EqualValues(t, 2, c.StandingStates[id].FirstEligible)
		require.True(t, c.Pos.Quality[id].Applied)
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

// #1555 review: an authority that cannot sign the offer now is found before anything is sent, read-only (also in a dry run): one without
// a standing pin, one latched faulted (its key intact), one waiting for its fence without a standing record, and one waiting for its fence
// whose pre-fence exception is spent on another statement.
func TestApplyChecksTheAuthorityBeforeTheAllocation(t *testing.T) {
	spent := filepath.Join(t.TempDir(), "standing-genesis.json")
	require.NoError(t, os.WriteFile(spent, []byte(`{"format":"unicity.signing-authority.standing-genesis/v1","id":9,"digest":"`+
		strings.Repeat("ab", 32)+`"}`), 0o600))
	for name, c := range map[string]struct {
		noPin bool
		fault bool
		opts  []signingauthority.Option
		want  string
	}{
		"no standing pin":          {noPin: true, want: "signing-registration-unauthorized"},
		"faulted":                  {fault: true, want: "signing-state-untrusted"},
		"fence pending, no record": {opts: []signingauthority.Option{signingauthority.WithFencePending()}, want: "signing-fence-pending"},
		"fence pending, spent":     {opts: []signingauthority.Option{signingauthority.WithFencePending(), signingauthority.WithStandingRecord(spent)}, want: "signing-standing-genesis-recorded"},
	} {
		t.Run(name, func(t *testing.T) {
			chain, url := fakeNetwork(t)
			home := initHome(t, url)
			v, keys := loadHome(t, home)
			chain.Fund(ethcrypto.PubkeyToAddress(keys.Operator.PublicKey), new(big.Int).Mul(big.NewInt(2), big.NewInt(1e18)))
			chain.With(func(c *vrfake.Chain) {
				c.Tag, c.Custody, c.Election, c.Evidence = vrclient.ModuleTagPoS, common.Address{0xc1}, common.Address{0xe1}, common.Address{0xe2}
				c.Pos = vrfake.NewPos()
			})
			tb := newAuthorityTrustBase(t)
			rootGenesis, err := tb.Hash(crypto.SHA256)
			require.NoError(t, err)
			chain.EnableStanding(uint64(tb.NetworkID), vrword.Word(rootGenesis))
			evmNode, err := nodeKeys(keys.EVM)
			require.NoError(t, err)
			policy := signingauthority.RegistrationPolicy{Deployment: signingauthority.RegistrationDeployment{Network: chain.Network, ChainID: vrword.U64(3),
				Registry: chain.Registry}}
			if !c.noPin {
				chain.With(func(ch *vrfake.Chain) { d := *ch.Standing; policy.Standing = &d })
			}
			a, socket, cred, info := startAuthorityHandle(t, tb, evmNode.NodeID, policy, append([]signingauthority.Option{signingauthority.WithLineage(tb, false)}, c.opts...)...)
			if c.fault {
				a.MarkUntrusted("test")
			}
			v.cfg.EVMAuthority = &evmAuthorityConfig{Socket: socket, Credential: cred, NodeInfo: info}
			v.cfg.EVMTransportKeys, v.cfg.EVMKeys = v.cfg.EVMKeys, ""
			require.NoError(t, v.save())
			for _, args := range [][]string{{"apply", "--dry-run"}, {"apply"}} {
				out, err := runValidator(t, home, args...)
				require.ErrorContains(t, err, "cannot sign this standing statement now", out)
				require.ErrorContains(t, err, c.want, out)
				require.Zero(t, chain.Sends(), args)
			}
		})
	}
}

// #1555 review: a resumed apply never registers custody, delegates or bonds under consent for another binding than its configuration's:
// after a mined offer the configuration changes (another payee), and the rerun stops, whether the offer is still in the journal (mined,
// its receipt unseen) or settled (the next step failed).
func TestApplyRefusesToContinueUnderConsentForAnotherBinding(t *testing.T) {
	for name, c := range map[string]struct {
		stop func(c *vrfake.Chain)
		args []string
		want string
	}{
		"journaled": {func(c *vrfake.Chain) { c.HideReceipts = true }, []string{"--wait", "2s"}, "the journaled standing offer (identity 5) is for another binding"},
		"settled":   {func(c *vrfake.Chain) { c.RejectSend = true }, nil, "identity 5 has no live standing consent for this configuration's binding at custody generation 1"},
	} {
		t.Run(name, func(t *testing.T) {
			chain, home, _ := standingNetwork(t)
			chain.With(func(ch *vrfake.Chain) {
				ch.AfterSend = func(ch *vrfake.Chain, data []byte) {
					if bytes.Equal(selector(data), vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4]) {
						c.stop(ch)
					}
				}
			})
			out, err := runValidator(t, home, append([]string{"apply"}, c.args...)...)
			require.Error(t, err, out)
			require.Equal(t, 2, chain.Sends(), out)
			chain.With(func(ch *vrfake.Chain) { ch.RejectSend, ch.HideReceipts, ch.AfterSend = false, false, nil })
			v, _ := loadHome(t, home)
			v.cfg.Payee = common.Address{0xdd}.Hex()
			require.NoError(t, v.save())
			out, err = runValidator(t, home, "apply")
			require.ErrorContains(t, err, c.want, out)
			require.Equal(t, 2, chain.Sends(), "no custody registration, delegation or bond")
			chain.With(func(ch *vrfake.Chain) { require.Nil(t, ch.Pos.Positions[5], "no custody position") })
		})
	}
}

// #1555 review: a failed lookup of the owner's last allocation is an error, never "no allocation" (which would allocate a second id).
func TestApplyStopsWhenTheAllocationLookupFails(t *testing.T) {
	chain, home, owner := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) {
		id := uint64(len(c.Identities) + 1)
		c.RegNonce[owner] = 1
		c.Identities[id] = &vrfake.Identity{Owner: owner}
		c.StandingStates[id] = &vrclient.StandingState{}
		c.StandingAllocated[owner] = map[uint64]uint64{0: id}
		c.FailAllocationLookup = true
	})
	out, err := runValidator(t, home, "apply")
	require.ErrorContains(t, err, "looking up the owner's last standing allocation", out)
	require.Zero(t, chain.Sends())
	chain.With(func(c *vrfake.Chain) { c.FailAllocationLookup = false })
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	require.Contains(t, out, "identity 5 was allocated to this operator without a binding")
	chain.With(func(c *vrfake.Chain) {
		require.Equal(t, vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4], selector(c.Sent[0]), "no second allocation")
		require.Len(t, c.Identities, 5)
	})
}

// #1555 review: apply requires consent for exactly the custody generation it continues at. After retirement the re-bond opens generation
// 2: the identity's generation-1 consent does not cover it (the election would skip the position), so nothing is sent; with a live offer
// of the same binding at generation 2 the bond and the delegation go through.
func TestApplyAfterRetirementNeedsConsentForTheNewGeneration(t *testing.T) {
	chain, home, _ := standingNetwork(t)
	out, err := runValidator(t, home, "apply")
	require.NoError(t, err, out)
	id := readConfig(t, home).ID
	chain.With(func(c *vrfake.Chain) {
		p := c.Pos.Positions[id]
		require.EqualValues(t, 1, p.Generation)
		p.RetirementRequested, p.OpenLots = true, 0
		require.EqualValues(t, 1, c.StandingOffers[id][1].CustodyGeneration)
	})
	sent := chain.Sends()
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, fmt.Sprintf("identity %d has no live standing consent for this configuration's binding at custody generation 2", id), out)
	require.ErrorContains(t, err, "the current offer (version 1) is for custody generation 1")
	require.Equal(t, sent, chain.Sends(), "no bond under consent for another generation")

	// the same binding offered again for generation 2 (a RESUME, now current)
	chain.With(func(c *vrfake.Chain) {
		o := c.StandingOffers[id][1]
		o.CustodyGeneration = 2
		c.StandingOffers[id][2] = o
		c.StandingStates[id].Version, c.StandingStates[id].Current, c.StandingStates[id].FirstEligible = 2, 2, 2
		c.StandingStates[id].Nonce++
	})
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	chain.With(func(c *vrfake.Chain) {
		require.Equal(t, sent+2, len(c.Sent), out)
		require.Equal(t, vrclient.CustodyABI.Methods["bond"].ID, selector(c.Sent[sent]))
		require.Equal(t, vrclient.PosElectionABI.Methods["admitDelegation"].ID, selector(c.Sent[sent+1]))
		require.EqualValues(t, 2, c.Pos.Positions[id].Generation)
	})
}

// #1555 review round 3: a journaled offer is settled only once its generation and the live consent check out; a refused run keeps it for
// the next one.
func TestApplyKeepsTheJournaledOfferUntilTheConsentChecksOut(t *testing.T) {
	chain, home, _ := standingNetwork(t)
	chain.With(func(c *vrfake.Chain) {
		c.AfterSend = func(c *vrfake.Chain, data []byte) {
			if bytes.Equal(selector(data), vrclient.StandingABI.Methods["offerStandingBinding"].ID[:4]) {
				c.HideReceipts = true
			}
		}
	})
	out, err := runValidator(t, home, "apply", "--wait", "2s")
	require.Error(t, err, out)
	require.Equal(t, 2, chain.Sends(), out)
	// the offer mined, then its consent was paused: the rerun refuses and keeps the journaled offer
	chain.With(func(c *vrfake.Chain) {
		c.HideReceipts, c.AfterSend = false, nil
		c.StandingStates[5].FirstEligible = c.StandingStates[5].Version + 1
	})
	before, err := runValidator(t, home, "tx", "status")
	require.NoError(t, err, before)
	require.Contains(t, before, "offerStandingBinding")
	out, err = runValidator(t, home, "apply")
	require.ErrorContains(t, err, "add --resume-paused", out)
	require.Equal(t, 2, chain.Sends())
	after, err := runValidator(t, home, "tx", "status")
	require.NoError(t, err, after)
	require.Contains(t, after, "offerStandingBinding", "the journaled offer is kept")
	// consent live again: the rerun settles it and goes on
	chain.With(func(c *vrfake.Chain) { c.StandingStates[5].FirstEligible = 1 })
	out, err = runValidator(t, home, "apply")
	require.NoError(t, err, out)
	settled, err := runValidator(t, home, "tx", "status")
	require.NoError(t, err, settled)
	require.NotContains(t, settled, "offerStandingBinding")
}
