package evmassign

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type keyed struct {
	id     string
	signer abcrypto.Signer
	info   *types.NodeInfo
}

func newKey(t *testing.T, id string) keyed {
	t.Helper()
	s, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)
	pub, err := v.MarshalPublicKey()
	require.NoError(t, err)
	return keyed{id: id, signer: s, info: &types.NodeInfo{NodeID: id, SigKey: pub, Stake: 1}}
}

func currentPDR(t *testing.T) (*types.PartitionDescriptionRecord, []keyed) {
	t.Helper()
	old := []keyed{newKey(t, nodeid.Named("a")), newKey(t, nodeid.Named("b")), newKey(t, nodeid.Named("c")), newKey(t, nodeid.Named("d"))}
	infos := make([]*types.NodeInfo, len(old))
	for i, k := range old {
		infos[i] = k.info
	}
	return &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 5 * time.Second, Epoch: 3, EpochStart: 11,
		PartitionParams: map[string]string{"seal_registry_genesis": nodeid.Named("g"), "chain": "1"}, Validators: infos}, old
}

type fixture struct {
	current *types.PartitionDescriptionRecord
	next    []keyed
	succ    *types.PartitionDescriptionRecord
	ctx     assignment.PoPContext
	root    []epochtrust.RootMember
	// oldRoot is the committee being replaced: a different committee, so the fixture's change is a coupled one.
	oldRoot  []epochtrust.RootMember
	bindings []epochtrust.Binding
	ids      []assignment.Identity
	auth     *assignment.Authorization
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	return newFixtureWith(t, nodeid.Named("r4"), nodeid.Named("g"))
}

// newFixtureWith is the fixture with the given node IDs of the last root member and of the EVM validator bound to it.
func newFixtureWith(t *testing.T, lastRoot, lastEVM string) fixture {
	t.Helper()
	cur, old := currentPDR(t)
	// One retained key and three new ones: retained keys must prove possession too.
	next := []keyed{old[0], newKey(t, nodeid.Named("e")), newKey(t, nodeid.Named("f")), newKey(t, lastEVM)}
	infos := make([]*types.NodeInfo, len(next))
	for i, k := range next {
		infos[i] = k.info
	}
	succ, err := epochtrust.NewSuccessor(cur, infos)
	require.NoError(t, err)
	root, oldRoot := rootOf("r", 2), rootOf("o", 9)
	root[3].NodeID = lastRoot
	bindings := bindingsFor(root, succ)
	ids := identitiesFor(root, succ, bindings, "")
	// K is the incumbent committee: root members o1..o4 bound to the installed validators a..d
	incumbent := identitiesFor(oldRoot, cur, bindingsFor(oldRoot, cur), "")
	baseHash, err := assignment.AssignmentHash(cur, mustDigest(t, incumbent))
	require.NoError(t, err)
	digest := mustDigest(t, ids)
	return fixture{current: cur, next: next, succ: succ,
		ctx:  assignment.PoPContext{Network: 5, Predecessor: [32]byte{1}, Attempt: 2, Identities: digest},
		root: root, oldRoot: oldRoot, bindings: bindings, ids: ids, auth: authFor(5, bytes.Clone(append([]byte{1}, make([]byte, 31)...)), baseHash, incumbent)}
}

func mustDigest(t *testing.T, ids []assignment.Identity) [32]byte {
	t.Helper()
	d, err := assignment.IdentitiesDigest(ids)
	require.NoError(t, err)
	return d
}

// identitiesFor builds one record per binding, found by node id; payee, exposure and staking id derive from the root node id.
func identitiesFor(root []epochtrust.RootMember, succ *types.PartitionDescriptionRecord, bindings []epochtrust.Binding, payeeTag string) []assignment.Identity {
	byRoot := map[string]epochtrust.RootMember{}
	for _, m := range root {
		byRoot[m.NodeID] = m
	}
	byEVM := map[string]*types.NodeInfo{}
	for _, v := range succ.Validators {
		byEVM[v.NodeID] = v
	}
	sum := func(tag, id string) [32]byte { return sha256.Sum256([]byte(tag + "/" + id)) }
	out := make([]assignment.Identity, 0, len(bindings))
	for _, b := range bindings {
		m, v := byRoot[b.RootNodeID], byEVM[b.EVMNodeID]
		sid, payee, exp := sum("staking", b.RootNodeID), sum("payee"+payeeTag, b.RootNodeID), sum("exposure", b.RootNodeID)
		out = append(out, assignment.Identity{StakingID: sid[:], Generation: 1, RootNodeID: m.NodeID, RootKey: bytes.Clone(m.Key), EVMNodeID: v.NodeID,
			EVMKey: bytes.Clone(v.SigKey), Weight: m.Weight, RawWeight: m.Weight, OperatorPayee: payee[:20], ExposureDigest: exp[:]})
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].StakingID, out[j].StakingID) < 0 })
	return out
}

func authFor(network uint64, baseBody []byte, baseAssignment [32]byte, k []assignment.Identity) *assignment.Authorization {
	exposure, _ := assignment.ExposureCommit(k)
	h := func(tag string) []byte { s := sha256.Sum256([]byte(tag)); return s[:] }
	return &assignment.Authorization{Network: network, Chain: 1, Contracts: h("contracts"), ResultID: h("result"), SnapshotDigest: h("snapshot"),
		BaseRootBodyID: bytes.Clone(baseBody), BaseAssignmentHash: baseAssignment[:], K: k, ExposureDigest: exposure[:], Policies: h("policies")}
}

// rootOf is a four-member root committee; the EVM set of the fixture is the delegated image of it.
func rootOf(prefix string, seed byte) []epochtrust.RootMember {
	out := make([]epochtrust.RootMember, 4)
	for i := range out {
		out[i] = epochtrust.RootMember{NodeID: nodeid.Named(fmt.Sprintf("%s%d", prefix, i+1)), Key: bytes.Repeat([]byte{seed + byte(i)}, 33), Weight: 1}
	}
	return out
}

// bindingsFor pairs the sorted root members with the successor validators in order.
func bindingsFor(root []epochtrust.RootMember, succ *types.PartitionDescriptionRecord) []epochtrust.Binding {
	out := make([]epochtrust.Binding, len(root))
	for i, m := range root {
		out[i] = epochtrust.Binding{RootNodeID: m.NodeID, EVMNodeID: succ.Validators[i].NodeID}
	}
	return out
}

func (f fixture) pops(t *testing.T) []assignment.PoP {
	t.Helper()
	out := make([]assignment.PoP, 0, len(f.succ.Validators))
	for _, v := range f.succ.Validators {
		for _, k := range f.next {
			if k.id == v.NodeID {
				p, err := assignment.SignPoP(k.signer, f.ctx, f.succ, k.id)
				require.NoError(t, err)
				out = append(out, p)
			}
		}
	}
	require.Len(t, out, len(f.succ.Validators))
	return out
}

func (f fixture) verifyCtx(c assignment.Candidate) assignment.VerifyContext {
	d, _ := c.Digest()
	return assignment.VerifyContext{BindingContext: assignment.BindingContext{PoPContext: f.ctx, SuccessorRoot: f.root, Digest: d[:]}, Current: f.current, CurrentRoot: f.oldRoot}
}

func (f fixture) candidate(t *testing.T) assignment.Candidate {
	t.Helper()
	c, err := f.candidateErr(t)
	require.NoError(t, err)
	return c
}

func (f fixture) candidateErr(t *testing.T) (assignment.Candidate, error) {
	t.Helper()
	return assignment.NewCandidate(f.ctx, f.root, f.current, f.succ, f.pops(t), nil, f.bindings,
		assignment.Lifecycle{Kind: assignment.KindPrimary, Identities: f.ids, Authorization: f.auth}, nil)
}

func clonePDR(t *testing.T, p *types.PartitionDescriptionRecord) *types.PartitionDescriptionRecord {
	t.Helper()
	raw, err := types.Cbor.Marshal(p)
	require.NoError(t, err)
	var out types.PartitionDescriptionRecord
	require.NoError(t, types.Cbor.Unmarshal(raw, &out))
	return &out
}

func TestAssignmentHashBindsEachFieldIndependently(t *testing.T) {
	f := newFixture(t)
	base, err := assignment.AssignmentHash(f.succ, f.ctx.Identities)
	require.NoError(t, err)
	mutations := map[string]func(p *types.PartitionDescriptionRecord){
		"network":       func(p *types.PartitionDescriptionRecord) { p.NetworkID++ },
		"partition":     func(p *types.PartitionDescriptionRecord) { p.PartitionID++ },
		"shard":         func(p *types.PartitionDescriptionRecord) { p.ShardID, _ = (types.ShardID{}).Split() },
		"epoch":         func(p *types.PartitionDescriptionRecord) { p.Epoch++ },
		"validator id":  func(p *types.PartitionDescriptionRecord) { p.Validators[1].NodeID = nodeid.Named("zz") },
		"validator key": func(p *types.PartitionDescriptionRecord) { p.Validators[1].SigKey = f.current.Validators[1].SigKey },
		"validator order": func(p *types.PartitionDescriptionRecord) {
			p.Validators[0], p.Validators[1] = p.Validators[1], p.Validators[0]
		},
		"validator count": func(p *types.PartitionDescriptionRecord) { p.Validators = p.Validators[:3] },
		"weight":          func(p *types.PartitionDescriptionRecord) { p.Validators[2].Stake = 2 },
		"config param":    func(p *types.PartitionDescriptionRecord) { p.PartitionParams["chain"] = "2" },
		"genesis param":   func(p *types.PartitionDescriptionRecord) { p.PartitionParams["seal_registry_genesis"] = "h" },
		"t2":              func(p *types.PartitionDescriptionRecord) { p.T2Timeout += time.Second },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			p := clonePDR(t, f.succ)
			mutate(p)
			h, err := assignment.AssignmentHash(p, f.ctx.Identities)
			require.NoError(t, err)
			require.NotEqual(t, base, h)
		})
	}
	// The activation round is not part of the assignment: it is fixed by the commit.
	p := clonePDR(t, f.succ)
	p.EpochStart = 99
	h, err := assignment.AssignmentHash(p, f.ctx.Identities)
	require.NoError(t, err)
	require.Equal(t, base, h)
}

func TestValidateSuccessorIsolatedMutations(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, assignment.ValidateSuccessor(f.current, f.succ))
	cases := []struct {
		name   string
		mutate func(p *types.PartitionDescriptionRecord)
		want   error
	}{
		{"epoch repeats", func(p *types.PartitionDescriptionRecord) { p.Epoch = f.current.Epoch }, epochtrust.ErrEpoch},
		{"epoch skips", func(p *types.PartitionDescriptionRecord) { p.Epoch += 1 }, epochtrust.ErrEpoch},
		{"activation preset", func(p *types.PartitionDescriptionRecord) { p.EpochStart = 4 }, epochtrust.ErrEpoch},
		{"fee or execution setting", func(p *types.PartitionDescriptionRecord) { p.PartitionParams["chain"] = "7" }, assignment.ErrConfig},
		{"genesis commitment", func(p *types.PartitionDescriptionRecord) { p.PartitionParams["seal_registry_genesis"] = "x" }, assignment.ErrConfig},
		{"t2 timeout", func(p *types.PartitionDescriptionRecord) { p.T2Timeout = 9 * time.Second }, assignment.ErrConfig},
		{"unit id length", func(p *types.PartitionDescriptionRecord) { p.UnitIDLen = 128 }, assignment.ErrConfig},
		{"non unit weight", func(p *types.PartitionDescriptionRecord) { p.Validators[0].Stake = 2 }, epochtrust.ErrAssignment},
		{"unordered", func(p *types.PartitionDescriptionRecord) {
			p.Validators[0], p.Validators[1] = p.Validators[1], p.Validators[0]
		}, epochtrust.ErrValidators},
		{"duplicate key", func(p *types.PartitionDescriptionRecord) {
			p.Validators[2].SigKey = bytes.Clone(p.Validators[1].SigKey)
		}, epochtrust.ErrValidators},
		{"duplicate id", func(p *types.PartitionDescriptionRecord) { p.Validators[2].NodeID = p.Validators[1].NodeID }, epochtrust.ErrAssignment},
		{"empty set", func(p *types.PartitionDescriptionRecord) { p.Validators = nil }, epochtrust.ErrValidators},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := clonePDR(t, f.succ)
			tc.mutate(p)
			require.ErrorIs(t, assignment.ValidateSuccessor(f.current, p), tc.want)
		})
	}
	t.Run("set size bound", func(t *testing.T) {
		infos := make([]*types.NodeInfo, 0, epochtrust.MaxValidators+1)
		for i := 0; i <= epochtrust.MaxValidators; i++ {
			infos = append(infos, newKey(t, fmt.Sprintf("v%03d", i)).info)
		}
		require.ErrorIs(t, epochtrust.ValidateSet(infos), epochtrust.ErrValidators)
		require.NoError(t, epochtrust.ValidateSet(infos[:epochtrust.MaxValidators]))
		// §49: the bound is the literal 256 (a native resource ceiling), the B1 guard stays 16
		require.Equal(t, 256, epochtrust.MaxValidators)
		require.Equal(t, 16, assignment.B1MaxValidators)
		require.Len(t, infos, 257)
		require.NoError(t, epochtrust.ValidateSet(infos[:256]))
	})
	t.Run("short key", func(t *testing.T) {
		infos := []*types.NodeInfo{{NodeID: nodeid.Named("a"), SigKey: []byte{2, 3}, Stake: 1}}
		require.ErrorIs(t, epochtrust.ValidateSet(infos), epochtrust.ErrValidators)
	})
}

func TestPoPIsolatedMutations(t *testing.T) {
	f := newFixture(t)
	good := f.pops(t)
	require.NoError(t, assignment.VerifyPoPs(f.ctx, f.succ, good))

	other := newKey(t, "x")
	signFor := func(idx int, ctx assignment.PoPContext, succ *types.PartitionDescriptionRecord, signer abcrypto.Signer) assignment.PoP {
		p, err := assignment.SignPoP(signer, ctx, succ, f.succ.Validators[idx].NodeID)
		require.NoError(t, err)
		p.Key = bytes.Clone(f.succ.Validators[idx].SigKey)
		return p
	}
	withIndex := func(idx int, p assignment.PoP) []assignment.PoP {
		out := append([]assignment.PoP(nil), good...)
		out[idx] = p
		return out
	}
	cases := []struct {
		name string
		pops []assignment.PoP
	}{
		{"missing proof", good[:len(good)-1]},
		{"no proofs", nil},
		{"extra proof", append(append([]assignment.PoP(nil), good...), good[0])},
		{"wrong key signs", withIndex(1, signFor(1, f.ctx, f.succ, other.signer))},
		{"retained key exempt-by-omission", withIndex(0, assignment.PoP{NodeID: good[0].NodeID, Key: good[0].Key, Signature: make([]byte, 65)})},
		{"wrong network", withIndex(1, signFor(1, assignment.PoPContext{Network: 6, Predecessor: f.ctx.Predecessor, Attempt: f.ctx.Attempt}, f.succ, f.next[1].signer))},
		{"wrong predecessor", withIndex(1, signFor(1, assignment.PoPContext{Network: 5, Predecessor: [32]byte{2}, Attempt: f.ctx.Attempt}, f.succ, f.next[1].signer))},
		{"replayed attempt", withIndex(1, signFor(1, assignment.PoPContext{Network: 5, Predecessor: f.ctx.Predecessor, Attempt: 1}, f.succ, f.next[1].signer))},
		{"reordered", func() []assignment.PoP {
			o := append([]assignment.PoP(nil), good...)
			o[1], o[2] = o[2], o[1]
			return o
		}()},
		{"other node id", func() []assignment.PoP { p := good[1]; p.NodeID = nodeid.Named("zz"); return withIndex(1, p) }()},
		{"short signature", func() []assignment.PoP { p := good[1]; p.Signature = p.Signature[:64]; return withIndex(1, p) }()},
		{"flipped recovery byte", func() []assignment.PoP {
			p := good[1]
			p.Signature = bytes.Clone(p.Signature)
			p.Signature[64] ^= 1
			return withIndex(1, p)
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, assignment.VerifyPoPs(f.ctx, f.succ, tc.pops), assignment.ErrPoP)
		})
	}
	t.Run("signed for another assignment", func(t *testing.T) {
		alt := clonePDR(t, f.succ)
		alt.Validators = alt.Validators[:3]
		p, err := assignment.SignPoP(f.next[1].signer, f.ctx, alt, nodeid.Named("e"))
		require.NoError(t, err)
		require.ErrorIs(t, assignment.VerifyPoPs(f.ctx, f.succ, withIndex(1, p)), assignment.ErrPoP)
	})
}

func TestCandidateRoundTripAndCanonical(t *testing.T) {
	f := newFixture(t)
	c := f.candidate(t)
	raw, err := c.Encode()
	require.NoError(t, err)
	d1, err := c.Digest()
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(raw), d1)
	got, succ, err := assignment.Verify(raw, f.verifyCtx(c))
	require.NoError(t, err)
	require.Equal(t, c.OldShardEpoch, got.OldShardEpoch)
	require.EqualValues(t, f.current.Epoch+1, succ.Epoch)

	for name, mutate := range map[string]func([]byte) []byte{
		"trailing byte": func(b []byte) []byte { return append(bytes.Clone(b), 0) },
		"truncated":     func(b []byte) []byte { return bytes.Clone(b[:len(b)-1]) },
		"empty":         func([]byte) []byte { return nil },
		"oversized":     func([]byte) []byte { return make([]byte, assignment.MaxCandidateBytes+1) },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := assignment.DecodeCandidate(mutate(raw))
			require.ErrorIs(t, err, assignment.ErrCandidate)
		})
	}
}

// On a chain of protocol revision 4, a candidate that is correct in everything else is refused when a root member or an EVM validator has a node
// ID that no node can install. A chain of an older tuple keeps its rule (#1511 final review B1).
func TestCandidateNodeIDsAreCanonicalPeerIDs(t *testing.T) {
	verify := func(f fixture, derived bool) error {
		c, err := f.candidateErr(t)
		if err != nil {
			return err
		}
		raw, err := c.Encode()
		require.NoError(t, err)
		ctx := f.verifyCtx(c)
		ctx.Derived = derived
		_, _, err = assignment.Verify(raw, ctx)
		return err
	}
	for _, derived := range []bool{true, false} {
		require.NoError(t, verify(newFixture(t), derived))
		// both texts sort last, as the fixture's do
		for _, f := range []fixture{newFixtureWith(t, "n1", nodeid.Named("g")), newFixtureWith(t, nodeid.Named("r4"), "n1")} {
			if derived {
				require.ErrorIs(t, verify(f, derived), epochtrust.ErrNodeID)
			} else {
				require.NoError(t, verify(f, derived))
			}
		}
	}
}
func TestCandidateVerifyContextIsolatedMutations(t *testing.T) {
	f := newFixture(t)
	c := f.candidate(t)
	raw, err := c.Encode()
	require.NoError(t, err)
	digest := func(b []byte) []byte { d := sha256.Sum256(b); return d[:] }

	rebuild := func(mutate func(c *assignment.Candidate)) ([]byte, assignment.VerifyContext) {
		m := c
		m.RootMembers = append([]epochtrust.RootMember(nil), c.RootMembers...)
		mutate(&m)
		b, err := m.Encode()
		require.NoError(t, err)
		v := f.verifyCtx(m)
		v.Digest = digest(b)
		return b, v
	}
	cases := []struct {
		name   string
		mutate func(c *assignment.Candidate)
		ctx    func(v *assignment.VerifyContext)
		want   error
		reason string
	}{
		{"network", func(c *assignment.Candidate) { c.Network = 6 }, nil, handoffstate.ErrCandidateContext, "network"},
		{"predecessor", func(c *assignment.Candidate) { c.Predecessor = bytes.Repeat([]byte{7}, 32) }, nil, handoffstate.ErrCandidateContext, "predecessor"},
		{"attempt", func(c *assignment.Candidate) { c.Attempt++ }, nil, handoffstate.ErrCandidateContext, "attempt"},
		{"old shard epoch", func(c *assignment.Candidate) { c.OldShardEpoch++ }, nil, handoffstate.ErrCandidateContext, "installed assignment epoch"},
		{"old active hash", func(c *assignment.Candidate) { c.OldActiveHash = bytes.Repeat([]byte{7}, 32) }, nil, handoffstate.ErrCandidateContext, "installed assignment hash"},
		{"root members differ from body", func(c *assignment.Candidate) { c.RootMembers[0].NodeID = nodeid.Named("r9") }, nil, handoffstate.ErrCandidateContext, "successor root members"},
		{"supersession shape", func(c *assignment.Candidate) {
			c.Supersedes = &assignment.Supersession{SupersededH: make([]byte, 31)}
		}, nil, handoffstate.ErrCandidateContext, "supersession shape"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, v := raw, f.verifyCtx(c)
			if tc.mutate != nil {
				b, v = rebuild(tc.mutate)
			}
			if tc.ctx != nil {
				tc.ctx(&v)
			}
			_, _, err := assignment.Verify(b, v)
			require.ErrorIs(t, err, tc.want)
			require.ErrorContains(t, err, tc.reason)
		})
	}
	t.Run("digest mismatch", func(t *testing.T) {
		v := f.verifyCtx(c)
		v.Digest = bytes.Repeat([]byte{1}, 32)
		_, _, err := assignment.Verify(raw, v)
		require.ErrorIs(t, err, handoffstate.ErrCandidateContext)
		require.ErrorContains(t, err, "candidate digest")
	})
	t.Run("a coupled committee change verifies", func(t *testing.T) {
		_, _, err := assignment.Verify(raw, f.verifyCtx(c))
		require.NoError(t, err)
	})
	t.Run("a root member without its EVM binding is refused", func(t *testing.T) {
		grown := append(append([]epochtrust.RootMember(nil), f.root...), epochtrust.RootMember{NodeID: nodeid.Named("r5"), Key: bytes.Repeat([]byte{9}, 33), Weight: 1})
		b, v := rebuild(func(c *assignment.Candidate) { c.RootMembers = grown })
		v.SuccessorRoot = grown
		_, _, err := assignment.Verify(b, v)
		require.ErrorIs(t, err, epochtrust.ErrCoupling)
	})
	t.Run("coupling is one-to-one, equal weight and distinct keys", func(t *testing.T) {
		for name, mutate := range map[string]func(c *assignment.Candidate){
			"missing binding":   func(c *assignment.Candidate) { c.Bindings = c.Bindings[:3] },
			"duplicate evm id":  func(c *assignment.Candidate) { c.Bindings[1].EVMNodeID = c.Bindings[0].EVMNodeID },
			"unknown evm id":    func(c *assignment.Candidate) { c.Bindings[0].EVMNodeID = "nobody" },
			"unknown root id":   func(c *assignment.Candidate) { c.Bindings[0].RootNodeID = nodeid.Named("r0") },
			"unsorted bindings": func(c *assignment.Candidate) { c.Bindings[0], c.Bindings[1] = c.Bindings[1], c.Bindings[0] },
			"shared key":        func(c *assignment.Candidate) { c.RootMembers[0].Key = f.succ.Validators[0].SigKey },
			"weight differs":    func(c *assignment.Candidate) { c.RootMembers[0].Weight = 2 },
		} {
			t.Run(name, func(t *testing.T) {
				b, v := rebuild(func(c *assignment.Candidate) {
					c.Bindings = append([]epochtrust.Binding(nil), c.Bindings...)
					mutate(c)
				})
				v.SuccessorRoot = nil
				d := sha256.Sum256(b)
				dec, _ := assignment.DecodeCandidate(b)
				v.SuccessorRoot = dec.RootMembers
				v.Digest = d[:]
				_, _, err := assignment.Verify(b, v)
				require.ErrorIs(t, err, epochtrust.ErrCoupling)
			})
		}
	})
	t.Run("an EVM-only change is refused, a configuration-only boundary is not", func(t *testing.T) {
		v := f.verifyCtx(c)
		v.CurrentRoot = f.root // the committee does not change, the EVM validators do
		_, _, err := assignment.Verify(raw, v)
		require.ErrorIs(t, err, assignment.ErrEVMOnly)
		// the same committee listed in another order is still the unchanged committee (the refusal compares sets)
		require.Greater(t, len(f.root), 1)
		v.CurrentRoot = slices.Clone(f.root)
		slices.Reverse(v.CurrentRoot)
		require.NotEqual(t, f.root, v.CurrentRoot)
		_, _, err = assignment.Verify(raw, v)
		require.ErrorIs(t, err, assignment.ErrEVMOnly)
		// Same committee and same EVM validators at the next epoch (a configuration-only boundary) is allowed.
		current := clonePDR(t, f.succ)
		current.Epoch, current.EpochStart = f.succ.Epoch-1, 11
		cc, err := assignment.NewCandidate(f.ctx, f.root, current, f.succ, f.pops(t), nil, f.bindings,
			assignment.Lifecycle{Kind: assignment.KindPrimary, Identities: f.ids, Authorization: f.auth}, nil)
		require.NoError(t, err)
		require.NoError(t, assignment.VerifyInstalled(cc, f.succ, current, f.root))
	})
	t.Run("successor config drift", func(t *testing.T) {
		p := clonePDR(t, f.succ)
		p.PartitionParams["chain"] = "9"
		raw2, err := types.Cbor.Marshal(p)
		require.NoError(t, err)
		// Re-sign so only the installed-configuration relation can reject it.
		drift := f
		drift.succ = p
		b, v := rebuild(func(c *assignment.Candidate) { c.Assignment, c.PoPs = raw2, drift.pops(t) })
		_, _, err = assignment.Verify(b, v)
		require.ErrorIs(t, err, assignment.ErrConfig)
	})
	t.Run("pop covers a different assignment", func(t *testing.T) {
		// Candidate carries a valid successor, but its proofs were signed for
		// another one, so only the PoP check can reject it.
		alt := clonePDR(t, f.succ)
		alt.Validators = alt.Validators[:3]
		altCtx := f
		altCtx.succ = alt
		other := altCtx.pops(t)
		b, v := rebuild(func(c *assignment.Candidate) { c.PoPs = append(other, other[0]) })
		_, _, err := assignment.Verify(b, v)
		require.ErrorIs(t, err, assignment.ErrPoP)
	})
}

// A coupled chain has the registry, which imports at most 16 members; any other chain has only the native bound. Revision 4 holds it at the Freeze.
func TestACoupledChainHoldsTheRegistrysMemberCeiling(t *testing.T) {
	for _, coupled := range []bool{true, false} {
		current, _ := currentPDR(t)
		if coupled {
			current.PartitionParams[epochtrust.CouplingParam] = "true"
		}
		old, err := epochtrust.PDRHash(current)
		require.NoError(t, err)
		var infos []*types.NodeInfo
		var root []epochtrust.RootMember
		for i := range assignment.B1MaxValidators + 1 {
			infos = append(infos, newKey(t, nodeid.Named(fmt.Sprintf("v%02d", i))).info)
			root = append(root, epochtrust.RootMember{NodeID: nodeid.Named(fmt.Sprintf("r%02d", i)), Key: bytes.Repeat([]byte{byte(i + 1)}, 33), Weight: 1})
		}
		for _, n := range []int{assignment.B1MaxValidators, assignment.B1MaxValidators + 1} {
			succ, err := epochtrust.NewSuccessor(current, infos[:n])
			require.NoError(t, err)
			c := assignment.Candidate{RootMembers: root[:n], OldShardEpoch: current.Epoch, OldActiveHash: old[:]}
			require.NoError(t, assignment.VerifyInstalled(c, succ, current, nil))
			err = assignment.CheckMemberCeiling(c, current)
			if coupled && n > assignment.B1MaxValidators {
				require.ErrorIs(t, err, assignment.ErrMemberCeiling)
				continue
			}
			require.NoError(t, err)
		}
	}
}

func TestChainCommitBindsBaseAndOrder(t *testing.T) {
	a, b := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	base := bytes.Repeat([]byte{3}, 32)
	c, err := handoffstate.ChainCommit(1, 1, base, [][]byte{a, b})
	require.NoError(t, err)
	for name, args := range map[string]struct {
		root, shard uint64
		active      []byte
		steps       [][]byte
	}{
		"root epoch":  {2, 1, base, [][]byte{a, b}},
		"shard epoch": {1, 2, base, [][]byte{a, b}},
		"base hash":   {1, 1, bytes.Repeat([]byte{4}, 32), [][]byte{a, b}},
		"order":       {1, 1, base, [][]byte{b, a}},
		"truncated":   {1, 1, base, [][]byte{a}},
	} {
		got, err := handoffstate.ChainCommit(args.root, args.shard, args.active, args.steps)
		require.NoError(t, err, name)
		require.NotEqual(t, c, got, name)
	}
	_, err = handoffstate.ChainCommit(1, 1, base, nil)
	require.ErrorIs(t, err, handoffstate.ErrCandidateContext)
	_, err = handoffstate.ChainCommit(1, 1, base, [][]byte{{1}})
	require.ErrorIs(t, err, handoffstate.ErrCandidateContext)
}

func TestActivateSetsOnlyTheActivationRound(t *testing.T) {
	f := newFixture(t)
	act, err := epochtrust.Activate(f.succ, 42)
	require.NoError(t, err)
	require.EqualValues(t, 42, act.EpochStart)
	want, err := assignment.AssignmentHash(f.succ, f.ctx.Identities)
	require.NoError(t, err)
	got, err := assignment.AssignmentHash(act, f.ctx.Identities)
	require.NoError(t, err)
	require.Equal(t, want, got)
	_, err = epochtrust.Activate(act, 43)
	require.ErrorIs(t, err, epochtrust.ErrAssignment)
	_, err = epochtrust.Activate(f.succ, 0)
	require.ErrorIs(t, err, epochtrust.ErrAssignment)
	full0, _ := epochtrust.PDRHash(f.succ)
	full1, _ := epochtrust.PDRHash(act)
	require.NotEqual(t, full0, full1, "the full configuration hash a certificate commits to includes the activation round")
}

// Shard nodes following handoffs derive the configuration hash the root certifies after an assignment step from the
// candidate alone: the successor with the committed activation round, hashed in full.
func TestActivatedFromPreimageDerivesTheCertifiedConfigurationHash(t *testing.T) {
	f := newFixture(t)
	c := f.candidate(t)
	raw, err := c.Encode()
	require.NoError(t, err)
	_, activated, err := assignment.ActivatedFromPreimage(raw, 40)
	require.NoError(t, err)
	require.Equal(t, f.succ.Epoch, activated.Epoch)
	require.Equal(t, uint64(40), activated.EpochStart)
	want, err := epochtrust.Activate(f.succ, 40)
	require.NoError(t, err)
	wantHash, err := want.Hash(crypto.SHA256)
	require.NoError(t, err)
	gotHash, err := activated.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, wantHash, gotHash)
	currentHash, err := f.current.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.NotEqual(t, currentHash, gotHash, "the follower's expected hash really changes at an assignment step")
	_, other, err := assignment.ActivatedFromPreimage(raw, 41)
	require.NoError(t, err)
	otherHash, err := other.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.NotEqual(t, gotHash, otherHash, "the activation round is part of the certified hash")
	_, _, err = assignment.ActivatedFromPreimage([]byte("garbage"), 40)
	require.Error(t, err)
}
