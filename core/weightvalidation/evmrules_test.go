package weightvalidation

import (
	"bytes"
	"crypto/sha256"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// coupledWorld is a successor EVM assignment of weights `weights`, its coupled root committee of the same weights, the
// possession proofs and the installed assignment it replaces.
type coupledWorld struct {
	current  *types.PartitionDescriptionRecord
	succ     *types.PartitionDescriptionRecord
	root     []trust.RootMember
	bindings []trust.Binding
	pops     []assignment.PoP
	pop      assignment.PoPContext
	ids      []assignment.Identity
	auth     *assignment.Authorization
}

func (w *coupledWorld) lifecycle() assignment.Lifecycle { return identityfix.Primary(w.ids, w.auth) }

func newCoupledWorld(t *testing.T, weights ...uint64) *coupledWorld {
	t.Helper()
	key := func() (abcrypto.Signer, []byte) {
		s, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		v, err := s.Verifier()
		require.NoError(t, err)
		pub, err := v.MarshalPublicKey()
		require.NoError(t, err)
		return s, pub
	}
	var infos []*types.NodeInfo
	signers := map[string]abcrypto.Signer{}
	for i := 0; i < 4; i++ {
		s, pub := key()
		id := nodeid.Named(string(rune('a' + i)))
		infos = append(infos, &types.NodeInfo{NodeID: id, SigKey: pub, Stake: 1})
		signers[id] = s
	}
	current := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256,
		T2Timeout: 5 * time.Second, Epoch: 0, EpochStart: 1, PartitionParams: map[string]string{"seal_registry_genesis": "g"}, Validators: infos}
	w := &coupledWorld{current: current, pop: assignment.PoPContext{Network: 5, Predecessor: sha256.Sum256([]byte("p")), Attempt: 1}}
	var next []*types.NodeInfo
	for i, weight := range weights {
		s, pub := key()
		name := string(rune('w' + i))
		id := nodeid.Named(name)
		next = append(next, &types.NodeInfo{NodeID: id, SigKey: pub, Stake: weight})
		signers[id] = s
		w.root = append(w.root, trust.RootMember{NodeID: nodeid.Named("r" + name), Key: bytes.Repeat([]byte{byte(40 + i)}, 33), Weight: weight})
		w.bindings = append(w.bindings, trust.Binding{RootNodeID: nodeid.Named("r" + name), EVMNodeID: id})
	}
	sort.Slice(w.bindings, func(i, j int) bool { return w.bindings[i].RootNodeID < w.bindings[j].RootNodeID })
	succ, err := trust.NewSuccessor(current, next)
	require.NoError(t, err)
	w.succ = succ
	w.ids = identityfix.Identities(w.root, succ, w.bindings)
	digest, err := assignment.IdentitiesDigest(w.ids)
	require.NoError(t, err)
	w.pop.Identities = digest
	var oldRoot []trust.RootMember
	var oldBindings []trust.Binding
	for i, v := range current.Validators {
		oldRoot = append(oldRoot, trust.RootMember{NodeID: nodeid.Named("o" + nodeid.Name(v.NodeID)), Key: bytes.Repeat([]byte{byte(80 + i)}, 33), Weight: 1})
		oldBindings = append(oldBindings, trust.Binding{RootNodeID: nodeid.Named("o" + nodeid.Name(v.NodeID)), EVMNodeID: v.NodeID})
	}
	incumbent := identityfix.Identities(oldRoot, current, oldBindings)
	incDigest, err := assignment.IdentitiesDigest(incumbent)
	require.NoError(t, err)
	baseHash, err := assignment.AssignmentHash(current, incDigest)
	require.NoError(t, err)
	w.auth = identityfix.Authorization(5, w.pop.Predecessor[:], baseHash, incumbent)
	for _, v := range succ.Validators {
		pop, err := assignment.SignPoP(signers[v.NodeID], w.pop, succ, v.NodeID)
		require.NoError(t, err)
		w.pops = append(w.pops, pop)
	}
	return w
}

func (w *coupledWorld) candidate(r trust.Rules) (assignment.Candidate, error) {
	return assignment.NewCandidateWith(r, w.pop, w.root, w.current, w.succ, w.pops, nil, w.bindings, w.lifecycle(), nil)
}

// A coupled successor with mirrored weights is a candidate only under the weighted rules; the unit rules (the default of every
// existing caller, and the aggregator's always) refuse every weight. Each refusal differs from the control in one thing.
func TestWeightedRulesAdmitAMirroredAssignmentAndUnitRulesDoNot(t *testing.T) {
	w := newCoupledWorld(t, 6, 1, 1, 1)
	c, err := w.candidate(EVMRules(ModeWeighted))
	require.NoError(t, err, "acceptance control")

	_, err = w.candidate(trust.UnitRules)
	require.ErrorIs(t, err, trust.ErrAssignment, "the unit rules refuse a weight of 6")
	_, err = assignment.NewCandidate(w.pop, w.root, w.current, w.succ, w.pops, nil, w.bindings, w.lifecycle(), nil)
	require.ErrorIs(t, err, trust.ErrAssignment, "the unit entry point is unchanged")

	raw, err := c.Encode()
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	ctx := assignment.BindingContext{PoPContext: w.pop, SuccessorRoot: w.root, Digest: digest[:], ControlPartition: handoffstate.D4ControlPartition}
	_, _, err = assignment.VerifyBinding(raw, ctx)
	require.ErrorIs(t, err, trust.ErrAssignment, "the binding context defaults to the unit rules")
	ctx.Rules = EVMRules(ModeWeighted)
	_, succ, err := assignment.VerifyBinding(raw, ctx)
	require.NoError(t, err)
	require.NoError(t, assignment.VerifyInstalledWith(EVMRules(ModeWeighted), c, succ, w.current, nil))
	require.ErrorIs(t, assignment.VerifyInstalled(c, succ, w.current, nil), trust.ErrAssignment)
	require.ErrorIs(t, assignment.ValidateAssignmentWith(trust.UnitRules, succ), trust.ErrAssignment)
	require.NoError(t, assignment.ValidateAssignmentWith(EVMRules(ModeWeighted), succ))
	require.NoError(t, assignment.ValidateSuccessorWith(EVMRules(ModeWeighted), w.current, succ))

	t.Run("a unit successor is a weighted candidate too", func(t *testing.T) {
		_, err := newCoupledWorld(t, 1, 1, 1, 1).candidate(EVMRules(ModeWeighted))
		require.NoError(t, err)
	})
	for name, tc := range map[string]struct {
		weights []uint64
		want    error
	}{
		"a zero weight":          {[]uint64{6, 1, 1, 0}, ErrWeight},
		"a weight above the cap": {[]uint64{trust.MaxMemberWeight + 1, 1, 1, 1}, ErrWeight},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newCoupledWorld(t, tc.weights...).candidate(EVMRules(ModeWeighted))
			require.ErrorIs(t, err, tc.want)
		})
	}
	t.Run("the coupling still binds every weight to its root member", func(t *testing.T) {
		bent := newCoupledWorld(t, 6, 1, 1, 1)
		bent.root[0].Weight = 5
		_, err := bent.candidate(EVMRules(ModeWeighted))
		require.ErrorIs(t, err, trust.ErrCoupling, "weights are admitted, a mismatch with the root committee is not")
	})
	t.Run("a unit EVM mode is the unit rules", func(t *testing.T) {
		_, err := w.candidate(EVMRules(ModeUnit))
		require.ErrorIs(t, err, trust.ErrAssignment)
	})
}
