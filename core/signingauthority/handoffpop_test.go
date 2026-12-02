package signingauthority

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

func popFixture(t *testing.T) (*Authority, HandoffPoPRequest, []byte) {
	t.Helper()
	f := newFixture(t, 1)
	a, err := New(f.enroll, trustStub{tb: f.tb})
	require.NoError(t, err)
	pub, err := a.SigningPublicKey()
	require.NoError(t, err)
	succ := &types.PartitionDescriptionRecord{Version: 1, NetworkID: testNetworkID, PartitionID: testPartitionID, PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 2500000000,
		Epoch: shardEpoch + 1, Validators: []*types.NodeInfo{{NodeID: testNodeID, SigKey: pub, Stake: 1}}}
	req := HandoffPoPRequest{Domain: assignment.PoPDomain, NodeID: testNodeID, Successor: succ,
		Context: assignment.PoPContext{Network: uint64(testNetworkID), Attempt: 2, Predecessor: [32]byte{1}}}
	return a, req, pub
}

// The proof the authority signs is exactly the one a handoff verifies: the same message, for the authority's own key.
func TestHandoffPoPVerifiesInTheHandoff(t *testing.T) {
	a, req, pub := popFixture(t)
	pop, err := a.SignHandoffPoP(req)
	require.NoError(t, err)
	require.Equal(t, testNodeID, pop.NodeID)
	require.Equal(t, pub, []byte(pop.Key))
	require.NoError(t, assignment.VerifyPoPs(req.Context, req.Successor, []assignment.PoP{pop}), "the handoff accepts the authority's proof")
	// Bound to its context: the same proof does not verify for another attempt, predecessor or frozen parent.
	for name, mutate := range map[string]func(*assignment.PoPContext){
		"attempt":     func(c *assignment.PoPContext) { c.Attempt++ },
		"predecessor": func(c *assignment.PoPContext) { c.Predecessor = [32]byte{9} },
	} {
		other := req.Context
		mutate(&other)
		require.ErrorIs(t, assignment.VerifyPoPs(other, req.Successor, []assignment.PoP{pop}), assignment.ErrPoP, name)
	}
	// It signs no certification round: the signing record is untouched.
	require.False(t, a.Status().HasReservation)
}

// A weighted rotation out of a unit epoch asks the authority to sign a proof for weights the unit rule refuses; the bounded weights are
// accepted and the proof verifies, and a weight outside the bound is still refused.
func TestHandoffPoPSignsBoundedWeights(t *testing.T) {
	a, req, _ := popFixture(t)
	req.Successor.Validators[0].Stake = 6
	pop, err := a.SignHandoffPoP(req)
	require.NoError(t, err)
	require.NoError(t, assignment.VerifyPoPs(req.Context, req.Successor, []assignment.PoP{pop}))

	for name, stake := range map[string]uint64{"zero": 0, "above the member bound": 1 << 62} {
		a, req, _ := popFixture(t)
		req.Successor.Validators[0].Stake = stake
		_, err := a.SignHandoffPoP(req)
		require.ErrorIs(t, err, ErrContextMismatch, name)
	}
}

func TestHandoffPoPRefusesAWrongDomain(t *testing.T) {
	a, req, _ := popFixture(t)
	for _, domain := range []string{"", "UNICITY_H3_EVM_ASSIGNMENT", "UNICITY_H3_EVM_ASSIGNMENT_POP ", "certification", "UNICITY_H3_EVM_ASSIGNMENT_POP\x00"} {
		req.Domain = domain
		_, err := a.SignHandoffPoP(req)
		require.ErrorIs(t, err, ErrPoPDomain, "domain %q", domain)
	}
}

// Each context check refuses on its own, with the sentinel the contract names.
func TestHandoffPoPRefusesAWrongContext(t *testing.T) {
	cases := map[string]func(*HandoffPoPRequest, []byte){
		"another node":           func(r *HandoffPoPRequest, _ []byte) { r.NodeID = "someone-else" },
		"another network (ctx)":  func(r *HandoffPoPRequest, _ []byte) { r.Context.Network++ },
		"another network (succ)": func(r *HandoffPoPRequest, _ []byte) { r.Successor.NetworkID++ },
		"another partition":      func(r *HandoffPoPRequest, _ []byte) { r.Successor.PartitionID++ },
		"another shard":          func(r *HandoffPoPRequest, _ []byte) { r.Successor.ShardID, _ = (types.ShardID{}).Split() },
		"no predecessor":         func(r *HandoffPoPRequest, _ []byte) { r.Context.Predecessor = [32]byte{} },
		"no successor":           func(r *HandoffPoPRequest, _ []byte) { r.Successor = nil },
		"the successor names another key": func(r *HandoffPoPRequest, _ []byte) {
			other, err := New(Enrollment{AuthorityID: "x", NodeID: "x", NetworkID: testNetworkID, PartitionID: testPartitionID, RootEpoch: PinRootEpoch(rootEpoch), Profile: ProfileLegacyBCRv1}, trustStub{})
			if err == nil {
				k, _ := other.SigningPublicKey()
				r.Successor.Validators[0].SigKey = k
			}
		},
		"the successor omits this node": func(r *HandoffPoPRequest, _ []byte) { r.Successor.Validators[0].NodeID = "not-this-node" },
		"an invalid assignment":         func(r *HandoffPoPRequest, _ []byte) { r.Successor.Validators[0].Stake = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a, req, pub := popFixture(t)
			mutate(&req, pub)
			_, err := a.SignHandoffPoP(req)
			require.ErrorIs(t, err, ErrContextMismatch)
		})
	}
	t.Run("a faulted authority signs nothing", func(t *testing.T) {
		a, req, _ := popFixture(t)
		a.MarkUntrusted("an operator saw something this authority cannot see")
		_, err := a.SignHandoffPoP(req)
		require.ErrorIs(t, err, ErrStateUntrusted, "a latched fault refuses the possession proof like any other signature")
		require.NotErrorIs(t, err, ErrContextMismatch)
	})
	t.Run("a successor epoch below the enrolled one is refused", func(t *testing.T) {
		a, req, _ := popFixture(t)
		req.Successor.Epoch = shardEpoch - 1
		_, err := a.SignHandoffPoP(req)
		require.ErrorIs(t, err, ErrContextMismatch)
	})
	t.Run("a closed authority has no key to sign with", func(t *testing.T) {
		a, req, _ := popFixture(t)
		a.Close()
		_, err := a.SignHandoffPoP(req)
		require.ErrorIs(t, err, ErrKeyLost)
	})
	t.Run("a joining validator's pending authority proves for its enrolled epoch", func(t *testing.T) {
		f := newFixture(t, 1)
		pending := f.enroll
		pending.ShardConfHash = nil
		pending.ShardEpoch = shardEpoch + 1
		a, err := New(pending, trustStub{tb: f.tb})
		require.NoError(t, err)
		pub, err := a.SigningPublicKey()
		require.NoError(t, err)
		succ := &types.PartitionDescriptionRecord{Version: 1, NetworkID: testNetworkID, PartitionID: testPartitionID, PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256, T2Timeout: 2500000000,
			Epoch: shardEpoch + 1, Validators: []*types.NodeInfo{{NodeID: testNodeID, SigKey: pub, Stake: 1}}}
		req := HandoffPoPRequest{Domain: assignment.PoPDomain, NodeID: testNodeID, Successor: succ,
			Context: assignment.PoPContext{Network: uint64(testNetworkID), Predecessor: [32]byte{1}}}
		pop, err := a.SignHandoffPoP(req)
		require.NoError(t, err)
		require.NoError(t, assignment.VerifyPoPs(req.Context, succ, []assignment.PoP{pop}))
	})
}

// The successor shard epochs a proof may name for an authority enrolled at shard epoch E: E itself (a joiner's pending enrollment, the
// rule before this bound existed and kept), E+1 (the next handoff) up to E+handoff.MaxSupersessionSpan (a supersession of an
// unacknowledged chain: the successor follows the latest installed technical record). Nothing below E and nothing further ahead: a
// proof is a forward commitment, so a compromised operator channel cannot pre-sign far-future proofs.
func TestHandoffPoPSuccessorEpochRange(t *testing.T) {
	span := handoff.MaxSupersessionSpan
	for name, tc := range map[string]struct {
		epoch  uint64
		accept bool
	}{
		"the enrolled epoch itself (pending joiner)": {shardEpoch, true},
		"the next epoch":               {shardEpoch + 1, true},
		"two ahead (a supersession)":   {shardEpoch + 2, true},
		"exactly the span ahead":       {shardEpoch + span, true},
		"one past the span":            {shardEpoch + span + 1, false},
		"far in the future":            {shardEpoch + 1_000_000, false},
		"one below the enrolled epoch": {shardEpoch - 1, false},
		"epoch zero":                   {0, false},
	} {
		t.Run(name, func(t *testing.T) {
			a, req, _ := popFixture(t)
			req.Successor.Epoch = tc.epoch
			pop, err := a.SignHandoffPoP(req)
			if tc.accept {
				require.NoError(t, err)
				require.NoError(t, assignment.VerifyPoPs(req.Context, req.Successor, []assignment.PoP{pop}))
				return
			}
			require.ErrorIs(t, err, ErrContextMismatch)
		})
	}
	t.Run("an enrolled epoch near the top of the range cannot overflow the bound", func(t *testing.T) {
		a, req, _ := popFixture(t)
		a.enroll.ShardEpoch = ^uint64(0) - 1
		req.Successor.Epoch = 3
		_, err := a.SignHandoffPoP(req)
		require.ErrorIs(t, err, ErrContextMismatch)
	})
}
