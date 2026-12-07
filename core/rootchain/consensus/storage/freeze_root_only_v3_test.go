package storage

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// rootOnlyRules is a V3FreezeRules that reports a fixed committee for any body.
type rootOnlyRules struct {
	members []trust.RootMember
	derived bool
}

func (r rootOnlyRules) Derived() bool { return r.derived }
func (r rootOnlyRules) VerifyBody([]byte) (V3Body, error) {
	return V3Body{Members: r.members, Operator: [32]byte(bytes.Repeat([]byte{5}, 32))}, nil // the companion's candidate below
}
func (rootOnlyRules) Prior(uint64, uint64, uint64, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (rootOnlyRules) VerifyCandidate([]byte, []byte, uint64, []byte) error        { return nil }
func (rootOnlyRules) VerifyReceipts([]byte, []byte, []byte, uint64, []byte) error { return nil }

// A root-only handoff through the Q3 flow (no EVM assignment, an empty candidate preimage) carries a VERSION-3 body. On a chain that requires coupling the
// freeze admission must read that body's committee as a V3 body: the same committee passes, a changed committee is an uncoupled change.
func TestARootOnlyV3FreezeIsJudgedOnItsV3BodyOnACouplingChain(t *testing.T) {
	committee := []trust.RootMember{{NodeID: "a", Key: []byte{1}, Weight: 1}, {NodeID: "b", Key: []byte{2}, Weight: 1}, {NodeID: "c", Key: []byte{3}, Weight: 1}}
	companion, err := FreezeV3Authorization{Version: freezeV3Version, Body: []byte("v3 body"), Parent: bytes.Repeat([]byte{4}, 32), Candidate: bytes.Repeat([]byte{5}, 32),
		Receipts: []byte("receipts"), Signatures: map[string]hex.Bytes{"a": {1}}}.Bytes()
	require.NoError(t, err)
	installed := &types.PartitionDescriptionRecord{PartitionParams: map[string]string{trust.CouplingParam: "true"}}
	steady := &ShardInfo{IR: &types.InputRecord{Epoch: 3}, TR: certification.TechnicalRecord{Epoch: 3}}
	verify := func(si *ShardInfo, rules V3FreezeRules) error {
		return verifyFreezeAssignment(companion, si, installed, nil, committee, nil, nil, nil, rules)
	}

	require.NoError(t, verify(steady, rootOnlyRules{members: committee}), "the same committee in a V3 body is admitted")

	changed := append(append([]trust.RootMember(nil), committee[:2]...), trust.RootMember{NodeID: "d", Key: []byte{9}, Weight: 1})
	require.ErrorIs(t, verify(steady, rootOnlyRules{members: changed}), trust.ErrCoupling, "a changed committee is an uncoupled change")

	reweighted := append([]trust.RootMember(nil), committee...)
	reweighted[0].Weight = 5
	require.ErrorIs(t, verify(steady, rootOnlyRules{members: reweighted}), trust.ErrCoupling, "new weights without a new EVM assignment are an uncoupled change")

	require.ErrorIs(t, verify(steady, nil), ErrFreezeV3Disabled, "a V3 companion without V3 rules is refused by name")

	pending := &ShardInfo{IR: &types.InputRecord{Epoch: 3}, TR: certification.TechnicalRecord{Epoch: 4}}
	require.ErrorIs(t, verify(pending, rootOnlyRules{members: committee}), ErrAssignmentAckPending, "an unacknowledged assignment still blocks it")

	delete(installed.PartitionParams, trust.CouplingParam)
	require.NoError(t, verify(steady, rootOnlyRules{members: changed}), "revision 3 allows an uncoupled change when coupling is optional")
	require.NoError(t, verify(steady, rootOnlyRules{members: committee, derived: true}), "revision 4 allows the installed committee to continue")
	require.ErrorIs(t, verify(steady, rootOnlyRules{members: changed, derived: true}), trust.ErrStandingConsent)
	require.ErrorIs(t, verify(steady, rootOnlyRules{members: reweighted, derived: true}), trust.ErrStandingConsent)
}
