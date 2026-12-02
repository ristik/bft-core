package assignmentbundle

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/internal/testutils/handoffbundle"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The validator set an assignment bundle installs is the activated successor's; a root-only bundle carries none.
func TestAssignmentValidatorsAreTheActivatedSuccessorsOrNoneForARootOnlyBundle(t *testing.T) {
	succ := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256, Epoch: 3,
		Validators: []*types.NodeInfo{{NodeID: "validator-a", SigKey: bytes.Repeat([]byte{2}, 33), Stake: 1}, {NodeID: "validator-b", SigKey: bytes.Repeat([]byte{3}, 33), Stake: 1}}}
	raw, err := types.Cbor.Marshal(succ)
	require.NoError(t, err)
	candidate, err := identityfix.Shaped(assignment.Candidate{Version: assignment.CandidateVersion, Assignment: raw}).Encode()
	require.NoError(t, err)
	f := handoffbundle.New(t)
	bundle := handoffdelivery.Bundle{Proof: f.Proof, Body: f.Body, Snapshot: f.Snapshot, Candidate: candidate}
	epoch, validators, ok, err := AssignmentValidators(bundle)
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 3, epoch)
	require.Equal(t, []string{"validator-a", "validator-b"}, []string{validators[0].NodeID, validators[1].NodeID})

	_, _, ok, err = AssignmentValidators(handoffdelivery.Bundle{Proof: f.Proof, Body: f.Body, Snapshot: f.Snapshot})
	require.NoError(t, err)
	require.False(t, ok, "a root-only handoff leaves the shard's validators unchanged")

	bundle.Candidate = []byte("not a candidate")
	_, _, _, err = AssignmentValidators(bundle)
	require.ErrorIs(t, err, handoffdelivery.ErrBundle)
}
