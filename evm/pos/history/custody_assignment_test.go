package poshistory

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
)

// The contracts key a primary election result's assignment by PrimaryAssignmentID(result); the genesis assignment and a recovery's by the
// assignment hash. The closure of an epoch names custody's key (P85 run 27: J's closure named J's hash and custody did not know it).
func TestCustodyKeysAPrimaryByItsResultAndEveryOtherAssignmentByItsHash(t *testing.T) {
	hash := [32]byte{0xaa}
	result := bytes.Repeat([]byte{0x11}, 32)
	var resultID [32]byte
	copy(resultID[:], result)

	primary := assignment.Candidate{Kind: assignment.KindPrimary, Authorization: &assignment.Authorization{ResultID: result}}
	require.Equal(t, possign.PrimaryAssignmentID(resultID), custodyAssignmentOf(primary, hash))
	require.NotEqual(t, hash, custodyAssignmentOf(primary, hash))

	unsetKind := assignment.Candidate{Authorization: &assignment.Authorization{ResultID: result}} // the zero Kind is read as primary
	require.Equal(t, possign.PrimaryAssignmentID(resultID), custodyAssignmentOf(unsetKind, hash))

	recovery := assignment.Candidate{Kind: assignment.KindRecovery, Authorization: &assignment.Authorization{ResultID: result}}
	require.Equal(t, hash, custodyAssignmentOf(recovery, hash), "a recovery re-installs K under its assignment hash")
	require.Equal(t, hash, custodyAssignmentOf(assignment.Candidate{}, hash), "no authorization: an operator candidate keeps its hash")
}
