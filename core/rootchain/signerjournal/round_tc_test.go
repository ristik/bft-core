package signerjournal

import (
	"testing"

	"github.com/stretchr/testify/require"

	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A decision keeps the timeout certificate that led into its round in its own transaction. A journal of an earlier version has none.
func TestADecisionKeepsTheCertificateOfItsRound(t *testing.T) {
	j, _, _ := newCustody(t)
	kept := func() uint64 {
		raw, err := j.RoundTC()
		require.NoError(t, err)
		if raw == nil {
			return 0
		}
		var tc drctypes.TimeoutCert
		require.NoError(t, types.Cbor.Unmarshal(raw, &tc))
		return tc.GetRound()
	}
	tcOf := func(round uint64) *drctypes.TimeoutCert {
		return &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{Epoch: 1, Round: round, HighQc: testQC(t, 1, 3)}, Signatures: map[string]*drctypes.TimeoutVote{"a": {HqcRound: 3}}}
	}
	require.Zero(t, kept())

	before := seq(t, j)
	in := timeoutInput(t, 1, 6)
	in.Timeout.LastTC = tcOf(5)
	_, _, err := j.DecideTimeout(allow(1), in)
	require.NoError(t, err)
	require.Equal(t, before+1, seq(t, j), "one transaction")
	require.EqualValues(t, 5, kept())

	vote := voteInput(t, 1, 8, false, nil)
	vote.LastTC = tcOf(7)
	_, _, err = j.DecideVote(allow(1), vote)
	require.NoError(t, err)
	require.EqualValues(t, 7, kept())

	_, _, err = j.DecideTimeout(allow(1), timeoutInput(t, 1, 9))
	require.NoError(t, err)
	require.EqualValues(t, 7, kept(), "a round entered by a quorum certificate")

	raw, err := types.Cbor.Marshal(tcOf(5))
	require.NoError(t, err)
	require.NoError(t, j.RaiseMarks(1, MarkRaise{Voted: 6, TC: raw}))
	require.EqualValues(t, 7, kept(), "a repeated signature of an earlier round")
}
