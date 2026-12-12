package signerjournal

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

func TestDecisionBatchCommitsOneJournalAndFencePosition(t *testing.T) {
	j, dir, binding := newCustody(t)
	require.NoError(t, j.Close())
	j, err := OpenWithSigningBatch(dir, binding, true)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, j.Close()) })
	before, err := j.Header()
	require.NoError(t, err)

	makeDecision := func(kind DecisionKind) decisionWrite {
		return decisionWrite{
			check: func(h Header) error { return h.signable(1) },
			apply: func(tx *bbolt.Tx, h *Header) error {
				b := tx.Bucket(bucketDecisions)
				key := decisionKey(kind, 1, 5)
				return b.Put(key, decisionValue([]byte("statement"), []byte("released message")))
			},
			done: make(chan error, 1),
		}
	}
	vote, timeout := makeDecision(DecisionVote), makeDecision(DecisionTimeout)
	fmt.Println("durability off custody_group begin")
	j.commitDecisions([]decisionWrite{vote, timeout})
	fmt.Println("durability off custody_group end")
	require.NoError(t, <-vote.done)
	require.NoError(t, <-timeout.done)
	after, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, before.Seq+1, after.Seq)
	fence, err := j.fence.read()
	require.NoError(t, err)
	require.Equal(t, after.Seq, fence.Seq)
	for _, kind := range []DecisionKind{DecisionVote, DecisionTimeout} {
		_, msg := decision(t, j, kind, 1, 5)
		require.Equal(t, []byte("released message"), msg)
	}
}
