package consensus

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

func TestOperatorReadinessPreservesTheQuorumClockAcrossReceiptFreeRecovery(t *testing.T) {
	start := time.Now()
	ctx := q3format.ReceiptContext{Attempt: 1, BodyID: [32]byte{1}}
	quorum := q3format.ReadinessResult{Root: q3format.ReadinessWeight{Signed: 3, Total: 4, Threshold: 3}}
	ordinary := abdrc.HandoffApprovalMsg{Attempt: 1, Receipts: []byte{1}}
	recovery := abdrc.HandoffApprovalMsg{Attempt: 1}
	wait := handoffview.LongEpochReadinessGrace
	var readiness operatorReadiness
	readiness.remember(ordinary.Attempt, ctx, quorum, start, wait)
	readiness.remember(recovery.Attempt, q3format.ReceiptContext{}, q3format.ReadinessResult{}, start.Add(time.Second), wait)
	require.True(t, readiness.mayPropose(recovery, start.Add(time.Second), wait), "an admitted exact recovery remains exempt")
	require.False(t, readiness.mayPropose(ordinary, start.Add(wait-time.Nanosecond), wait))
	readiness.remember(ordinary.Attempt, ctx, quorum, start.Add(wait-time.Second), wait)
	require.True(t, readiness.mayPropose(ordinary, start.Add(wait), wait), "the original quorum starts the clock")
}
