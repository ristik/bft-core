//go:build custodyfaults

package consensus

// The tests of a custody fault the journal could not record: they need signerjournal.Journal.FailFaultWrites, which exists only in builds with
// the custodyfaults tag (go test -tags custodyfaults; the go-ci workflow runs them).

import (
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
)

// #1664 review round 2, P2: a conflict whose fault the journal could not record closes this instance's signing and the journal's reads that
// could find the evidence again. Its first cause is kept and recorded by the next judgment, whatever it judges, once the journal can write:
// the fault is then durable and a reopened home refuses to sign.
func TestAnUnrecordedCustodyFaultIsRecordedByTheNextJudgment(t *testing.T) {
	for _, retry := range []string{"the same state", "a state without evidence", "a live certificate"} {
		t.Run(retry, func(t *testing.T) {
			k := newCustodyKey(t, nil)
			evidence, later := k.carriedState(t, "head", 320), k.carriedState(t, "head", 321) // signed while the key still signs
			k.j.FailFaultWrites(errors.New("disk full"))
			require.ErrorIs(t, k.x.noteOwnState(evidence), errCustodyIncomplete)
			require.ErrorIs(t, k.j.Usable(), signerjournal.ErrFaulted, "signing closed at once")
			h, err := k.j.Header()
			require.NoError(t, err)
			require.Equal(t, signerjournal.StateActive, h.State, "not recorded")
			_, _, err = k.j.SignedDecision(signerjournal.DecisionVote, 3, 320)
			require.ErrorIs(t, err, signerjournal.ErrFaulted, "the release-capable reads stay closed")
			// still failing: still incomplete, whatever is judged
			require.ErrorIs(t, k.x.noteOwnState(k.carriedState(t, "none", 330)), errCustodyIncomplete)

			k.j.FailFaultWrites(nil)
			switch retry {
			case "the same state":
				require.NoError(t, k.x.noteOwnState(evidence))
			case "a state without evidence":
				require.NoError(t, k.x.noteOwnState(k.carriedState(t, "none", 330)))
			case "a live certificate":
				require.NoError(t, k.x.noteOwnLiveQC(k.qc(t, 3, 340, 1, nil, "o1", "o2", "o3")))
			}
			requireFaulted(t, k.j, "a decision of kind 1 at epoch 3 round 320")
			require.NoError(t, k.x.noteOwnState(later), "a durably faulted journal judges nothing more")
			h, err = k.j.Header()
			require.NoError(t, err)
			require.Contains(t, h.Fault, "round 320", "the first cause is the recorded one")

			require.NoError(t, k.j.Close())
			_, err = signerjournal.Open(k.dir, k.binding)
			require.ErrorIs(t, err, signerjournal.ErrFaulted, "the fault holds across a reopen")
		})
	}
}

// A pending custody fault (confirmed, not recorded) is not volatile state of the epoch: it is held by the journal, which an in-process epoch
// switch keeps, and the successor's first judgment records it.
func TestAPendingCustodyFaultSurvivesAnInProcessSwitch(t *testing.T) {
	k := newCustodyKey(t, nil)
	clean := k.carriedState(t, "none", 330)
	evidence := k.carriedState(t, "head", 320)
	m, _, _ := initConsensusManager(t, testnetwork.NewRootMockNetwork())
	m.id, m.trustBaseStore, m.voting = k.x.id, k.x.trustBaseStore, k.x.voting
	k.j.FailFaultWrites(errors.New("disk full"))
	require.ErrorIs(t, m.noteOwnState(evidence), errCustodyIncomplete)
	m.resetVolatile()
	require.ErrorIs(t, k.j.Usable(), signerjournal.ErrFaulted, "signing stays closed")
	k.j.FailFaultWrites(nil)
	require.NoError(t, m.noteOwnState(clean), "the successor's first judgment records the pending fault")
	requireFaulted(t, k.j, "a decision of kind 1 at epoch 3 round 320")
}

// #1664 review round 3: overlapping retries of a pending fault (the live path and the backfill judge concurrently) write it once and neither
// is incomplete; a clean backfill judgment after them completes, judging a durably faulted journal no further.
func TestOverlappingRetriesOfAPendingCustodyFaultThenACleanBackfill(t *testing.T) {
	k := newCustodyKey(t, nil)
	evidence := k.carriedState(t, "head", 320)
	clean := []*drctypes.QuorumCert{k.qc(t, 3, 330, 1, nil, "o1", "o2", "o3"), k.qc(t, 3, 331, 1, nil, "o1", "o2", "o3")}
	live := k.qc(t, 3, 332, 1, nil, "o1", "o2", "o3")
	k.j.FailFaultWrites(errors.New("disk full"))
	require.ErrorIs(t, k.x.noteOwnState(evidence), errCustodyIncomplete)
	k.j.FailFaultWrites(nil)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs[0] = k.x.noteOwnLiveQC(live) }()
	go func() { defer wg.Done(); errs[1] = k.x.noteOwnCarried("backfill", clean) }()
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	requireFaulted(t, k.j, "a decision of kind 1 at epoch 3 round 320")
	// a late retry, as a judgment that read the pending state before the write would make, finds nothing pending
	pending, err := k.j.RetryFault()
	require.False(t, pending)
	require.NoError(t, err)
	require.NoError(t, k.x.noteOwnCarried("backfill", clean), "a clean backfill judgment completes")
	require.NoError(t, k.x.noteOwnState(evidence), "so does the evidence again: the journal is durably faulted")
	h, err := k.j.Header()
	require.NoError(t, err)
	require.Contains(t, h.Fault, "round 320", "the first cause is the recorded one")
}
