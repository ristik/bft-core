package signerjournal

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// Two callers of one slot can both pass the first read of the slot and both sign before either commits. Only the write's own check decides
// between them: the first write records its decision, and the second finds it there. With the same statement (here a timeout whose high QC
// carries other signatures) both get the first complete message; with a different statement only the winner returns bytes. Either way one
// write advances the journal, and the decision and marks are the winner's after a reopen. A timeout may sit at the voted round, so for it
// nothing else would stop the second write.
func TestConcurrentDecisionsOfOneSlotReleaseOnlyTheCommittedOne(t *testing.T) {
	cases := []struct {
		name  string
		kind  DecisionKind
		round uint64
		a, b  func(*testing.T) func(*Journal) ([]byte, error)
		same  bool
	}{
		{
			name: "timeouts of one statement with other attachments", kind: DecisionTimeout, round: 6,
			a:    decideTimeout(func(t *testing.T) TimeoutInput { return timeoutInput(t, 1, 6) }),
			b:    decideTimeout(func(t *testing.T) TimeoutInput { return timeoutInput(t, 1, 6, "other") }),
			same: true,
		},
		{
			name: "timeouts of different statements", kind: DecisionTimeout, round: 6,
			a: decideTimeout(func(t *testing.T) TimeoutInput { return timeoutInput(t, 1, 6) }),
			b: decideTimeout(func(t *testing.T) TimeoutInput {
				// a lower high QC, with the TC of the round between: another statement of the same slot
				in := timeoutInput(t, 1, 6)
				in.Timeout.Timeout.HighQc = testQC(t, 1, 4)
				in.Timeout.LastTC = &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{Epoch: 1, Round: 5, HighQc: testQC(t, 1, 4)}}
				return in
			}),
		},
		{
			name: "votes of one statement with other attachments", kind: DecisionVote, round: 5,
			a:    decideVote(func(t *testing.T) VoteInput { return voteInput(t, 1, 5, false, testQC(t, 1, 4)) }),
			b:    decideVote(func(t *testing.T) VoteInput { return voteInput(t, 1, 5, false, testQC(t, 1, 4, "other")) }),
			same: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j, dir, b := newCustody(t)
			kind, round := tc.kind, tc.round
			before := seq(t, j)

			signed := make(chan struct{}, 2)
			proceed := make(chan struct{})
			afterDecisionSigned = func() { signed <- struct{}{}; <-proceed }
			t.Cleanup(func() { afterDecisionSigned = nil })
			type result struct {
				message []byte
				err     error
			}
			results := make(chan result, 2)
			for _, call := range []func(*Journal) ([]byte, error){tc.a(t), tc.b(t)} {
				go func() {
					m, err := call(j)
					results <- result{m, err}
				}()
			}
			// both pass the first read and sign; neither has written
			for range 2 {
				select {
				case <-signed:
				case r := <-results:
					t.Fatalf("a caller returned before both signed: %v", r.err)
				case <-time.After(10 * time.Second):
					t.Fatal("both callers did not reach the write")
				}
			}
			s, _ := decision(t, j, kind, 1, round)
			require.Nil(t, s, "nothing is recorded before the writes")
			close(proceed)
			first, second := <-results, <-results

			statement, recorded := decision(t, j, kind, 1, round)
			require.NotNil(t, statement)
			require.NotEmpty(t, recorded)
			if tc.same {
				require.NoError(t, first.err)
				require.NoError(t, second.err)
				require.Equal(t, recorded, first.message, "each caller gets the recorded message")
				require.Equal(t, recorded, second.message)
			} else {
				won, lost := first, second
				if won.err != nil {
					won, lost = second, first
				}
				require.NoError(t, won.err)
				require.Equal(t, recorded, won.message, "the winner gets the recorded message")
				require.ErrorIs(t, lost.err, ErrDecisionConflict)
				require.Nil(t, lost.message, "the other statement returns no bytes")
			}
			require.Equal(t, before+1, seq(t, j), "one write")
			marks, err := j.Marks(1)
			require.NoError(t, err)
			require.Equal(t, round, marks.Voted)

			require.NoError(t, j.Close())
			reopened, err := Open(dir, b)
			require.NoError(t, err)
			t.Cleanup(func() { _ = reopened.Close() })
			statementAfter, recordedAfter := decision(t, reopened, kind, 1, round)
			require.Equal(t, statement, statementAfter)
			require.Equal(t, recorded, recordedAfter)
			marksAfter, err := reopened.Marks(1)
			require.NoError(t, err)
			require.Equal(t, marks, marksAfter)
		})
	}
}

func decideTimeout(in func(*testing.T) TimeoutInput) func(*testing.T) func(*Journal) ([]byte, error) {
	return func(t *testing.T) func(*Journal) ([]byte, error) {
		input := in(t)
		return func(j *Journal) ([]byte, error) {
			_, m, err := j.DecideTimeout(allow(1), input)
			return m, err
		}
	}
}

func decideVote(in func(*testing.T) VoteInput) func(*testing.T) func(*Journal) ([]byte, error) {
	return func(t *testing.T) func(*Journal) ([]byte, error) {
		input := in(t)
		return func(j *Journal) ([]byte, error) {
			_, m, err := j.DecideVote(allow(1), input)
			return m, err
		}
	}
}

// A second call for the same raw bytes, admitted while the first call's write sits between its bolt commit and its fence update, finds the
// raw record only once the fence update finished. When the update succeeds, both calls return the recorded signature; when it fails, both
// get the broken instance's error and no signature.
func TestARawCacheHitWaitsForTheFence(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "the fence update succeeds"
		if fail {
			name = "the fence update fails"
		}
		t.Run(name, func(t *testing.T) {
			j, _, _ := newCustody(t)
			data := []byte("consensus bytes")
			entered, release := make(chan struct{}), make(chan error)
			beforeFenceUpdate = func() error { close(entered); return <-release }
			t.Cleanup(func() { beforeFenceUpdate = nil; beforeFencedRead = nil })
			type result struct {
				sig []byte
				err error
			}
			firstDone := make(chan result, 1)
			go func() {
				sig, err := j.SignConsensus(allow(1), data, false)
				firstDone <- result{sig, err}
			}()
			<-entered // the raw record is committed in bolt, its fence update paused
			beforeFenceUpdate = nil

			admitted := make(chan struct{})
			beforeFencedRead = func() { close(admitted) }
			secondDone := make(chan result, 1)
			go func() {
				sig, err := j.SignConsensus(allow(1), data, false)
				secondDone <- result{sig, err}
			}()
			<-admitted
			select {
			case r := <-secondDone:
				t.Fatalf("the cached signature was released before the fence update finished: %v", r)
			case <-time.After(200 * time.Millisecond):
			}
			fenceDown := errors.New("fence disk gone")
			if fail {
				release <- fenceDown
			} else {
				release <- nil
			}
			first, second := <-firstDone, <-secondDone
			if fail {
				require.ErrorIs(t, first.err, fenceDown, "the writer gets the error")
				require.Nil(t, first.sig, "and no signature")
				require.ErrorIs(t, second.err, fenceDown, "the cache hit gets the broken instance's error")
				require.Nil(t, second.sig, "and no signature")
				return
			}
			require.NoError(t, first.err)
			require.NoError(t, second.err)
			r, ok, err := j.RawRecord(RawDigest(data, false))
			require.NoError(t, err)
			require.True(t, ok)
			require.Equal(t, r.Signature, first.sig)
			require.Equal(t, r.Signature, second.sig, "the cache hit returns the stored signature")
		})
	}
}
