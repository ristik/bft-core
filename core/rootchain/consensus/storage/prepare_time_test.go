package storage_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// The window from Prepare to Freeze ends once its rounds AND its certified seconds have passed: 24 rounds and 24 s for blocks of 8 s.
const (
	windowRounds   = uint64(storage.PrepareFreezeLapseRounds)
	windowSeconds  = uint64(24)
	windowPrepared = uint64(11)    // the round of the Prepare
	windowStart    = uint64(1_010) // and its block time
)

type windowFixture struct {
	*vxFixture
	prep   *storage.ExecutedBlock
	freeze []byte // the companion of the exact return
}

func newWindowFixture(t *testing.T, prepareTime uint64) windowFixture {
	f := newVXFixtureWith(t, map[string]string{certification.MinCertifiedBlockIntervalParam: "8s", certification.RootRoundLengthParam: "800ms"})
	c := rootregistry.V5Of(f.cand)
	c.Kind, c.PoPs, c.ReplacedAssignment = assignment.KindRecovery, nil, vxReplaced[:]
	raw, err := c.Encode()
	require.NoError(t, err)
	companion, err := storage.FreezeV3Authorization{Version: 3, Body: []byte{1}, Parent: f.parentEV, Candidate: make([]byte, 32), Preimage: raw,
		Signatures: map[string]hex.Bytes{nodeid.Named("r1"): {1}}}.Bytes()
	require.NoError(t, err)
	f.auth.FreezeParent = f.parentEV
	id := f.q3.Identity()
	f.candidates[string(id[:])] = raw
	g := f.genesis()
	return windowFixture{vxFixture: f, prep: f.must(g, f.block(g, windowPrepared, prepareTime, [][]byte{f.record("prepare", 0, windowPrepared).Bytes()})), freeze: companion}
}

// request and tryFreeze extend parent at round with a certification of the EVM shard, or with the Freeze of the exact return.
func (f windowFixture) request(parent *storage.ExecutedBlock, round, ts uint64) error {
	b := evmBlock(f.vxFixture, parent, round)
	b.Timestamp = ts
	_, err := storage.ExtendVerifiedForTest(parent, b, f.orch, f.auth, f.candidates, f.svc, &evmVerifier{epoch: parent.ShardState.States[vxShard].TR.Epoch})
	return err
}

// tryFreeze reports whether the window admits the Freeze. The fixture has no primary to return from, so a Freeze in time is refused by the
// check after the window, which looks for one.
func (f windowFixture) tryFreeze(parent *storage.ExecutedBlock, round, ts uint64) (inTime bool) {
	_, err := f.exec(parent, f.block(parent, round, ts, [][]byte{f.record("freeze", 0, round).Bytes(), f.freeze}))
	require.ErrorIs(f.t, err, storage.ErrHandoffRecord)
	if errors.Is(err, assignment.ErrRecoveryLineage) {
		return true
	}
	require.ErrorContains(f.t, err, "lapsed true", "round %d", round)
	return false
}

func (f windowFixture) tryPrepare(parent *storage.ExecutedBlock, round, ts uint64) error {
	_, err := f.exec(parent, f.block(parent, round, ts, [][]byte{f.record("prepare", 1, round).Bytes()}))
	return err
}

// run extends the Prepare by empty blocks at the given block times and returns the first round in which the EVM may certify again and the
// round whose block opens the next attempt. In every round exactly one of a Freeze and an EVM request is admitted, and a root restored from a
// checkpoint of the parent judges as the others do.
func (f windowFixture) run(blockTime func(round uint64) uint64) (ended, next uint64) {
	t := f.t
	t.Helper()
	parent := f.prep
	for round := windowPrepared + 1; next == 0; round++ {
		require.Less(t, round, windowPrepared+500, "the next attempt never opened")
		ts := blockTime(round)
		restored := restoreExpiryCheckpoint(t, f.vxFixture, parent)
		for _, p := range []*storage.ExecutedBlock{parent, restored} {
			// the time of the judged block itself has no say: its proposer chose it
			for _, own := range []uint64{ts, ts + 1_000} {
				requested := f.request(p, round, own)
				inTime := f.tryFreeze(p, round, own)
				if requested != nil {
					require.ErrorIs(t, requested, storage.ErrHandoffFrozen, "round %d", round)
					require.True(t, inTime, "round %d: the EVM is paused, so the Freeze is in time", round)
				} else {
					require.False(t, inTime, "round %d: the EVM may certify, so the Freeze is late", round)
				}
				require.True(t, ended == 0 || requested == nil, "round %d: the pause came back", round)
				if own == ts && p == parent && requested == nil && ended == 0 {
					ended = round
				}
				require.Error(t, f.tryPrepare(p, round, own), "round %d: attempt 1 is not open yet", round)
			}
		}
		child := f.must(parent, f.block(parent, round, ts, nil))
		require.Equal(t, child.RootHash, f.must(restored, f.block(restored, round, ts, nil)).RootHash, "round %d", round)
		s := rootState(t, child)
		if s.Backoff.Attempt == 1 {
			require.Zero(t, s.PrepareUCTime)
			require.NoError(t, f.tryPrepare(child, round+1, ts), "the block after the opening may prepare attempt 1")
			next = round
		} else {
			require.NotZero(t, s.PrepareUCTime)
		}
		parent = child
	}
	return ended, next
}

func TestPrepareWindowNeedsItsRoundsAndItsCertifiedTime(t *testing.T) {
	const p, start = windowPrepared, windowStart
	pace := func(ms uint64) func(uint64) uint64 { return func(r uint64) uint64 { return start + (r-p)*ms/1000 } }
	for _, tc := range []struct {
		name        string
		prepareTime uint64
		blockTime   func(uint64) uint64
		ended, next uint64 // in rounds after the Prepare
	}{
		{"rounds of 500 ms: the time decides", start, pace(500), 49, 97},
		{"rounds of 800 ms: the time decides", start, pace(800), 31, 61},
		{"rounds of 1 s: both at once", start, pace(1000), 25, 49},
		{"rounds of 2 s: the rounds decide", start, pace(2000), 25, 49},
		// the window lasts longer by the error of the clock that dated the Prepare
		{"the leader of the Prepare is 5 s fast", start + 5, func(r uint64) uint64 { return max(start+5, pace(500)(r)) }, 59, 107},
		// block times never fall, so the others repeat the fast one until their clocks reach it
		{"one later leader is 5 s fast, long before the end", start, func(r uint64) uint64 {
			if r < p+10 {
				return pace(500)(r)
			}
			return max(pace(500)(p+10)+5, pace(500)(r))
		}, 49, 97},
		{"one later leader is 5 s fast, near the end", start, func(r uint64) uint64 {
			if r < p+38 {
				return pace(500)(r)
			}
			return max(pace(500)(p+38)+5, pace(500)(r))
		}, 39, 97},
		{"a clock far ahead cannot undercut the rounds", start, func(uint64) uint64 { return start + 10_000 }, 25, 49},
		{"slow leaders repeat the time of their parent", start, func(r uint64) uint64 {
			if r == p+48 || r == p+49 {
				return pace(500)(p + 47)
			}
			return pace(500)(r)
		}, 51, 97},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ended, next := newWindowFixture(t, tc.prepareTime).run(tc.blockTime)
			require.Equal(t, tc.ended, ended-p, "the first round in which the EVM may certify again")
			require.Equal(t, tc.next, next-p, "the round that opens the next attempt")
			require.Greater(t, ended-p, windowRounds)
			require.Greater(t, next-p, 2*windowRounds)
		})
	}
}

// Skipped rounds count as rounds, but bring no time: the window waits for a certified block that carries it.
func TestPrepareWindowAfterSkippedRounds(t *testing.T) {
	f := newWindowFixture(t, windowStart)
	far := windowPrepared + 200
	require.ErrorIs(t, f.request(f.prep, far, windowStart+100), storage.ErrHandoffFrozen, "the parent is still the Prepare")
	b := f.must(f.prep, f.block(f.prep, far, windowStart+windowSeconds, nil))
	require.NoError(t, f.request(b, far+1, windowStart+windowSeconds))
	require.EqualValues(t, 0, rootState(t, b).Backoff.Attempt)
}

// A chain without a registry does not record the time of a Prepare: the rounds alone count there, as before.
func TestPrepareWindowWithoutARecordedTimeCountsRounds(t *testing.T) {
	c := &handoffstate.ControlState{Phase: "prepared", OrderedRound: windowPrepared}
	for _, seconds := range []uint64{0, windowSeconds, backoff.Undecided} {
		at := func(round uint64) backoff.Moment { return backoff.Moment{Round: round, WindowSeconds: seconds} }
		require.False(t, storage.PrepareLapsed(c, at(windowPrepared+windowRounds)))
		require.True(t, storage.PrepareLapsed(c, at(windowPrepared+windowRounds+1)))
		require.False(t, storage.PrepareDeadAfterCooldown(c, at(windowPrepared+2*windowRounds)))
		require.True(t, storage.PrepareDeadAfterCooldown(c, at(windowPrepared+2*windowRounds+1)))
	}
}

// A root that cannot read the installed interval, and a registry state that does not decode, keep the Prepare live.
func TestPrepareWindowThatCannotBeJudgedStaysOpen(t *testing.T) {
	f := newWindowFixture(t, windowStart)
	c := *f.prep.ShardState.Control
	late := backoff.Moment{Round: windowPrepared + 1_000, ParentTime: windowStart + 100_000, WindowSeconds: windowSeconds}
	require.True(t, storage.PrepareLapsed(&c, late), "premise")
	require.False(t, storage.PrepareLapsed(&c, backoff.StateMoment(late.Round)))

	f.orch = storage.NewMockOrchestrationForTest(func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
		return nil, errors.New("unreadable")
	}, nil)
	_, err := f.exec(f.prep, f.block(f.prep, late.Round, late.ParentTime, nil))
	require.ErrorContains(t, err, "unreadable", "execution refuses the block")

	c.VR = bytes.Repeat([]byte{0xff}, 8)
	require.False(t, storage.PrepareLapsed(&c, late))
}
