package storage

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestHandoffExpiryRoundBoundaries(t *testing.T) {
	const budget = vrrules.FreezeCommitExpiryRounds
	const prepared = uint64(math.MaxUint64 - PrepareActivationFloorRounds)
	zeros, body, frozen := make([]byte, 32), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	prepare := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "prepare", OrderedRound: prepared, ActivationRound: math.MaxUint64,
		PredecessorBodyID: zeros, NextBodyID: body, FrozenID: zeros, SuccessorTRHash: zeros}
	control := &handoffstate.ControlState{Network: 5, Epoch: 1, Phase: "prepared", OrderedRound: prepared,
		PredecessorBodyID: zeros, RecordBytes: prepare.Bytes(), FrozenParent: frozen, CommitDeadlineRounds: budget}
	for _, tc := range []struct {
		freeze uint64
		want   uint64
	}{
		{10, 35},
		{math.MaxUint64 - budget - 2, math.MaxUint64 - 1},
		{math.MaxUint64 - budget - 1, 0},
		{math.MaxUint64 - budget, 0},
		{math.MaxUint64 - budget + 1, 0},
	} {
		expiry, err := commitExpiryRound(tc.freeze, budget)
		require.Equal(t, tc.want, expiry)
		if tc.want == 0 {
			require.ErrorIs(t, err, ErrHandoffExpiryRound)
		} else {
			require.NoError(t, err)
		}
		if tc.freeze > prepared {
			freeze := prepare
			freeze.Kind, freeze.OrderedRound, freeze.FrozenID = "freeze", tc.freeze, frozen
			endorsed, err := applyHandoffRecord(control, freeze.Bytes(), 5, 1, tc.freeze, movingParentAuthority{parent: &frozen}, nil)
			if tc.want == 0 {
				require.ErrorIs(t, err, ErrHandoffExpiryRound)
				require.Nil(t, endorsed)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, endorsed.CommitExpiryRound)
			}
			require.Equal(t, "prepared", control.Phase)
		}
	}
}

func TestHandoffExpiryAuthorityAndVectors(t *testing.T) {
	f := newAuthorizedFixture(t)
	freeze := f.record("freeze", 3, 0)
	freeze.ActivationRound = 40
	const network, epoch, expiry = 5, 1, 28
	parent := &handoffstate.ControlState{Network: network, Epoch: epoch, Phase: "endorsed", OrderedRound: 3,
		PredecessorBodyID: freeze.PredecessorBodyID, RecordBytes: freeze.Bytes(),
		FrozenParent: bytes.Repeat([]byte{5}, 32), PreviousDigest: bytes.Repeat([]byte{9}, 32),
		CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: expiry}
	auth := f.store.handoffAuth
	record, proof, err := HandoffExpiryAbort(parent, expiry)
	require.NoError(t, err)
	// The companion's version and exact Freeze record ID are covered by its canonical CBOR bytes.
	require.Equal(t, "83781c554e49434954595f48414e444f46465f4558504952595f41424f5254015820"+hex.EncodeToString(freeze.ID()), hex.EncodeToString(proof))
	parsed, err := decodeOrderedRecord(record)
	require.NoError(t, err)
	require.Equal(t, freeze.FrozenID, parsed.FrozenID)
	require.Equal(t, "abort", parsed.Kind)

	early := parsed
	early.OrderedRound--
	_, err = applyHandoffRecord(parent, early.Bytes(), network, epoch, early.OrderedRound, auth, proof)
	require.ErrorIs(t, err, ErrHandoffRecord, "expiry proof cannot replace early old-set signatures")
	early.FrozenID = make([]byte, 32)
	signatures := f.abortCompanion(t, early, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))
	signed, err := applyHandoffRecord(parent, early.Bytes(), network, epoch, early.OrderedRound, auth, signatures)
	require.NoError(t, err)
	require.Equal(t, "signed_abort", HandoffTerminalOutcome(signed))
	require.EqualValues(t, 2, signed.ProtectedBlocks)
	_, err = applyHandoffRecord(parent, record, network, epoch, expiry, auth, signatures)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired, "the expiry carrier has one canonical authorization")
	wrong := parsed
	wrong.Attempt++
	_, err = applyHandoffRecord(parent, wrong.Bytes(), network, epoch, expiry, auth, proof)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired)
	other := *parent
	freeze.FrozenID = bytes.Repeat([]byte{0xb0}, 32)
	other.RecordBytes = freeze.Bytes()
	otherRecord, _, err := HandoffExpiryAbort(&other, expiry)
	require.NoError(t, err)
	_, err = applyHandoffRecord(&other, otherRecord, network, epoch, expiry, auth, proof)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired, "the correct Abort still requires its own Freeze ID")

	next, err := applyHandoffRecord(parent, record, network, epoch, expiry, auth, proof)
	require.NoError(t, err)
	require.NoError(t, validateControl(next))
	require.Equal(t, "expiry_abort", HandoffTerminalOutcome(next))
	require.EqualValues(t, 2, next.ProtectedBlocks)
	require.Equal(t, "84011818181c02", hex.EncodeToString(next.Bytes()[len(next.Bytes())-7:]),
		"the versioned control extension commits N=24, first expiry 28 and two protected blocks")
	raw, err := types.Cbor.Marshal(next)
	require.NoError(t, err)
	var restored handoffstate.ControlState
	require.NoError(t, types.Cbor.Unmarshal(raw, &restored))
	require.Equal(t, next.Digest(), restored.Digest())
	restored.ProtectedBlocks--
	require.NotEqual(t, next.Digest(), restored.Digest())
	restored.ProtectedBlocks = 3
	require.ErrorIs(t, validateControl(&restored), ErrControlCheckpoint)
}

// A legacy endorsed attempt (no deadline selected at its Prepare) keeps the signed-Abort rule however late the Abort is ordered: the
// real verifier refuses the expiry companion in place of the old-set signatures, an ordinary extension and a late H stay valid, and a
// signed Abort opens no protected interval.
func TestLegacyEndorsedRefusesExpiryCompanion(t *testing.T) {
	f := newAuthorizedFixture(t)
	freeze := f.record("freeze", 3, 0)
	freeze.ActivationRound = 40
	const network, epoch = 5, 1
	parent := &handoffstate.ControlState{Network: network, Epoch: epoch, Phase: "endorsed", OrderedRound: 3,
		PredecessorBodyID: freeze.PredecessorBodyID, RecordBytes: freeze.Bytes(),
		FrozenParent: bytes.Repeat([]byte{5}, 32), PreviousDigest: bytes.Repeat([]byte{9}, 32)}
	require.NoError(t, validateControl(parent))
	late := 3 + 10*vrrules.FreezeCommitExpiryRounds
	require.False(t, EndorsedHandoffExpired(parent, late))
	_, _, err := HandoffExpiryAbort(parent, late)
	require.ErrorIs(t, err, ErrHandoffExpiryRequired)
	abort := freeze
	abort.Kind, abort.OrderedRound, abort.SuccessorTRHash = "abort", late, make([]byte, 32)
	proof, err := types.Cbor.Marshal([]any{"UNICITY_HANDOFF_EXPIRY_ABORT", uint64(1), freeze.ID()})
	require.NoError(t, err)
	_, err = applyHandoffRecord(parent, abort.Bytes(), network, epoch, late, f.store.handoffAuth, proof)
	require.ErrorIs(t, err, ErrHandoffRecord)
	require.NotErrorIs(t, err, ErrHandoffExpiryRequired)
	commit := freeze
	commit.Kind, commit.OrderedRound, commit.SuccessorTRHash = "commit", late, bytes.Repeat([]byte{4}, 32)
	commit.ActivationRound = late + 8 // A* = max(Freeze activation, H round + 8)
	committed, err := applyHandoffRecord(parent, commit.Bytes(), network, epoch, late, f.store.handoffAuth, nil)
	require.NoError(t, err, "a legacy H may be ordered past F+24")
	require.Equal(t, "commit", HandoffTerminalOutcome(committed))
	signed, err := applyHandoffRecord(parent, abort.Bytes(), network, epoch, late, f.store.handoffAuth, f.abortCompanion(t, abort, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c")))
	require.NoError(t, err)
	require.Equal(t, "signed_abort", HandoffTerminalOutcome(signed))
	require.Zero(t, signed.ProtectedBlocks)
	require.Zero(t, signed.CommitDeadlineRounds)
}

// Only a committed H yields the outgoing UTB endorsement (committedRecord is the one source of UTBSuccessor.Entry and of the handoff
// checkpoint): the expiry Abort and its protected ordinary children yield none, and the in-time H sibling of the same Freeze yields
// exactly its own record once.
func TestExpiryAbortYieldsNoSuccessorEntry(t *testing.T) {
	f := newAuthorizedFixture(t)
	freeze := f.record("freeze", 3, 0)
	freeze.ActivationRound = 40
	const network, epoch, expiry = 5, 1, 28
	parent := &handoffstate.ControlState{Network: network, Epoch: epoch, Phase: "endorsed", OrderedRound: 3,
		PredecessorBodyID: freeze.PredecessorBodyID, RecordBytes: freeze.Bytes(),
		FrozenParent: bytes.Repeat([]byte{5}, 32), PreviousDigest: bytes.Repeat([]byte{9}, 32),
		CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: expiry}
	record, proof, err := HandoffExpiryAbort(parent, expiry)
	require.NoError(t, err)
	aborted, err := applyHandoffRecord(parent, record, network, epoch, expiry, f.store.handoffAuth, proof)
	require.NoError(t, err)
	for left := uint64(2); ; left-- {
		c := *aborted
		c.ProtectedBlocks = left
		_, ok := committedRecord(&ExecutedBlock{ShardState: ShardStates{Control: &c}})
		require.False(t, ok, "protected %d", left)
		if left == 0 {
			break
		}
	}
	h := freeze
	h.Kind, h.OrderedRound, h.SuccessorTRHash = "commit", expiry-1, bytes.Repeat([]byte{4}, 32)
	committed, err := applyHandoffRecord(parent, h.Bytes(), network, epoch, expiry-1, f.store.handoffAuth, nil)
	require.NoError(t, err)
	got, ok := committedRecord(&ExecutedBlock{ShardState: ShardStates{Control: committed}})
	require.True(t, ok)
	require.Equal(t, h.ID(), got.ID())
	require.EqualValues(t, expiry, committed.CommitExpiryRound, "the committed H keeps its deadline for checkpoint validation")
	require.NoError(t, validateControl(committed))
}

// bft-core#1398 (astra r4, P1): before activation a Prepare's activation floor and its freeze lapse are integration's predicates bit for
// bit, uint64 wraparound near the maximum round included (a certified handoff can start a successor at any round). The Prepare selects the
// rule from the authenticated schedule of its parent, starting from a control with no deadline set; only an attempt that selected it uses
// checked arithmetic, and the selection is carried in the authenticated control state through replay. It stays so on every chain before
// protocol revision 4 (#1511 final review B1), whose Prepare has the exact activation round instead (TestPrepareActivationRoundIsFixedByBlockValidation).
func TestLegacyPrepareArithmeticIsIntegrationsAtTheMaximumRound(t *testing.T) {
	// integration 6580e00bc, written out
	legacyFloorRefuses := func(activation, ordered uint64) bool { return activation < ordered+PrepareActivationFloorRounds }
	legacyLapsed := func(ordered, round uint64) bool { return round > ordered+PrepareFreezeLapseRounds }

	vr := rootregistry.GenesisRootState(1, 4)
	vr.Schedule = []rules.Activation{{RuleID: rules.RuleID(vrrules.FreezeCommitExpiryRule), ReleaseDigest: vrword.Word{0xcd},
		RootEpoch: 2, State: rules.ActActive, ChangeID: 1}} // a governance activation at root epoch 2
	vrBytes, err := vr.Encode()
	require.NoError(t, err)
	zeros := make([]byte, 32)
	frozen := bytes.Repeat([]byte{5}, 32)
	auth := movingParentAuthority{parent: &frozen}
	prepareAt := func(epoch, ordered, activation uint64) (*handoffstate.ControlState, error) {
		idle := &handoffstate.ControlState{Network: 5, Epoch: epoch, PredecessorBodyID: zeros, Phase: "idle", VR: vrBytes}
		require.Zero(t, idle.CommitDeadlineRounds, "the expiry budget is not set before the Prepare")
		r := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: epoch, Kind: "prepare", OrderedRound: ordered, ActivationRound: activation,
			PredecessorBodyID: zeros, NextBodyID: bytes.Repeat([]byte{2}, 32), FrozenID: zeros, SuccessorTRHash: zeros}
		return applyHandoffRecord(idle, r.Bytes(), 5, epoch, ordered, auth, nil)
	}
	const max = uint64(math.MaxUint64)
	orderedRounds := []uint64{1, 1000, max - 40, max - 32, max - 31, max - 30, max - 24, max - 23, max - 10, max - 1, max}
	for _, before := range []bool{true, false} {
		epoch := uint64(2)
		if before {
			epoch = 1 // the rule takes effect at root epoch 2
		}
		for _, p := range orderedRounds {
			for _, d := range []uint64{0, 1, 23, 24, 25, 31, 32, 33, 1000} {
				a := p + d
				if a < p {
					continue // past the maximum round: below the ordered round, refused alike by both
				}
				got, err := prepareAt(epoch, p, a)
				if before {
					// before activation: exactly integration's decision
					require.Equal(t, legacyFloorRefuses(a, p), errors.Is(err, ErrPrepareActivationFloor), "before activation: P=%d A=%d", p, a)
				} else {
					require.Equal(t, a-p < PrepareActivationFloorRounds, errors.Is(err, ErrPrepareActivationFloor), "after activation (checked): P=%d A=%d", p, a)
				}
				if err != nil {
					continue
				}
				if before {
					require.Zero(t, got.CommitDeadlineRounds, "a pre-activation Prepare stays legacy")
				} else {
					require.EqualValues(t, vrrules.FreezeCommitExpiryRounds, got.CommitDeadlineRounds)
				}
				// the lapse (and so the EVM shard's release), as executed and after a replay from the authenticated state
				got.FrozenParent = frozen
				raw, err := types.Cbor.Marshal(got)
				require.NoError(t, err)
				var replayed handoffstate.ControlState
				require.NoError(t, types.Cbor.Unmarshal(raw, &replayed))
				require.Equal(t, got.Digest(), replayed.Digest())
				for _, step := range []uint64{0, 1, 13, 23, 24, 25, 40} {
					round := p + step
					if round < p {
						continue
					}
					want := legacyLapsed(p, round)
					if !before {
						want = round-p > PrepareFreezeLapseRounds
					}
					for _, c := range []*handoffstate.ControlState{got, &replayed} {
						require.Equal(t, want, PrepareLapsed(c, backoff.Moment{Round: round}), "before %t: P=%d round=%d", before, p, round)
					}
				}
			}
		}
	}
	// the wraparound cases themselves: integration accepts a Prepare one round before its activation near the top and lapses it at once
	p := max - 10
	legacy, err := prepareAt(1, p, p+1)
	require.NoError(t, err, "before activation, as integration: P+32 wraps")
	legacy.FrozenParent = frozen
	require.True(t, PrepareLapsed(legacy, backoff.Moment{Round: p + 1}), "before activation, as integration: P+24 wraps")
	_, err = prepareAt(2, p, p+1)
	require.ErrorIs(t, err, ErrPrepareActivationFloor, "after activation the floor is checked")
}

// A committed phase whose record does not decode is this root's own damaged store, and it is reported as that: it is not the same state as an epoch
// it has not committed yet, which a peer can make good (#1611).
func TestACorruptCommittedRecordIsNotAnAbsence(t *testing.T) {
	const network, epoch = 5, 1
	neverCommitted := &ExecutedBlock{ShardState: ShardStates{Control: &handoffstate.ControlState{Network: network, Epoch: epoch, Phase: "endorsed"}}}
	_, ok, err := committedRecordOf(neverCommitted)
	require.NoError(t, err)
	require.False(t, ok, "a phase that is not the committed one carries no record and is no error")

	undecodable := &ExecutedBlock{ShardState: ShardStates{Control: &handoffstate.ControlState{Network: network, Epoch: epoch, Phase: "committed",
		RecordBytes: []byte{0xff, 0xff}}}}
	_, ok, err = committedRecordOf(undecodable)
	require.False(t, ok)
	require.ErrorIs(t, err, ErrCorruptCommittedRecord)

	notACommit := &ExecutedBlock{ShardState: ShardStates{Control: &handoffstate.ControlState{Network: network, Epoch: epoch, Phase: "committed",
		RecordBytes: handoffstate.OrderedHandoffRecord{Network: network, Epoch: epoch, Kind: "freeze"}.Bytes()}}}
	_, ok, err = committedRecordOf(notACommit)
	require.False(t, ok)
	require.ErrorIs(t, err, ErrCorruptCommittedRecord, "the committed phase carries something that is not a commit")
}
