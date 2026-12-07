package vrschedule

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// The Prepare a registry leader proposes has the activation round its chain's rules admit: exactly the floor under protocol revision 4,
// which no body that activates later can use, and on a chain of an older tuple the floor or the body's earliest activation, whichever is
// later, as that chain's proposers have always made it (#1511 final review B1).
func TestThePrepareProposerFollowsItsChainsRevision(t *testing.T) {
	control := &handoffstate.ControlState{Network: 5, Epoch: 1}
	const round = uint64(100)
	floor := round + storage.PrepareActivationFloorRounds
	record := func(p PreparePlan, activation uint64) []byte {
		id := p.Body.Identity()
		return handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: p.Attempt, OrderedRound: round, ActivationRound: activation,
			PredecessorBodyID: p.Predecessor, NextBodyID: id[:], Kind: "prepare", FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}.Bytes()
	}
	plan := func(tuple func(uint64, [32]byte) q3format.ProtocolConfig, earliest uint64) PreparePlan {
		return PreparePlan{Predecessor: bytes.Repeat([]byte{1}, 32), Body: q3format.BodyV3{Network: 5, Epoch: 2, Config: tuple(5, [32]byte{2}),
			EarliestActivation: earliest}}
	}
	for name, tuple := range map[string]func(uint64, [32]byte) q3format.ProtocolConfig{
		"committing-vote rule": q3format.Q3ConfigUTB, "final rule of revision 3": q3format.Q3ConfigUTBFinal, "revision 4": q3format.Q3ConfigDerived,
	} {
		derived := tuple(5, [32]byte{2}).Derived()
		early := plan(tuple, floor-5)
		got, err := PrepareRecord(early, control, round, storage.PrepareFreezeLapseRounds)
		require.NoError(t, err, name)
		require.Equal(t, record(early, floor), got, name)

		late := plan(tuple, floor+7)
		got, err = PrepareRecord(late, control, round, storage.PrepareFreezeLapseRounds)
		if derived {
			require.ErrorIs(t, err, ErrRecord, "%s: not ordered before the floor reaches the body", name)
			continue
		}
		require.NoError(t, err, name)
		require.Equal(t, record(late, floor+7), got, "%s: the body's earliest activation", name)
	}
}
