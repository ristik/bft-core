//go:build h6hooks

package consensus

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

func TestH6CommitGateHoldsThenRefusesOnlyTheVerifiedAttempt(t *testing.T) {
	gate := filepath.Join(t.TempDir(), "gate")
	t.Setenv(h6CommitGateEnv, gate)
	freeze := refusedFreeze(1)
	record, err := storage.DecodeOrderedHandoffRecord(freeze[0])
	require.NoError(t, err)
	record.Kind = "commit"
	record.SuccessorTRHash = bytes.Repeat([]byte{4}, 32)
	commit := record.Bytes()

	cm, trials, propose := refusingLeader(t, func() [][]byte { return [][]byte{record.Bytes()} }, new(error))
	require.Len(t, propose().Block.Payload.HandoffRecords, 1, "an unarmed hook permits Commit")
	require.Equal(t, 1, *trials)

	require.NoError(t, os.WriteFile(gate, []byte("hold 5 1 1\n"), 0600))
	require.Empty(t, propose().Block.Payload.HandoffRecords, "the hold lets an ordinary child commit Freeze")
	require.Equal(t, 1, *trials, "the hold does not inject a trial refusal")
	require.NoError(t, os.WriteFile(gate, fmt.Appendf(nil, "refuse 5 1 1 %x\n", record.FrozenID), 0600))
	proposal := propose()
	require.Empty(t, proposal.Block.Payload.HandoffRecords)
	require.Contains(t, requestedPartitions(proposal.Block.Payload), refusedPartition)
	require.Equal(t, 2, *trials, "the genuine Commit trial succeeds before refusal is injected")
	require.EqualValues(t, 1, refusedCount(t, cm, "commit", handoffRefusedLocal))

	abort, otherAttempt, otherFrozenParent := record, record, record
	abort.Kind = "abort"
	otherAttempt.Attempt++
	otherFrozenParent.FrozenID = make([]byte, 32)
	for _, candidate := range []struct {
		name string
		raw  []byte
	}{
		{"Freeze", freeze[0]},
		{"Abort", abort.Bytes()},
		{"other attempt", otherAttempt.Bytes()},
		{"other frozen parent", otherFrozenParent.Bytes()},
		{"malformed record", []byte{0xff}},
	} {
		hold, err := h6CommitGate([][]byte{candidate.raw})
		require.False(t, hold, candidate.name)
		require.NoError(t, err, candidate.name)
	}
	hold, err := h6CommitGate([][]byte{commit})
	require.False(t, hold)
	require.ErrorIs(t, err, errH6CommitRefused)
}
