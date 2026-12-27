package storage

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

// newSourceLog builds a small verified log with a prefix that a source state can commit: a retirement and an ack.
func newSourceLog(t *testing.T, n int) (rootrecords.State, []rootrecords.Record) {
	t.Helper()
	state := rootrecords.NewState(1, 10)
	var recs []rootrecords.Record
	for i := 0; i < n; i++ {
		var err error
		state, recs, err = appendRetirement(t, state, uint64(i+1), recs)
		require.NoError(t, err)
	}
	return state, recs
}

func appendRetirement(t *testing.T, s rootrecords.State, id uint64, prior []rootrecords.Record) (rootrecords.State, []rootrecords.Record, error) {
	t.Helper()
	ref := [32]byte{byte(id)}
	next, rec, err := s.Retire(id, 1, ref, 0, 10+id, 1000+id)
	if err != nil || rec == nil {
		return next, prior, err
	}
	return next, append(prior, *rec), nil
}

func TestRecordsDutyAccountsForTheCommittedPrefix(t *testing.T) {
	state, recs := newSourceLog(t, 3)

	got := RecordsDuty(state.Bytes(), recs)
	require.Equal(t, DutyRecords, got.Kind)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Equal(t, uint64(3), got.Work["records"])
	require.Equal(t, uint64(3), got.Work["retirements"])
	require.Nil(t, got.Missing)

	t.Run("a short prefix is a range, not a zero", func(t *testing.T) {
		got := RecordsDuty(state.Bytes(), recs[:1])
		require.Equal(t, DutyBackfilling, got.State)
		require.Equal(t, &DutyRange{From: 1, To: 2}, got.Missing)
		require.Equal(t, uint64(3), got.Work["records"], "the committed work is still reported")
	})

	t.Run("an omitted middle record is refused, not skipped", func(t *testing.T) {
		gaps := append([]rootrecords.Record{recs[0]}, recs[2])
		got := RecordsDuty(state.Bytes(), gaps)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "does not verify")
	})

	t.Run("an interrupted backfill resumes where it stopped", func(t *testing.T) {
		// The budget stops the replay after two records: the report names the range, and deriving again with the rest completes it.
		short := RecordsDuty(state.Bytes(), recs[:2])
		require.Equal(t, DutyBackfilling, short.State)
		require.Equal(t, &DutyRange{From: 2, To: 2}, short.Missing)
		full := RecordsDuty(state.Bytes(), recs)
		require.Equal(t, DutyReconstructed, full.State, full.Detail)
	})

	t.Run("a substituted tip is refused", func(t *testing.T) {
		other := []rootrecords.Record{recs[0], recs[1]}
		tail := recs[2]
		tail.ID = [32]byte{9}
		got := RecordsDuty(state.Bytes(), append(other, tail))
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "does not verify")
	})

	t.Run("a prefix that ends at another tip is refused", func(t *testing.T) {
		// The prefix verifies link by link but its last ID is not the tip the state commits: the state is what a reader of the log
		// authenticates against, so the mismatch is a refusal.
		state2, recs2 := newSourceLog(t, 2)
		src, err := rootrecords.DecodeState(state2.Bytes())
		require.NoError(t, err)
		src.Tip = [32]byte{9}
		got := RecordsDuty(src.Bytes(), recs2)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "commits")
	})

	t.Run("more records than the state commits is refused", func(t *testing.T) {
		state2, recs2 := newSourceLog(t, 2)
		got := RecordsDuty(state2.Bytes(), append(recs2, recs2[len(recs2)-1]))
		require.Equal(t, DutyMissing, got.State)
	})

	t.Run("a state that does not decode is missing, not empty", func(t *testing.T) {
		got := RecordsDuty([]byte{0xff}, nil)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "does not decode")
	})

	t.Run("a generation without source state owes nothing", func(t *testing.T) {
		got := RecordsDuty(nil, nil)
		require.Equal(t, DutyReconstructed, got.State)
		require.Contains(t, got.Detail, "no P85 source state")
	})
}

type dutyRecordStore struct {
	BoltDB
	reads []uint64
}

func (s *dutyRecordStore) Records(from uint64, max int) ([]rootrecords.Record, error) {
	s.reads = append(s.reads, from)
	return s.BoltDB.Records(from, max)
}

func TestRecordsDutyReadsBeyondTheFirstPage(t *testing.T) {
	recs := chainOf(recordDutyPageSize + 1)
	newStore := func(t *testing.T, count int) (*BlockStore, *dutyRecordStore) {
		t.Helper()
		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "blocks.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		require.NoError(t, db.AppendRecords(recs[:count]))
		store := &dutyRecordStore{BoltDB: db}
		return &BlockStore{storage: store}, store
	}

	t.Run("4096 records", func(t *testing.T) {
		x, store := newStore(t, recordDutyPageSize)
		got, err := x.recordsDuty(stateOver(recs[:recordDutyPageSize]).Bytes())
		require.NoError(t, err)
		require.Equal(t, DutyReconstructed, got.State, got.Detail)
		require.Equal(t, []uint64{0}, store.reads)
	})

	t.Run("4097 records", func(t *testing.T) {
		x, store := newStore(t, len(recs))
		src := stateOver(recs)
		got, err := x.recordsDuty(src.Bytes())
		require.NoError(t, err)
		require.Equal(t, DutyReconstructed, got.State, got.Detail)
		require.Equal(t, []uint64{0, recordDutyPageSize}, store.reads)

		src.Tip = [32]byte{9}
		got, err = x.recordsDuty(src.Bytes())
		require.NoError(t, err)
		require.Equal(t, DutyMissing, got.State, "cached links still have to reach the committed tip")
		require.Equal(t, []uint64{0, recordDutyPageSize}, store.reads)
	})

	t.Run("resume the missing page", func(t *testing.T) {
		x, store := newStore(t, recordDutyPageSize)
		pos := stateOver(recs).Bytes()
		got, err := x.recordsDuty(pos)
		require.NoError(t, err)
		require.Equal(t, DutyBackfilling, got.State, got.Detail)
		require.Equal(t, &DutyRange{From: recordDutyPageSize, To: recordDutyPageSize}, got.Missing)
		require.Equal(t, []uint64{0, recordDutyPageSize}, store.reads)

		require.NoError(t, store.AppendRecords(recs[recordDutyPageSize:]))
		got, err = x.recordsDuty(pos)
		require.NoError(t, err)
		require.Equal(t, DutyReconstructed, got.State, got.Detail)
		require.Equal(t, []uint64{0, recordDutyPageSize, recordDutyPageSize}, store.reads)
	})
}

func TestVRDutyAccountsForTheCommittedState(t *testing.T) {
	got := VRDuty(nil, nil)
	require.Equal(t, DutyReconstructed, got.State)
	require.Contains(t, got.Detail, "no validator-registry source")

	// without a registry the duty is still what reports the rounds a jump passed over: open until they are replayed and consumed
	gap := &CheckpointReplayGap{BelowEpoch: 2, Below: 40, RoundEpoch: 2, Round: 44, Gaps: 1}
	for _, backfill := range []*SuffixBackfillStatus{nil, {FromEpoch: 2, From: 41, ToEpoch: 2, To: 44, ReplayedEpoch: 2, Replayed: 44}} {
		got = VRDuty(nil, &VRObservation{Gap: gap, Backfill: backfill})
		require.Equal(t, DutyBackfilling, got.State)
		require.Equal(t, &DutyRange{FromEpoch: 2, From: 41, ToEpoch: 2, To: 44}, got.Missing)
		require.Contains(t, got.Detail, "reached over unexecuted blocks")
	}
	got = VRDuty(nil, &VRObservation{Gap: gap, Backfill: &SuffixBackfillStatus{FromEpoch: 2, From: 41, ToEpoch: 2, To: 44, ConsumedEpoch: 2, Consumed: 44}})
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Nil(t, got.Missing)

	got = VRDuty([]byte{0xff}, nil)
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "does not decode")
}

// A gap record that cannot be read is not the absence of a gap: the report fails, and with it the voting gate.
func TestDutiesFailOnAnUnreadableReplayGap(t *testing.T) {
	db, store := epochGapStore(t, 2, 41, 60)
	root := mockExecutedBlock(60, 59)
	root.ShardState.Control = &handoffstate.ControlState{Network: 5, Epoch: 2, Phase: "idle"}
	store.orchestration = mockOrchestration{shardConfigs: func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) { return nil, nil }}
	withTree(store, &BlockTree{root: newNode(&root)})
	report, err := store.Duties(nil, nil)
	require.NoError(t, err)
	require.Equal(t, DutyBackfilling, report.Duties[1].State)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Put(replayPositionKey, []byte{0xff}) }))
	_, err = store.Duties(nil, nil)
	require.ErrorContains(t, err, "checkpoint replay position")
}

func vrBackoffOf() backoff.HandoffBackoff {
	return backoff.HandoffBackoff{Epoch: 1, N: 4, Intent: make([]byte, 32)}
}

func TestCustodyDutyNeedsAProofForOutstandingWork(t *testing.T) {
	state, recs := newSourceLog(t, 1)
	records := RecordsDuty(state.Bytes(), recs)
	require.Equal(t, DutyReconstructed, records.State)

	// A retired generation is custody-bound work: the retirement consumed exposures on chain, so the boundary's state names the key and
	// the contract must prove it applied it. Without a proof the duty is missing, and the detail names what to prove.
	got := CustodyDuty(state.Bytes(), records, nil)
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "1 retired generations")
	require.Zero(t, got.Work["pendingAcks"])
	require.Zero(t, got.Work["closures"])

	// A state that names no custody key owes nothing at all.
	empty, err := rootrecords.DecodeState(rootrecords.NewState(1, 10).Bytes())
	require.NoError(t, err)
	got = CustodyDuty(empty.Bytes(), DutyStatus{Kind: DutyRecords, State: DutyReconstructed}, nil)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)

	t.Run("a committed handoff awaiting its acknowledgement needs the proof", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		committed, err := src.Commit(12, 2, 20, true, [32]byte{7})
		require.NoError(t, err)
		got := CustodyDuty(committed.Bytes(), records, nil)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "per-key facts")
		require.Equal(t, uint64(1), got.Work["pendingAcks"])
	})

	t.Run("a proof that consumed more than the prefix commits is refused", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		got := CustodyDuty(state.Bytes(), records, &CustodyFacts{Present: true, RecordCursor: src.Count + 1})
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "consumed")
	})

	t.Run("a proof that covers every key completes it", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		keys, err := CustodyObligationsOf(state.Bytes())
		require.NoError(t, err)
		facts := &CustodyFacts{Present: true, RecordCursor: src.Count, StateRoot: [32]byte{1}, RecordTip: src.Tip}
		for _, k := range keys.Retired {
			facts.Retired = append(facts.Retired, CustodyRetirement{CustodyKey: k, Retired: true, RefDigest: [32]byte{byte(k.ID)}})
		}
		got := CustodyDutyAt(state.Bytes(), records, facts, [32]byte{1}, true)
		require.Equal(t, DutyReconstructed, got.State, got.Detail)
		require.Equal(t, uint64(1), got.Work["retirements"])

		// a proof at another root than the head certifies completes nothing
		got = CustodyDutyAt(state.Bytes(), records, facts, [32]byte{2}, true)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "the head certifies")
	})

	t.Run("unapplied records are a range, not completeness", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		keys, err := CustodyObligationsOf(state.Bytes())
		require.NoError(t, err)
		facts := &CustodyFacts{Present: true, RecordCursor: 0}
		for _, k := range keys.Retired {
			facts.Retired = append(facts.Retired, CustodyRetirement{CustodyKey: k, Retired: true, RefDigest: [32]byte{byte(k.ID)}})
		}
		got := CustodyDuty(state.Bytes(), records, facts)
		require.Equal(t, DutyMissing, got.State)
		require.Equal(t, &DutyRange{From: 0, To: src.Count - 1}, got.Missing)
		require.Contains(t, got.Detail, "applied 0 of 1")
	})

	t.Run("a key the proof does not cover is missing by name", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		got := CustodyDuty(state.Bytes(), records, &CustodyFacts{Present: true, RecordCursor: src.Count})
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "no custody proof for retirement (1,1)")
	})

	t.Run("a substituted exposure chain is refused", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		got := CustodyDuty(state.Bytes(), records, &CustodyFacts{Present: true, RecordCursor: src.Count,
			Retired: []CustodyRetirement{{CustodyKey: CustodyKey{ID: 1, Generation: 1}, Retired: true, RefDigest: [32]byte{9}}}})
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "the state commits")
	})

	t.Run("a live exposure under a retired generation is refused", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		got := CustodyDuty(state.Bytes(), records, &CustodyFacts{Present: true, RecordCursor: src.Count,
			Retired: []CustodyRetirement{{CustodyKey: CustodyKey{ID: 1, Generation: 1}, Retired: true, RefDigest: [32]byte{1}, LiveExposures: 2}}})
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "live exposures")
	})

	t.Run("a resolved result whose session is still open is refused", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		var result [32]byte
		result[0] = 3
		closed, _, err := src.SessionClosed(result, 12, 2000)
		require.NoError(t, err)
		keys, err := CustodyObligationsOf(closed.Bytes())
		require.NoError(t, err)
		require.Equal(t, [][32]byte{result}, keys.Results)
		facts := &CustodyFacts{Present: true, RecordCursor: closed.Count}
		for _, k := range keys.Retired {
			facts.Retired = append(facts.Retired, CustodyRetirement{CustodyKey: k, Retired: true, RefDigest: [32]byte{byte(k.ID)}})
		}
		facts.Results = []CustodyResult{{ResultID: result, SessionOpen: true}}
		got := CustodyDutyAt(closed.Bytes(), DutyStatus{Kind: DutyRecords, State: DutyReconstructed}, facts, [32]byte{}, false)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "still holds the session")
		facts.Results = []CustodyResult{{ResultID: result}}
		got = CustodyDutyAt(closed.Bytes(), DutyStatus{Kind: DutyRecords, State: DutyReconstructed}, facts, [32]byte{}, false)
		require.Equal(t, DutyMissing, got.State, "a consumed count is a length; without the prefix's identity the duty cannot complete")
		require.Contains(t, got.Detail, "no record tip")

		facts.RecordTip = closed.Tip
		got = CustodyDutyAt(closed.Bytes(), DutyStatus{Kind: DutyRecords, State: DutyReconstructed}, facts, [32]byte{}, false)
		require.Equal(t, DutyReconstructed, got.State, got.Detail)
	})

	t.Run("an unproven fact set is not a proof", func(t *testing.T) {
		committed, err := srcWithPending(t, state)
		require.NoError(t, err)
		got := CustodyDuty(committed, records, &CustodyFacts{})
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "not proven")
	})

	t.Run("a generation without source state owes nothing", func(t *testing.T) {
		got := CustodyDuty(nil, DutyStatus{Kind: DutyRecords, State: DutyReconstructed}, nil)
		require.Equal(t, DutyReconstructed, got.State)
	})
}

// srcWithPending commits a handoff awaiting its acknowledgement on top of state, to exercise the outstanding-obligation path.
func srcWithPending(t *testing.T, state rootrecords.State) ([]byte, error) {
	t.Helper()
	src, err := rootrecords.DecodeState(state.Bytes())
	if err != nil {
		return nil, err
	}
	committed, err := src.Commit(12, 2, 20, true, [32]byte{7})
	if err != nil {
		return nil, err
	}
	return committed.Bytes(), nil
}

func TestDutySummaryNamesEveryObserver(t *testing.T) {
	d := Duties{Duties: []DutyStatus{
		{Kind: DutyRecords, State: DutyBackfilling},
		{Kind: DutyVR, State: DutyReconstructed},
		{Kind: DutyCustody, State: DutyMissing},
	}}
	require.Equal(t, "custody=missing records=backfilling vr=reconstructed", d.Summary())
}

// The head's coupled EVM shard, and only that one: the frozen parent the handoff wrote identifies the chain at the boundary, but past it the
// EVM shard's block advances every round, so a head whose EVM block is no longer the frozen parent is still the head's EVM shard. What a
// head cannot do is name two of them.
func TestCertifiedEVMShardIsTheSoleEVMShardOfTheHead(t *testing.T) {
	evm, other := types.PartitionShardID{PartitionID: 2, ShardID: "1"}, types.PartitionShardID{PartitionID: 1, ShardID: "1"}
	second := types.PartitionShardID{PartitionID: 2, ShardID: "2"}
	configs := map[types.PartitionShardID]*types.PartitionDescriptionRecord{
		evm:    {PartitionID: 2, PartitionTypeID: evmPartitionTypeID},
		second: {PartitionID: 3, PartitionTypeID: evmPartitionTypeID},
		other:  {PartitionID: 1, PartitionTypeID: 1},
	}
	frozen, later := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	head := func(blocks map[types.PartitionShardID][]byte) map[types.PartitionShardID]*ShardInfo {
		out := map[types.PartitionShardID]*ShardInfo{}
		for key, block := range blocks {
			out[key] = &ShardInfo{IR: &types.InputRecord{Version: 1, RoundNumber: 90, Epoch: 2, Hash: bytes.Repeat([]byte{0x33}, 32), BlockHash: block}}
		}
		return out
	}

	key, ok := certifiedEVMShard(head(map[types.PartitionShardID][]byte{evm: later, other: frozen}), configs, frozen)
	require.True(t, ok, "the EVM shard's block advanced past the frozen parent: the head still names it")
	require.Equal(t, evm, key)

	_, ok = certifiedEVMShard(head(map[types.PartitionShardID][]byte{evm: later}), configs, frozen)
	require.True(t, ok, "an EVM shard whose block is not the frozen parent is still selected")

	_, ok = certifiedEVMShard(head(map[types.PartitionShardID][]byte{evm: frozen, second: later}), configs, frozen)
	require.False(t, ok, "two EVM shards in one head name no chain")

	_, ok = certifiedEVMShard(head(map[types.PartitionShardID][]byte{second: frozen}), configs, frozen)
	require.True(t, ok, "the sole EVM shard is selected wherever the frozen parent sits")
	_, ok = certifiedEVMShard(head(map[types.PartitionShardID][]byte{other: frozen}), configs, frozen)
	require.False(t, ok, "a non-EVM shard is never the EVM state")

	_, ok = certifiedEVMShard(map[types.PartitionShardID]*ShardInfo{evm: nil}, configs, frozen)
	require.False(t, ok)
	_, ok = certifiedEVMShard(head(map[types.PartitionShardID][]byte{evm: later}), map[types.PartitionShardID]*types.PartitionDescriptionRecord{}, frozen)
	require.False(t, ok, "an EVM state without its configuration names nothing")
}

// A consumed count is a length, not a position: the duty completes only when the contract proves the identity of the prefix it consumed, and
// every handoff the state names as awaiting its acknowledgement is proved to be held by the contract.
func TestCustodyDutyRequiresThePrefixIdentityAndEveryCarriedObligation(t *testing.T) {
	state, recs := newSourceLog(t, 1)
	src, err := rootrecords.DecodeState(state.Bytes())
	require.NoError(t, err)
	records := RecordsDuty(state.Bytes(), recs)
	keys, err := CustodyObligationsOf(state.Bytes())
	require.NoError(t, err)
	complete := func() *CustodyFacts {
		facts := &CustodyFacts{Present: true, RecordCursor: src.Count, RecordTip: src.Tip}
		for _, k := range keys.Retired {
			facts.Retired = append(facts.Retired, CustodyRetirement{CustodyKey: k, Retired: true, RefDigest: [32]byte{byte(k.ID)}})
		}
		return facts
	}
	require.Equal(t, DutyReconstructed, CustodyDuty(state.Bytes(), records, complete()).State, "the prefix and every key are proved")

	// The identity of the consumed prefix, not only its length.
	facts := complete()
	facts.RecordTip = [32]byte{0xde, 0xad}
	got := CustodyDuty(state.Bytes(), records, facts)
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "the contract consumed the prefix ending")

	// A handoff the state names pending is an obligation of its own: the contract has to prove it holds it, and proving it acknowledged is a
	// contradiction with the state rather than a completion.
	pending, err := srcWithPending(t, state)
	require.NoError(t, err)
	pendingState, err := rootrecords.DecodeState(pending)
	require.NoError(t, err)
	pendingKeys, err := CustodyObligationsOf(pending)
	require.NoError(t, err)
	require.Len(t, pendingKeys.Pending, 1)
	withPending := func(proof *CustodyPending) *CustodyFacts {
		f := &CustodyFacts{Present: true, RecordCursor: pendingState.Count, RecordTip: pendingState.Tip}
		for _, k := range pendingKeys.Retired {
			f.Retired = append(f.Retired, CustodyRetirement{CustodyKey: k, Retired: true, RefDigest: [32]byte{byte(k.ID)}})
		}
		if proof != nil {
			f.Pending = []CustodyPending{*proof}
		}
		return f
	}
	pendingRecords := RecordsDuty(pending, recs)
	got = CustodyDuty(pending, pendingRecords, withPending(nil))
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "no custody proof for the pending handoff")

	body := pendingKeys.Pending[0]
	// An acknowledged handoff contradicts a state that still names it pending.
	got = CustodyDuty(pending, pendingRecords, withPending(&CustodyPending{BodyID: body, Reserved: true, SessionOpen: true, Acked: true}))
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "the contract has acknowledged the handoff")

	// The reservation itself is what proves the handoff is held: the acknowledgement pointer says nothing about it.
	got = CustodyDuty(pending, pendingRecords, withPending(&CustodyPending{BodyID: body, SessionOpen: true}))
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "no reserved, open assignment")

	got = CustodyDuty(pending, pendingRecords, withPending(&CustodyPending{BodyID: body, Reserved: true, SessionOpen: true}))
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
}

// An open intent is reconstructed only when the source behind it is established and the observer's history is complete: a missing
// publication, a witness still owed, a durable replay gap or a staged backlog all keep the duty short of reconstructed.
func TestVRDutyNeedsTheOpenIntentsSourceAndACompleteHistory(t *testing.T) {
	openBackoff := vrBackoffOf()
	openBackoff.LastView = 1
	vr, err := rootregistry.RootState{Backoff: openBackoff, Acknowledged: [32]byte{0x01}, OpenUCTime: 900,
		StagedBody: [32]byte{0x02}, StagedResult: [32]byte{0x03}}.Encode()
	require.NoError(t, err)

	got := VRDuty(vr, nil)
	require.Equal(t, DutyMissing, got.State, "an open intent without an established source is not reconstructed")
	require.Contains(t, got.Detail, "first certified publication")

	got = VRDuty(vr, &VRObservation{Source: &VRSource{Result: [32]byte{0x09}}})
	require.Equal(t, DutyMissing, got.State, "the source must be the publication the staged primary names")
	require.Contains(t, got.Detail, "the observer published")

	source := &VRObservation{Source: &VRSource{Result: [32]byte{0x03}, AnchorRound: 41}}
	got = VRDuty(vr, source)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)

	awaiting := *source
	awaiting.Awaiting = [][32]byte{{0x07}}
	got = VRDuty(vr, &awaiting)
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "still owe their witness")

	gapped := *source
	gapped.Gap = &CheckpointReplayGap{Below: 40, Round: 44, Gaps: 1}
	got = VRDuty(vr, &gapped)
	require.Equal(t, DutyBackfilling, got.State)
	require.Equal(t, &DutyRange{From: 41, To: 44}, got.Missing, "the range owed starts at the first round the jump did not execute")

	backlogged := *source
	backlogged.Backlog = ReplayStatus{Staged: true, From: 41, To: 44, Remaining: 3}
	got = VRDuty(vr, &backlogged)
	require.Equal(t, DutyBackfilling, got.State)
	require.Equal(t, &DutyRange{From: 41, To: 44}, got.Missing)

	// A range the import could not verify round by round is not history: the duty reports it as outstanding work.
	withheld := *source
	withheld.Backlog = ReplayStatus{Unverified: []UnverifiedReplay{{FromEpoch: 1, FromRound: 41, ToEpoch: 1, ToRound: 44, Count: 4}}}
	got = VRDuty(vr, &withheld)
	require.Equal(t, DutyBackfilling, got.State)
	require.Equal(t, &DutyRange{FromEpoch: 1, From: 41, ToEpoch: 1, To: 44}, got.Missing)
	require.Contains(t, got.Detail, "no per-round proof")

	// A stored acknowledgement with nothing open needs none of it: the duty is about the work the observer owes now.
	quiet, err := rootregistry.RootState{Backoff: vrBackoffOf(), Acknowledged: [32]byte{0x01}}.Encode()
	require.NoError(t, err)
	got = VRDuty(quiet, nil)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
}

// A closed epoch whose liability has no closure yet is an obligation the proof has to cover: the closure is a record of the log, so what the
// contract must prove is that it does not already carry one — and that it is not left unproven, which is what the duty says instead.
func TestCustodyDutyRequiresAProofForEveryAwaitingClosure(t *testing.T) {
	state, recs := newSourceLog(t, 1)
	state.Awaiting = []rootrecords.Awaiting{{Epoch: 1, HRound: 4}}
	raw := state.Bytes()
	src, err := rootrecords.DecodeState(raw)
	require.NoError(t, err)
	keys, err := CustodyObligationsOf(raw)
	require.NoError(t, err)
	require.Equal(t, []uint64{1}, keys.Awaiting)

	records := RecordsDuty(raw, recs)
	facts := &CustodyFacts{Present: true, RecordCursor: src.Count, RecordTip: src.Tip}
	for _, k := range keys.Retired {
		facts.Retired = append(facts.Retired, CustodyRetirement{CustodyKey: k, Retired: true, RefDigest: [32]byte{byte(k.ID)}})
	}
	got := CustodyDuty(raw, records, facts)
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "no custody proof for the closure of epoch 1")

	// The contract carrying the closure the state still awaits contradicts the state.
	facts.Awaiting = []CustodyClosure{{Epoch: 1, Closed: true}}
	got = CustodyDuty(raw, records, facts)
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "already carries the closure of epoch 1")

	facts.Awaiting = []CustodyClosure{{Epoch: 1}}
	got = CustodyDuty(raw, records, facts)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
}

// A bound view whose intent the committed evidence shows is no longer derivable needs no source: every root derives no intent there. The
// committed proof never stands in for a staged primary's source, and the rest of the duty still applies.
func TestVRDutyAcceptsABoundViewWithNoDerivableIntent(t *testing.T) {
	bound := vrBackoffOf()
	bound.LastView = 1
	vr, err := rootregistry.RootState{Backoff: bound, Acknowledged: [32]byte{0x01}, OpenUCTime: 900}.Encode()
	require.NoError(t, err)

	got := VRDuty(vr, &VRObservation{})
	require.Equal(t, DutyMissing, got.State, "without the committed proof the open intent still needs its source")
	require.Contains(t, got.Detail, "the open intent's first certified publication is not established")

	got = VRDuty(vr, &VRObservation{NoIntent: true})
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Contains(t, got.Detail, "not derivable over the committed state")
	require.EqualValues(t, 1, got.Work["openIntent"])

	got = VRDuty(vr, &VRObservation{NoIntent: true, Awaiting: [][32]byte{{0x07}}})
	require.Equal(t, DutyMissing, got.State, "a witness still owed is outstanding whatever the intent")
	got = VRDuty(vr, &VRObservation{NoIntent: true, Backlog: ReplayStatus{Staged: true, From: 41, To: 44, Remaining: 3}})
	require.Equal(t, DutyBackfilling, got.State, "an incomplete history is outstanding whatever the intent")

	staged, err := rootregistry.RootState{Backoff: bound, Acknowledged: [32]byte{0x01}, OpenUCTime: 900,
		StagedBody: [32]byte{0x02}, StagedResult: [32]byte{0x03}}.Encode()
	require.NoError(t, err)
	got = VRDuty(staged, &VRObservation{NoIntent: true})
	require.Equal(t, DutyMissing, got.State, "a staged primary always needs its verified publication")
	require.Contains(t, got.Detail, "the staged result's first certified publication is not established")
}

func TestRegistryDutyVerifiesBothSidesOfCursor(t *testing.T) {
	src := rootrecords.NewState(1, 10)
	facts := CustodyFacts{Present: true, Layout: CustodyLayoutRegistry, StateRoot: [32]byte{1}, BlockHash: [32]byte{2}}
	var log []rootrecords.Record
	for id := uint64(1); id <= 3; id++ {
		next, r, err := src.HolderRetire(1, id, 1, [32]byte{byte(id)}, 0, 10+id, 100+id)
		require.NoError(t, err)
		src = next
		log = append(log, *r)
		facts.Retired = append(facts.Retired, CustodyRetirement{CustodyKey: CustodyKey{Holder: 1, ID: id, Generation: 1}})
	}
	records := RecordsDuty(src.Bytes(), log)
	require.Equal(t, DutyReconstructed, records.State)
	registry := &registryDutyHead{block: facts.BlockHash, read: func(i uint64, _ int) ([]rootrecords.Record, error) {
		if i >= uint64(len(log)) {
			return nil, nil
		}
		return log[i : i+1], nil // short pages, including when several records remain
	}}
	root := facts.StateRoot
	check := func(proof *CustodyFacts) DutyStatus {
		return custodyDutyAt(src.Bytes(), records, proof, root, true, registry)
	}
	for i := range log {
		d := check(&facts)
		require.Equal(t, DutyPending, d.State, d.Detail)
		require.Equal(t, &DutyRange{From: uint64(i), To: 2}, d.Pending)
		require.Nil(t, d.Missing)
		facts.RecordCursor++
		facts.RecordTip = log[i].ID
		facts.Retired[i].Retired = true
	}
	require.Equal(t, DutyReconstructed, check(&facts).State)
	facts.RecordCursor, facts.RecordTip = 1, log[0].ID
	facts.Retired[1].Retired, facts.Retired[2].Retired = false, false
	require.Equal(t, DutyMissing, check(nil).State)
	require.Equal(t, DutyMissing, CustodyDutyAt(src.Bytes(), records, &facts, root, true).State)
	require.Equal(t, DutyMissing, custodyDutyAt(src.Bytes(), records, &facts, root, false, registry).State)
	for name, damage := range map[string]func(*CustodyFacts){
		"unverified":                       func(f *CustodyFacts) { f.Present = false },
		"wrong layout":                     func(f *CustodyFacts) { f.Layout = CustodyLayoutP85 },
		"previous state":                   func(f *CustodyFacts) { f.StateRoot[1]++ },
		"previous block at same state":     func(f *CustodyFacts) { f.BlockHash[1]++ },
		"missing tip":                      func(f *CustodyFacts) { f.RecordTip = [32]byte{} },
		"wrong tip":                        func(f *CustodyFacts) { f.RecordTip[0]++ },
		"nonempty tip at zero":             func(f *CustodyFacts) { f.RecordCursor = 0 },
		"ahead":                            func(f *CustodyFacts) { f.RecordCursor = 4 },
		"missing unapplied key":            func(f *CustodyFacts) { f.Retired = f.Retired[:2] },
		"missing effect in applied prefix": func(f *CustodyFacts) { f.Retired[0].Retired = false },
		"premature effect":                 func(f *CustodyFacts) { f.Retired[2].Retired = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := facts
			f.Retired = append([]CustodyRetirement(nil), facts.Retired...)
			damage(&f)
			require.Equal(t, DutyMissing, check(&f).State)
		})
	}
	// The records duty may have cached the committed tip. The interval
	// required for pending application must still be present and intact.
	for i := range log {
		log[i].ID[0]++
		require.Equal(t, DutyMissing, check(&facts).State)
		log[i].ID[0]--
	}
	records.State = DutyBackfilling
	require.Equal(t, DutyMissing, check(&facts).State)
	records.State = DutyReconstructed
	log = log[:2]
	require.Equal(t, DutyMissing, check(&facts).State)
}

func TestRegistryClosureStillNeedsProofAndReservation(t *testing.T) {
	src := rootrecords.NewState(2, 10)
	src.Awaiting = []rootrecords.Awaiting{{Epoch: 1, HRound: 8}}
	data := make([]byte, 192)
	data[63] = 8
	src, closure, err := src.Close(1, data, 11, 101)
	require.NoError(t, err)
	proof := &CustodyFacts{Present: true, Layout: CustodyLayoutRegistry, StateRoot: [32]byte{1}, BlockHash: [32]byte{2}}
	reg := &registryDutyHead{block: proof.BlockHash, read: func(uint64, int) ([]rootrecords.Record, error) {
		return []rootrecords.Record{closure}, nil
	}}
	check := func(facts *CustodyFacts) DutyStatus {
		raw := src.Bytes()
		return custodyDutyAt(raw, RecordsDuty(raw, []rootrecords.Record{closure}), facts, proof.StateRoot, true, reg)
	}
	require.Equal(t, DutyMissing, check(nil).State, "a closure alone requires a cursor proof")
	require.Equal(t, DutyPending, check(proof).State)
	closure.ClosedEpoch++
	require.Equal(t, DutyMissing, check(proof).State, "closed epoch is outside the record ID")
	closure.ClosedEpoch--
	body := [32]byte{7}
	src.Pending = []rootrecords.PendingH{{BodyID: body, RootEpoch: 2}}
	require.Equal(t, DutyMissing, check(proof).State)
	proof.Pending = []CustodyPending{{BodyID: body, Reserved: true, SessionOpen: true}}
	require.Equal(t, DutyPending, check(proof).State)
	proof.Pending[0].Acked = true
	require.Equal(t, DutyMissing, check(proof).State)
}
