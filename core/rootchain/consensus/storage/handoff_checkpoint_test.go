package storage

import (
	"bytes"
	"crypto"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// commitChildless commits with a certificate whose block the fixture does not build: a bare child stands in for it, as every certificate a
// root processes is for a block it holds.
func commitChildless(bt *BlockTree, qc *rctypes.QuorumCert, quorumReadiness ...bool) ([]*certification.CertificationResponse, error) {
	round := qc.GetRound()
	if _, ok := bt.roundToNode[round]; !ok {
		parent := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: qc.GetParentRound()}, LedgerCommitInfo: &types.UnicitySeal{Version: 1}}
		if n, ok := bt.roundToNode[qc.GetParentRound()]; ok && n.data.Qc != nil {
			parent = n.data.Qc
		}
		bt.roundToNode[round] = newNode(&ExecutedBlock{BlockData: &rctypes.BlockData{Round: round, Qc: parent, Payload: &rctypes.Payload{}}})
		defer delete(bt.roundToNode, round)
	}
	return bt.commit(qc, len(quorumReadiness) > 0 && quorumReadiness[0])
}

// commitRound commits the block of `round` with a commit certificate for it: the same certificate for every root, as every honest root
// sees the same one (only its signature subset may differ, which these tests do not model).
func commitRound(t *testing.T, s *BlockStore, round uint64) {
	t.Helper()
	b, err := s.Block(round)
	require.NoError(t, err)
	// the committed block carries the QC that certified it, as a running root's does
	b.Qc = certOfBlock(b)
	_, err = commitChildless(s.tree(), &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: round + 1, ParentRoundNumber: round, Epoch: 1},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, RootChainRoundNumber: round, Epoch: 1, Hash: b.RootHash}})
	require.NoError(t, err)
}

type committedHandoff struct {
	s      *BlockStore
	dbPath string
}

// newCommittedHandoff builds a root that commits the handoff record at round 4 and then commits `later` more (empty) blocks, so its
// current committed root is round 4+later while the record was carried by round 4.
func newCommittedHandoff(t *testing.T, later int, beforeCommit ...func(BoltDB)) committedHandoff {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path, WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(crypto.SHA256, db, emptyOrchestration(), logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	s.handoffAuth = testRecordAuthority{}
	installTestFrozenShard(t, s, bytes.Repeat([]byte{0x42}, 32))
	zero := make([]byte, 32)
	body, frozen := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tr, err := s.tree().Root().ShardState.States[types.PartitionShardID{PartitionID: 8, ShardID: (types.ShardID{}).Key()}].TR.Hash()
	require.NoError(t, err)
	addProfileBlock(t, s, 2, [][]byte{record("prepare", 2, profileActivationRound, zero, body, zero)})
	addProfileBlock(t, s, 3, [][]byte{record("freeze", 3, profileActivationRound, frozen, body, zero)})
	addProfileBlock(t, s, 4, [][]byte{record("commit", 4, profileActivationRound, frozen, body, tr)})
	for r := uint64(5); r < uint64(5+later); r++ {
		addProfileBlock(t, s, r, nil)
	}
	for _, f := range beforeCommit {
		f(db)
	}
	for r := uint64(4); r < uint64(4+later+1); r++ {
		commitRound(t, s, r)
	}
	return committedHandoff{s: s, dbPath: path}
}

func checkpointBytes(t *testing.T, s *BlockStore) []byte {
	t.Helper()
	head, path, record, err := s.HandoffCheckpoint()
	require.NoError(t, err)
	require.EqualValues(t, 4, record.OrderedRound)
	raw, err := types.Cbor.Marshal(canonicalCheckpoint{Block: head, Path: path})
	require.NoError(t, err)
	return raw
}

// Two roots that committed the same handoff at different times, with different "current root" views, serve byte-identical checkpoints:
// the block that carried the commit record, not whatever block is the committed root when they are asked.
func TestRootsWithDifferentCommitTimingsServeTheSameCheckpoint(t *testing.T) {
	early := newCommittedHandoff(t, 0) // the record's block is still the committed root
	late := newCommittedHandoff(t, 3)  // three empty blocks have committed since
	require.EqualValues(t, 4, early.s.tree().Root().GetRound())
	require.EqualValues(t, 7, late.s.tree().Root().GetRound())
	a, b := checkpointBytes(t, early.s), checkpointBytes(t, late.s)
	require.Equal(t, a, b)

	head, _, _, err := late.s.HandoffCheckpoint()
	require.NoError(t, err)
	require.EqualValues(t, 4, head.Block.Round, "the block that carries the record")
	require.NotEmpty(t, head.Block.Payload.HandoffRecords)
	_, err = late.s.Block(4)
	require.Error(t, err, "that block is pruned from the block store: the checkpoint is the only copy")
}

// A restart between the commit and the serving still serves the checkpoint that was captured when the record committed.
func TestTheCheckpointSurvivesARestartAfterLaterCommits(t *testing.T) {
	h := newCommittedHandoff(t, 2)
	want := checkpointBytes(t, h.s)
	require.NoError(t, h.s.storage.(BoltDB).Close())

	db, err := NewBoltStorage(h.dbPath, WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	reopened, err := New(crypto.SHA256, db, h.s.orchestration, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	require.Equal(t, want, checkpointBytes(t, reopened))
}

// A stored checkpoint that is not a checkpoint at all, or that is another record's, is refused, never served.
func TestAStoredCheckpointOfAnotherRecordOrGarbageIsRefused(t *testing.T) {
	donor := newCommittedHandoff(t, 0)
	head, path, _, err := donor.s.HandoffCheckpoint()
	require.NoError(t, err)
	head.Control.RecordBytes = append(append([]byte(nil), head.Control.RecordBytes...), 0) // another record than the one the root commits
	anotherRecord, err := types.Cbor.Marshal(canonicalCheckpoint{Block: head, Path: path})
	require.NoError(t, err)

	for name, stored := range map[string][]byte{"garbage": []byte("not a checkpoint"), "another record": anotherRecord} {
		t.Run(name, func(t *testing.T) {
			h := newCommittedHandoff(t, 1, func(db BoltDB) { require.NoError(t, db.StoreHandoffCheckpoint(2, stored)) })
			_, _, _, err := h.s.HandoffCheckpoint()
			require.ErrorIs(t, err, ErrHandoffRecord)
			require.NotErrorIs(t, err, ErrNoHandoffCheckpoint, "damage is not absence")
		})
	}
}

// Without a stored checkpoint (a root whose commit predates the capture, or one that learned the state by recovery) the root serves its
// current committed root, as before: valid, but not canonical. The store is what makes it canonical.
func TestWithoutAStoredCheckpointTheCurrentCommittedRootIsServed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.db")
	db, err := NewBoltStorage(path, WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(crypto.SHA256, plainStore{db}, emptyOrchestration(), logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	s.handoffAuth = testRecordAuthority{}
	installTestFrozenShard(t, s, bytes.Repeat([]byte{0x42}, 32))
	zero := make([]byte, 32)
	body, frozen := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tr, err := s.tree().Root().ShardState.States[types.PartitionShardID{PartitionID: 8, ShardID: (types.ShardID{}).Key()}].TR.Hash()
	require.NoError(t, err)
	addProfileBlock(t, s, 2, [][]byte{record("prepare", 2, profileActivationRound, zero, body, zero)})
	addProfileBlock(t, s, 3, [][]byte{record("freeze", 3, profileActivationRound, frozen, body, zero)})
	addProfileBlock(t, s, 4, [][]byte{record("commit", 4, profileActivationRound, frozen, body, tr)})
	addProfileBlock(t, s, 5, nil)
	commitRound(t, s, 4)
	commitRound(t, s, 5)
	head, _, _, err := s.HandoffCheckpoint()
	require.NoError(t, err)
	require.EqualValues(t, 5, head.Block.Round)
}

// plainStore hides the checkpoint methods of the Bolt store, as a store without checkpoint retention.
type plainStore struct{ PersistentStore }

// the plain store hides the checkpoint archive, not the profile pin (which the handoff profile requires)
func (p plainStore) NetworkProfile() (uint64, bool, error) {
	return p.PersistentStore.(profilePin).NetworkProfile()
}
func (p plainStore) SetNetworkProfile(v uint64) error {
	return p.PersistentStore.(profilePin).SetNetworkProfile(v)
}

// the plain store hides the checkpoint archive, but a commit still needs somewhere to keep the control cut (and takes the separate
// writes, as the store has no atomic commit)
func (p plainStore) PutCut(e CutEntry) error { return p.PersistentStore.(CutStore).PutCut(e) }
func (p plainStore) GetCut(k CutKey) (DurableCut, error) {
	return p.PersistentStore.(CutStore).GetCut(k)
}

// The shard entries come from a map; their order is canonical (partition, then shard), call after call.
func TestShardEntriesAreInCanonicalOrder(t *testing.T) {
	states := map[types.PartitionShardID]*ShardInfo{}
	key := []byte{0x3, 0x24, 0x8b, 0x61, 0x68, 0x51, 0xac, 0x6e, 0x43, 0x7e, 0xc2, 0x4e, 0xcc, 0x21, 0x9e, 0x5b, 0x42, 0x43, 0xdf, 0xa5, 0xdb, 0xdb, 0x8, 0xce, 0xa6, 0x48, 0x3a, 0xc9, 0xe0, 0xdc, 0x6b, 0x55, 0xcd}
	for p := types.PartitionID(20); p >= 8; p-- {
		conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: p, PartitionTypeID: 8, Validators: []*types.NodeInfo{{NodeID: "n", SigKey: key, Stake: 1}}}
		si, err := NewShardInfo(conf, crypto.SHA256)
		require.NoError(t, err)
		states[types.PartitionShardID{PartitionID: p, ShardID: conf.ShardID.Key()}] = si
	}
	block := &ExecutedBlock{ShardState: ShardStates{States: states}}
	var first []types.PartitionID
	for i := 0; i < 40; i++ {
		info, err := toRecoveryShardInfo(block)
		require.NoError(t, err)
		var order []types.PartitionID
		for _, e := range info {
			order = append(order, e.Partition)
		}
		if first == nil {
			first = order
			for j := 1; j < len(order); j++ {
				require.Less(t, order[j-1], order[j], fmt.Sprint(order))
			}
		}
		require.Equal(t, first, order)
	}
}

// recoverFrom is a second root that recovers from the donor's committed head, as a lagging root does from a peer's state.
func recoverFrom(t *testing.T, donor committedHandoff) *BlockStore {
	t.Helper()
	state, err := donor.s.GetState()
	require.NoError(t, err)
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "recovered.db"), WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	s, err := NewFromState(crypto.SHA256, state.CommittedHead, db, donor.s.orchestration, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	s.handoffAuth = testRecordAuthority{}
	return s
}

// A root that recovers with the block that carries the record as its head captures the canonical checkpoint itself: its checkpoint is
// byte-identical to the donor's, before and after it commits a later block (which would otherwise skip the capture).
func TestARootRecoveredWithTheCarrierAsHeadServesTheCanonicalCheckpoint(t *testing.T) {
	donor := newCommittedHandoff(t, 0)
	want := checkpointBytes(t, donor.s)
	recovered := recoverFrom(t, donor)
	require.EqualValues(t, 4, recovered.tree().Root().GetRound())
	require.Equal(t, want, checkpointBytes(t, recovered))

	addProfileBlock(t, recovered, 5, nil)
	commitRound(t, recovered, 5)
	require.EqualValues(t, 5, recovered.tree().Root().GetRound())
	require.Equal(t, want, checkpointBytes(t, recovered), "a later commit does not change what it serves")
}

func TestRecoveringTheCarrierProjectsTheCheckpointAndReplayGapOnce(t *testing.T) {
	donor := newCommittedHandoff(t, 0)
	state, err := donor.s.GetState()
	require.NoError(t, err)
	db, err := OpenRootBoltStorageWithDurability(filepath.Join(t.TempDir(), "root.db"), RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	follower := boundaryHandoffStore(t, db)
	before := rootBoundarySequence(t, db.boundary)

	recovered, err := follower.RecoverFromStateAt(state.CommittedHead, 1)
	require.NoError(t, err)
	require.Equal(t, checkpointBytes(t, donor.s), checkpointBytes(t, recovered))
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.NotNil(t, gap)
	require.EqualValues(t, 1, gap.Below)
	require.EqualValues(t, 4, gap.Round)
	require.Equal(t, before+1, rootBoundarySequence(t, db.boundary))
}

// A root that recovers to a head PAST the carrier cannot capture it (every peer pruned it): it refuses, with ErrHandoffRecord, and never
// serves the current root, which would be a non-canonical copy that the bundle archive then keeps for good.
func TestARootRecoveredPastTheCarrierRefusesToServeTheCheckpoint(t *testing.T) {
	donor := newCommittedHandoff(t, 2)
	require.EqualValues(t, 6, donor.s.tree().Root().GetRound())
	recovered := recoverFrom(t, donor)
	require.EqualValues(t, 6, recovered.tree().Root().GetRound())
	_, _, _, err := recovered.HandoffCheckpoint()
	require.ErrorIs(t, err, ErrNoHandoffCheckpoint)
	// while a root that committed it serves it
	require.NotEmpty(t, checkpointBytes(t, donor.s))
}

// logSink collects the records a logger wrote.
type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(p))
	return len(p), nil
}

func (l *logSink) errors() (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, "level=ERROR") && strings.Contains(line, "HANDOFF CHECKPOINT MISMATCH") {
			n++
		}
	}
	return n
}

// A checkpoint captured again for a handoff that already has one is compared by its signature-stripped identity (#355): another valid
// signature subset of the same certificates is the same checkpoint and is silent, anything else is logged at ERROR, and neither is refused.
func TestARecapturedCheckpointIsComparedBySignatureStrippedIdentity(t *testing.T) {
	h := newCommittedHandoff(t, 0)
	store := h.s.storage.(BoltDB)
	sink := &logSink{}
	h.s.tree().log = slog.New(slog.NewTextHandler(sink, nil))
	stored, err := store.HandoffCheckpoint(2)
	require.NoError(t, err)
	require.NotEmpty(t, stored)

	checkpoint := func(mutate func(*canonicalCheckpoint)) []byte {
		var c canonicalCheckpoint
		require.NoError(t, types.Cbor.Unmarshal(stored, &c))
		mutate(&c)
		raw, err := types.Cbor.Marshal(c)
		require.NoError(t, err)
		return raw
	}
	t.Run("the identical bytes are silent", func(t *testing.T) {
		h.s.tree().compareWithStoredCheckpoint(2, store, stored)
		require.Zero(t, sink.errors())
	})
	t.Run("another signature subset of the same certificates is silent", func(t *testing.T) {
		other := checkpoint(func(c *canonicalCheckpoint) {
			sign := func(qc *rctypes.QuorumCert, fill byte) {
				if qc == nil {
					return
				}
				qc.Signatures = map[string]hex.Bytes{"another-root": bytes.Repeat([]byte{fill}, 65)}
				if qc.LedgerCommitInfo != nil {
					qc.LedgerCommitInfo.Signatures = types.SignatureMap{"another-root": bytes.Repeat([]byte{fill + 1}, 65)}
				}
			}
			sign(c.Block.CommitQc, 7)
			sign(c.Block.Qc, 9)
			sign(c.Block.Block.Qc, 11)
		})
		require.NotEqual(t, stored, other, "premise: the bytes differ")
		a, err := checkpointIdentity(stored)
		require.NoError(t, err)
		b, err := checkpointIdentity(other)
		require.NoError(t, err)
		require.Equal(t, a, b, "the identity ignores signatures")
		h.s.tree().compareWithStoredCheckpoint(2, store, other)
		require.Zero(t, sink.errors())
	})
	t.Run("another subset of the signatures of scheme 2 certificates is silent: both signature maps are witnesses", func(t *testing.T) {
		scheme2 := func(vote, seal byte) []byte {
			return checkpoint(func(c *canonicalCheckpoint) {
				for _, qc := range []*rctypes.QuorumCert{c.Block.CommitQc, c.Block.Qc, c.Block.Block.Qc} {
					if qc != nil {
						if qc.LedgerCommitInfo == nil {
							qc.LedgerCommitInfo = &types.UnicitySeal{Version: 1, PreviousHash: []byte{1}} // a scheme 2 certificate always has commit info
						}
						qc.Scheme = 2
						qc.Signatures = map[string]hex.Bytes{"a-root": bytes.Repeat([]byte{vote}, 65)}
						qc.SealSignatures = map[string]hex.Bytes{"a-root": bytes.Repeat([]byte{seal}, 65)}
					}
				}
			})
		}
		a, err := checkpointIdentity(scheme2(1, 2))
		require.NoError(t, err)
		b, err := checkpointIdentity(scheme2(3, 4))
		require.NoError(t, err)
		require.Equal(t, a, b, "neither the vote nor the seal signatures are part of the identity")
		plain, err := checkpointIdentity(stored)
		require.NoError(t, err)
		require.NotEqual(t, a, plain, "the wire form is")
	})
	t.Run("a different record, block or garbage is logged at ERROR", func(t *testing.T) {
		for name, raw := range map[string][]byte{
			"another control record": checkpoint(func(c *canonicalCheckpoint) {
				c.Block.Control.RecordBytes = append(bytes.Clone(c.Block.Control.RecordBytes), 0)
			}),
			"another block":     checkpoint(func(c *canonicalCheckpoint) { c.Block.Block.Round++ }),
			"another root hash": checkpoint(func(c *canonicalCheckpoint) { c.Block.CommitQc.LedgerCommitInfo.Hash = bytes.Repeat([]byte{1}, 32) }),
			"garbage":           []byte("not a checkpoint"),
		} {
			before := sink.errors()
			h.s.tree().compareWithStoredCheckpoint(2, store, raw)
			require.Equal(t, before+1, sink.errors(), name)
		}
	})
	t.Run("nothing stored yet is silent, and storing again never refuses or replaces", func(t *testing.T) {
		before := sink.errors()
		h.s.tree().compareWithStoredCheckpoint(9, store, []byte("anything")) // no checkpoint for epoch 9
		require.Equal(t, before, sink.errors())
		require.NoError(t, store.StoreHandoffCheckpoint(2, []byte("different bytes")), "a second store is still a no-op, not a refusal")
		after, err := store.HandoffCheckpoint(2)
		require.NoError(t, err)
		require.Equal(t, stored, after, "the first copy is what is served")
	})
}

// The install of the epoch anchor replaces the committed root by a synthetic one without a commit certificate; the stored canonical
// checkpoint must still be served after it, and after a restart over the same store (P85 run 23: the closure of epoch 1 is built after
// the install restart).
func TestTheCheckpointIsServedAfterTheEpochAnchorIsInstalled(t *testing.T) {
	f := newAssignmentFixture(t)
	f.useRealOrchestration(t)
	f.seedFees(t)
	h := f.commitAssignment(t)
	_, _, rec, err := f.store.HandoffCheckpoint()
	require.NoError(t, err, "before the install")
	raw, err := f.store.storage.(interface{ HandoffCheckpoint(uint64) ([]byte, error) }).HandoffCheckpoint(rec.Epoch + 1)
	require.NoError(t, err)
	require.NotEmpty(t, raw, "the checkpoint is stored")
	_, err = f.store.InstallEpochAnchor(h.head, h.verified, h.genesis)
	require.NoError(t, err)
	_, _, _, err = f.store.HandoffCheckpoint()
	require.NoError(t, err, "after the install")
	s, err := New(crypto.SHA256, f.store.storage, f.orch, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	_, _, _, err = s.HandoffCheckpoint()
	require.NoError(t, err, "after the restart")
}
