package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

// permitCheckpointVoting lets this test binary sign from a checkpoint start in the generation, as a qualification build's ldflags would.
func permitCheckpointVoting(t *testing.T, generation [32]byte) {
	t.Helper()
	prior := checkpointVotingGenerations
	checkpointVotingGenerations = hex.EncodeToString(generation[:])
	t.Cleanup(func() { checkpointVotingGenerations = prior })
}

type dutiesFunc func(epoch, round uint64) error

func (f dutiesFunc) DutiesComplete(epoch, round uint64) error { return f(epoch, round) }

// signedLog records every consensus statement an identity released, by (kind, epoch, round): two different statements at one slot are an
// equivocation, whichever instance of the identity released them.
type signedLog struct {
	mu        sync.Mutex
	seen      map[string][]byte
	conflicts []string
	count     int
}

func newSignedLog() *signedLog { return &signedLog{seen: map[string][]byte{}} }

func (l *signedLog) note(msg any) {
	var key string
	var statement []byte
	switch m := msg.(type) {
	case *abdrc.VoteMsg:
		info, _ := types.Cbor.Marshal(m.VoteInfo)
		seal, _ := types.Cbor.Marshal(m.LedgerCommitInfo)
		key, statement = fmt.Sprintf("vote/%d/%d", m.VoteInfo.Epoch, m.VoteInfo.RoundNumber), append(info, seal...)
	case *abdrc.TimeoutMsg:
		key = fmt.Sprintf("timeout/%d/%d", m.Timeout.Epoch, m.Timeout.Round)
		statement = fmt.Appendf(nil, "%d", m.Timeout.HighQc.GetRound())
	case *abdrc.ProposalMsg:
		hash, _ := types.Cbor.Marshal(m.Block)
		key, statement = fmt.Sprintf("proposal/%d/%d", m.Block.Epoch, m.Block.Round), hash
	default:
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.count++
	if prior, ok := l.seen[key]; ok && !bytes.Equal(prior, statement) {
		l.conflicts = append(l.conflicts, key)
	}
	l.seen[key] = statement
}

func (l *signedLog) snapshot() (count int, conflicts []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count, slices.Clone(l.conflicts)
}

// TestCheckpointCustodyReturningValidatorAfterHostReplacement replaces an incumbent's host: the old instance stops, its root store is fenced and
// its signing state transferred into a fresh checkpoint-started home of the same key. The new instance follows and signs nothing while its gate
// is off, votes once the gate opens (the chain then needs its vote: a second incumbent is stopped), stops signing when the gate is turned off,
// and no two different statements are ever released under the identity by the two instances together.
func TestCheckpointCustodyReturningValidatorAfterHostReplacement(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	old := c.roots[3]
	id := old.node.PeerConf.ID
	log := newSignedLog()
	c.net.filter = func(from, to peer.ID, msg any) bool {
		if from == id {
			log.note(msg)
		}
		return false
	}
	c.run()
	require.NoError(t, c.handoff(c.plan(nil)))
	c.all(30*time.Second, "incumbents installed the executed handoff", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.Eventually(t, func() bool { n, _ := log.snapshot(); return n > 0 }, 10*time.Second, 20*time.Millisecond)

	require.True(t, c.commits(2, 3, 30*time.Second), "the old host votes on certificates of the new epoch")
	// the old host is quiesced: its process is gone before its store is touched
	old.stop()
	old.stop = nil
	c.roots = c.roots[:3]
	voter := c.roots[0]
	bundle, ok, err := voter.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := voter.cm.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	generation, err := GenerationOf(voter.cm.utbStore)
	require.NoError(t, err)

	// the new home: a fresh checkpoint follower store, and a key fence that can receive the key
	dir := t.TempDir()
	fresh := &rulesRoot{node: old.node, trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
	fresh.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.db.Close() })
	require.NoError(t, fresh.db.MarkCheckpointFollower(entryID))
	home, err := signerjournal.InitHome(dir)
	require.NoError(t, err)

	// fence the old store and build the package; a resumed export (after a crash) fences nothing twice and reads the same state
	state, err := old.db.FenceSignerTransfer(home)
	require.NoError(t, err)
	again, err := old.db.FenceSignerTransfer(home)
	require.NoError(t, err)
	require.Equal(t, state, again)
	_, err = old.db.FenceSignerTransfer([32]byte{9})
	require.ErrorIs(t, err, storage.ErrSignerTransferred)
	require.NotZero(t, state.HighestVotedRound)
	require.NotEmpty(t, state.Decisions)
	require.NotEmpty(t, state.HighQC, "the lock certificate travels with the state")
	key, err := old.node.Signer.Verifier()
	require.NoError(t, err)
	pub, err := key.MarshalPublicKey()
	require.NoError(t, err)
	binding := signerjournal.Binding{Network: c.old.NetworkID, Generation: generation, NodeID: id.String(), Key: pub}
	pkg, err := signerjournal.BuildTransfer(binding, old.node.Signer, TransferSigningState(state), home)
	require.NoError(t, err)
	require.NoError(t, old.db.RecordSignerPackage(home, pkg))

	// the old instance can never sign from its store again
	_, err = NewConsensusManager(id, old.cm.trustBaseStore, old.orch, c.net.connect("old-"+id), old.node.Signer, old.db,
		testobservability.Default(t), storage.GenesisPins{}, WithQ3(old.rt))
	require.ErrorIs(t, err, storage.ErrSignerTransferred)

	journal, err := signerjournal.Import(dir, pkg, binding)
	require.NoError(t, err)
	t.Cleanup(func() { _ = journal.Close() })
	header, err := journal.Header()
	require.NoError(t, err)
	require.Equal(t, signerjournal.ModeReturning, header.Mode)
	require.False(t, header.GateOpen(), "an imported journal starts with its gate off")
	lock, err := journal.Marks(state.Epoch)
	require.NoError(t, err)
	require.Equal(t, state.HighestQcRound, lock.QCRound)
	require.NotEmpty(t, lock.QC)

	fresh.orch, err = partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.orch.Close() })
	genesis, err := voter.orch.ShardConfigs(1)
	require.NoError(t, err)
	fresh.orch.EnableHandoffProfile()
	require.NoError(t, fresh.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(genesis))...))
	fresh.custody = &CheckpointCustody{Journal: journal, Duties: dutiesFunc(func(uint64, uint64) error { return nil })}
	permitCheckpointVoting(t, generation)
	c.open(fresh)
	require.NoError(t, fresh.rt.Activate(t.Context(), bundle))
	c.roots = append(c.roots, fresh)
	c.runRoot(fresh)
	t.Cleanup(func() {
		if fresh.stop != nil {
			fresh.stop()
		}
	})

	// gate off: the new instance follows and signs nothing
	before, _ := log.snapshot()
	status := fresh.cm.CheckpointVoting()
	require.NotNil(t, status)
	require.False(t, status.Voting)
	require.Equal(t, PrereqGate, status.Missing)
	require.True(t, c.commits(2, 3, 30*time.Second), "three incumbents keep committing")
	after, _ := log.snapshot()
	require.Equal(t, before, after, "no signature leaves a checkpoint-started root whose gate is off")

	// gate on: the new instance votes, and the chain needs it once a second incumbent is gone
	require.NoError(t, journal.SetGate(true, generation))
	require.Eventually(t, func() bool { return fresh.cm.CheckpointVoting().Voting }, 10*time.Second, 20*time.Millisecond)
	require.Eventually(t, func() bool { n, _ := log.snapshot(); return n > after }, 20*time.Second, 20*time.Millisecond, "the returning key votes")
	gone := c.roots[2]
	gone.stop()
	gone.stop = nil
	c.roots = slices.Delete(c.roots, 2, 3)
	require.True(t, c.commits(2, 5, 60*time.Second), "two incumbents and the returning key commit")

	// gate off again: future signatures are fenced, the journal is kept
	require.NoError(t, journal.SetGate(false, [32]byte{}))
	time.Sleep(500 * time.Millisecond) // a signature admitted just before the toggle may still be in flight
	fenced, _ := log.snapshot()
	require.False(t, c.commits(2, 3, 5*time.Second), "without the returning key two incumbents cannot commit")
	now, conflicts := log.snapshot()
	require.Equal(t, fenced, now, "turning the gate off fences every later signature")
	require.Empty(t, conflicts, "no conflicting statement was released under the identity")
	header, err = journal.Header()
	require.NoError(t, err)
	require.Equal(t, uint64(2), header.MaxEpoch)
	m, err := journal.Marks(2)
	require.NoError(t, err)
	require.Greater(t, m.Voted, state.HighestVotedRound, "the journal holds the new instance's votes above the transferred mark")
	require.NotEmpty(t, m.QC, "the journal keeps the lock certificate of its votes")

	// the handoff endorser signs assembly and possession-miss statements only: consensus bytes and prehashed digests are refused
	endorser := fresh.cm.VREndorser()
	require.NotNil(t, endorser)
	_, err = endorser.SignBytes([]byte("any bytes"))
	require.Error(t, err)
	_, err = endorser.SignHash(make([]byte, 32))
	require.Error(t, err)
	_, err = endorser.MarshalPrivateKey()
	require.Error(t, err)

	// a twin: a timeout signed by the key that this journal never released latches the journal's fault, and nothing is signed again
	fresh.stop()
	fresh.stop = nil
	cfg, err := fresh.cm.trustBaseStore.SigningConfig(2)
	require.NoError(t, err)
	require.Equal(t, votesig.SchemeDomainBound, cfg.Scheme, "the checkpoint generation signs scheme 2, which records every timeout")
	hqc := fresh.cm.blockStore().GetHighQc()
	require.GreaterOrEqual(t, hqc.GetRound()+1, fresh.cm.pacemaker.GetCurrentRound(), "no certificate formed while the key was fenced")
	twin := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 2, Round: max(hqc.GetRound(), m.Voted) + 1, HighQc: hqc}, Author: id.String()}
	require.NoError(t, twin.SignDomainBound(old.node.Signer, cfg))
	require.NoError(t, fresh.cm.verifyTimeoutVote(twin))
	// the twin signed with a copy of the key outside custody, which this test still holds; a custody home has no such copy
	_ = fresh.cm.onTimeoutMsg(t.Context(), twin)
	header, err = journal.Header()
	require.NoError(t, err)
	require.Equal(t, signerjournal.StateFaulted, header.State, "an unreleased signature of the key faults the journal")
	require.ErrorIs(t, journal.SetGate(true, generation), signerjournal.ErrFaulted)
	require.Equal(t, PrereqCustody, fresh.cm.CheckpointVoting().Missing)

	// the same key could never have been admitted as first-use: the generation's pinned history names it
	_, err = FirstUseEpoch(fresh.cm.utbStore, pub)
	require.ErrorIs(t, err, ErrKeyPreviouslyActive)
	newKey, err := testutils.NewTestNode(t).Signer.Verifier()
	require.NoError(t, err)
	newPub, err := newKey.MarshalPublicKey()
	require.NoError(t, err)
	tip, err := FirstUseEpoch(fresh.cm.utbStore, newPub)
	require.NoError(t, err)
	require.Equal(t, fresh.cm.utbStore.Tip().Epoch, tip, "first use is checked to the tip of the pinned history, not a local anchor")
}

// TestCheckpointCustodyAdmission checks the order of the voting prerequisites of a first-use key.
func TestCheckpointCustodyAdmission(t *testing.T) {
	g := &votingGate{installed: func() uint64 { return 3 }, committed: func() (uint64, uint64) { return 3, 10 },
		highQC: func() *drctypes.QuorumCert { return nil }}
	dir := t.TempDir()
	_, err := signerjournal.InitHome(dir)
	require.NoError(t, err)
	generation := [32]byte{7}
	b := signerjournal.Binding{Network: 5, Generation: generation, NodeID: "n"}
	j, err := signerjournal.CreateFirstUse(dir, b, signerjournal.FirstUse{Statement: []byte("fresh"), Epoch: 3})
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	b.Key = j.PublicKey()
	g.journal, g.binding = j, b
	closedOn := func(err error) string {
		var c *votingClosed
		if errors.As(err, &c) {
			return c.prerequisite
		}
		return ""
	}
	readiness := func() error { _, err := g.admitReadiness(); return err }
	require.Equal(t, PrereqGeneration, closedOn(g.admitVote(3)))
	permitCheckpointVoting(t, generation)
	require.Equal(t, PrereqGate, closedOn(g.admitVote(3)))
	require.NoError(t, j.SetGate(true, generation))
	require.Equal(t, PrereqHistory, closedOn(g.admitVote(2)), "a first-use key never signs at or before the epoch it was admitted at")
	require.Equal(t, PrereqDuties, closedOn(readiness()), "readiness needs the duties")
	calls := 0
	g.duties = dutiesFunc(func(uint64, uint64) error { calls++; return nil })
	require.NoError(t, readiness(), "readiness needs no membership")
	require.NoError(t, readiness())
	require.Equal(t, 1, calls, "a complete duty report holds for its committed position")
	g.committed = func() (uint64, uint64) { return 3, 11 }
	require.NoError(t, readiness())
	require.Equal(t, 2, calls, "a new committed position derives the duty report again (review P2: duty success bound to the exact position)")
	g.duties = dutiesFunc(func(uint64, uint64) error { return errors.New("backfilling") })
	require.NoError(t, readiness(), "the position did not move")
	g.committed = func() (uint64, uint64) { return 3, 12 }
	require.Equal(t, PrereqDuties, closedOn(readiness()), "an incomplete report at the new position closes readiness at once")

	// the lock: a journal whose lock is above the verified chain stays closed until the chain reaches it
	g.duties = dutiesFunc(func(uint64, uint64) error { return nil })
	require.NoError(t, j.Raise(3, 0, 20, nil))
	require.Equal(t, PrereqLock, closedOn(g.lock(3)))
	g.highQC = func() *drctypes.QuorumCert {
		return &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: 3, RoundNumber: 21}}
	}
	require.NoError(t, g.lock(3))

	require.NoError(t, j.Fault("test"))
	require.Equal(t, PrereqCustody, closedOn(readiness()))
}

// TestCheckpointCustodyChainWitness: a certificate that carries this key's vote above the journal's mark, which the journal never released,
// is evidence of another instance of the key (a home restored from a copy, or the key held twice): the journal faults before it signs.
// A different statement at a recorded slot faults it as well (review P1: a restored copy can become a second signer; P2: compare twins
// across domains).
func TestCheckpointCustodyChainWitness(t *testing.T) {
	dir := t.TempDir()
	_, err := signerjournal.InitHome(dir)
	require.NoError(t, err)
	generation := [32]byte{7}
	b := signerjournal.Binding{Network: 5, Generation: generation, NodeID: "self"}
	j, err := signerjournal.CreateFirstUse(dir, b, signerjournal.FirstUse{Statement: []byte("fresh"), Epoch: 1})
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	require.NoError(t, j.SetGate(true, generation))
	statement, _ := types.Cbor.Marshal([][]byte{[]byte("pv"), []byte("seal"), nil})
	require.NoError(t, j.RecordSignedDecision(signerjournal.DecisionVote, 2, 10, statement, []byte("message")))
	x := &ConsensusManager{voting: &votingGate{journal: j}, log: testobservability.Default(t).Logger()}

	// the recorded statement, and a vote at or below the mark without a record, are not evidence
	x.judgeDecision(storage.DecisionVote, 2, 10, mustCbor(t, [][]byte{[]byte("pv"), []byte("seal")}), 2)
	x.judgeDecision(storage.DecisionVote, 2, 8, nil, 0)
	require.NoError(t, j.Usable())
	// a vote above the mark that the journal never released is
	x.judgeDecision(storage.DecisionVote, 2, 11, nil, 0)
	require.ErrorIs(t, j.Usable(), signerjournal.ErrFaulted)
}

func TestCheckpointCustodyConflictingStatementFaults(t *testing.T) {
	dir := t.TempDir()
	_, err := signerjournal.InitHome(dir)
	require.NoError(t, err)
	generation := [32]byte{7}
	j, err := signerjournal.CreateFirstUse(dir, signerjournal.Binding{Network: 5, Generation: generation, NodeID: "self"},
		signerjournal.FirstUse{Statement: []byte("fresh"), Epoch: 1})
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	require.NoError(t, j.SetGate(true, generation))
	require.NoError(t, j.RecordSignedDecision(signerjournal.DecisionTimeout, 2, 10, []byte("timeout-a"), []byte("message")))
	x := &ConsensusManager{voting: &votingGate{journal: j}, log: testobservability.Default(t).Logger()}
	x.judgeDecision(storage.DecisionTimeout, 2, 10, []byte("timeout-a"), 0)
	require.NoError(t, j.Usable())
	x.judgeDecision(storage.DecisionTimeout, 2, 10, []byte("timeout-b"), 0)
	require.ErrorIs(t, j.Usable(), signerjournal.ErrFaulted)
}

func mustCbor(t *testing.T, v any) []byte {
	raw, err := types.Cbor.Marshal(v)
	require.NoError(t, err)
	return raw
}

// A qualified checkpoint voter takes part in automatic exact recovery (review P2): with signer custody the option is accepted, and the
// recovery's statements are signed through the gate like every other; without custody it stays refused.
func TestCheckpointCustodyTakesPartInAutomaticRecovery(t *testing.T) {
	opt := func(opts ...Option) *Optional {
		o, err := LoadConf(opts)
		require.NoError(t, err)
		return o
	}
	require.ErrorIs(t, checkpointSigningConfig(nil, opt(WithVRAutoRecovery(10))), ErrCheckpointSigningDisabled)
	require.NoError(t, checkpointSigningConfig(nil, opt(WithVRAutoRecovery(10), WithCheckpointCustody(CheckpointCustody{Journal: &signerjournal.Journal{}}))))
	require.NoError(t, checkpointSigningConfig(nil, opt()))
}
