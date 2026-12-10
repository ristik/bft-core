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

	// the new home: a fresh checkpoint follower store with its own home identity
	dir := t.TempDir()
	fresh := &rulesRoot{node: old.node, trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
	fresh.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.db.Close() })
	require.NoError(t, fresh.db.MarkCheckpointFollower(entryID))
	home, err := fresh.db.HomeID()
	require.NoError(t, err)

	// fence the old store and build the package; a resumed export (after a crash) fences nothing twice and reads the same state
	oldHome, err := old.db.HomeID()
	require.NoError(t, err)
	state, err := old.db.FenceSignerTransfer(home)
	require.NoError(t, err)
	again, err := old.db.FenceSignerTransfer(home)
	require.NoError(t, err)
	require.Equal(t, state, again)
	_, err = old.db.FenceSignerTransfer([32]byte{9})
	require.ErrorIs(t, err, storage.ErrSignerTransferred)
	require.NotZero(t, state.HighestVotedRound)
	require.NotEmpty(t, state.Decisions)
	key, err := old.node.Signer.Verifier()
	require.NoError(t, err)
	pub, err := key.MarshalPublicKey()
	require.NoError(t, err)
	binding := signerjournal.Binding{Network: c.old.NetworkID, Generation: generation, NodeID: id.String(), Key: pub}
	pkg := filepath.Join(t.TempDir(), "transfer.journal")
	_, err = signerjournal.BuildTransfer(pkg, binding, oldHome, TransferSigningState(state), home)
	require.NoError(t, err)

	// the old instance can never sign from its store again
	_, err = NewConsensusManager(id, old.cm.trustBaseStore, old.orch, c.net.connect("old-"+id), old.node.Signer, old.db,
		testobservability.Default(t), storage.GenesisPins{}, WithQ3(old.rt))
	require.ErrorIs(t, err, storage.ErrSignerTransferred)

	journal, err := signerjournal.Import(pkg, filepath.Join(dir, signerjournal.FileName), binding, home)
	require.NoError(t, err)
	t.Cleanup(func() { _ = journal.Close() })
	header, err := journal.Header()
	require.NoError(t, err)
	require.Equal(t, signerjournal.ModeReturning, header.Mode)
	require.False(t, header.GateOpen(), "an imported journal starts with its gate off")

	fresh.orch, err = partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.orch.Close() })
	genesis, err := voter.orch.ShardConfigs(1)
	require.NoError(t, err)
	fresh.orch.EnableHandoffProfile()
	require.NoError(t, fresh.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(genesis))...))
	fresh.custody = &CheckpointCustody{Journal: journal, Key: old.node.Signer, Duties: dutiesFunc(func(uint64, uint64) error { return nil })}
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
	epoch, m, err := journal.LatestMarks()
	require.NoError(t, err)
	require.Equal(t, uint64(2), epoch)
	require.Greater(t, m.Voted, state.HighestVotedRound, "the journal holds the new instance's votes above the transferred mark")

	// a twin: a timeout signed by the key that this journal never released latches the journal's fault, and nothing is signed again
	fresh.stop()
	fresh.stop = nil
	cfg, err := fresh.cm.trustBaseStore.SigningConfig(2)
	require.NoError(t, err)
	require.Equal(t, votesig.SchemeDomainBound, cfg.Scheme, "the checkpoint generation signs scheme 2, which records every timeout")
	hqc := fresh.cm.blockStore().GetHighQc()
	require.GreaterOrEqual(t, hqc.GetRound()+1, fresh.cm.pacemaker.GetCurrentRound(), "no certificate formed while the key was fenced")
	twin := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 2, Round: hqc.GetRound() + 1, HighQc: hqc}, Author: id.String()}
	require.NoError(t, twin.SignDomainBound(old.node.Signer, cfg))
	require.NoError(t, fresh.cm.verifyTimeoutVote(twin))
	_ = fresh.cm.onTimeoutMsg(t.Context(), twin)
	header, err = journal.Header()
	require.NoError(t, err)
	require.Equal(t, signerjournal.StateFaulted, header.State, "an unreleased signature of the key faults the journal")
	require.ErrorIs(t, journal.SetGate(true, generation), signerjournal.ErrFaulted)
	require.Equal(t, PrereqCustody, fresh.cm.CheckpointVoting().Missing)

	// the same key could never have been admitted as first-use: the installed rosters name it
	require.ErrorIs(t, FirstUseAdmissible(fresh.cm.trustBaseStore, pub, fresh.cm.InstalledRootEpoch()), ErrKeyPreviouslyActive)
	newKey, err := testutils.NewTestNode(t).Signer.Verifier()
	require.NoError(t, err)
	newPub, err := newKey.MarshalPublicKey()
	require.NoError(t, err)
	require.NoError(t, FirstUseAdmissible(fresh.cm.trustBaseStore, newPub, fresh.cm.InstalledRootEpoch()))
}

// TestCheckpointCustodyFirstUseKeyInstalledRosterStaysFollower opens a checkpoint-started root with a journal that claims first use at an
// epoch whose roster already names the key: it never signs, whatever the gate says.
func TestCheckpointCustodyAdmission(t *testing.T) {
	g := &votingGate{installed: func() uint64 { return 3 }, committed: func() (uint64, uint64) { return 3, 10 }}
	dir := t.TempDir()
	generation := [32]byte{7}
	b := signerjournal.Binding{Network: 5, Generation: generation, NodeID: "n", Key: []byte{1}}
	j, err := signerjournal.CreateFirstUse(filepath.Join(dir, "j.db"), b, [32]byte{1}, signerjournal.FirstUse{Statement: []byte("fresh"), Epoch: 3})
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	g.journal, g.binding = j, b
	g.trust = nil
	closedOn := func(err error) string {
		var c *votingClosed
		if errors.As(err, &c) {
			return c.prerequisite
		}
		return ""
	}
	require.Equal(t, PrereqGeneration, closedOn(g.admitVote(3)))
	permitCheckpointVoting(t, generation)
	require.Equal(t, PrereqGate, closedOn(g.admitVote(3)))
	require.NoError(t, j.SetGate(true, generation))
	require.Equal(t, PrereqHistory, closedOn(g.admitVote(2)), "a first-use key never signs at or before the epoch it was admitted at")
	require.Equal(t, PrereqDuties, closedOn(g.admitReadiness()), "readiness needs the duties")
	g.duties = dutiesFunc(func(uint64, uint64) error { return nil })
	require.NoError(t, g.admitReadiness(), "readiness needs no membership")
	require.NoError(t, j.Fault("test"))
	require.Equal(t, PrereqCustody, closedOn(g.admitReadiness()))
}
