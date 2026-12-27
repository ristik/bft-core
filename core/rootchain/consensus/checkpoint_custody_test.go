package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	test "github.com/unicitynetwork/bft-core/internal/testutils"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// permitCheckpointVoting lets this test binary sign from a checkpoint start in the generation, as a qualification build's ldflags would.
func permitCheckpointVoting(t *testing.T, generation [32]byte) {
	t.Helper()
	if CheckpointVotingPermitted(generation) {
		return // roots that run already read it
	}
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

// returningCustody is a cluster in epoch 2 whose last incumbent's host was replaced: the old instance is stopped and fenced, and its key
// runs in a fresh checkpoint-started home with signer custody, its gate still off and its duties its own reconstruction.
type returningCustody struct {
	c          *rulesCluster
	old, fresh *rulesRoot
	id         peer.ID
	log        *signedLog
	journal    *signerjournal.Journal
	generation [32]byte
	entryID    [32]byte
	bundle     q3active.Bundle
	genesis    map[types.PartitionShardID]*types.PartitionDescriptionRecord
	state      storage.SigningState
	binding    signerjournal.Binding
	pub        []byte
	dir        string
	// cut drops every message to the identity while set: the returning root falls behind the chain and is handed a peer's head when it is
	// released, the jump a lagging or restarted validator makes.
	cut *atomic.Bool
}

// custodyHooks let a test prepare the cluster before it runs and the returning root before it starts.
type custodyHooks struct {
	cluster func(c *rulesCluster)
	fresh   func(c *rulesCluster, fresh *rulesRoot)
}

func startReturningCustody(t *testing.T, hooks ...custodyHooks) *returningCustody {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	for _, h := range hooks {
		if h.cluster != nil {
			h.cluster(c)
		}
	}
	log, cut := c.watch(c.roots[3].node.PeerConf.ID)
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "incumbents installed the executed handoff", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	return replaceHost(t, c, log, cut, hooks...)
}

// watch records what the root signs, and drops the messages to it while cut is set.
func (c *rulesCluster) watch(id peer.ID) (log *signedLog, cut *atomic.Bool) {
	log, cut = newSignedLog(), &atomic.Bool{}
	before := c.net.getFilter()
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id {
			log.note(msg)
		}
		return cut.Load() && to == id || before != nil && before(from, to, msg)
	})
	return log, cut
}

// replaceHost moves the last root of a running cluster in epoch 2, which the caller watches, to a new home started from a checkpoint.
func replaceHost(t *testing.T, c *rulesCluster, log *signedLog, cut *atomic.Bool, hooks ...custodyHooks) *returningCustody {
	old := c.roots[3]
	id := old.node.PeerConf.ID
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
	fresh := &rulesRoot{node: old.node, path: filepath.Join(dir, "root.db"), trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
	fresh.db, err = storage.NewBoltStorage(fresh.path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.db.Close() })
	require.NoError(t, fresh.db.MarkCheckpointFollower(entryID))
	_, err = signerjournal.InitHome(dir)
	require.NoError(t, err)
	home, err := signerjournal.PrepareImport(dir)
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
	// the duties prerequisite is the root's own reconstruction at the committed head (nil Duties), not a stand-in
	fresh.custody = &CheckpointCustody{Journal: journal}
	permitCheckpointVoting(t, generation)
	c.open(fresh)
	require.NoError(t, fresh.rt.Activate(t.Context(), bundle))
	for _, h := range hooks {
		if h.fresh != nil {
			h.fresh(c, fresh)
		}
	}
	c.roots = append(c.roots, fresh)
	c.runRoot(fresh)
	t.Cleanup(func() {
		if fresh.stop != nil {
			fresh.stop()
		}
	})

	return &returningCustody{c: c, old: old, fresh: fresh, id: id, log: log, journal: journal, generation: generation, entryID: entryID,
		bundle: bundle, genesis: genesis, state: state, binding: binding, pub: pub, dir: dir, cut: cut}
}

// twinTimeout signs, with a copy of the returning key held outside its custody, a timeout for the round after the newest one the key acted in.
// A timeout above the round after the last QC must carry the TC of the round before it. That holds for the timeouts inside a TC too, so every
// round since the QC gets a TC from the three incumbents, each signed with the one before it.
func (rc *returningCustody) twinTimeout(t *testing.T, gone *rulesRoot, hqc *drctypes.QuorumCert, voted uint64) *abdrc.TimeoutMsg {
	t.Helper()
	cfg, err := rc.fresh.cm.trustBaseStore.SigningConfig(2)
	require.NoError(t, err)
	round := max(hqc.GetRound(), voted) + 1
	var lastTC *drctypes.TimeoutCert
	for r := hqc.GetRound() + 1; r < round; r++ {
		timeout := drctypes.NewTimeout(r, 2, hqc)
		tc := &drctypes.TimeoutCert{Timeout: timeout, Signatures: map[string]*drctypes.TimeoutVote{}, Scheme: votesig.SchemeDomainBound}
		for _, root := range []*rulesRoot{rc.c.roots[0], rc.c.roots[1], gone} {
			msg := abdrc.NewTimeoutMsg(timeout, root.node.PeerConf.ID.String(), lastTC)
			require.NoError(t, msg.SignDomainBound(root.node.Signer, cfg))
			tc.Signatures[msg.Author] = &drctypes.TimeoutVote{HqcRound: hqc.GetRound(), Signature: msg.Signature}
		}
		lastTC = tc
	}
	twin := abdrc.NewTimeoutMsg(drctypes.NewTimeout(round, 2, hqc), rc.id.String(), lastTC)
	require.NoError(t, twin.SignDomainBound(rc.old.node.Signer, cfg))
	return twin
}

// TestCheckpointCustodyTwinAfterTimedOutRounds lets two and three rounds in a row time out before the gate closes. The key's newest signature is
// then several rounds above the last QC, and a timeout by its twin must still verify and fault the journal.
func TestCheckpointCustodyTwinAfterTimedOutRounds(t *testing.T) {
	for _, lost := range []uint64{2, 3} {
		t.Run(fmt.Sprintf("%d rounds", lost), func(t *testing.T) {
			rc := startReturningCustody(t, new(votingFollower).replaysJumps(t))
			c, fresh := rc.c, rc.fresh
			require.NoError(t, rc.journal.SetGate(true, rc.generation))
			require.Eventually(t, func() bool { return fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
			gone := c.roots[2]
			gone.stop()
			gone.stop = nil
			c.roots = slices.Delete(c.roots, 2, 3)
			require.True(t, c.commits(2, 1, 60*time.Second), "two incumbents and the returning key commit")

			// without proposals every round ends in a TC, which needs the returning key
			prior := c.net.getFilter()
			c.net.setFilter(func(from, to peer.ID, msg any) bool {
				dropped := prior(from, to, msg)
				_, proposal := msg.(*abdrc.ProposalMsg)
				return dropped || proposal
			})
			require.Eventually(t, func() bool {
				return fresh.cm.pacemaker.GetCurrentRound() > fresh.cm.blockStore().GetHighQc().GetRound()+lost
			}, 60*time.Second, 5*time.Millisecond, "%d rounds in a row time out", lost)
			require.NoError(t, rc.journal.SetGate(false, [32]byte{}))
			fresh.stop()
			fresh.stop = nil

			marks, err := rc.journal.Marks(2)
			require.NoError(t, err)
			hqc := fresh.cm.blockStore().GetHighQc()
			require.GreaterOrEqual(t, marks.Voted, hqc.GetRound()+lost, "the key signed the timeout of every lost round")
			cfg, err := fresh.cm.trustBaseStore.SigningConfig(2)
			require.NoError(t, err)
			incumbent := c.roots[0].node
			for r := hqc.GetRound() + 2; r <= hqc.GetRound()+lost; r++ {
				bare := abdrc.NewTimeoutMsg(drctypes.NewTimeout(r, 2, hqc), incumbent.PeerConf.ID.String(), nil)
				require.ErrorContains(t, bare.SignDomainBound(incumbent.Signer, cfg), fmt.Sprintf("last TC is missing for round %d", r-1))
			}

			twin := rc.twinTimeout(t, gone, hqc, marks.Voted)
			require.NoError(t, fresh.cm.verifyTimeoutVote(twin))
			bare := *twin
			bare.LastTC = nil
			require.ErrorContains(t, fresh.cm.verifyTimeoutVote(&bare), "last TC is missing")
			header, err := rc.journal.Header()
			require.NoError(t, err)
			require.NotEqual(t, signerjournal.StateFaulted, header.State, "nothing has faulted the journal yet")
			_ = fresh.cm.onTimeoutMsg(t.Context(), twin)
			header, err = rc.journal.Header()
			require.NoError(t, err)
			require.Equal(t, signerjournal.StateFaulted, header.State, "an unreleased signature of the key faults the journal")
		})
	}
}

// TestCheckpointCustodyReturningValidatorAfterHostReplacement replaces an incumbent's host: the old instance stops, its root store is fenced and
// its signing state transferred into a fresh checkpoint-started home of the same key. The new instance follows and signs nothing while its gate
// is off, votes once the gate opens (the chain then needs its vote: a second incumbent is stopped), stops signing when the gate is turned off,
// and no two different statements are ever released under the identity by the two instances together.
func TestCheckpointCustodyReturningValidatorAfterHostReplacement(t *testing.T) {
	rc := startReturningCustody(t, new(votingFollower).replaysJumps(t))
	c, old, fresh, id, log, journal, generation := rc.c, rc.old, rc.fresh, rc.id, rc.log, rc.journal, rc.generation
	entryID, bundle, genesis, state, binding, pub, dir := rc.entryID, rc.bundle, rc.genesis, rc.state, rc.binding, rc.pub, rc.dir
	var err error
	var header signerjournal.Header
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
	require.Eventually(t, func() bool { return fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
	report := fresh.cm.CheckpointDuties()
	require.NoError(t, dutiesComplete(report), "the gate opened on a reconstructed duty report: %s", report.Summary())
	require.NotNil(t, fresh.cm.duties, "the manager derives its own duties")
	headEpoch, headRound := fresh.cm.blockStore().CommittedPosition()
	require.Error(t, fresh.cm.duties.DutiesComplete(headEpoch, headRound+1000), "a report is an answer only for the committed position it is asked about")
	require.Error(t, fresh.cm.duties.DutiesComplete(headEpoch+1, headRound), "a report is an answer only for the committed position it is asked about")
	require.Eventually(t, func() bool { n, _ := log.snapshot(); return n > after }, replayWait, 20*time.Millisecond, "the returning key votes")

	// a held signature is not a lost vote (#1611): while a resume check is pending the custody voter is still the voter of the installed epoch --
	// the installer's eligibility question (MayResumeInInstalledEpoch) -- and only its permission to sign now is refused
	fresh.cm.StartResumeCheck(func(ResumeEvidence) bool { return false })
	member, memberErr := fresh.cm.IsMemberOfInstalledEpoch()
	require.NoError(t, memberErr, "the hold is not an unreadable roster")
	require.True(t, member, "the custody incumbent is a voter of the installed epoch while it is held")
	require.ErrorIs(t, fresh.cm.voting.admitSigning(fresh.cm.InstalledRootEpoch()), ErrResumeUnchecked, "and it signs nothing while held")
	_, readinessErr := fresh.cm.voting.admitReadiness()
	require.ErrorIs(t, readinessErr, ErrResumeUnchecked)
	fresh.cm.resume.Load().done.Store(true)
	require.NotErrorIs(t, fresh.cm.voting.admitSigning(fresh.cm.InstalledRootEpoch()), ErrResumeUnchecked)

	gone := c.roots[2]
	gone.stop()
	gone.stop = nil
	c.roots = slices.Delete(c.roots, 2, 3)
	require.True(t, c.commits(2, 5, 60*time.Second), "two incumbents and the returning key commit")

	// restore drill, part 1: a copy of the whole custody home (fence and journal) is taken while the original runs (the gate is closed for
	// the moment of the copy, so the files are quiescent), and the original goes on signing past it
	require.NoError(t, journal.SetGate(false, [32]byte{}))
	copyDir := t.TempDir()
	for _, f := range []string{signerjournal.FenceFile, signerjournal.FileName} {
		raw, err := os.ReadFile(filepath.Join(dir, f))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(copyDir, f), raw, 0o600))
	}
	require.NoError(t, journal.SetGate(true, generation))
	require.True(t, c.commits(2, 3, 60*time.Second), "the original signs on past the copy")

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
	// An early timeout signed before the gate closed can advance the round without a newer QC.
	// With one incumbent gone, that TC must include the returning key's recorded timeout.
	if current := fresh.cm.pacemaker.GetCurrentRound(); current > hqc.GetRound()+1 {
		tc := fresh.cm.pacemaker.LastRoundTC()
		require.Equal(t, current-1, tc.GetRound())
		require.NotNil(t, tc.Signatures[id.String()])
		_, raw, err := journal.SignedDecision(signerjournal.DecisionTimeout, 2, tc.GetRound())
		require.NoError(t, err)
		var signed abdrc.TimeoutMsg
		require.NoError(t, types.Cbor.Unmarshal(raw, &signed))
		require.Equal(t, signed.Signature, tc.Signatures[id.String()].Signature)
		require.GreaterOrEqual(t, m.Voted, tc.GetRound())
	}
	twin := rc.twinTimeout(t, gone, hqc, m.Voted)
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

	// restore drill, part 2: the copy is started on a replacement host (a new, empty checkpoint store; the chain needs the identity's vote,
	// so it stands still). The copy's journal opens (a whole-home copy is consistent in itself) but its key's votes above the copy's marks
	// are in the certificates the incumbents hold, and it faults before it releases any conflicting statement.
	restored, err := signerjournal.Open(copyDir, binding)
	require.NoError(t, err, "a whole-home copy is not detectable locally")
	t.Cleanup(func() { _ = restored.Close() })
	// the copy was taken in the moment the gate was closed; a copy taken a moment later has it open
	require.NoError(t, restored.SetGate(true, generation))
	twinHome := &rulesRoot{node: old.node, trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
	twinHome.db, err = storage.NewBoltStorage(filepath.Join(copyDir, "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = twinHome.db.Close() })
	require.NoError(t, twinHome.db.MarkCheckpointFollower(entryID))
	twinHome.orch, err = partitions.NewOrchestration(5, filepath.Join(copyDir, "orchestration.db"), testobservability.Default(t).Logger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = twinHome.orch.Close() })
	twinHome.orch.EnableHandoffProfile()
	require.NoError(t, twinHome.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(genesis))...))
	twinHome.custody = &CheckpointCustody{Journal: restored, Duties: dutiesFunc(func(uint64, uint64) error { return nil })}
	_, conflictsBefore := log.snapshot()
	c.open(twinHome)
	require.NoError(t, twinHome.rt.Activate(t.Context(), bundle))
	started := time.Now()
	c.runRoot(twinHome)
	t.Cleanup(func() {
		if twinHome.stop != nil {
			twinHome.stop()
		}
	})
	require.Eventually(t, func() bool { return errors.Is(restored.Usable(), signerjournal.ErrFaulted) }, 60*time.Second, 50*time.Millisecond,
		"the restored copy faults")
	t.Logf("restore drill: the restored copy faulted %s after it started", time.Since(started).Round(time.Millisecond))
	_, conflicts = log.snapshot()
	require.Equal(t, conflictsBefore, conflicts, "the restored copy released no conflicting statement")
	h, err := restored.Header()
	require.NoError(t, err)
	t.Logf("restore drill: fault cause: %s", h.Fault)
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
	var asked [][2]uint64
	g.duties = dutiesFunc(func(e, r uint64) error { asked = append(asked, [2]uint64{e, r}); return nil })
	require.NoError(t, readiness(), "readiness needs no membership")
	g.committed = func() (uint64, uint64) { return 3, 11 }
	require.NoError(t, readiness())
	require.Equal(t, [][2]uint64{{3, 10}, {3, 11}}, asked, "the gate asks for the duties of exactly the committed position, every time")
	g.duties = dutiesFunc(func(uint64, uint64) error { return errors.New("backfilling") })
	require.Equal(t, PrereqDuties, closedOn(readiness()), "an incomplete report closes readiness at once")

	// the lock: a journal whose lock is above the verified chain stays closed until the chain reaches it
	g.duties = dutiesFunc(func(uint64, uint64) error { return nil })
	require.NoError(t, j.Raise(3, 0, 20, nil))
	require.Equal(t, PrereqLock, closedOn(g.lock(3)))
	g.highQC = func() *drctypes.QuorumCert {
		return &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: 3, RoundNumber: 21}}
	}
	require.NoError(t, g.lock(3))

	// a vote on an epoch's first block locks on the epoch's anchor, which carries no certificate: the anchor this root installed holds it
	g.highQC = func() *drctypes.QuorumCert { return nil }
	anchorAt := func(epoch, slot uint64) func() (*drctypes.EpochAnchor, error) {
		return func() (*drctypes.EpochAnchor, error) { return &drctypes.EpochAnchor{Epoch: epoch, Slot: slot}, nil }
	}
	require.Equal(t, PrereqLock, closedOn(g.lock(3)), "no anchor: the lock at round 20 is not held")
	g.anchor = anchorAt(3, 20)
	require.NoError(t, g.lock(3), "the epoch's anchor at the lock's round holds it")
	g.anchor = anchorAt(3, 19)
	require.Equal(t, PrereqLock, closedOn(g.lock(3)), "an anchor below the lock does not hold it")
	g.anchor = anchorAt(2, 20)
	require.Equal(t, PrereqLock, closedOn(g.lock(3)), "another epoch's anchor does not hold it")
	g.anchor = func() (*drctypes.EpochAnchor, error) { return nil, errors.New("unreadable") }
	require.Equal(t, PrereqLock, closedOn(g.lock(3)), "an unreadable anchor does not hold it")
	// a lock on a certificate is held only by the chain's certificates, whatever anchor is installed at its round
	lockQC, err := types.Cbor.Marshal(&drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: 3, RoundNumber: 22}})
	require.NoError(t, err)
	require.NoError(t, j.Raise(3, 0, 22, lockQC))
	g.anchor = anchorAt(3, 22)
	require.Equal(t, PrereqLock, closedOn(g.lock(3)), "a certificate lock is not held by an anchor")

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
	require.NoError(t, errOf(j.RecordSignedDecision(signerjournal.DecisionVote, 2, 10, statement, []byte("message"))))
	x := &ConsensusManager{voting: &votingGate{journal: j}, log: testobservability.Default(t).Logger()}

	// a vote at or below the mark without a record is not evidence
	require.NoError(t, x.unreleased(storage.DecisionVote, 2, 8))
	require.NoError(t, x.unreleased(storage.DecisionVote, 2, 10))
	require.NoError(t, j.Usable())
	// a vote above the mark that the journal never released is
	require.NoError(t, x.unreleased(storage.DecisionVote, 2, 11))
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
	require.NoError(t, errOf(j.RecordSignedDecision(signerjournal.DecisionTimeout, 2, 10, []byte("timeout-a"), []byte("message"))))
	x := &ConsensusManager{voting: &votingGate{journal: j}, log: testobservability.Default(t).Logger()}
	require.NoError(t, x.judgeTimeout(2, 10, []byte("timeout-a")))
	require.NoError(t, j.Usable())
	require.NoError(t, x.judgeTimeout(2, 10, []byte("timeout-b")))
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

// TestCheckpointDutiesCompleteNeedsEveryDutyReconstructed checks the gate's reading of a duty report: every observer duty, once, reconstructed.
func TestCheckpointDutiesCompleteNeedsEveryDutyReconstructed(t *testing.T) {
	done := func(kind storage.DutyKind) storage.DutyStatus {
		return storage.DutyStatus{Kind: kind, State: storage.DutyReconstructed}
	}
	all := []storage.DutyStatus{done(storage.DutyRecords), done(storage.DutyVR), done(storage.DutyCustody)}
	require.NoError(t, dutiesComplete(storage.Duties{Epoch: 2, Round: 9, Duties: all}))
	require.ErrorContains(t, dutiesComplete(storage.Duties{}), "not derived", "an empty report accounts for nothing")
	require.ErrorContains(t, dutiesComplete(storage.Duties{Duties: all[:2]}), "custody: not derived")
	require.ErrorContains(t, dutiesComplete(storage.Duties{Duties: append(slices.Clone(all), done(storage.DutyVR))}), "twice")
	require.ErrorContains(t, dutiesComplete(storage.Duties{Duties: append(slices.Clone(all), done("other"))}), "4 duties")
	for _, state := range []storage.DutyState{storage.DutyBackfilling, storage.DutyMissing, ""} {
		for i := range all {
			report := slices.Clone(all)
			report[i].State, report[i].Missing = state, &storage.DutyRange{From: 3, To: 7}
			require.ErrorContains(t, dutiesComplete(storage.Duties{Duties: report}), "[3,7]", "%s %s", report[i].Kind, state)
		}
	}
}

// votesIn counts the distinct vote slots of an epoch the identity released.
func (l *signedLog) timeoutsIn(epoch uint64) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for key := range l.seen {
		if strings.HasPrefix(key, fmt.Sprintf("timeout/%d/", epoch)) {
			n++
		}
	}
	return n
}

func (l *signedLog) votesIn(epoch uint64) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for key := range l.seen {
		if strings.HasPrefix(key, fmt.Sprintf("vote/%d/", epoch)) {
			n++
		}
	}
	return n
}

// certifyShard has the EVM shard's validator certify one new block on top of the shard's current certificate, at every running root, and
// waits until every root has committed it.
func (c *rulesCluster) certifyShard() {
	t := c.t
	t.Helper()
	cm := c.roots[0].cm
	si, err := cm.ShardInfo(8, types.ShardID{})
	require.NoError(t, err)
	last := si.LastCR
	require.NotNil(t, last)
	ir := &types.InputRecord{Version: 1, PreviousHash: last.UC.InputRecord.Hash, Hash: test.RandomBytes(32), BlockHash: test.RandomBytes(32),
		SummaryValue: []byte{1}, RoundNumber: last.Technical.Round, Epoch: last.Technical.Epoch, Timestamp: last.UC.UnicitySeal.Timestamp}
	req := testutils.CreateBlockCertificationRequest(t, ir, 8, c.shard)
	for _, r := range c.roots {
		// a root in recovery refuses the request, and the shard's validator sends it again, as a shard node does
		var err error
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			err = r.cm.RequestCertification(t.Context(), IRChangeRequest{Partition: 8, Reason: Quorum, RootEpoch: r.cm.InstalledRootEpoch(),
				Requests: []*certification.BlockCertificationRequest{req}})
			if err == nil || !strings.Contains(err.Error(), "node is in recovery") || time.Now().After(deadline) {
				break
			}
		}
		require.NoError(t, err)
	}
	c.all(30*time.Second, "every root commits the shard's new block", func(r *rulesRoot) bool {
		si, err := r.cm.ShardInfo(8, types.ShardID{})
		return err == nil && si.LastCR != nil && bytes.Equal(si.LastCR.UC.InputRecord.BlockHash, ir.BlockHash)
	})
}

// planNext is plan for the epoch after the one the first root has installed: the same members and weights, each receipt signed by its key.
func (c *rulesCluster) planNext(signers map[string]abcrypto.Signer) abdrc.HandoffApprovalMsg {
	t := c.t
	t.Helper()
	cm := c.roots[0].cm
	cur, err := cm.trustBaseStore.GetByEpoch(cm.InstalledRootEpoch())
	require.NoError(t, err)
	next := *cur
	next.Epoch, next.RootNodes = cur.Epoch+1, nil
	for _, n := range cur.RootNodes {
		next.RootNodes = append(next.RootNodes, &types.NodeInfo{NodeID: n.NodeID, SigKey: n.SigKey, Stake: n.Stake})
	}
	state, err := cm.blockStore().GetState()
	require.NoError(t, err)
	cand, err := cm.v3CandidateFromState(&next, state, nil)
	require.NoError(t, err)
	var receipts []q3format.Receipt
	for _, m := range cand.Body.Members {
		require.Contains(t, signers, m.NodeID)
		receipt, err := q3format.SignReceipt(q3format.ContextFor(cand.Body, cand.Attempt, cand.Candidate), m.NodeID, signers[m.NodeID])
		require.NoError(t, err)
		receipts = append(receipts, receipt)
	}
	raw, err := q3format.EncodeReceipts(receipts)
	require.NoError(t, err)
	return abdrc.HandoffApprovalMsg{Body: cand.Body.Encode(), Candidate: bytes.Clone(cand.Candidate[:]), ActivationRound: cand.ActivationRound,
		Attempt: cand.Attempt, Receipts: raw}
}

// Review r4 P3: a returning custody root votes across an in-process epoch switch with its own duty reconstruction (no injected duties). The
// switch must not lock its gate: the successor's anchor carries the predecessor head's control and EVM state, so the duties derive there, the
// gate opens in the new epoch, and the chain then needs the custody root's vote to commit (one incumbent stopped).
func TestCheckpointCustodyVotesAcrossAnEpochSwitchWithRealDuties(t *testing.T) {
	rc := startReturningCustody(t, new(votingFollower).replaysJumps(t))
	c, fresh, log := rc.c, rc.fresh, rc.log
	require.Nil(t, fresh.custody.Duties, "the root's own reconstruction, not a stand-in")
	require.NotNil(t, fresh.cm.duties)
	require.NoError(t, rc.journal.SetGate(true, rc.generation))
	require.Eventually(t, func() bool { return fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
	require.Eventually(t, func() bool { return log.votesIn(2) > 0 }, replayWait, 20*time.Millisecond, "the returning key votes in epoch 2")

	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	// the previous handoff was root-only: the EVM shard certifies a block after its frozen parent before the next Prepare may bind one
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(60*time.Second, "every root, the custody root included, installs epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	require.Eventually(t, func() bool {
		s := fresh.cm.CheckpointVoting()
		return s != nil && s.Voting
	}, replayWait, 20*time.Millisecond, "the gate opens in the successor epoch")
	require.Eventually(t, func() bool { return log.votesIn(3) > 0 }, replayWait, 20*time.Millisecond, "the returning key votes in epoch 3")
	report := fresh.cm.CheckpointDuties()
	require.NoError(t, dutiesComplete(report), "epoch 3: %s", report.Summary())

	// the chain needs the custody root's vote: two incumbents and the returning key commit epoch 3
	gone := c.roots[2]
	gone.stop()
	gone.stop = nil
	c.roots = slices.Delete(c.roots, 2, 3)
	require.True(t, c.commits(3, 5, 60*time.Second), "two incumbents and the returning key commit in epoch 3")
	_, conflicts := log.snapshot()
	require.Empty(t, conflicts, "no conflicting statement was released under the identity")
}

// A returning custody key that votes on the first block of an epoch locks on the epoch's anchor: that block extends the anchor, which carries
// no certificate. Until the epoch's first certificate forms, the key's lock is the anchor the chain installed, and the gate must not close on
// it. The CI failure of TestCheckpointCustodyVotesAcrossAnEpochSwitchWithRealDuties: the incumbent stopped right after the switch collected
// the first round's votes, no certificate of the epoch ever formed, the custody root's gate closed on its lock and it never timed out, and
// two incumbents could not form a timeout certificate without it. One crashed root out of four deadlocked the chain. Dropping every vote of
// the new epoch makes the window deterministic.
func TestCheckpointCustodyKeepsSigningAfterVotingOnAnEpochsFirstBlock(t *testing.T) {
	rc := startReturningCustody(t, new(votingFollower).replaysJumps(t))
	c, fresh, log := rc.c, rc.fresh, rc.log
	require.NoError(t, rc.journal.SetGate(true, rc.generation))
	require.Eventually(t, func() bool { return fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
	require.Eventually(t, func() bool { return log.votesIn(2) > 0 }, replayWait, 20*time.Millisecond, "the returning key votes in epoch 2")

	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	// no certificate of epoch 3 forms while this holds: every vote of the epoch is dropped (after the base filter has logged it)
	base := c.net.getFilter()
	var noQC atomic.Bool
	noQC.Store(true)
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		drop := base != nil && base(from, to, msg)
		if v, ok := msg.(*abdrc.VoteMsg); ok && noQC.Load() && v.VoteInfo != nil && v.VoteInfo.Epoch == 3 {
			return true
		}
		return drop
	})
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(60*time.Second, "every root, the custody root included, installs epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	require.Eventually(t, func() bool { return log.votesIn(3) > 0 }, replayWait, 20*time.Millisecond,
		"the returning key votes on the epoch's first block")
	require.Eventually(t, func() bool { return log.timeoutsIn(3) > 0 }, 30*time.Second, 20*time.Millisecond,
		"the key locked on the epoch's anchor still times out: %+v", fresh.cm.CheckpointVoting())
	st := fresh.cm.CheckpointVoting()
	require.NotEqual(t, PrereqLock, st.Missing, "the anchor the chain installed holds the key's lock: %+v", st)

	// one incumbent crashes: the chain needs the custody root's timeouts and votes to go on in epoch 3
	gone := c.roots[2]
	gone.stop()
	gone.stop = nil
	c.roots = slices.Delete(c.roots, 2, 3)
	noQC.Store(false)
	require.True(t, c.commits(3, 5, 60*time.Second), "two incumbents and the returning key commit in epoch 3")
	_, conflicts := log.snapshot()
	require.Empty(t, conflicts, "no conflicting statement was released under the identity")
}

func TestCheckpointOnlyOrdinaryConsensusAcceptsPendingApplication(t *testing.T) {
	all := []storage.DutyStatus{
		{Kind: storage.DutyRecords, State: storage.DutyReconstructed},
		{Kind: storage.DutyVR, State: storage.DutyReconstructed},
		{Kind: storage.DutyCustody, State: storage.DutyPending, Pending: &storage.DutyRange{From: 1, To: 2}},
	}
	report := storage.Duties{Epoch: 2, Round: 9, Duties: all}
	g := &votingGate{installed: func() uint64 { return 2 }, committed: func() (uint64, uint64) { return 2, 9 },
		duties: dutiesFunc(func(epoch, round uint64) error {
			require.Equal(t, report.Epoch, epoch)
			require.Equal(t, report.Round, round)
			return dutiesComplete(report)
		})}
	require.NoError(t, g.suffixAndDuties(2, ordinaryConsensus))
	require.ErrorContains(t, g.suffixAndDuties(2, requireApplied), "[1,2]")
	require.Error(t, g.suffixAndDuties(3, ordinaryConsensus))
	for _, i := range []int{0, 1} {
		report.Duties = slices.Clone(all)
		report.Duties[i].State = storage.DutyMissing
		require.Error(t, g.suffixAndDuties(2, ordinaryConsensus))
	}
	report.Duties = append(slices.Clone(all), storage.DutyStatus{Kind: "other"})
	require.Error(t, g.suffixAndDuties(2, ordinaryConsensus))
	report.Duties = slices.Clone(all)
	report.Duties[2].Pending = nil
	require.Error(t, g.suffixAndDuties(2, ordinaryConsensus))
	report.Duties[2].Pending = &storage.DutyRange{From: 3, To: 2}
	require.Error(t, g.suffixAndDuties(2, ordinaryConsensus))
}
