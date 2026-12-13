package consensus

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// liveEvidence is a root's own evidence with the endorsement it has itself made durable, and none before. The fixture certifies the handoff (its checkpoint
// retains no freeze artifacts, so the rest of the package is the fixture's); the second proof is the one the running committee signs.
func liveEvidence(r *q3Replica) func(context.Context, uint64) (q3active.Bundle, error) {
	return func(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
		if b, ok, err := r.rt.StagedBundleAt(ctx, epoch); err != nil || ok {
			return b, err
		}
		_, qc, err := r.manager.handoffEndorsement(r.f.Proof.Record, r.f.Proof.CommitQC)
		if err != nil {
			return q3active.Bundle{}, err
		}
		p := r.f.Proof
		p.Endorsement = qc
		raw, err := types.Cbor.Marshal(p)
		if err != nil {
			return q3active.Bundle{}, err
		}
		env := r.f.Envelope
		env.Links = append([]q3format.Link(nil), env.Links...)
		env.Links[len(env.Links)-1].Proof = raw
		enc, err := env.Encode()
		return q3active.Bundle{Envelope: enc, Snapshot: r.f.Snapshot, Candidate: r.f.Candidate}, err
	}
}

func mustPeer(t *testing.T, id string) peer.ID {
	p, err := peer.Decode(id)
	if err != nil {
		t.Error(err)
	}
	return p
}

// headCertificate is the old committee's certificate of the checkpoint block, which the fixture leaves out: it commits nothing.
func headCertificate(t *testing.T, f *q3fixture.Fixture) *drctypes.QuorumCert {
	t.Helper()
	seal := f.Snapshot.CommitQc.LedgerCommitInfo
	return oldCertificate(t, f, seal.RootChainRoundNumber, seal.Hash)
}

// oldCertificate is the old committee's certificate of a block that commits nothing.
func oldCertificate(t *testing.T, f *q3fixture.Fixture, round uint64, root []byte) *drctypes.QuorumCert {
	t.Helper()
	register := NewVoteRegister()
	for _, n := range f.OldNodes {
		info := &drctypes.RoundInfo{Version: 1, RoundNumber: round, ParentRoundNumber: round - 1, Epoch: 1, Timestamp: f.Snapshot.CommitQc.LedgerCommitInfo.Timestamp,
			CurrentRootHash: root}
		h, err := info.Hash(crypto.SHA256)
		require.NoError(t, err)
		v := &abdrc.VoteMsg{VoteInfo: info, Author: n.PeerConf.ID.String(), LedgerCommitInfo: &types.UnicitySeal{Version: 1, PreviousHash: h}}
		require.NoError(t, v.Sign(n.Signer))
		v.Envelope = votesig.EnvelopeUTBFinal
		qc, err := register.InsertVote(v, f.Old)
		require.NoError(t, err)
		if qc != nil {
			return qc
		}
	}
	t.Fatal("no certificate")
	return nil
}

// oldTimeout is the old committee's timeout certificate of a round: no block has a certificate after the one that commits the handoff.
func oldTimeout(t *testing.T, f *q3fixture.Fixture, round uint64, high *drctypes.QuorumCert) (last *drctypes.TimeoutCert) {
	t.Helper()
	for at := high.GetRound() + 1; at <= round; at++ {
		register := NewVoteRegister()
		var next *drctypes.TimeoutCert
		for _, n := range f.OldNodes {
			if next != nil {
				break
			}
			m := abdrc.NewTimeoutMsg(drctypes.NewTimeout(at, 1, high), n.PeerConf.ID.String(), last)
			require.NoError(t, m.Sign(n.Signer))
			var err error
			next, _, err = register.InsertTimeoutVote(m, f.Old)
			require.NoError(t, err)
		}
		require.NotNil(t, next)
		last = next
	}
	return last
}

// The whole handover with running managers, for equal and for unequal successor weights. The old members hold the final handoff and nobody an endorsement:
// they go on in the old epoch, endorse the next entry there, keep the certificate, install and switch in process. A root that joins takes the complete
// package from one of them. The successor then commits without any of the old epoch's signatures.
func TestRunningRootsEndorseTheFinalHandoffAndThenSwitch(t *testing.T) {
	for name, tc := range map[string]struct {
		weights []uint64
		timeout uint64 // the old epoch has timed out through this round when the roots start
		derived bool   // protocol revision 4
		amended bool   // the amended revision 4: the entry commits to the checkpoint descriptor
		age     uint64 // seconds since the final handoff
	}{"weights 6,1,1,1": {}, "weights 3,2,2,2": {weights: []uint64{3, 2, 2, 2}}, "endorsed in rounds after the successor's start": {timeout: 40},
		"revision 4": {derived: true}, "revision 4, three weeks after the handoff": {derived: true, age: 21 * 24 * 3600}, "revision 4, endorsed in rounds after the successor's start": {derived: true, timeout: 40},
		"amended revision 4": {amended: true}, "amended revision 4, weights 3,2,2,2": {amended: true, weights: []uint64{3, 2, 2, 2}},
		"amended revision 4, endorsed in rounds after the successor's start": {amended: true, timeout: 40}} {
		t.Run(name, func(t *testing.T) {
			fetch := &peerFetch{replicas: map[peer.ID]*q3Replica{}}
			c := newQ3LiveWith(t, q3fixture.Options{UTBFinal: true, Derived: tc.derived, Checkpoint: tc.amended, Weights: tc.weights, Age: tc.age}, func(_ int, r *q3Replica) {
				r.tune = func(p *Parameters) { p.LocalTimeout = time.Second }
				r.switchFor = func(r *q3Replica) EpochSwitch {
					return &Q3EpochSwitch{Runtime: r.rt, Bundle: liveEvidence(r), Fetch: fetch.fetch}
				}
				fetch.replicas[r.id()] = r
			})
			ctx := context.Background()
			i := slices.IndexFunc(c.f.OldNodes, func(n *testutils.TestNode) bool { return !slices.Contains(c.f.NewNodes, n) })
			require.GreaterOrEqual(t, i, 0, "one old member leaves")
			leaver := newQ3Replica(t, c.f, c.f.OldNodes[i])
			leaver.link, leaver.durable = c.net.connect(leaver.id()), true
			leaver.tune, leaver.switchFor = c.replicas[0].tune, c.replicas[0].switchFor
			leaver.mustOpen(true)
			t.Cleanup(leaver.close)
			members := c.replicas
			c.replicas = append(slices.Clone(members), leaver)
			fetch.replicas[leaver.id()] = leaver
			id := c.f.Body.Identity()
			certified := headCertificate(t, c.f)
			for _, r := range c.replicas {
				// the checkpoint of the fixture is the block of the handoff alone; a root that committed it holds the body the Freeze retained and the empty
				// block whose certificate is the commit
				require.NoError(t, r.db.StoreHandoffBody(id[:], c.f.Body.Encode()))
				commit := c.f.Snapshot.CommitQc
				store := r.manager.blockStore()
				if c.f.Derived {
					require.NoError(t, store.StoreWitness(c.f.FreezeCompanion))
				}
				_, err := store.Add(&drctypes.BlockData{Version: 3, Author: leaver.id().String(), Round: commit.GetRound(), Epoch: 1, Timestamp: commit.VoteInfo.Timestamp,
					Qc: certified, Payload: &drctypes.Payload{Version: 3}}, nil)
				require.NoError(t, err)
				_, err = store.ProcessQc(commit)
				require.NoError(t, err)
				if tc.timeout != 0 {
					require.Greater(t, tc.timeout, c.f.Proof.Record.ActivationRound)
					require.NoError(t, r.db.WriteTC(oldTimeout(t, c.f, tc.timeout, commit)))
				}
				require.NoError(t, r.rt.Recover(ctx))
				requireOldEpoch(t, r, "before the start")
				_, err = liveEvidence(r)(ctx, 2)
				require.ErrorIs(t, err, handoff.ErrNotEndorsed)
			}
			var mu sync.Mutex
			entries, switched, suffix := map[string]map[string]bool{}, map[string]bool{}, 0
			tap := func(_ peer.ID, msg any) {
				epoch, author, ok := futureEpochOf(msg)
				if !ok {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				if p, ok := msg.(*abdrc.ProposalMsg); ok && epoch == 1 {
					suffix++
					if tc.derived && p.Block.Timestamp != c.f.Snapshot.Block.Timestamp {
						t.Errorf("the suffix block of round %d has the time %d, the final handoff %d", p.Block.Round, p.Block.Timestamp, c.f.Snapshot.Block.Timestamp)
					}
				}
				if epoch == 2 {
					// the rule for when the last old root may leave: whoever signs in the successor epoch holds the complete package durably, so a certificate
					// of that epoch proves that a quorum of the successor does
					if _, held, err := fetch.replicas[mustPeer(t, author)].rt.StagedBundleAt(ctx, 2); err != nil || !held {
						t.Errorf("%s signed in the new epoch without the package in its journal: %v", author, err)
					}
					switched[author] = true
				} else if switched[author] {
					t.Errorf("%s signed in the old epoch after it had signed in the new one", author)
				}
				if v, vote := msg.(*abdrc.VoteMsg); vote && v.UTB != nil {
					if v.VoteInfo.RoundNumber <= tc.timeout {
						t.Errorf("an endorsement in round %d, the old epoch was past it", v.VoteInfo.RoundNumber)
					}
					if entries[string(v.UTB.Unsigned)] == nil {
						entries[string(v.UTB.Unsigned)] = map[string]bool{}
					}
					entries[string(v.UTB.Unsigned)][author] = true
				}
			}
			c.tap.Store(&tap)
			start := time.Now()
			for i := range c.replicas {
				c.start(i)
			}
			all := c.replicas
			c.replicas = members // the leaver follows: it commits no block of the successor itself
			t.Logf("every member committed a successor block after %v", awaitSuccessorCommit(t, c, start, 45*time.Second))
			c.replicas = all
			require.Eventually(t, func() bool { return leaver.manager.SwitchState().Phase == SwitchFollowing }, testSwitchWait, 5*time.Millisecond)
			mu.Lock()
			signed, proposed := len(entries), suffix
			mu.Unlock()
			require.NotZero(t, proposed, "the old epoch goes on after the final handoff")
			require.Equal(t, 1, signed, "one entry, signed with votes of the old epoch")
			for _, r := range c.replicas {
				requireSwitched(t, r)
				b, ok, err := r.rt.StagedBundleAt(ctx, 2)
				require.NoError(t, err)
				require.True(t, ok)
				require.NoError(t, r.rt.Authenticate(b), "each root can serve the complete package now")
				if tc.derived {
					require.Equal(t, c.f.Snapshot.Block.Timestamp, b.Snapshot.Block.Timestamp, "the checkpoint of round %d has the time of the final handoff", b.Snapshot.Block.Round)
				}
			}

			// every old member is gone, with its disk: a root that starts from the genesis installs from the one member that never was in the old committee
			joiner := members[joinerIndex]
			b, _, err := joiner.rt.StagedBundleAt(ctx, 2)
			require.NoError(t, err)
			for i, r := range c.replicas {
				if r != joiner {
					c.stop(i)
				}
			}
			late := newQ3Replica(t, c.f, members[0].node)
			late.mustOpen(true)
			t.Cleanup(late.close)
			require.NoError(t, late.rt.Recover(ctx))
			require.NoError(t, late.rt.Activate(ctx, b))
			require.EqualValues(t, 2, late.manager.InstalledRootEpoch())
			require.EqualValues(t, 2, late.manager.utbStore.Tip().Epoch)
		})
	}
}

// Four old roots with a quorum of three: one is gone, and one of the three others has received the certificate that commits the handoff. All three are started
// to install the next epoch, and none has the package. They go on in the old epoch, make the entry's quorum there, and install. On the amended revision 4
// the entry they endorse and install commits to the checkpoint descriptor of H, which each derives from its own executed state after the restart.
func TestAnInstallRestartOfAllVotersStillInstalls(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{"revision 3": {UTBFinal: true}, "revision 4": {Derived: true}, "amended revision 4": {Checkpoint: true}} {
		t.Run(name, func(t *testing.T) {
			o.UTBFinal, o.Weights = true, []uint64{1, 1, 1, 1}
			anInstallRestartOfAllVotersStillInstalls(t, o)
		})
	}
}

func anInstallRestartOfAllVotersStillInstalls(t *testing.T, o q3fixture.Options) {
	fetch := &peerFetch{replicas: map[peer.ID]*q3Replica{}}
	f := q3fixture.New(t, o)
	c := committedWithoutEndorsement(t, f, func(i int, r *q3Replica) {
		r.tune = func(p *Parameters) { p.LocalTimeout = time.Second }
		r.switchFor = func(r *q3Replica) EpochSwitch {
			return &Q3EpochSwitch{Runtime: r.rt, Bundle: liveEvidence(r), Fetch: fetch.fetch}
		}
		fetch.replicas[r.id()] = r
	})
	old := slices.DeleteFunc([]int{0, 1, 2, 3}, func(i int) bool { return i == joinerIndex })
	gone := slices.IndexFunc(f.OldNodes, func(n *testutils.TestNode) bool { return !slices.Contains(f.NewNodes, n) })
	c.net.connect(f.OldNodes[gone].PeerConf.ID) // it has an address and never answers
	c.offline.Store(f.OldNodes[gone].PeerConf.ID, struct{}{})
	ctx := context.Background()
	id := f.Body.Identity()
	for _, i := range old {
		r := c.replicas[i]
		require.NoError(t, r.db.StoreHandoffBody(id[:], f.Body.Encode())) // the Freeze it executed retained it
		if f.Derived {
			require.NoError(t, r.manager.blockStore().StoreWitness(f.FreezeCompanion)) // and the witness its control names
		}
		require.NoError(t, r.rt.Recover(ctx))
		_, _, _, err := r.manager.Q3ActivationEvidence(2)
		require.ErrorIs(t, err, ErrQ3EvidenceAbsent)
		require.Equal(t, i == committedHolder, errors.Is(err, handoff.ErrNotEndorsed))
		require.True(t, r.manager.EndorsesNextEpoch(), "so the start resumes the old epoch")
		r.manager.AwaitEpoch(2)
	}
	require.False(t, c.replicas[joinerIndex].manager.EndorsesNextEpoch())
	for _, i := range old {
		c.start(i)
	}
	for _, i := range old {
		requireSwitched(t, c.replicas[i])
		// the entry the restarted roots endorsed live is the one the fixture derives from H independently: on the amended revision 4 the checkpoint
		// descriptor's hash, never the body's state summary
		entry, err := c.replicas[i].manager.utbStore.Entry(2)
		require.NoError(t, err)
		unsigned, err := entry.SigBytes()
		require.NoError(t, err)
		require.Equal(t, []byte(f.Proof.Endorsement.UTB.Unsigned), unsigned)
		require.Equal(t, !f.Checkpoint, bytes.Equal(f.Body.StateSummary, entry.StateHash))
	}
}

// committedHolder is the root of committedWithoutEndorsement that has received the certificate that commits the handoff.
const committedHolder = 0

// committedWithoutEndorsement is a live cluster of the fixture's old roots, not started, in which only committedHolder has committed the handoff, with no
// endorsement yet. The others have no checkpoint.
func committedWithoutEndorsement(t *testing.T, f *q3fixture.Fixture, configure func(int, *q3Replica)) *q3Live {
	t.Helper()
	certified, commit := headCertificate(t, f), f.Snapshot.CommitQc
	// the head as a root that executed it holds it, which another one can recover from
	f.Snapshot.Qc, f.Snapshot.Block.Author, f.Snapshot.Block.Timestamp = certified, f.OldNodes[0].PeerConf.ID.String(), commit.LedgerCommitInfo.Timestamp
	f.Snapshot.Block.Qc = oldCertificate(t, f, f.CommitSealRound-1, bytes.Repeat([]byte{9}, 32))
	c := newQ3LiveFrom(t, f, func(i int, r *q3Replica) {
		r.noCheckpoint = i != committedHolder
		configure(i, r)
	})
	h := c.replicas[committedHolder]
	_, err := h.manager.blockStore().Add(&drctypes.BlockData{Version: 3, Author: h.id().String(), Round: commit.GetRound(), Epoch: 1, Timestamp: commit.VoteInfo.Timestamp,
		Qc: certified, Payload: &drctypes.Payload{Version: 3}}, nil)
	require.NoError(t, err)
	_, err = h.manager.blockStore().ProcessQc(commit)
	require.NoError(t, err)
	return c
}

// unreadableEndorsement is a root store whose retained endorsement cannot be read.
type unreadableEndorsement struct{ storage.BoltDB }

func (unreadableEndorsement) HandoffEndorsement(uint64) ([]byte, error) {
	return nil, errors.New("disk read failed")
}

// A voter whose own endorsement certificate cannot be read is not a voter that lacks one: its store is at fault, so its start does not go on in the old
// epoch, it waits for a peer's package and then stops. An absent one still lets it go on. One that is read and does not verify is its own fault too,
// and is terminal (ErrQ3CertificateInvalid, #1611: see TestAnUnusableStoredEndorsementIsReplaced).
func TestAnUnreadableEndorsementIsNotAMissingOne(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		wrap   func(storage.BoltDB) PersistentStore
		stored []byte
		absent bool
	}{
		"absent":                             {absent: true},
		"a read that fails":                  {wrap: func(db storage.BoltDB) PersistentStore { return unreadableEndorsement{db} }},
		"a certificate that does not decode": {stored: []byte("not a certificate")},
	} {
		t.Run(name, func(t *testing.T) {
			f := q3fixture.New(t, q3fixture.Options{UTBFinal: true, Weights: []uint64{1, 1, 1, 1}})
			c := committedWithoutEndorsement(t, f, func(i int, r *q3Replica) {
				if i == committedHolder && tc.wrap != nil {
					r.wrapStore = tc.wrap
				}
			})
			r := c.replicas[committedHolder]
			if tc.stored != nil {
				require.NoError(t, r.db.StoreHandoffEndorsement(2, tc.stored))
			}
			require.NoError(t, r.rt.Recover(ctx))
			require.True(t, r.manager.EndorsesNextEpoch(), "premise: a voter of the installed epoch")
			_, _, _, err := r.manager.Q3ActivationEvidence(2)
			require.ErrorIs(t, err, ErrNoQ3Evidence)
			require.Equal(t, tc.absent, errors.Is(err, handoff.ErrNotEndorsed), "%v", err)
			require.Equal(t, tc.absent, errors.Is(err, ErrQ3EvidenceAbsent), "%v", err)
		})
	}
}
