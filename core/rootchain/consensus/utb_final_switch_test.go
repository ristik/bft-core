package consensus

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffdelivery "github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/handoffbundle"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The one gate in front of the next epoch, for a chain that endorses final handoffs (#1493): every path needs the commit of the handoff and the later
// endorsement certificate. The replicas open on the committed checkpoint of the handoff, so they hold H, and none holds the endorsement.

// endorsedEvidence is a root's own evidence as the process provides it: the journal's staged bundle, else the live one, which needs the retained endorsement.
func endorsedEvidence(r *q3Replica) func(context.Context, uint64) (q3active.Bundle, error) {
	return func(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
		if b, ok, err := r.rt.StagedBundleAt(ctx, epoch); err != nil || ok {
			return b, err
		}
		if _, _, _, err := r.manager.Q3ActivationEvidence(epoch); errors.Is(err, handoff.ErrNotEndorsed) {
			return q3active.Bundle{}, err
		}
		return r.bundle(), nil // the fixture's checkpoint retains no freeze artifacts, so the bundle is the fixture's
	}
}

// withoutEndorsement is the fixture's bundle as a root with only H would have it.
func withoutEndorsement(t *testing.T, f *q3fixture.Fixture) q3active.Bundle {
	t.Helper()
	p := f.Proof
	p.Endorsement = nil
	return withProof(t, f, p)
}

// withProof is the fixture's bundle with another proof of the handoff.
func withProof(t *testing.T, f *q3fixture.Fixture, p handoff.OldCommitProof) q3active.Bundle {
	t.Helper()
	raw, err := types.Cbor.Marshal(p)
	require.NoError(t, err)
	env := f.Envelope
	env.Links = slices.Clone(env.Links)
	env.Links[len(env.Links)-1].Proof = raw
	enc, err := env.Encode()
	require.NoError(t, err)
	return q3active.Bundle{Envelope: enc, Snapshot: f.Snapshot, Candidate: f.Candidate}
}

func requireOldEpoch(t *testing.T, r *q3Replica, msg string) {
	t.Helper()
	require.EqualValues(t, 1, r.manager.InstalledRootEpoch(), msg)
	require.Nil(t, r.manager.switchCtx.Load(), msg+": no barrier was raised")
	require.Zero(t, r.manager.SwitchState().Declined, msg)
	require.NoError(t, r.manager.signingFence(1), msg+": the old epoch still signs")
	_, staged, err := r.rt.StagedBundleAt(context.Background(), 2)
	require.NoError(t, err)
	require.False(t, staged, msg+": nothing is staged")
	require.EqualValues(t, 1, r.manager.utbStore.Tip().Epoch, msg+": nothing is published")
	_, err = r.trust.GetByEpoch(2)
	require.ErrorIs(t, err, tbstore.ErrNotFound, msg)
}

// testSwitchWait bounds the wait for a root's switch. A switch that needs the old epoch to commit more blocks first (the restarted voters make the entry's
// quorum there) takes as many rounds as the network needs: on a loaded host a vote's durable write alone can outlast the tests' one-second round timeout,
// and a round led by a root that is gone always times out. The bound only says when the test gives up; the wait ends as soon as the root has switched.
const testSwitchWait = 60 * time.Second

func requireSwitched(t *testing.T, r *q3Replica) {
	t.Helper()
	require.Eventually(t, func() bool { return r.manager.SwitchState().Epoch == 2 }, testSwitchWait, 5*time.Millisecond)
	require.ErrorIs(t, r.manager.signingFence(1), ErrStaleContext, "the old committee signs nothing after the switch")
	genesis, err := r.manager.utbStore.Entry(1)
	require.NoError(t, err)
	entry, err := r.manager.utbStore.Entry(2)
	require.NoError(t, err, "the signed entry is published")
	require.NoError(t, entry.VerifySuccessor(genesis))
	_, staged, err := r.rt.StagedBundleAt(context.Background(), 2)
	require.NoError(t, err)
	require.True(t, staged, "and its package is durable in the journal")
}

// Local capture: a root with only H stays in the old epoch, and switches when the endorsement arrives although its committed round has not changed.
func TestARootWithOnlyTheFinalHandoffStaysUntilTheEndorsementArrives(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	r := openAlone(t, f, 0, func(r *q3Replica) {
		r.switchFor = func(r *q3Replica) EpochSwitch { return &Q3EpochSwitch{Runtime: r.rt, Bundle: endorsedEvidence(r)} }
	})
	_, round, held := r.manager.blockStore().CommittedHandoff()
	require.True(t, held)
	runAlone(t, r)
	time.Sleep(2 * laggardGrace)
	requireOldEpoch(t, r, "only H")
	_, now, _ := r.manager.blockStore().CommittedHandoff()
	require.Equal(t, round, now)

	require.NoError(t, r.manager.blockStore().StoreHandoffEndorsement(f.Proof.Endorsement))
	r.manager.deferredReady <- struct{}{} // any event of the loop
	requireSwitched(t, r)
}

// A crash after the endorsement is durable and before anything is staged: the restarted root has both proofs on its disk and switches from them.
func TestARootThatCrashedWithTheEndorsementSwitchesFromItsDisk(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	r := openAlone(t, f, 0, func(r *q3Replica) {
		r.switchFor = func(r *q3Replica) EpochSwitch { return &Q3EpochSwitch{Runtime: r.rt, Bundle: endorsedEvidence(r)} }
	})
	require.NoError(t, r.manager.blockStore().StoreHandoffEndorsement(f.Proof.Endorsement))
	requireOldEpoch(t, r, "before the crash")
	r.close()
	r.mustOpen(true)
	require.NoError(t, r.rt.Recover(context.Background()))
	requireOldEpoch(t, r, "the start alone installs nothing")
	runAlone(t, r)
	requireSwitched(t, r)
}

// Peer acquisition and adoption: a root that missed the endorsement asks its peers after the grace and installs the complete package; a package with only H
// is refused whoever serves it, and that peer is not asked again.
func TestARootWithoutTheEndorsementTakesTheCompletePackageFromAPeer(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	incomplete, honest := withoutEndorsement(t, f), q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate}
	liar := f.OldNodes[1].PeerConf.ID
	for name, i := range map[string]int{"an old member": 0, "a joiner": joinerIndex} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			fetch := &peerFetch{serve: func(from peer.ID, _ uint64) (q3active.Bundle, error) {
				if from == liar {
					return incomplete, nil
				}
				select {
				case <-release:
					return honest, nil
				default:
					return q3active.Bundle{}, errors.New("not switched yet")
				}
			}}
			r := openAlone(t, f, i, func(r *q3Replica) {
				r.switchFor = func(r *q3Replica) EpochSwitch {
					return &Q3EpochSwitch{Runtime: r.rt, Bundle: endorsedEvidence(r), Fetch: fetch.fetch}
				}
			})
			_, err := r.manager.acquirer().AdoptActivation(context.Background(), mustEncodeBundle(t, incomplete), 2)
			require.ErrorIs(t, err, handoff.ErrNotEndorsed)
			before := fetch.asked.Load()
			runAlone(t, r)
			time.Sleep(laggardGrace / 2)
			require.Equal(t, before, fetch.asked.Load(), "the endorsement normally comes with the next round: no peer is asked within the grace")
			require.Eventually(t, func() bool { return fetch.asked.Load() > before }, 5*laggardGrace, 10*time.Millisecond)
			time.Sleep(laggardGrace)
			requireOldEpoch(t, r, name)
			close(release)
			requireSwitched(t, r)
		})
	}
}

func mustEncodeBundle(t *testing.T, b q3active.Bundle) []byte {
	t.Helper()
	raw, err := q3active.EncodeBundle(b)
	require.NoError(t, err)
	return raw
}

// A package from a peer is durable before the barrier ends the old epoch's signatures: a root that crashes right there installs it from its own journal, when
// its peer is gone. A chain without the rule stages with the installation, as before.
func TestAPackageFromAPeerIsDurableBeforeTheBarrier(t *testing.T) {
	ctx := context.Background()
	for name, final := range map[string]bool{"final rule": true, "no signed entries": false} {
		t.Run(name, func(t *testing.T) {
			f := q3fixture.New(t, q3fixture.Options{UTBFinal: final})
			r := openAlone(t, f, 0, func(r *q3Replica) { r.noCheckpoint, r.switchFor = true, acquiringSwitch(&peerFetch{}) })
			_, err := r.manager.acquirer().AdoptActivation(ctx, mustEncodeBundle(t, r.bundle()), 2)
			require.NoError(t, err)
			require.NoError(t, r.manager.signingFence(1), "the old epoch still signs")
			_, staged, err := r.rt.StagedBundleAt(ctx, 2)
			require.NoError(t, err)
			require.Equal(t, final, staged)
			r.close()
			r.mustOpen(true)
			require.NoError(t, r.rt.Recover(ctx))
			require.Equal(t, map[bool]uint64{true: 2, false: 1}[final], r.manager.InstalledRootEpoch())
		})
	}
}

// badCheckpoint is the bundle with a checkpoint the old committee's signature does cover as far as it goes: a shard's timeout is not in the state root.
func badCheckpoint(b q3active.Bundle) q3active.Bundle {
	head := *b.Snapshot
	head.ShardInfo = slices.Clone(head.ShardInfo)
	head.ShardInfo[0].T2Timeout++
	b.Snapshot = &head
	return b
}

// A package whose checkpoint does not install is refused before it is stored and before the barrier, also when only the root committee changes. The journal
// would take no other one afterwards. The next peer's package is then installed, in the same process and after a restart.
func TestAPackageThatDoesNotInstallLeavesRoomForAnHonestOne(t *testing.T) {
	ctx := context.Background()
	for name, o := range map[string]q3fixture.Options{"root change": {UTBFinal: true}, "with an EVM assignment": {UTBFinal: true, Assignment: true}, "no signed entries": {}} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, restart %t", name, restart), func(t *testing.T) {
				f := q3fixture.New(t, o)
				honest := q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate}
				liar := f.OldNodes[1].PeerConf.ID
				fetch := &peerFetch{serve: func(from peer.ID, _ uint64) (q3active.Bundle, error) {
					if from == liar {
						return badCheckpoint(honest), nil
					}
					return honest, nil
				}}
				r := openAlone(t, f, 0, func(r *q3Replica) { r.noCheckpoint, r.switchFor = true, acquiringSwitch(fetch) })
				_, err := r.manager.acquirer().AdoptActivation(ctx, mustEncodeBundle(t, badCheckpoint(honest)), 2)
				require.ErrorIs(t, err, ErrNoPeerActivation)
				require.ErrorIs(t, err, handoffdelivery.ErrBundle)
				require.ErrorIs(t, r.rt.Activate(ctx, badCheckpoint(honest)), handoffdelivery.ErrBundle, "nor does an install restart store it")
				_, staged, err := r.rt.StagedBundleAt(ctx, 2)
				require.NoError(t, err)
				require.False(t, staged)
				require.NoError(t, r.manager.signingFence(1), "the old epoch still signs")
				if restart {
					r.close()
					r.mustOpen(true)
					require.NoError(t, r.rt.Recover(ctx))
				}
				r.manager.AwaitEpoch(2)
				r.manager.acq.note(2, 1, liar, time.Now()) // it is asked first
				runAlone(t, r)
				require.Eventually(t, func() bool { return r.manager.SwitchState().Epoch == 2 }, testSwitchWait, 5*time.Millisecond)
			})
		}
	}
}

// A root that cannot write the package it took stays in the old epoch and asks the same peer again: the package was good.
func TestAFailedWriteOfAPeersPackageIsNotThePeersFault(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	var only peer.ID
	fetch := &peerFetch{serve: func(from peer.ID, _ uint64) (q3active.Bundle, error) {
		if from != only {
			return q3active.Bundle{}, errors.New("unreachable")
		}
		return q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot}, nil
	}}
	r := openAlone(t, f, 0, func(r *q3Replica) { r.noCheckpoint, r.switchFor = true, acquiringSwitch(fetch) })
	only = mustPeer(t, f.OldNodes[1].PeerConf.ID.String())
	m, full, now := r.manager, errors.New("disk full"), time.Now()
	m.AwaitEpoch(2)
	raw := mustEncodeBundle(t, r.bundle())
	m.acq.target, m.acq.gen = 2, m.contextGen()
	r.journalDB.MockWriteError(full)
	require.NoError(t, m.onAcquired(context.Background(), acquiredActivation{target: 2, gen: m.contextGen(), from: only, raw: raw}, now))
	require.NoError(t, m.signingFence(1), "the old epoch still signs")
	require.Contains(t, m.acquirePeersFor(2), only)

	r.journalDB.MockWriteError(nil)
	runAlone(t, r)
	require.Eventually(t, func() bool { return m.SwitchState().Epoch == 2 }, testSwitchWait, 5*time.Millisecond)
}

// A root that was started to install an epoch and had to start in an earlier one keeps its target: it installs every epoch up to it, also when nobody sends it
// a message of a later epoch.
func TestARootKeepsTheEpochItWasStartedToInstall(t *testing.T) {
	first := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	second := q3fixture.New(t, q3fixture.Options{After: first})
	for name, target := range map[string]uint64{"none": 0, "epoch 2": 2, "epoch 3": 3} {
		t.Run(name, func(t *testing.T) {
			fetch := &peerFetch{serve: func(_ peer.ID, epoch uint64) (q3active.Bundle, error) {
				if epoch == 3 {
					return secondBundle(second), nil
				}
				return q3active.Bundle{Envelope: first.EnvelopeBytes, Snapshot: first.Snapshot}, nil
			}}
			r := openAlone(t, first, 0, func(r *q3Replica) { r.noCheckpoint, r.switchFor = true, acquiringSwitch(fetch) })
			r.manager.AwaitEpoch(target)
			want := max(target, 1)
			runAlone(t, r)
			require.Eventually(t, func() bool { return r.manager.SwitchState().Epoch == want }, testSwitchWait, 5*time.Millisecond)
			time.Sleep(4 * acquireTick)
			require.Equal(t, want, r.manager.SwitchState().Epoch, "and no further")
		})
	}
}

// Startup, the offline install and the recovery of a staged journal go through the runtime's Activate and Recover: H alone stages nothing, and a journal whose
// installation was cut finishes from its own package, after a restart, with the entry published.
func TestTheRuntimeInstallsAndRecoversOnlyTheCompletePackage(t *testing.T) {
	ctx := context.Background()
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	r := newQ3Replica(t, f, f.NewNodes[0])
	r.mustOpen(true)
	t.Cleanup(r.close)
	require.NoError(t, r.rt.Recover(ctx))
	require.ErrorIs(t, r.rt.Authenticate(withoutEndorsement(t, f)), handoff.ErrNotEndorsed)
	require.ErrorIs(t, r.rt.Activate(ctx, withoutEndorsement(t, f)), handoff.ErrNotEndorsed)
	requireOldEpoch(t, r, "H alone")

	r.authority.off.Store(true) // the installation stops at a participant, after the stage
	require.Error(t, r.rt.Activate(ctx, r.bundle()))
	_, staged, err := r.rt.StagedBundleAt(ctx, 2)
	require.NoError(t, err)
	require.True(t, staged, "the cut is after the stage")
	r.close()
	r.mustOpen(true)
	require.NoError(t, r.rt.Recover(ctx))
	require.EqualValues(t, 2, r.manager.InstalledRootEpoch())
	require.EqualValues(t, 2, r.manager.utbStore.Tip().Epoch)
	require.NoError(t, r.rt.Gate(ctx, f.Claim))
}

// The rule exists only with the V3 rules from the genesis epoch on: a root without the verified V3 history does not start under it, and nothing of the V2
// installer or delivery takes a package of such a chain, complete or not.
func TestTheFinalRuleNeedsTheV3Rules(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	r := openAlone(t, f, 0, nil)
	v2 := handoffbundle.New(t)
	bundle := handoffdelivery.Bundle{Proof: f.Proof, Body: v2.Body, Snapshot: f.Snapshot}
	require.ErrorIs(t, r.manager.CheckEpochBundle(bundle), handoff.ErrFinalNeedsV3)
	_, err := r.manager.InstallEpochBundle(bundle)
	require.ErrorIs(t, err, handoff.ErrFinalNeedsV3)
	requireOldEpoch(t, r, "a V2 package")

	params := *NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	_, err = NewConsensusManager(r.id(), r.trust, r.orchestration, r.net, r.node.Signer, *r.db, testobservability.Default(t), storage.GenesisPins{},
		WithConsensusParams(params), WithRecoveryProfile2(r.history), WithUTBStore(r.manager.utbStore))
	require.ErrorIs(t, err, handoff.ErrFinalNeedsV3)
}

// The signing state is bound to the rule at the first start, before anything is signed, and every later start checks it (#1493): a root does not come back
// under the other rule, even when its first vote is all its database holds.
func TestARootDoesNotStartUnderTheOtherEndorsementRule(t *testing.T) {
	final := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	other := *final
	other.UTBFinal = false // the same genesis and keys, started without the pin of the tuple
	for name, rules := range map[string][2]*q3fixture.Fixture{"final, then without the pin": {final, &other}, "without the pin, then final": {&other, final}} {
		t.Run(name, func(t *testing.T) {
			r := newQ3Replica(t, rules[0], final.OldNodes[0])
			r.noCheckpoint = true
			r.mustOpen(true)
			t.Cleanup(r.close)
			require.LessOrEqual(t, r.manager.blockStore().GetHighQc().GetRound(), uint64(drctypes.GenesisRootRound), "premise: the high certificate is still the genesis one")
			require.NoError(t, errOf(r.db.RecordSignedDecision(storage.DecisionVote, 1, 2, []byte{1}, []byte{2})))
			r.close()

			r.f = rules[1]
			require.ErrorIs(t, r.open(true), storage.ErrSigningRule)
			if rules[0] == final {
				require.ErrorIs(t, r.open(false), storage.ErrSigningRule, "nor without the V3 history")
			}
			r.f = rules[0]
			r.mustOpen(true)
		})
	}
}

// A root that left has installed the successor epoch already and has published it. It still verifies a successor's package of that epoch as strictly as an
// installation does, which is what it may stop on (`ubft validator exit --check-stop`).
func TestARootThatLeftVerifiesASuccessorsPackage(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{"root change": {UTBFinal: true}, "with an EVM assignment": {UTBFinal: true, Assignment: true}} {
		t.Run(name, func(t *testing.T) {
			f := q3fixture.New(t, o)
			r := newQ3Replica(t, f, f.OldNodes[3])
			r.switchFor = ownSwitch
			r.mustOpen(true)
			t.Cleanup(r.close)
			require.NoError(t, r.rt.Recover(context.Background()))
			runAlone(t, r)
			require.Eventually(t, func() bool { return r.manager.SwitchState().Epoch == 2 }, testSwitchWait, 5*time.Millisecond)
			require.Equal(t, SwitchFollowing, r.manager.SwitchState().Phase, "premise: it left")

			b := r.bundle()
			require.NoError(t, r.rt.Authenticate(b))
			require.ErrorIs(t, r.rt.Authenticate(badCheckpoint(b)), handoffdelivery.ErrBundle, "a package that does not install")
			bare, info := *f.Snapshot, slices.Clone(f.Snapshot.ShardInfo)
			require.NotNil(t, info[0].UC)
			info[0].TR, bare.ShardInfo = nil, info
			require.ErrorIs(t, r.rt.Authenticate(q3active.Bundle{Envelope: b.Envelope, Snapshot: &bare, Candidate: b.Candidate}), handoffdelivery.ErrBundle, "a certificate without its technical record")
			// a successor may have committed the handoff with the certificate of a later empty block; this root's own one is of the first
			again := f.Proof
			commit := *f.Proof.Endorsement
			commit.UTB = nil
			again.CommitQC = &commit
			require.Greater(t, commit.LedgerCommitInfo.RootChainRoundNumber, f.Proof.CommitQC.LedgerCommitInfo.RootChainRoundNumber)
			head := *f.Snapshot
			block := *head.Block
			block.Round, block.Timestamp = commit.LedgerCommitInfo.RootChainRoundNumber, commit.LedgerCommitInfo.Timestamp
			head.Block, head.CommitQc = &block, again.CommitQC
			later := withProof(t, f, again)
			later.Snapshot = &head
			require.NoError(t, r.rt.Authenticate(later))
			require.Error(t, r.rt.Authenticate(withoutEndorsement(t, f)), "a package without the endorsement")
		})
	}
}
