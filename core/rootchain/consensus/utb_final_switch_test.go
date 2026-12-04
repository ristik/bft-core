package consensus

import (
	"context"
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffdelivery "github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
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
	raw, err := types.Cbor.Marshal(p)
	require.NoError(t, err)
	env := f.Envelope
	env.Links = append([]q3format.Link(nil), env.Links...)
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

func requireSwitched(t *testing.T, r *q3Replica) {
	t.Helper()
	require.Eventually(t, func() bool { return r.manager.SwitchState().Epoch == 2 }, 10*time.Second, 5*time.Millisecond)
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

// The V2 installer, with the check its operator path runs on each peer's answer.
func TestTheV2InstallerNeedsBothProofs(t *testing.T) {
	replicas, _, _ := newAnchorReplicas(t, 4)
	var source *anchorReplica
	for id, replica := range replicas {
		if replica.oldSigners[id.String()] != nil {
			source = replica
			break
		}
	}
	require.NotNil(t, source)
	old, err := source.store.GetByEpoch(1)
	require.NoError(t, err)
	var complete handoffdelivery.Bundle
	raw, err := types.Cbor.Marshal(handoffdelivery.Bundle{Proof: source.proof, Body: source.body, Snapshot: source.oldHead})
	require.NoError(t, err)
	require.NoError(t, types.Cbor.Unmarshal(raw, &complete))
	genesis, err := utb.BuildUnsigned(nil, utb.FromProjection(old))
	require.NoError(t, err)
	commit := complete.Proof.CommitQC
	commit.Envelope = votesig.EnvelopeUTBFinal
	complete.Snapshot.CommitQc = commit
	endorse := func(activation uint64) *drctypes.QuorumCert {
		entry, err := utb.BuildUnsigned(genesis, utb.FromBodyV2(source.body, activation))
		require.NoError(t, err)
		unsigned, err := entry.SigBytes()
		require.NoError(t, err)
		vote, seal := *commit.VoteInfo, *commit.LedgerCommitInfo
		vote.RoundNumber, vote.ParentRoundNumber, seal.RootChainRoundNumber = vote.RoundNumber+1, vote.ParentRoundNumber+1, seal.RootChainRoundNumber+1
		seal.PreviousHash, err = vote.Hash(crypto.SHA256)
		require.NoError(t, err)
		seal.Signatures = nil
		message, err := seal.SigBytes()
		require.NoError(t, err)
		qc := &drctypes.QuorumCert{VoteInfo: &vote, LedgerCommitInfo: &seal, Signatures: map[string]hex.Bytes{}, Envelope: votesig.EnvelopeUTBFinal,
			UTB: &drctypes.UTBCertificate{Unsigned: unsigned, Signatures: map[string]hex.Bytes{}}}
		for id, signer := range source.oldSigners {
			qc.Signatures[id], err = signer.SignBytes(message)
			require.NoError(t, err)
			qc.UTB.Signatures[id], err = signer.SignBytes(unsigned)
			require.NoError(t, err)
		}
		return qc
	}
	entries := openGenesisUTBStore(t, memorydb.New(), old)
	cm := stoppedHandoffReplicaWith(t, source, func(trust *tbstore.TrustBaseStore) []Option {
		trust.EnableUTBFinalProfile()
		return []Option{WithUTBStore(entries)}
	})
	for name, tc := range map[string]struct {
		endorsement *drctypes.QuorumCert
		want        error
	}{"only H": {nil, handoff.ErrNotEndorsed}, "another entry": {endorse(source.proof.Record.ActivationRound + 1), ErrUTBMismatch}} {
		bad := complete
		bad.Proof.Endorsement = tc.endorsement
		require.ErrorIs(t, cm.CheckEpochBundle(bad), tc.want, name)
		_, err = cm.InstallEpochBundle(bad)
		require.ErrorIs(t, err, tc.want, name)
		require.Nil(t, cm.epochAnchor, name)
		require.EqualValues(t, 1, entries.Tip().Epoch, name)
	}
	complete.Proof.Endorsement = endorse(source.proof.Record.ActivationRound)
	require.NoError(t, cm.CheckEpochBundle(complete))
	require.EqualValues(t, 1, entries.Tip().Epoch, "the check publishes nothing")
	_, err = cm.InstallEpochBundle(complete)
	require.NoError(t, err)
	require.NotNil(t, cm.epochAnchor)
	stored, err := entries.Entry(2)
	require.NoError(t, err)
	require.NoError(t, stored.VerifySuccessor(genesis))

	// the package is archived whole, so this root serves it to a successor that asks later
	served, err := cm.HandoffBundle(context.Background(), 2)
	require.NoError(t, err)
	require.NotNil(t, served.Proof.Endorsement)
}

// A root whose database was written under one endorsement rule does not start under the other.
func TestARootDoesNotStartUnderTheOtherEndorsementRule(t *testing.T) {
	high := func(envelope uint64) *drctypes.QuorumCert {
		return &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{Epoch: 1, RoundNumber: 9}, Signatures: map[string]hex.Bytes{"a": {1}}, Envelope: envelope}
	}
	cfg := func(c votesig.Config) func(uint64) (votesig.Config, error) {
		return func(uint64) (votesig.Config, error) { return c, nil }
	}
	plain, committing, final := votesig.Config{Scheme: 1}, votesig.Config{Scheme: 1, UTB: true}, votesig.Config{Scheme: 1, UTB: true, UTBFinal: true}
	require.NoError(t, checkStoredEndorsementRule(high(4), cfg(final)))
	require.NoError(t, checkStoredEndorsementRule(high(3), cfg(committing)))
	require.NoError(t, checkStoredEndorsementRule(high(0), cfg(plain)))
	require.ErrorIs(t, checkStoredEndorsementRule(high(4), cfg(committing)), ErrEndorsementRule, "a downgrade by a missing flag")
	require.ErrorIs(t, checkStoredEndorsementRule(high(4), cfg(plain)), ErrEndorsementRule)
	require.ErrorIs(t, checkStoredEndorsementRule(high(3), cfg(final)), ErrEndorsementRule)
	fresh := high(0)
	fresh.VoteInfo.RoundNumber = drctypes.GenesisRootRound
	require.NoError(t, checkStoredEndorsementRule(fresh, cfg(final)), "a fresh database")
}
