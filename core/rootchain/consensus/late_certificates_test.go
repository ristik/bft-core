package consensus

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

// sealedAt is the shard's certificate as if sealed in the given root epoch and round. The harness has only the EVM shard, which a closing epoch
// never certifies again, so a late certificate is made here; the storage test of the late commit shows where a real one comes from.
func sealedAt(cr *certification.CertificationResponse, epoch, round uint64) *certification.CertificationResponse {
	out := *cr
	seal := *cr.UC.UnicitySeal
	seal.Epoch, seal.RootChainRoundNumber = epoch, round
	out.UC.UnicitySeal = &seal
	return &out
}

func requireHoldsBackFrom(t *testing.T, r *rulesRoot, start uint64) {
	t.Helper()
	si, err := r.cm.ShardInfo(8, types.ShardID{})
	require.NoError(t, err)
	last := si.LastCR
	require.NotNil(t, last)
	onTime, atStart, after := sealedAt(last, 1, start-1), sealedAt(last, 1, start), sealedAt(last, 1, start+40)
	next := sealedAt(last, 2, start+40)
	require.False(t, r.cm.WithholdLateCertificate(t.Context(), onTime), "the old epoch's last round")
	require.True(t, r.cm.WithholdLateCertificate(t.Context(), atStart), "the round the next epoch starts at")
	require.True(t, r.cm.WithholdLateCertificate(t.Context(), after))
	require.False(t, r.cm.WithholdLateCertificate(t.Context(), next), "the new epoch's own certificate")
	require.Equal(t, []*certification.CertificationResponse{onTime, next},
		r.cm.sendableCertificates(t.Context(), []*certification.CertificationResponse{onTime, atStart, after, next}), "what the commit hands to the sender")
}

// The bound holds from the moment the final record is committed, on a root that has not installed the next epoch.
func TestLateCertificatesAreHeldBackBeforeTheSwitch(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	stays := c.roots[3]
	stays.cm.switcher = nil // installs across a restart: it keeps the committed record and does not switch
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	var start uint64
	require.Eventually(t, func() bool {
		record, _, ok := stays.cm.blockStore().CommittedHandoff()
		start = record.ActivationRound
		return ok
	}, 30*time.Second, 20*time.Millisecond)
	require.EqualValues(t, 1, stays.cm.InstalledRootEpoch())
	requireHoldsBackFrom(t, stays, start)
}

// After the switch the bound is the installed trust base's start, and the shard gets a certificate of the new epoch without asking: the first block
// certifies it again, and every root sends that one.
func TestLateCertificatesAreHeldBackAndTheNewEpochCertifiesTheShard(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	var mu sync.Mutex
	sent := map[*rulesRoot][]*certification.CertificationResponse{}
	c.certificate = func(r *rulesRoot, cr *certification.CertificationResponse) {
		mu.Lock()
		defer mu.Unlock()
		sent[r] = append(sent[r], cr)
	}
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "every root sends the shard a certificate of epoch 2", func(r *rulesRoot) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, cr := range sent[r] {
			if cr.Partition == 8 && cr.UC.UnicitySeal.Epoch == 2 {
				return true
			}
		}
		return false
	})
	for _, r := range c.roots {
		requireHoldsBackFrom(t, r, r.cm.trustBase.Load().EpochStart)
	}
}

// What a commit hands to the sender: a late certificate never, the others as before.
func TestACommitHandsNoLateCertificateToTheSender(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	stays := c.roots[3]
	stays.cm.switcher = nil // it keeps the committed record and does not switch
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	var start uint64
	require.Eventually(t, func() bool {
		record, _, ok := stays.cm.blockStore().CommittedHandoff()
		start = record.ActivationRound
		return ok
	}, 30*time.Second, 20*time.Millisecond)
	si, err := stays.cm.ShardInfo(8, types.ShardID{})
	require.NoError(t, err)
	stays.stop() // from here only the test writes to and reads the sink
	stays.stop = nil
	select {
	case <-stays.cm.ucSink:
	default:
	}
	onTime, late := sealedAt(si.LastCR, 1, start-1), sealedAt(si.LastCR, 1, start)
	require.True(t, stays.cm.handOverCertificates(t.Context(), []*certification.CertificationResponse{late}))
	select {
	case batch := <-stays.cm.ucSink:
		t.Fatalf("the commit handed %d certificate(s) to the sender, one of them late", len(batch))
	default:
	}
	require.True(t, stays.cm.handOverCertificates(t.Context(), []*certification.CertificationResponse{onTime, late}))
	select {
	case batch := <-stays.cm.ucSink:
		require.Equal(t, []*certification.CertificationResponse{onTime}, batch)
	default:
		t.Fatal("the certificate that is on time was not handed over")
	}
}
