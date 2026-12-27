package consensus

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type missFixture struct {
	d, R    [32]byte
	request possession.PoPRequest
	nodes   []*types.NodeInfo
	signers []abcrypto.Signer
}

func newMissFixture(t *testing.T) missFixture {
	t.Helper()
	f := missFixture{d: [32]byte{0x71}, R: [32]byte{0x72}}
	f.request = possession.PoPRequest{Epoch: 1, Network: 5, Predecessor: make([]byte, 32),
		ResultID: f.R[:], Roster: []uint64{3, 5}, Deadline: 100, Intent: f.d[:]}
	for i := byte(1); i <= 5; i++ {
		seed := [32]byte{31: i}
		signer, err := abcrypto.NewInMemorySecp256K1SignerFromKey(seed[:])
		require.NoError(t, err)
		verifier, err := signer.Verifier()
		require.NoError(t, err)
		key, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		f.nodes = append(f.nodes, &types.NodeInfo{NodeID: fmt.Sprintf("r%d", i), SigKey: key, Stake: 1})
		f.signers = append(f.signers, signer)
	}
	return f
}

func (f missFixture) certificate(t *testing.T, id uint64, signers ...int) possession.MissCertificate {
	t.Helper()
	d, err := f.request.Digest()
	require.NoError(t, err)
	msg, err := possession.MissStatementBytes(d, id)
	require.NoError(t, err)
	out := possession.MissCertificate{StakingID: id}
	for _, i := range signers {
		sig, err := f.signers[i-1].SignBytes(msg)
		require.NoError(t, err)
		out.Sigs = append(out.Sigs, possession.MissSig{NodeID: f.nodes[i-1].NodeID, Sig: sig})
	}
	return out
}

// #1319: the leader orders the PoP request of the committed opening's intent once, and attaches to an Expired rejection the miss
// certificates it holds that alone reach the quorum, before the same rejection without them.

func TestOrderPoPRequestOncePerIntent(t *testing.T) {
	w := newMissFixture(t)
	o := opening(w.d, 0, 30, 20, true)
	x := localVRProposer(func() (storage.VROpening, bool, error) { return o, true, nil })
	trialErr := error(nil)
	trial := func(*rctypes.BlockData) error { return trialErr }
	requests := func(b *rctypes.BlockData) [][32]byte {
		var out [][32]byte
		for _, c := range b.Payload.PosControls {
			if c.Op == rctypes.OpPoPRequest {
				out = append(out, c.Request.IntentDigest)
			}
		}
		return out
	}
	block := func() *rctypes.BlockData { return &rctypes.BlockData{Epoch: 1, Round: 40, Payload: &rctypes.Payload{}} }

	b := block()
	x.orderPoPRequestWith(context.Background(), b, trial)
	require.Equal(t, [][32]byte{w.d}, requests(b))
	require.Equal(t, uint64(40), b.Payload.PosControls[0].OrderingRound)

	trialErr = errors.New("refused")
	b = block()
	x.orderPoPRequestWith(context.Background(), b, trial)
	require.Empty(t, requests(b), "a refused trial orders nothing")
	trialErr = nil

	r := w.request
	o.State.Request = &r
	b = block()
	x.orderPoPRequestWith(context.Background(), b, trial)
	require.Empty(t, requests(b), "the intent's request is committed")
	o.State.Request = nil

	o.IntentOK = false
	b = block()
	x.orderPoPRequestWith(context.Background(), b, trial)
	require.Empty(t, requests(b), "no derivable intent")
	o.IntentOK = true

	b = block()
	b.Payload.HandoffRecords = [][]byte{{1}}
	x.orderPoPRequestWith(context.Background(), b, trial)
	require.Empty(t, requests(b), "a handoff record is ordered")
}

func TestARejectionCarriesTheCertificatesThatStandAlone(t *testing.T) {
	w := newMissFixture(t)
	r := w.request
	o := opening(w.d, 0, 30, 20, true)
	o.State.Request = &r
	x := localVRProposer(func() (storage.VROpening, bool, error) { return o, true, errors.New("the intent is not read yet") })
	digest, err := r.Digest()
	require.NoError(t, err)
	x.vr.SetMisses(digest, []possession.MissCertificate{w.certificate(t, 3, 1, 2, 4), w.certificate(t, 5, 1)})
	tb := &types.RootTrustBaseV1{Epoch: 1, RootNodes: w.nodes[:4]}
	x.trustBase.Store(tb)

	expired := rctypes.PosControl{Registry: true, Op: rctypes.OpRejectResult, Reject: &rctypes.RejectContext{Attempt: r.Attempt},
		Data: recordcodec.OutputRejected{ResultID: w.R, Reason: recordcodec.RejExpired, ReadyBitmap: 0b0111}.Encode()}
	got, extra := x.withMissCertificates([]rctypes.PosControl{expired})
	require.Equal(t, 1, extra)
	require.Len(t, got, 2, "with the certificates first, then the ordinary rejection")
	require.Len(t, got[0].Reject.Misses, 1)
	require.EqualValues(t, 3, got[0].Reject.Misses[0].StakingID)
	require.Len(t, got[0].Reject.Misses[0].Sigs, 3)
	require.Nil(t, got[1].Reject.Misses)
	require.Nil(t, expired.Reject.Misses, "the candidate itself is unchanged")

	other := expired
	other.Reject = &rctypes.RejectContext{Attempt: r.Attempt + 1}
	got, _ = x.withMissCertificates([]rctypes.PosControl{other})
	require.Len(t, got, 1, "another attempt than the request's")
	invalidated := expired
	invalidated.Data = recordcodec.OutputRejected{ResultID: w.R, Reason: recordcodec.RejInvalidated}.Encode()
	got, _ = x.withMissCertificates([]rctypes.PosControl{invalidated})
	require.Len(t, got, 1, "not an expiry")
	x.trustBase.Store(&types.RootTrustBaseV1{Epoch: 2, RootNodes: tb.RootNodes})
	got, _ = x.withMissCertificates([]rctypes.PosControl{expired})
	require.Len(t, got, 1, "a committee of another epoch than the request's")
}

// #1319 review P3-5 and P3-1: the leader keeps the signers the trust base recognizes with a valid statement and judges the quorum on what
// is left (one stale key does not cost the certificate), against the larger of the trust base's own threshold and Threshold(total).
func TestTheLeaderTrimsUnknownSignersAndUsesTheTrustBaseThreshold(t *testing.T) {
	w := newMissFixture(t)
	r := w.request
	o := opening(w.d, 0, 30, 20, true)
	o.State.Request = &r
	x := localVRProposer(func() (storage.VROpening, bool, error) { return o, true, nil })
	digest, err := r.Digest()
	require.NoError(t, err)
	x.vr.SetMisses(digest, []possession.MissCertificate{w.certificate(t, 3, 1, 2, 3, 4)})
	stale := &types.NodeInfo{NodeID: w.nodes[3].NodeID, SigKey: w.nodes[4].SigKey, Stake: w.nodes[3].Stake}
	tb := &types.RootTrustBaseV1{Epoch: 1, RootNodes: append(append([]*types.NodeInfo(nil), w.nodes[:3]...), stale)}
	x.trustBase.Store(tb)
	ms := x.vrMissCertificates(w.R, r.Attempt)
	require.Len(t, ms, 1, "the certificate survives without the stale signer")
	require.Len(t, ms[0].Sigs, 3)
	tb.QuorumThreshold = 4
	require.Empty(t, x.vrMissCertificates(w.R, r.Attempt), "three signers are below the trust base's own threshold 4")
}
