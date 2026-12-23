package archivewiring

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// pinGeneration is the genesis trust base and the first activation of a UTB generation (q3fixture), with the genuine
// certificates of its two shards that the activation's checkpoint carries: the EVM shard's certifies a block, the other is another shard's.
type pinGeneration struct {
	genesis      *types.RootTrustBaseV1
	body         [32]byte
	activation   q3active.Bundle
	uc, otherUC  *types.UnicityCertificate
	tr, otherTR  *certification.TechnicalRecord
	conf, other  []byte
	shardNetwork types.NetworkID
}

const (
	pinEVMPartition   types.PartitionID = q3fixture.PartitionID
	pinOtherPartition types.PartitionID = 7
)

func loadPinGeneration(t *testing.T) *pinGeneration {
	t.Helper()
	f := q3fixture.New(t, q3fixture.Options{UTBFinal: true, Assignment: true, CertifiedBlock: true, SignedBy: 4, ExtraShards: []q3fixture.ExtraShard{{Partition: pinOtherPartition, Validators: 1}}})
	tb := f.Old
	raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate})
	require.NoError(t, err)
	g := &pinGeneration{genesis: tb, shardNetwork: tb.NetworkID}
	body, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	g.body = [32]byte(body)
	g.activation, _, err = q3active.DecodeBundle(raw)
	require.NoError(t, err)
	for _, si := range g.activation.Snapshot.ShardInfo {
		switch si.Partition {
		case pinEVMPartition:
			g.uc, g.tr, g.conf = si.UC, si.TR, si.ShardConfHash
		case pinOtherPartition:
			g.otherUC, g.otherTR, g.other = si.UC, si.TR, si.ShardConfHash
		}
	}
	require.Len(t, g.uc.InputRecord.BlockHash, 32)
	return g
}

// history is the one a node of the EVM shard starts from its own pins.
func (g *pinGeneration) history(t *testing.T) *PinHistory {
	t.Helper()
	protocol, err := q3format.ConfigOf(g.genesis, q3format.Q3ConfigUTBFinal)
	require.NoError(t, err)
	h, err := NewPinHistory(g.genesis, protocol, PinShard{Network: g.shardNetwork, Partition: pinEVMPartition, ConfHash: g.conf}, PinLimits{})
	require.NoError(t, err)
	return h
}

func clonePin(t *testing.T, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) (*types.UnicityCertificate, *certification.TechnicalRecord) {
	t.Helper()
	u, r := &types.UnicityCertificate{}, &certification.TechnicalRecord{}
	for _, p := range [][2]any{{uc, u}, {tr, r}} {
		raw, err := types.Cbor.Marshal(p[0])
		require.NoError(t, err)
		require.NoError(t, types.Cbor.Unmarshal(raw, p[1]))
	}
	return u, r
}

// checkPin checks a pin as a node does while the pin's root epoch still runs.
func checkPin(ctx context.Context, h *PinHistory, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, body [32]byte) (hash, state [32]byte, err error) {
	return h.CheckBasePin(ctx, uc, tr, body, NewRootIntervals(h.Verified()).Ordinary)
}

func TestBasePinOfARealGeneration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := loadPinGeneration(t)
	hash, state, err := checkPin(ctx, g.history(t), g.uc, g.tr, g.body)
	require.NoError(t, err)
	require.Equal(t, []byte(g.uc.InputRecord.BlockHash), hash[:])
	require.Equal(t, []byte(g.uc.InputRecord.Hash), state[:])
}

func TestBasePinRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := loadPinGeneration(t)
	keep := func(uc *types.UnicityCertificate, n int) {
		var ids []string
		for id := range uc.UnicitySeal.Signatures {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids[n:] {
			delete(uc.UnicitySeal.Signatures, id)
		}
	}
	for name, change := range map[string]func(*types.UnicityCertificate, *certification.TechnicalRecord){
		"one signature":         func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { keep(uc, 1) },
		"two of four":           func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { keep(uc, 2) },
		"another block":         func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { uc.InputRecord.BlockHash[0] ^= 1 },
		"another state":         func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { uc.InputRecord.Hash[0] ^= 1 },
		"another network":       func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { uc.UnicitySeal.NetworkID++ },
		"a later root epoch":    func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { uc.UnicitySeal.Epoch++ },
		"another record":        func(_ *types.UnicityCertificate, tr *certification.TechnicalRecord) { tr.Round++ },
		"an unknown conf epoch": func(_ *types.UnicityCertificate, tr *certification.TechnicalRecord) { tr.Epoch++ },
		"no input record":       func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { uc.InputRecord = nil },
		"no seal":               func(uc *types.UnicityCertificate, _ *certification.TechnicalRecord) { uc.UnicitySeal = nil },
	} {
		t.Run(name, func(t *testing.T) {
			uc, tr := clonePin(t, g.uc, g.tr)
			change(uc, tr)
			_, _, err := checkPin(ctx, g.history(t), uc, tr, g.body)
			require.ErrorIs(t, err, ErrPin)
		})
	}
	t.Run("another trust body", func(t *testing.T) {
		other := g.body
		other[0] ^= 1
		_, _, err := checkPin(ctx, g.history(t), g.uc, g.tr, other)
		require.ErrorIs(t, err, ErrPin)
		require.ErrorContains(t, err, "--trust-body-id")
	})
	// Another shard's genuine certificate with its own genuine technical record: every signature is valid, and the same pin is right for a
	// node of that shard up to the block it does not certify.
	t.Run("another shard's genuine pin", func(t *testing.T) {
		_, _, err := checkPin(ctx, g.history(t), g.otherUC, g.otherTR, g.body)
		require.ErrorIs(t, err, ErrPin)
		own := g.history(t)
		own.partition, own.active, own.confs = pinOtherPartition, g.other, map[uint64][]byte{0: g.other}
		_, _, err = checkPin(ctx, own, g.otherUC, g.otherTR, g.body)
		require.ErrorContains(t, err, "does not certify a block", "the certificate itself is genuine")
	})
	t.Run("another shard configuration", func(t *testing.T) {
		h := g.history(t)
		h.confs[0] = g.other
		_, _, err := checkPin(ctx, h, g.uc, g.tr, g.body)
		require.ErrorIs(t, err, ErrPin)
	})
	t.Run("an epoch the history has passed", func(t *testing.T) {
		h := g.history(t)
		require.NoError(t, h.Activate(ctx, g.activation))
		_, _, err := checkPin(ctx, h, g.uc, g.tr, g.body)
		require.ErrorIs(t, err, ErrPin)
	})
}

// The history takes only what extends the node's own genesis for the node's own shard, and a refused bundle changes nothing.
func TestPinHistoryActivation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := loadPinGeneration(t)
	h := g.history(t)
	require.NoError(t, h.Activate(ctx, g.activation))
	require.EqualValues(t, 2, h.ActiveEpoch())
	entry, ok := h.Activated(2)
	require.True(t, ok)
	require.NotZero(t, entry.BodyID())
	tb, err := h.GetByEpoch(ctx, 2)
	require.NoError(t, err)
	require.EqualValues(t, 2, tb.Epoch)
	require.NotEmpty(t, h.Validators(""), "the activated configuration's validators are sources now")
	require.Len(t, h.confs, 2)
	require.NoError(t, h.Activate(ctx, g.activation), "a repeat is harmless")
	require.EqualValues(t, 2, h.ActiveEpoch())

	for name, refused := range map[string]func(*PinHistory) q3active.Bundle{
		"not a UTB genesis": func(h *PinHistory) q3active.Bundle {
			plain, err := q3format.ConfigOf(g.genesis, q3format.Q3Config)
			require.NoError(t, err)
			require.NoError(t, h.start(g.genesis, plain))
			return g.activation
		},
		"another shard configuration": func(h *PinHistory) q3active.Bundle { h.active = g.other; return g.activation },
		"another candidate": func(*PinHistory) q3active.Bundle {
			b := g.activation
			b.Candidate = append(bytes.Clone(b.Candidate), 0)
			return b
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := g.history(t)
			require.Error(t, h.Activate(ctx, refused(h)))
			require.EqualValues(t, 1, h.ActiveEpoch())
			require.Len(t, h.confs, 1)
		})
	}
}

// A root round belongs to one epoch: from its activation to the next one, and while the epoch runs nothing ends it.
func TestRootIntervalsOfARealGeneration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := loadPinGeneration(t)
	h := g.history(t)
	running := NewRootIntervals(h.Verified())
	require.NoError(t, running.Ordinary(1, g.uc.GetRootRoundNumber()))
	require.NoError(t, running.Ordinary(1, 1<<40), "a block far from any epoch change: nothing ends a running epoch")
	require.ErrorIs(t, running.Ordinary(2, 1<<40), q3format.ErrUnknownEpoch)
	_, ok := running.Activated(1)
	require.False(t, ok, "the genesis is no activation")
	_, ok = running.Activated(2)
	require.False(t, ok)

	ended := NewRootIntervals(h.Verified())
	require.NoError(t, ended.Activate(ctx, g.activation))
	require.EqualValues(t, 2, ended.ActiveEpoch())
	entry, ok := ended.Activated(2)
	require.True(t, ok)
	start := entry.Start()
	require.Greater(t, start, g.uc.GetRootRoundNumber())
	for _, tt := range []struct {
		epoch, round uint64
		ok           bool
	}{{1, g.uc.GetRootRoundNumber(), true}, {1, start - 1, true}, {1, start, false}, {1, start + 7, false}, // the old committee's suffix
		{2, start - 1, false}, {2, start, true}, {2, start + 1<<40, true}} {
		err := ended.Ordinary(tt.epoch, tt.round)
		if tt.ok {
			require.NoError(t, err, "epoch %d round %d", tt.epoch, tt.round)
		} else {
			require.ErrorIs(t, err, q3format.ErrOutsideInterval, "epoch %d round %d", tt.epoch, tt.round)
		}
	}
	require.EqualValues(t, 1, h.ActiveEpoch(), "the boundary is installed nowhere")
	require.EqualValues(t, 1, running.ActiveEpoch())
	require.Error(t, ended.Activate(ctx, g.activation), "not the next activation")
	for _, at := range []int{len(g.activation.Envelope) / 4, len(g.activation.Envelope) / 2, len(g.activation.Envelope) - 1} {
		forged := g.activation
		forged.Envelope = bytes.Clone(forged.Envelope)
		forged.Envelope[at] ^= 1
		require.Error(t, running.Activate(ctx, forged), "an activation is verified before it bounds anything")
		require.EqualValues(t, 1, running.ActiveEpoch())
	}
}

// The certificate is genuine each time; only the root round's place in its epoch decides.
func TestBasePinMustBeOfAnOrdinaryRound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := loadPinGeneration(t)
	ended := NewRootIntervals(g.history(t).Verified())
	require.NoError(t, ended.Activate(ctx, g.activation))
	_, _, err := g.history(t).CheckBasePin(ctx, g.uc, g.tr, g.body, ended.Ordinary)
	require.NoError(t, err, "a round before the boundary stays good after the epoch")

	asked := 0
	_, _, err = g.history(t).CheckBasePin(ctx, g.uc, g.tr, g.body, func(epoch, round uint64) error {
		asked++
		require.Equal(t, g.uc.GetRootEpoch(), epoch)
		require.Equal(t, g.uc.GetRootRoundNumber(), round)
		return q3format.ErrOutsideInterval
	})
	require.Equal(t, 1, asked)
	require.ErrorIs(t, err, ErrPin)
	require.ErrorIs(t, err, q3format.ErrOutsideInterval)
	_, _, err = g.history(t).CheckBasePin(ctx, g.uc, g.tr, g.body, nil)
	require.ErrorIs(t, err, ErrConfig)
}

// What the node's runtime would refuse an activation for, the pin's history refuses too, and it keeps nothing of it.
func TestPinHistoryKeepsTheRuntimesLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := loadPinGeneration(t)
	unsupported := errors.New("this binary has no such feature")
	for name, tt := range map[string]struct {
		limits PinLimits
		want   error
	}{
		"a committee above the ceiling": {PinLimits{MemberCeiling: 1}, q3active.ErrMemberCeiling},
		"an upgrade it does not have":   {PinLimits{Fence: func(uint64, []epochrules.Activation) error { return unsupported }}, unsupported},
	} {
		t.Run(name, func(t *testing.T) {
			h := g.history(t)
			h.limits = tt.limits
			require.ErrorIs(t, h.Activate(ctx, g.activation), tt.want)
			require.EqualValues(t, 1, h.ActiveEpoch())
			require.Len(t, h.confs, 1)
		})
	}
	h, fenced := g.history(t), 0
	h.limits = PinLimits{MemberCeiling: 16, Fence: func(epoch uint64, _ []epochrules.Activation) error {
		fenced++
		require.EqualValues(t, 2, epoch)
		return nil
	}}
	require.NoError(t, h.Activate(ctx, g.activation))
	require.Equal(t, 1, fenced)
}

type fixedClient struct {
	head, finalized shardnode.BlockRef
	headers         map[string]shardnode.BlockRef // by the hash asked for; nil: the pin and its parent
}

func (c fixedClient) Head(context.Context) (shardnode.BlockRef, error)      { return c.head, nil }
func (c fixedClient) Finalized(context.Context) (shardnode.BlockRef, error) { return c.finalized, nil }

var pinnedParent = shardnode.BlockRef{Number: 4, Hash: bytes.Repeat([]byte{9}, 32), StateRoot: bytes.Repeat([]byte{8}, 32)}

func (c fixedClient) Header(_ context.Context, hash shardnode.Hash) (shardnode.BlockRef, shardnode.Hash, error) {
	headers := c.headers
	if headers == nil {
		headers = map[string]shardnode.BlockRef{string(c.head.Hash): c.head, string(pinnedParent.Hash): pinnedParent}
	}
	ref, ok := headers[string(hash)]
	if !ok {
		return ref, nil, errors.New("unknown block")
	}
	return ref, pinnedParent.Hash, nil
}

func TestBaseClientMustBeExactlyAtThePin(t *testing.T) {
	t.Parallel()
	ref := func(n uint64, hash, state byte) shardnode.BlockRef {
		return shardnode.BlockRef{Number: n, Hash: bytes.Repeat([]byte{hash}, 32), StateRoot: bytes.Repeat([]byte{state}, 32)}
	}
	pin := ref(5, 1, 2)
	wrongHeight, wrongState := pin, pin
	wrongHeight.Number, wrongState.StateRoot = 6, ref(5, 1, 7).StateRoot
	distantParent := pinnedParent
	distantParent.Number = 3
	headers := func(own, parent shardnode.BlockRef) map[string]shardnode.BlockRef {
		return map[string]shardnode.BlockRef{string(pin.Hash): own, string(pinnedParent.Hash): parent}
	}
	for name, tt := range map[string]struct {
		client fixedClient
		ok     bool
	}{
		"exactly there":       {fixedClient{head: pin, finalized: pin}, true},
		"head ahead":          {fixedClient{head: ref(6, 3, 4), finalized: pin}, false},
		"finality behind":     {fixedClient{head: pin, finalized: ref(4, 3, 4)}, false},
		"another block":       {fixedClient{head: ref(5, 3, 2), finalized: ref(5, 3, 2)}, false},
		"another state":       {fixedClient{head: ref(5, 1, 4), finalized: ref(5, 1, 4)}, false},
		"block 1 has no base": {fixedClient{head: ref(1, 1, 2), finalized: ref(1, 1, 2)}, false},
		"nothing finalized":   {fixedClient{head: pin, finalized: shardnode.BlockRef{}}, false},
		// the hash and state are the pin's, and the client's own header says otherwise
		"reported at another height": {fixedClient{wrongHeight, wrongHeight, headers(pin, pinnedParent)}, false},
		"header of another height":   {fixedClient{pin, pin, headers(wrongHeight, pinnedParent)}, false},
		"header of another state":    {fixedClient{pin, pin, headers(wrongState, pinnedParent)}, false},
		"no header of the pin":       {fixedClient{pin, pin, map[string]shardnode.BlockRef{string(pinnedParent.Hash): pinnedParent}}, false},
		"no parent":                  {fixedClient{pin, pin, map[string]shardnode.BlockRef{string(pin.Hash): pin}}, false},
		"parent not one below":       {fixedClient{pin, pin, headers(pin, distantParent)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckBaseClient(context.Background(), tt.client, [32]byte(pin.Hash), [32]byte(pin.StateRoot))
			if tt.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}
