package archivewiring

import (
	"bytes"
	"context"
	"crypto"
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"
)

// pinGeneration is the genesis trust base and the first activation of a real UTB generation (core/epoch/proof/testdata), with the genuine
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
	pinEVMPartition   types.PartitionID = 8
	pinOtherPartition types.PartitionID = 7
)

func loadPinGeneration(t *testing.T) *pinGeneration {
	t.Helper()
	const dir = "../../../core/epoch/proof/testdata/"
	tb, err := util.ReadJsonFile(dir+"utb-generation-trust-base.json", &types.RootTrustBaseV1{})
	require.NoError(t, err)
	raw, err := os.ReadFile(dir + "utb-generation-bundle-2.cbor")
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
	h, err := NewPinHistory(g.genesis, true, PinShard{Network: g.shardNetwork, Partition: pinEVMPartition, ConfHash: g.conf})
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

func TestBasePinOfARealGeneration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	g := loadPinGeneration(t)
	hash, state, err := g.history(t).CheckBasePin(ctx, g.uc, g.tr, g.body)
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
			_, _, err := g.history(t).CheckBasePin(ctx, uc, tr, g.body)
			require.ErrorIs(t, err, ErrPin)
		})
	}
	t.Run("another trust body", func(t *testing.T) {
		other := g.body
		other[0] ^= 1
		_, _, err := g.history(t).CheckBasePin(ctx, g.uc, g.tr, other)
		require.ErrorIs(t, err, ErrPin)
		require.ErrorContains(t, err, "--trust-body-id")
	})
	// Another shard's genuine certificate with its own genuine technical record: every signature is valid, and the same pin is right for a
	// node of that shard up to the block it does not certify.
	t.Run("another shard's genuine pin", func(t *testing.T) {
		_, _, err := g.history(t).CheckBasePin(ctx, g.otherUC, g.otherTR, g.body)
		require.ErrorIs(t, err, ErrPin)
		own := g.history(t)
		own.partition, own.active, own.confs = pinOtherPartition, g.other, map[uint64][]byte{0: g.other}
		_, _, err = own.CheckBasePin(ctx, g.otherUC, g.otherTR, g.body)
		require.ErrorContains(t, err, "does not certify a block", "the certificate itself is genuine")
	})
	t.Run("another shard configuration", func(t *testing.T) {
		h := g.history(t)
		h.confs[0] = g.other
		_, _, err := h.CheckBasePin(ctx, g.uc, g.tr, g.body)
		require.ErrorIs(t, err, ErrPin)
	})
	t.Run("an epoch the history has passed", func(t *testing.T) {
		h := g.history(t)
		require.NoError(t, h.Activate(ctx, g.activation))
		_, _, err := h.CheckBasePin(ctx, g.uc, g.tr, g.body)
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
			require.NoError(t, h.start(g.genesis, false))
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

type fixedClient struct{ head, finalized shardnode.BlockRef }

func (c fixedClient) Head(context.Context) (shardnode.BlockRef, error)      { return c.head, nil }
func (c fixedClient) Finalized(context.Context) (shardnode.BlockRef, error) { return c.finalized, nil }

func TestBaseClientMustBeExactlyAtThePin(t *testing.T) {
	t.Parallel()
	ref := func(n uint64, hash, state byte) shardnode.BlockRef {
		return shardnode.BlockRef{Number: n, Hash: bytes.Repeat([]byte{hash}, 32), StateRoot: bytes.Repeat([]byte{state}, 32)}
	}
	pin := ref(5, 1, 2)
	for name, tt := range map[string]struct {
		client fixedClient
		ok     bool
	}{
		"exactly there":       {fixedClient{pin, pin}, true},
		"head ahead":          {fixedClient{ref(6, 3, 4), pin}, false},
		"finality behind":     {fixedClient{pin, ref(4, 3, 4)}, false},
		"another block":       {fixedClient{ref(5, 3, 2), ref(5, 3, 2)}, false},
		"another state":       {fixedClient{ref(5, 1, 4), ref(5, 1, 4)}, false},
		"block 1 has no base": {fixedClient{ref(1, 1, 2), ref(1, 1, 2)}, false},
		"nothing finalized":   {fixedClient{pin, shardnode.BlockRef{}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckBaseClient(context.Background(), tt.client, [32]byte(pin.Hash), [32]byte(pin.StateRoot))
			if tt.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrPin)
		})
	}
}
