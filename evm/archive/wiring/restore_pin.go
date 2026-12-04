package archivewiring

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/epoch/proof"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrPin is a restore pin that this node's own verification refuses. Nothing was written for it.
var ErrPin = errors.New("restore pin refused, nothing was written")

// PinHistory is the history a restore pin is checked against before the request is made durable: the root epochs from this node's pinned
// genesis trust base, and the shard configuration the verified activations lead to, held in memory only. It accepts exactly what extends the
// genesis (activationproof.Lineage, the signing authority's verifier); the bundles are untrusted bytes. It is the activator of a
// q3shard.Q3Follower, so that the bundles come from the same sources as a restore's.
type PinHistory struct {
	network   types.NetworkID
	partition types.PartitionID
	shard     types.ShardID
	anchor    uint64
	genesis   [32]byte // the genesis trust base's body identity

	mu         sync.Mutex
	lineage    *activationproof.Lineage
	entries    map[uint64]q3format.Entry
	active     []byte            // the configuration hash the shard certifies at the lineage's tip
	confs      map[uint64][]byte // by shard epoch
	validators []*types.NodeInfo // the shard's validators at the tip: more sources
}

// PinShard is what a pin's history needs of the node's genesis shard configuration.
type PinShard struct {
	Network    types.NetworkID
	Partition  types.PartitionID
	Shard      types.ShardID
	Epoch      uint64
	ConfHash   []byte
	Validators []*types.NodeInfo
}

// PinShardOf reads it from the full configuration.
func PinShardOf(conf *types.PartitionDescriptionRecord) (PinShard, error) {
	hash, err := conf.Hash(crypto.SHA256)
	return PinShard{Network: conf.NetworkID, Partition: conf.PartitionID, Shard: conf.ShardID, Epoch: conf.Epoch, ConfHash: hash, Validators: conf.Validators}, err
}

// NewPinHistory starts at the node's own pins: the genesis root trust base, whether the deployment is a UTB one, and the genesis shard.
func NewPinHistory(genesis *types.RootTrustBaseV1, utb bool, s PinShard) (*PinHistory, error) {
	h := &PinHistory{network: s.Network, partition: s.Partition, shard: s.Shard, active: s.ConfHash, confs: map[uint64][]byte{s.Epoch: s.ConfHash}, validators: s.Validators}
	if err := h.start(genesis, utb); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *PinHistory) start(genesis *types.RootTrustBaseV1, utb bool) error {
	lineage, err := activationproof.NewLineage(genesis, utb)
	if err != nil {
		return err
	}
	body, err := genesis.Hash(crypto.SHA256)
	if err != nil || len(body) != 32 {
		return errors.Join(ErrConfig, err)
	}
	h.anchor, h.genesis, h.lineage, h.entries = genesis.Epoch, [32]byte(body), lineage, map[uint64]q3format.Entry{}
	return nil
}

// Activate extends the history by one activation bundle, or refuses it. Nothing is installed anywhere.
func (h *PinHistory) Activate(_ context.Context, b q3active.Bundle) error {
	raw, err := q3active.EncodeBundle(b)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	next, step, err := h.lineage.Extend(raw)
	if err != nil || step.Replay {
		return err
	}
	tr, err := activationproof.ShardTransition(h.lineage, step, h.partition, h.shard, h.active)
	if err != nil {
		return err
	}
	if tr.Conf != nil {
		h.confs[tr.Conf.Epoch], h.validators = bytes.Clone(tr.NextConfHash), tr.Conf.Validators
	}
	h.lineage, h.entries[step.Epoch], h.active = next, step.Entry, tr.NextConfHash
	return nil
}

// ActiveEpoch is the last root epoch verified so far.
func (h *PinHistory) ActiveEpoch() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lineage.Tip()
}

// Activated is the verified entry of an epoch after the genesis.
func (h *PinHistory) Activated(epoch uint64) (q3format.Entry, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[epoch]
	return e, ok
}

// GetByEpoch is the trust base of a verified root epoch.
func (h *PinHistory) GetByEpoch(_ context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lineage.Trust(epoch)
}

// CurrentRootEpoch makes the pin's own epoch the current one: a pin of any other epoch than the last verified is refused.
func (h *PinHistory) CurrentRootEpoch() (uint64, bool) { return h.ActiveEpoch(), true }

// Validators are the shard validators of the last verified configuration, without self.
func (h *PinHistory) Validators(self peer.ID) []peer.ID {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []peer.ID
	for _, v := range h.validators {
		if id, err := peer.Decode(v.NodeID); err == nil && id != self {
			out = append(out, id)
		}
	}
	return out
}

func (h *PinHistory) confForEpoch(epoch uint64) ([]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.confs[epoch]
	return bytes.Clone(c), ok
}

// CheckBasePin is the whole check of a certified base's pin that needs no archive: the trust body identity against the verified history,
// the certificate and its technical record under this node's own trust, shard and configuration, and that they certify a block after the
// first one. The history must be verified up to the certificate's root epoch. It returns the block's hash and state root.
func (h *PinHistory) CheckBasePin(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, bodyID [32]byte) (hash, state [32]byte, err error) {
	if uc == nil || tr == nil || uc.InputRecord == nil || uc.UnicitySeal == nil {
		return hash, state, fmt.Errorf("%w: an incomplete certificate", ErrPin)
	}
	epoch := uc.GetRootEpoch()
	want := h.genesis
	if epoch != h.anchor {
		e, ok := h.Activated(epoch)
		if !ok {
			return hash, state, fmt.Errorf("%w: root epoch %d is not in the history verified from the genesis (it ends at %d)", ErrPin, epoch, h.ActiveEpoch())
		}
		want = e.BodyID()
	}
	if want != bodyID {
		return hash, state, fmt.Errorf("%w: --trust-body-id is not the verified trust base of root epoch %d", ErrPin, epoch)
	}
	o, err := rootinput.AuthenticateObservationV2(ctx, observation.ObservationContextV2{NetworkID: h.network, PartitionID: h.partition, ShardID: h.shard,
		ShardConfHash: h.active, ConfForEpoch: h.confForEpoch, RootEpoch: h.anchor, TrustBases: h, EpochAuthority: h}, uc, tr)
	if err != nil {
		return hash, state, fmt.Errorf("%w: %w", ErrPin, err)
	}
	if len(uc.InputRecord.BlockHash) != 32 || len(uc.InputRecord.Hash) != 32 || o.Class() == observation.OriginBootstrapV2 {
		return hash, state, fmt.Errorf("%w: the certificate does not certify a block; a certified base needs one that does", ErrPin)
	}
	return [32]byte(uc.InputRecord.BlockHash), [32]byte(uc.InputRecord.Hash), nil
}

// CheckBaseClient refuses an execution client that does not hold exactly the pinned block as its head and its finality. It writes nothing
// to the client. A genuine pin next to the state of another block is found here, before its request could take the journal's place.
func CheckBaseClient(ctx context.Context, client interface {
	Head(context.Context) (shardnode.BlockRef, error)
	Finalized(context.Context) (shardnode.BlockRef, error)
}, hash, state [32]byte) error {
	head, err := client.Head(ctx)
	if err != nil {
		return fmt.Errorf("reading the execution client's head: %w", err)
	}
	finalized, err := client.Finalized(ctx)
	if err != nil {
		return fmt.Errorf("reading the execution client's finality: %w", err)
	}
	if head.Number < 2 || !sameBlockRef(head, finalized) || !bytes.Equal(head.Hash, hash[:]) || !bytes.Equal(head.StateRoot, state[:]) {
		return fmt.Errorf("%w: the execution client must be exactly at the pinned block %x (state %x), after block 1: head %d/%x, finalized %d/%x",
			ErrPin, hash, state, head.Number, head.Hash, finalized.Number, finalized.Hash)
	}
	return nil
}
