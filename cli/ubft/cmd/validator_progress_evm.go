package cmd

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

var errProgressWitness = errors.New("certified execution companion unavailable")

type progressPoint struct {
	block         signedUCBlock // this block carries the certificate of its parent
	epoch, sealed uint64
	stamp         uint64
	input         types.InputRecord
	next          certification.TechnicalRecord
	config        [32]byte
}

type executionProgress struct {
	read      func(context.Context, uint64) (progressPoint, error)
	cache     map[uint64]progressPoint
	configs   map[[32]byte][]string
	left      uint64
	remaining int
}

func (s *executionProgress) point(ctx context.Context, height uint64) (progressPoint, error) {
	if p, ok := s.cache[height]; ok {
		return p, nil
	}
	if s.remaining == 0 {
		return progressPoint{}, errProgressWitness
	}
	s.remaining--
	p, err := s.read(ctx, height)
	if err == nil {
		s.cache[height] = p
	}
	return p, err
}

// progressShardConfigs reads the validators of each configuration and the certified seconds of its Prepare window, by configuration hash.
func progressShardConfigs(paths []string, partition types.PartitionID) (map[[32]byte][]string, map[[32]byte]uint64, error) {
	out, windows := make(map[[32]byte][]string, len(paths)), make(map[[32]byte]uint64, len(paths))
	for _, path := range paths {
		p, err := readShardConf(path)
		if err != nil {
			return nil, nil, err
		}
		if p.PartitionID != partition || p.ShardID.Key() != (types.ShardID{}).Key() || len(p.Validators) == 0 {
			return nil, nil, fmt.Errorf("%s is not a configuration for the selected EVM shard", path)
		}
		hash, err := p.Hash(crypto.SHA256)
		if err != nil {
			return nil, nil, err
		}
		ids := make([]string, len(p.Validators))
		for i, v := range p.Validators {
			if v == nil || v.NodeID == "" {
				return nil, nil, fmt.Errorf("missing EVM validator ID in %s", path)
			}
			ids[i] = v.NodeID
		}
		slices.Sort(ids)
		if len(slices.Compact(slices.Clone(ids))) != len(ids) {
			return nil, nil, fmt.Errorf("duplicate validator in %s", path)
		}
		out[[32]byte(hash)] = ids
		pace, err := certification.PaceOf(p)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		windows[[32]byte(hash)] = storage.PrepareWindowSeconds(pace)
	}
	return out, windows, nil
}

func readProgressPoint(ctx context.Context, rpc ethExecution, n uint64, entry map[uint64]*types.RootTrustBaseV2, partition types.PartitionID) (progressPoint, error) {
	var p progressPoint
	if err := rpc.call(ctx, "eth_getBlockByNumber", []any{hexutil.Uint64(n), false}, &p.block); err != nil {
		return p, err
	}
	if uint64(p.block.Number) != n || p.block.Hash == (common.Hash{}) || p.block.Parent == (common.Hash{}) {
		return p, errProgressWitness
	}
	var result struct {
		Status    string
		Companion struct{ Witnesses []hexutil.Bytes }
	}
	if err := rpc.call(ctx, "unicity_getSealCompanionV1", []any{p.block.Hash}, &result); err != nil {
		return p, err
	}
	if result.Status != "found" || len(result.Companion.Witnesses) < 2 {
		return p, errProgressWitness
	}
	var uc types.UnicityCertificate
	if err := types.Cbor.Unmarshal(result.Companion.Witnesses[0], &uc); err != nil {
		return p, err
	}
	if uc.UnicitySeal == nil || uc.InputRecord == nil || len(uc.ShardConfHash) != 32 || !bytes.Equal(uc.InputRecord.BlockHash, p.block.Parent[:]) {
		return p, fmt.Errorf("execution block %d has a companion for another parent", n)
	}
	seal := uc.UnicitySeal
	e := entry[seal.Epoch]
	if e == nil {
		return p, errProgressWitness
	}
	if !progressSealInEpoch(seal, e, entry[seal.Epoch+1]) {
		return p, fmt.Errorf("execution block %d has a seal outside epoch %d", n, seal.Epoch)
	}
	// The signed shard path binds the configuration hash. A supplied PDR is
	// needed only for reconstructing the proposer schedule for that hash.
	if err := quorumweight.VerifyUC(&uc, e, crypto.SHA256, partition, types.ShardID{}, nil); err != nil {
		return p, fmt.Errorf("verify execution companion at height %d: %w", n, err)
	}
	if err := types.Cbor.Unmarshal(result.Companion.Witnesses[1], &p.next); err != nil {
		return p, err
	}
	if err := p.next.HashMatches(uc.TRHash); err != nil {
		return p, fmt.Errorf("verify technical record at height %d: %w", n, err)
	}
	if p.next.Round <= uc.InputRecord.RoundNumber {
		return p, fmt.Errorf("non-advancing technical record at height %d", n)
	}
	p.epoch, p.sealed, p.stamp, p.input, p.config = seal.Epoch, seal.RootChainRoundNumber, seal.Timestamp, *uc.InputRecord, [32]byte(uc.ShardConfHash)
	return p, nil
}

// The upper bound, when known, belongs to the seal's root epoch. The
// certified shard input may precede that epoch during handoff recertification.
func progressSealInEpoch(seal *types.UnicitySeal, entry, next *types.RootTrustBaseV2) bool {
	var end uint64
	if next != nil {
		end = next.EpochStart
	}
	return sealInEpoch(seal, entry.NetworkID, entry.EpochStart, end)
}

func (r *validatorProgressReport) readExecution(ctx context.Context, rpc ethExecution, entries []*types.RootTrustBaseV2, partition types.PartitionID, configs map[[32]byte][]string) error {
	var head signedUCBlock
	if err := rpc.call(ctx, "eth_getBlockByNumber", []any{"finalized", false}, &head); err != nil {
		return fmt.Errorf("read finalized execution head: %w", err)
	}
	if head.Hash == (common.Hash{}) {
		return fmt.Errorf("execution RPC returned no finalized header")
	}
	r.ObservedAt, r.ExecutionFinalized, r.ExecutionHash = time.Now().UTC(), uint64(head.Number), head.Hash
	trust := make(map[uint64]*types.RootTrustBaseV2, len(entries))
	for _, e := range entries {
		trust[e.Epoch] = e
	}
	pace := time.NewTicker(120 * time.Millisecond)
	defer pace.Stop()
	scanner := executionProgress{configs: configs, cache: make(map[uint64]progressPoint), remaining: 1800,
		read: func(ctx context.Context, n uint64) (progressPoint, error) {
			select {
			case <-ctx.Done():
				return progressPoint{}, ctx.Err()
			case <-pace.C:
				return readProgressPoint(ctx, rpc, n, trust, partition)
			}
		}}
	return scanner.measure(ctx, r, head)
}

func (s *executionProgress) measure(ctx context.Context, r *validatorProgressReport, head signedUCBlock) error {
	if head.Number == 0 {
		return nil
	}
	tip, err := s.point(ctx, uint64(head.Number))
	if errors.Is(err, errProgressWitness) {
		for i := range r.Epochs {
			r.Epochs[i].EVMSourceLimited = true
		}
		return nil
	}
	if err != nil {
		return err
	}
	if tip.block.Hash != head.Hash {
		return fmt.Errorf("finalized execution head changed during the scan")
	}
	// The parent is the last independently verified progress. The EVM header
	// clock can be offset, so use the signed input record's progress time.
	r.EVMProgressSeconds = progressAge(r.ObservedAt, tip.input.Timestamp)
	s.left, err = s.findOlder(ctx, tip, r.Epochs[0].Epoch)
	if err != nil {
		return err
	}
	for i := range r.Epochs {
		if err := s.measureEpoch(ctx, &r.Epochs[i], tip); err != nil {
			if errors.Is(err, errProgressWitness) {
				r.Epochs[i].EVMSourceLimited = true
				continue
			}
			return err
		}
	}
	return nil
}

// Find a companion older than the report window before doing boundary searches.
// This keeps the scan independent of the total execution chain length.
func (s *executionProgress) findOlder(ctx context.Context, tip progressPoint, first uint64) (uint64, error) {
	height, known := uint64(tip.block.Number), uint64(tip.block.Number)
	for step := min(uint64(64), height); ; step += min(step, height-step) {
		n := height - min(height-1, step)
		p, err := s.point(ctx, n)
		if errors.Is(err, errProgressWitness) {
			break
		}
		if err != nil {
			return 0, err
		}
		known = n
		if p.epoch < first || n == 1 {
			break
		}
	}
	return known, nil
}

func (s *executionProgress) firstAtLeast(ctx context.Context, epoch, low, high uint64) (uint64, error) {
	for low < high {
		mid := low + (high-low)/2
		p, err := s.point(ctx, mid)
		if err != nil {
			return 0, err
		}
		if p.epoch < epoch {
			low = mid + 1
		} else {
			high = mid
		}
	}
	return low, nil
}

func (s *executionProgress) measureEpoch(ctx context.Context, e *progressEpoch, tip progressPoint) error {
	e.EVMEdgeExcluded = true
	if tip.epoch < e.Epoch {
		return errProgressWitness
	}
	upper := uint64(tip.block.Number)
	first, err := s.firstAtLeast(ctx, e.Epoch, s.left, upper)
	if err != nil {
		return err
	}
	last := upper
	if e.Epoch < tip.epoch {
		next, err := s.firstAtLeast(ctx, e.Epoch+1, first, upper)
		if err != nil {
			return err
		}
		if next <= first {
			return errProgressWitness
		}
		last = next - 1
	}
	if last-first < 2 {
		return errProgressWitness
	}
	edge, err := s.point(ctx, first)
	if err != nil {
		return err
	}
	// The first UC can be a recertification of an old-epoch input. Start
	// counting after a successful block has used a certificate in this epoch.
	a, err := s.point(ctx, first+1)
	if err != nil {
		return err
	}
	b, err := s.point(ctx, last)
	if err != nil {
		return err
	}
	if edge.epoch != e.Epoch || a.epoch != e.Epoch || b.epoch != e.Epoch || a.sealed <= edge.sealed || a.input.RoundNumber != edge.next.Round {
		return errProgressWitness
	}
	count := &progressCount{}
	if err := s.countSpan(ctx, count, a, b); err != nil {
		return err
	}
	e.EVM, e.EVMFirstHeight, e.EVMLastHeight = count, first, last-1
	e.EVMSourceLimited = first == s.left && edge.epoch == e.Epoch
	return nil
}

// With one root epoch and an unchanged shard configuration, each successful
// execution block consumes one shard round. Every other certified round in
// the span is a repeat. Split only spans with repeats when assigning leaders.
func (s *executionProgress) countSpan(ctx context.Context, out *progressCount, a, b progressPoint) error {
	if b.block.Number <= a.block.Number || b.input.RoundNumber <= a.input.RoundNumber || b.sealed <= a.sealed ||
		a.epoch != b.epoch || a.config != b.config || a.input.Epoch != b.input.Epoch || a.input.Epoch != a.next.Epoch || b.input.Epoch != b.next.Epoch {
		return errProgressWitness
	}
	heights := uint64(b.block.Number - a.block.Number)
	rounds := b.input.RoundNumber - a.input.RoundNumber
	if rounds < heights {
		return errProgressWitness
	}
	lost := rounds - heights
	ids := s.configs[a.config]
	if lost == 0 || len(ids) == 0 {
		out.Rounds += rounds
		out.miss("", lost)
		return nil
	}
	if heights == 1 {
		if a.block.Hash != b.block.Parent || a.next.Round != b.input.RoundNumber || len(a.input.Hash) < 4 {
			return errProgressWitness
		}
		out.Rounds += rounds
		seed := uint64(binary.LittleEndian.Uint32(a.input.Hash))
		start := a.input.RoundNumber + 1 + seed
		if b.input.RoundNumber+seed < b.input.RoundNumber || ids[(b.input.RoundNumber+seed)%uint64(len(ids))] != a.next.Leader {
			out.miss("", lost)
			return nil
		}
		n := uint64(len(ids))
		for i := range n {
			share := lost / n
			if i < lost%n {
				share++
			}
			if share != 0 {
				out.miss(ids[(start+i)%n], share)
			}
		}
		return nil
	}
	middle, err := s.point(ctx, uint64(a.block.Number)+heights/2)
	if err != nil {
		if errors.Is(err, errProgressWitness) {
			out.Rounds += rounds
			out.miss("", lost)
			return nil
		}
		return err
	}
	if err := s.countSpan(ctx, out, a, middle); err != nil {
		return err
	}
	return s.countSpan(ctx, out, middle, b)
}
