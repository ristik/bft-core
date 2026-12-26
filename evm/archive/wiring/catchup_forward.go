package archivewiring

import (
	"context"
	"time"

	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// TryForwardPage uses a round lookup to locate the end of one short walk.
// Rounds can skip, so the lookup is only a hint. Only a verified, retained
// chain joining after becomes a plan. The short plan never claims to join the
// requested tip. The caller still asks for that exact tip on the next call.
func (c *CatchUp) TryForwardPage(ctx context.Context, after shardnode.BlockRef, target [32]byte, max int, until time.Time) {
	s := c.Source
	if c.plan != nil || s == nil || s.Local == nil || s.Host == nil || max < 1 || max > MaxChainRecords ||
		len(after.Hash) != 32 || len(after.StateRoot) != 32 {
		return
	}
	// Reserve part of the walk budget for the normal path on a miss.
	probe, cancel := context.WithTimeout(ctx, time.Until(until)/2)
	defer cancel()
	tip, _, _, err := s.fetchVerifiedRecord(probe, archive.Request{Context: s.Subject, BlockHash: target})
	if err != nil || tip.Block.Number <= after.Number {
		return
	}
	gap := tip.Block.Number - after.Number
	if gap <= uint64(max) || gap > MaxPlanBlocks {
		return
	}
	var round uint64
	if after.Number != 0 {
		q := archive.Request{Context: s.Subject, BlockHash: [32]byte(after.Hash)}
		rec, err := s.Local.Get(q)
		if err != nil {
			return
		}
		anchor, err := s.decodeEntry(probe, q, rec)
		if err != nil {
			return
		}
		b := anchor.Block
		if !sameBlockRef(after, shardnode.BlockRef{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot}) {
			return
		}
		round = anchor.Round
	}
	query := archive.RoundRequest{Context: s.Subject, Round: round + uint64(max)}
	for _, id := range s.readable() {
		if probe.Err() != nil {
			return
		}
		q, rec, err := FetchLatest(probe, s.Host, id, query, s.Limits)
		if err != nil {
			continue
		}
		locator, err := s.decodeEntry(probe, q, rec)
		if err != nil || locator.Block.Number <= after.Number || locator.Block.Number-after.Number > uint64(max) {
			continue
		}
		short, err := NewArchivePlan(after, q.BlockHash)
		if err != nil {
			return
		}
		deadline, _ := probe.Deadline()
		if err := s.Extend(probe, short, deadline); err == nil && short.Joined() {
			c.plan = short
			return
		}
	}
}
