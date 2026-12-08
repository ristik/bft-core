package q3format

import (
	"bytes"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/trustbase"
)

// UTBUnsigned derives the unsigned signed-trust-base chain of this history, one entry per epoch from the history's genesis epoch (a zero-predecessor
// genesis entry; its authority is the profile's pin) to the tip. Every entry comes from the one canonical builder, so the root, the shard restore and
// an exporter that hold the same history produce the same bytes and EntryIDs. It carries no signatures: those are the old committee's, collected in
// the commit exchange and retained with the transition. The entries are the caller's own copies: changing one changes nothing the history verified.
func (h *History) UTBUnsigned() ([]*types.RootTrustBaseV2, error) {
	out := make([]*types.RootTrustBaseV2, 0, len(h.entries))
	var prev *types.RootTrustBaseV2
	for _, e := range h.entries {
		if prev != nil && h.protocol.Checkpoint() {
			// the checkpoint profile: the endorsed entry the history checked and kept (endorsed), an unopened commitment, never the projection's summary
			if e.utbEntry == nil {
				return nil, fmt.Errorf("%w: epoch %d holds no endorsed trust-base entry", ErrHistory, e.epoch)
			}
			if !bytes.Equal(e.utbEntry.PreviousEntryID, entryIDOf(prev)) {
				return nil, fmt.Errorf("%w: epoch %d: the endorsed entry does not extend its predecessor", ErrHistory, e.epoch)
			}
			out, prev = append(out, cloneUTBEntry(e.utbEntry)), e.utbEntry
			continue
		}
		f := utb.FromProjection(e.tb)
		if e.tb.EpochStart != e.start {
			return nil, fmt.Errorf("%w: epoch %d projection starts at %d, the history at %d", ErrHistory, e.epoch, e.tb.EpochStart, e.start)
		}
		u, err := utb.BuildUnsigned(prev, f)
		if err != nil {
			return nil, fmt.Errorf("%w: epoch %d: %v", ErrHistory, e.epoch, err)
		}
		out, prev = append(out, u), u
	}
	return out, nil
}

// UTBEntry is a copy of the unsigned trust-base entry of one epoch of this history, the one UTBUnsigned exports, or ErrUnknownEpoch. It reads only that
// epoch: the entry the history checked and kept when it minted the epoch (a chain of the final-handoff rule), or the genesis entry built from its
// projection. Only a chain that keeps no entries derives the chain up to it.
func (h *History) UTBEntry(epoch uint64) (*types.RootTrustBaseV2, error) {
	e, err := h.ForEpoch(epoch)
	if err != nil {
		return nil, err
	}
	switch {
	case e.utbEntry != nil:
		return cloneUTBEntry(e.utbEntry), nil
	case epoch == h.entries[0].epoch:
		if e.tb.EpochStart != e.start {
			return nil, fmt.Errorf("%w: epoch %d projection starts at %d, the history at %d", ErrHistory, e.epoch, e.tb.EpochStart, e.start)
		}
		u, err := utb.BuildUnsigned(nil, utb.FromProjection(e.tb))
		if err != nil {
			return nil, fmt.Errorf("%w: epoch %d: %v", ErrHistory, e.epoch, err)
		}
		return u, nil
	case h.protocol.Checkpoint():
		return nil, fmt.Errorf("%w: epoch %d holds no endorsed trust-base entry", ErrHistory, epoch)
	}
	chain, err := h.UTBUnsigned()
	if err != nil {
		return nil, err
	}
	for _, u := range chain {
		if u.Epoch == epoch {
			return u, nil
		}
	}
	return nil, fmt.Errorf("%w: epoch %d", ErrUnknownEpoch, epoch)
}

// Checkpoint reports whether the chain is of the amended revision 4, whose successor entries commit to the checkpoint descriptor (ProtocolConfig.Checkpoint).
func (h *History) Checkpoint() bool { return h.protocol.Checkpoint() }

// cloneUTBEntry is a deep copy of an entry.
func cloneUTBEntry(e *types.RootTrustBaseV2) *types.RootTrustBaseV2 {
	c := *e
	c.RootNodes = make([]*types.NodeInfo, len(e.RootNodes))
	for i, n := range e.RootNodes {
		if n != nil {
			c.RootNodes[i] = &types.NodeInfo{NodeID: n.NodeID, SigKey: bytes.Clone(n.SigKey), Stake: n.Stake}
		}
	}
	c.StateHash, c.ChangeRecordHash, c.PreviousEntryID = bytes.Clone(e.StateHash), bytes.Clone(e.ChangeRecordHash), bytes.Clone(e.PreviousEntryID)
	if e.Signatures != nil {
		c.Signatures = make(map[string]hex.Bytes, len(e.Signatures))
		for k, v := range e.Signatures {
			c.Signatures[k] = bytes.Clone(v)
		}
	}
	return &c
}

// entryIDOf is the EntryID of an entry this history built, nil if it has none (then no successor links to it).
func entryIDOf(e *types.RootTrustBaseV2) []byte {
	id, err := e.EntryID()
	if err != nil {
		return nil
	}
	return id[:]
}
