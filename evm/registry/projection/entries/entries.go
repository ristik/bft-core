// Package b1projection projects verified root history into the B1 registry.
package b1projection

import (
	"crypto/sha256"
	"sort"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A root's supersession must fit inside one B1 registry update.
var _ [b1state.MinEpochsPerUpdate - handoff.MaxSupersessionSpan]struct{}

// Entries returns the registry form of the authenticated prefix through origin.
func Entries(h *q3format.History, origin uint64) ([]b1state.Entry, error) {
	if h.Empty() {
		return nil, q3format.ErrHistory
	}
	return EntriesFrom(h, origin, h.FirstEpoch(), 0)
}

// EntriesFrom converts consecutive authenticated epochs starting at from.
// The caller's origin and limit cap the work without scanning preceding epochs.
func EntriesFrom(h *q3format.History, origin, from uint64, limit int) ([]b1state.Entry, error) {
	if h.Empty() || from < h.FirstEpoch() {
		return nil, q3format.ErrHistory
	}
	var out []b1state.Entry
	tip := h.Tip().Epoch()
	for epoch := from; epoch <= tip; epoch++ {
		v, err := h.ForEpoch(epoch)
		if err != nil || v.Start() > origin {
			break
		}
		e, err := entry(h, v)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		if epoch == tip || (limit > 0 && len(out) >= limit) {
			break
		}
	}
	if len(out) == 0 {
		return nil, q3format.ErrUnknownEpoch
	}
	return out, nil
}

// entry is the registry form of one authenticated epoch.
func entry(h *q3format.History, v q3format.Entry) (b1state.Entry, error) {
	cfg, ok := v.Config()
	return makeEntry(h, metadata(v), v.Projection(), cfg, ok)
}

func metadata(v q3format.Entry) b1state.Entry {
	return b1state.Entry{Epoch: v.Epoch(), BodyKind: v.Version(), BodyID: v.BodyID(),
		ActivationCommitID: v.ActivationCommitID(), Start: v.Start(), SigningScheme: v.Scheme()}
}

func makeEntry(h *q3format.History, e b1state.Entry, tb *types.RootTrustBaseV1, cfg q3format.ProtocolConfig, ok bool) (b1state.Entry, error) {
	// Genesis has no activation body. Its scheme and configuration are
	// bound directly by the authenticated deployment tuple.
	if !ok && h.Protocol().GovernedGenesis() {
		cfg = h.Protocol()
		if e.Epoch != h.FirstEpoch() || e.BodyKind != 1 || e.SigningScheme != cfg.SigningScheme {
			return b1state.Entry{}, q3format.ErrConfig
		}
		ok = true
	}
	var configID [32]byte
	if ok {
		if err := cfg.Validate(); err != nil {
			return b1state.Entry{}, err
		}
		configID = cfg.Identity()
	} else {
		// Explicit genesis-only legacy policy. Missing successor configuration is
		// refused rather than interpreted as a legacy epoch.
		if e.Epoch != h.FirstEpoch() || e.BodyKind != 1 || e.SigningScheme != 1 {
			return b1state.Entry{}, q3format.ErrConfig
		}
		genesis := h.Genesis()
		raw, err := types.Cbor.Marshal([]any{"UNICITY_B1_GENESIS_SIGNING_CONFIG", h.Network(), genesis[:], uint64(1), "unit", "total-(total-1)/3"})
		if err != nil {
			return b1state.Entry{}, err
		}
		configID = sha256.Sum256(raw)
	}
	e.SigningConfigHash = configID
	for _, m := range tb.RootNodes {
		if m == nil || len(m.SigKey) != 33 {
			return b1state.Entry{}, b1state.ErrMembers
		}
		var key [33]byte
		copy(key[:], m.SigKey)
		e.Members = append(e.Members, b1state.Member{NodeID: m.NodeID, Key: key, Weight: m.Stake})
	}
	sort.Slice(e.Members, func(i, j int) bool { return e.Members[i].NodeID < e.Members[j].NodeID })
	if err := e.Validate(); err != nil {
		return b1state.Entry{}, err
	}
	total, _ := e.TotalWeight()
	threshold, _ := b1state.Threshold(total)
	if threshold != tb.QuorumThreshold {
		return b1state.Entry{}, q3format.ErrConfig
	}
	return e, nil
}
