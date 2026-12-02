package state

import (
	"crypto/sha256"
	"errors"
	"sort"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	base "github.com/unicitynetwork/bft-go-base/types"
)

// D4FrozenID binds the frozen parent to the endorsed freeze commitment.
func D4FrozenID(body, summary, parent, candidate []byte, attempt uint64, predecessor []byte) []byte {
	x := sha256.Sum256(canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_HANDOFF_FROZEN"), canonicalcbor.Bytes(body), canonicalcbor.Bytes(summary), canonicalcbor.Bytes(parent), canonicalcbor.Bytes(candidate), canonicalcbor.Uint(attempt), canonicalcbor.Bytes(predecessor)}))
	return x[:]
}

func D4PreFreezeSummary(network uint64, predecessor []byte, attempt, round uint64, root, lastParent []byte) []byte {
	h := sha256.Sum256(canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_HANDOFF_PREFREEZE_STATE"), canonicalcbor.Uint(1), canonicalcbor.Uint(network), canonicalcbor.Bytes(predecessor), canonicalcbor.Uint(attempt), canonicalcbor.Uint(round), canonicalcbor.Bytes(root), canonicalcbor.Bytes(lastParent)}))
	return h[:]
}

// D4OperatorCandidateDigest is the candidate digest of a handoff that changes only the root members (no EVM
// assignment): the hash of the operator candidate wire for the successor members. Everyone holding the successor
// body can recompute it, so a bundle for such a handoff needs no separately delivered candidate.
func D4OperatorCandidateDigest(members epochtrust.WeightSet) ([32]byte, error) {
	sorted := append(epochtrust.WeightSet(nil), members...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].NodeID < sorted[j].NodeID })
	wire, err := base.Cbor.Marshal([]any{"UNICITY_D4_OPERATOR_CANDIDATE", uint64(1), sorted})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(wire), nil
}

func D4CandidateContextHash(network uint64, predecessor []byte, attempt uint64, candidate []byte, aMin uint64) []byte {
	h := sha256.Sum256(canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_HANDOFF_CANDIDATE_CONTEXT"), canonicalcbor.Uint(1), canonicalcbor.Uint(network), canonicalcbor.Bytes(predecessor), canonicalcbor.Uint(attempt), canonicalcbor.Bytes(candidate), canonicalcbor.Uint(aMin)}))
	return h[:]
}

// ErrCandidateContext is the refusal for inconsistent handoff candidate facts.
var ErrCandidateContext = errors.New("evmassign: candidate context mismatch")

// ChainCommit folds the committed handoff record IDs of a supersession chain,
// base first, into one commitment. BFT verifies every step from retained
// history before it issues the folded acknowledgement.
func ChainCommit(baseRootEpoch, baseShardEpoch uint64, baseActive []byte, steps [][]byte) ([32]byte, error) {
	if len(baseActive) != 32 || len(steps) == 0 {
		return [32]byte{}, ErrCandidateContext
	}
	acc, err := hashChainTuple("UNICITY_H3_SUPERSESSION_CHAIN", uint64(1), baseRootEpoch, baseShardEpoch, baseActive)
	if err != nil {
		return acc, err
	}
	for _, id := range steps {
		if len(id) != 32 {
			return [32]byte{}, ErrCandidateContext
		}
		if acc, err = hashChainTuple("UNICITY_H3_SUPERSESSION_STEP", acc[:], id); err != nil {
			return acc, err
		}
	}
	return acc, nil
}

func hashChainTuple(fields ...any) ([32]byte, error) {
	raw, err := base.Cbor.Marshal(fields)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}
