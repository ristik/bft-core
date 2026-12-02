package evmroot

import "github.com/unicitynetwork/bft-core/core/epoch/trust"

type (
	Member             = trust.Member
	WeightSet          = trust.WeightSet
	V1Anchor           = trust.V1Anchor
	TrustBaseBodyV2    = trust.TrustBaseBodyV2
	ActivatedTrustBase = trust.ActivatedTrustBase
)

const (
	MaxMemberWeight        = trust.MaxMemberWeight
	MaxTotalWeight         = trust.MaxTotalWeight
	ConsensusKeyLen        = trust.ConsensusKeyLen
	TrustBaseVersion       = trust.TrustBaseVersion
	V1ToV2TransitionDomain = trust.V1ToV2TransitionDomain
)

var ErrDuplicateConsensusKey = trust.ErrDuplicateConsensusKey

func NewWeightSet(members ...Member) (WeightSet, error) { return trust.NewWeightSet(members...) }
func RootQuorumThreshold(w uint64) uint64               { return trust.RootQuorumThreshold(w) }
func ShardAttestationThreshold(w uint64) uint64         { return trust.ShardAttestationThreshold(w) }
func FaultyWeightBound(w uint64) uint64                 { return trust.FaultyWeightBound(w) }
func QuorumImpossible(currentWeight, remainingWeight, threshold uint64) bool {
	return trust.QuorumImpossible(currentWeight, remainingWeight, threshold)
}
func FirstV2PredecessorHash(a V1Anchor) ([]byte, error) { return trust.FirstV2PredecessorHash(a) }
func DerivedActiveEpoch(current, activated TrustBaseBodyV2, rec ActivatedTrustBase, observedRootRound uint64) (uint64, bool) {
	return trust.DerivedActiveEpoch(current, activated, rec, observedRootRound)
}
