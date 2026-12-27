// Package quorumweight is the one checked implementation of root-quorum weight arithmetic (D3, ADR 0005): a quorum is a
// sum of the weights of unique authorised signers, accumulated with overflow refusal and compared with the threshold
// floor(2*W/3)+1. Every root quorum site decides through it instead of counting signatures or adding weights by hand.
package quorumweight

import (
	"crypto"
	"errors"
	"fmt"
	"math"
	"sort"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

var (
	// ErrWeightOverflow is returned when a weight sum or threshold computation does not fit in uint64.
	ErrWeightOverflow = errors.New("quorum weight overflow")
	// ErrDuplicateSigner is returned when the same signer is counted twice.
	ErrDuplicateSigner = errors.New("duplicate quorum signer")
	// ErrUnknownSigner is returned for a signer that is not a member of the trust base.
	ErrUnknownSigner = errors.New("unknown quorum signer")
	// ErrInvalidSignature is returned when a signature in a certificate does not verify.
	ErrInvalidSignature = errors.New("invalid quorum signature")
	// ErrZeroWeight is returned for an empty member set or a zero total/threshold; a real quorum is at least 1.
	ErrZeroWeight = errors.New("zero quorum weight")
	// ErrSealNetwork is returned when a seal names another network than its trust base.
	ErrSealNetwork = errors.New("seal network differs from trust base")
	// ErrQuorumNotReached is returned when the verified signer weight is below the threshold.
	ErrQuorumNotReached = errors.New("quorum not reached")
)

// notReached keeps the long-standing message of go-base's VerifyQuorumSignatures and matches ErrQuorumNotReached.
type notReached struct{ weight, threshold uint64 }

func (e notReached) Error() string {
	return fmt.Sprintf("quorum not reached, signed_votes=%d quorum_threshold=%d", e.weight, e.threshold)
}

func (e notReached) Is(target error) bool { return target == ErrQuorumNotReached }

// Add returns a+b, or ErrWeightOverflow.
func Add(a, b uint64) (uint64, error) {
	if a > math.MaxUint64-b {
		return 0, ErrWeightOverflow
	}
	return a + b, nil
}

// Threshold is the root quorum threshold floor(2*total/3)+1 for a total weight of at least 1 (D3 section 3).
func Threshold(total uint64) (uint64, error) {
	if total == 0 {
		return 0, ErrZeroWeight
	}
	if total > math.MaxUint64/2 {
		return 0, ErrWeightOverflow
	}
	return 2*total/3 + 1, nil
}

// FaultyBound is the largest weight that may be Byzantine while a quorum is still safe: total - Threshold(total).
func FaultyBound(total uint64) (uint64, error) {
	t, err := Threshold(total)
	if err != nil {
		return 0, err
	}
	return total - t, nil // t <= total for every total >= 1
}

// TotalWeight sums the stake of the members with overflow refusal. Duplicate node ids and nil members are refused.
func TotalWeight(nodes []*types.NodeInfo) (uint64, error) {
	var tally Tally
	for _, n := range nodes {
		if n == nil {
			return 0, ErrUnknownSigner
		}
		if err := tally.Add(n.NodeID, n.Stake); err != nil {
			return 0, err
		}
	}
	if tally.Weight() == 0 {
		return 0, ErrZeroWeight
	}
	return tally.Weight(), nil
}

// Tally accumulates the weight of unique signers. The zero value is ready to use.
type Tally struct {
	seen   map[string]struct{}
	weight uint64
}

// Add counts signer once with the given weight. A repeat of the signer is ErrDuplicateSigner and an overflow is
// ErrWeightOverflow; in either case the tally is left unchanged.
func (t *Tally) Add(signer string, weight uint64) error {
	if _, dup := t.seen[signer]; dup {
		return fmt.Errorf("%w: %q", ErrDuplicateSigner, signer)
	}
	sum, err := Add(t.weight, weight)
	if err != nil {
		return err
	}
	if t.seen == nil {
		t.seen = make(map[string]struct{})
	}
	t.seen[signer] = struct{}{}
	t.weight = sum
	return nil
}

// Weight is the weight accumulated so far.
func (t *Tally) Weight() uint64 { return t.weight }

// Reached reports whether the accumulated weight meets a non-zero threshold.
func (t *Tally) Reached(threshold uint64) bool { return Reached(t.weight, threshold) }

// Reached reports whether weight meets a threshold. A zero threshold is never reached: a real threshold is at least 1.
func Reached(weight, threshold uint64) bool { return threshold != 0 && weight >= threshold }

// Verifier is the part of a root trust base that VerifySigned needs.
type Verifier interface {
	VerifySignature(data []byte, sig []byte, nodeID string) (uint64, error)
	GetQuorumThreshold() uint64
}

type memberLister interface{ GetRootNodes() []*types.NodeInfo }

// VerifySigned is the D3 certificate check (docs/design/d3-weighted-consensus-trust-base.md section 3 and its v1
// compatibility rule): a signer that is not a member of the trust base rejects the certificate, no signer may repeat, the
// weights of the verified signatures are added with overflow refusal and the sum must reach the trust base threshold.
// As under v1, an invalid signature from a KNOWN member is skipped and carries no weight. It returns the verified
// signer weight.
func VerifySigned(tb Verifier, data []byte, signatures map[string]hex.Bytes) (uint64, error) {
	return verifySigned(tb, data, signatures, false)
}

// VerifySignedStrict is VerifySigned for the sites that always refused a certificate carrying any invalid signature
// (handoff proofs and authority, frontier replies): an invalid signature from a known member is ErrInvalidSignature.
func VerifySignedStrict(tb Verifier, data []byte, signatures map[string]hex.Bytes) (uint64, error) {
	return verifySigned(tb, data, signatures, true)
}

func verifySigned(tb Verifier, data []byte, signatures map[string]hex.Bytes, strict bool) (uint64, error) {
	threshold := tb.GetQuorumThreshold()
	if threshold == 0 {
		return 0, ErrZeroWeight
	}
	members := map[string]struct{}(nil)
	if l, ok := tb.(memberLister); ok {
		if nodes := l.GetRootNodes(); len(nodes) > 0 {
			members = make(map[string]struct{}, len(nodes))
			for _, n := range nodes {
				if n != nil {
					members[n.NodeID] = struct{}{}
				}
			}
		}
	}
	signers := make([]string, 0, len(signatures))
	for id := range signatures {
		signers = append(signers, id)
	}
	sort.Strings(signers) // deterministic error for a certificate with several bad signatures
	var tally Tally
	for _, id := range signers {
		stake, err := tb.VerifySignature(data, signatures[id], id)
		if err != nil {
			if members != nil {
				if _, ok := members[id]; !ok {
					return 0, fmt.Errorf("%w: %q", ErrUnknownSigner, id)
				}
			}
			if !strict {
				continue // v1 legacy acceptance: an invalid signature of a known member counts for nothing
			}
			return 0, fmt.Errorf("%w: signer %q: %w", ErrInvalidSignature, id, err)
		}
		if err := tally.Add(id, stake); err != nil {
			return 0, err
		}
	}
	if !tally.Reached(threshold) {
		return tally.Weight(), notReached{weight: tally.Weight(), threshold: threshold}
	}
	return tally.Weight(), nil
}

// VerifySealSigned is the unicity seal rule (the upstream rule, owner decision 2026-11-04) with the checked sum: every distinct
// signer ID is judged alone. A signer that is not a member, and a signature that is not valid for its member (tb.VerifySignature: exactly 65
// bytes, low s, a recovery ID that recovers the member's key), contribute zero and do not fail the seal; the weights of the valid signatures
// are added with overflow refusal and the sum must reach the threshold. It returns the verified weight.
//
// It is for seals only. VerifySigned and VerifySignedStrict stay as they are for the other certificates (votes, handoff proofs, trust-base
// lineage), and the signatures of a trust-base entry are never judged by this rule.
func VerifySealSigned(tb Verifier, data []byte, signatures map[string]hex.Bytes) (uint64, error) {
	threshold := tb.GetQuorumThreshold()
	if threshold == 0 {
		return 0, ErrZeroWeight
	}
	signers := make([]string, 0, len(signatures))
	for id := range signatures {
		signers = append(signers, id)
	}
	sort.Strings(signers)
	var tally Tally
	for _, id := range signers {
		stake, err := tb.VerifySignature(data, signatures[id], id)
		if err != nil {
			continue // unknown or not valid: counts for nothing
		}
		if err := tally.Add(id, stake); err != nil {
			return 0, err
		}
	}
	if !tally.Reached(threshold) {
		return tally.Weight(), notReached{weight: tally.Weight(), threshold: threshold}
	}
	return tally.Weight(), nil
}

// VerifyUC checks a UC under its own network's expected trust base. A certificate that names an oversized shard is refused first: the
// verification compares that shard with the expected one and prints both when they differ, before any signature is checked.
func VerifyUC(uc *types.UnicityCertificate, tb types.RootTrustBase, hash crypto.Hash, partition types.PartitionID, shard types.ShardID, conf []byte) error {
	if uc != nil {
		if err := certification.CheckCertificateStructure(uc); err != nil {
			return err
		}
		if err := checkSealNetwork(uc.UnicitySeal, tb); err != nil {
			return err
		}
	}
	return uc.Verify(Checked(tb), hash, partition, shard, conf)
}

// VerifySeal verifies a bare native seal under its expected trust base.
func VerifySeal(seal *types.UnicitySeal, tb types.RootTrustBase) error {
	if err := checkSealNetwork(seal, tb); err != nil {
		return err
	}
	return seal.Verify(Checked(tb))
}

func checkSealNetwork(seal *types.UnicitySeal, tb types.RootTrustBase) error {
	if seal != nil && tb != nil && seal.NetworkID != tb.GetNetworkID() {
		return fmt.Errorf("%w: seal %d, expected %d", ErrSealNetwork, seal.NetworkID, tb.GetNetworkID())
	}
	return nil
}

// Checked returns tb with VerifyQuorumSignatures replaced by VerifySealSigned, so that go-base verifiers that take a
// RootTrustBase (UnicityCertificate.Verify, UnicitySeal.Verify) judge a seal by the seal rule and decide through the checked
// arithmetic instead of go-base's unchecked sum. The production trust bases (*RootTrustBaseV1 and the entry *RootTrustBaseV2) are
// wrapped; any other implementation (a test double) is returned unchanged. The wrapper exists only for UC and seal verification: the
// entry's own VerifyQuorumSignatures (the strict successor check) is not reachable through it for any other purpose.
func Checked(tb types.RootTrustBase) types.RootTrustBase {
	switch v := tb.(type) {
	case *types.RootTrustBaseV1:
		if v != nil {
			return checkedTrustBase{RootTrustBase: v}
		}
	case *types.RootTrustBaseV2:
		if v != nil {
			return checkedTrustBase{RootTrustBase: v}
		}
	}
	return tb
}

type checkedTrustBase struct{ types.RootTrustBase }

func (c checkedTrustBase) VerifyQuorumSignatures(data []byte, signatures map[string]hex.Bytes) error {
	_, err := VerifySealSigned(c.RootTrustBase, data, signatures)
	return err
}

// VerifyTrustBase is RootTrustBaseV1.Verify with the signature quorum decided by VerifySigned: the structural link to
// prev (IsValid) and then the signatures of the previous epoch's validators (self-signed for the genesis epoch).
func VerifyTrustBase(r, prev *types.RootTrustBaseV1) error {
	if err := r.IsValid(prev); err != nil {
		return err
	}
	signer := prev // r.IsValid has refused a missing prev for every epoch above 1
	if r.Epoch == 1 {
		signer = r
	}
	sigBytes, err := r.SigBytes()
	if err != nil {
		return fmt.Errorf("failed to get trust base sig bytes: %w", err)
	}
	if _, err := VerifySigned(signer, sigBytes, r.Signatures); err != nil {
		return fmt.Errorf("failed to verify signatures: %w", err)
	}
	return nil
}

// NewTrustBase is types.NewTrustBase with the stake arithmetic checked first. go-base sums the stake and doubles it for
// the minimum threshold unchecked, so a member list whose total overflows (or exceeds MaxUint64/2) would silently wrap
// into a small threshold. Overflow is ErrWeightOverflow, a nil member ErrUnknownSigner, a repeated node id
// ErrDuplicateSigner and an empty or zero-weight list ErrZeroWeight; none of them reaches types.NewTrustBase.
func NewTrustBase(networkID types.NetworkID, rootNodes []*types.NodeInfo, opts ...types.Option) (*types.RootTrustBaseV1, error) {
	total, err := TotalWeight(rootNodes)
	if err != nil {
		return nil, fmt.Errorf("trust base members: %w", err)
	}
	if _, err := Threshold(total); err != nil {
		return nil, fmt.Errorf("trust base members: %w", err)
	}
	return types.NewTrustBase(networkID, rootNodes, opts...)
}
