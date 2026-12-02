package signingfixture

import (
	"fmt"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// Election supplies the root-carried inputs a signing authority needs to test
// election possession. The proof of publication is exercised by the EVM tests.
func Election() (assignment.Candidate, assignment.ElectionDeployment) {
	id := word.U64(1)
	candidate := assignment.Candidate{
		Version: assignment.CandidateVersion, Kind: assignment.KindPrimary, Attempt: 9,
		Identities: []assignment.Identity{{StakingID: id[:], Generation: 1, Weight: 1, RawWeight: 1}},
		Authorization: &assignment.Authorization{ResultID: append([]byte{1}, make([]byte, 31)...),
			SnapshotDigest: append([]byte{2}, make([]byte, 31)...)},
	}
	deployment := assignment.ElectionDeployment{
		Deployment: assignment.Deployment{NetworkWord: word.U64(11), ChainID: word.U64(31337), Custody: [20]byte{0x2e}},
		Election:   [20]byte{0xf6},
	}
	return candidate, deployment
}

// RecoverPublicKey recovers the compressed key from an R||S||recoveryID signature.
func RecoverPublicKey(digest []byte, signature []byte) ([]byte, error) {
	if len(signature) != 65 || signature[64] > 3 {
		return nil, fmt.Errorf("invalid recoverable signature")
	}
	var compact [65]byte
	compact[0] = 27 + signature[64]
	copy(compact[1:], signature[:64])
	pub, _, err := dcrecdsa.RecoverCompact(compact[:], digest)
	if err != nil {
		return nil, err
	}
	return pub.SerializeCompressed(), nil
}
