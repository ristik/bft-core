package assignment

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// The registry counts its own results from 0 and an election module from 1.
// The shared contract vector used a 100 UCT unit. Check that the root refuses
// it, then test the attempt numbers with the same principals and a 10 UCT unit.
func TestFirstRegistryRepairResult(t *testing.T) {
	var file struct {
		Election, Repair string
	}
	raw, err := os.ReadFile("testdata/first-registry-repair.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &file))
	decode := func(text string) []byte {
		b, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
		require.NoError(t, err)
		_, err = DecodeQualityResult(b)
		require.ErrorContains(t, err, "minimum bond and voting limit")
		r, err := decodeQualityFrame(b)
		require.NoError(t, err)
		r.Policy.BondUnit = uct(10)
		r.PolicyDigest, err = r.Policy.Digest()
		require.NoError(t, err)
		for _, seats := range [][]QualitySeat{r.Primary, r.Recovery} {
			for i := range seats {
				votes := r.Policy.votingUnits(seats[i].Principal, true)
				seats[i].Weight, seats[i].RawWeight = votes, votes
			}
		}
		b, err = r.Encode()
		require.NoError(t, err)
		return b
	}
	// Word 0 is the tuple offset, then version, authority, mode, result, predecessor and attempt.
	const attemptWord = 6
	withAttempt := func(b []byte, attempt byte) []byte {
		out := append([]byte{}, b...)
		copy(out[32*attemptWord:], make([]byte, 32))
		out[32*attemptWord+31] = attempt
		return out
	}

	repair := decode(file.Repair)
	q, err := DecodeQualityResult(repair)
	require.NoError(t, err, "the registry's first own result has attempt 0")
	require.EqualValues(t, continuity.Native, q.Authority)
	require.Zero(t, q.Attempt)
	// the repair carries scheduled work with an unchanged committee
	require.NotEmpty(t, q.Primary)
	require.Len(t, q.Recovery, len(q.Primary))
	require.NoError(t, q.verifySeatWeights(q.Primary))
	require.NoError(t, q.verifySeatWeights(q.Recovery))
	require.NoError(t, q.checkLimits(qualityMembers(q.Recovery), qualityMembers(q.Primary)))
	// The reader takes the same bytes from the (exists, result) return of qualityOutput.
	body, err := DecodeQualityOutput(append(vrword.Encode(vrword.U64(1), vrword.U64(64)), repair[32:]...))
	require.NoError(t, err)
	require.Equal(t, repair, body)
	later, err := DecodeQualityResult(withAttempt(repair, 1))
	require.NoError(t, err)
	require.EqualValues(t, 1, later.Attempt)

	election := decode(file.Election)
	e, err := DecodeQualityResult(election)
	require.NoError(t, err)
	require.EqualValues(t, continuity.ServicePoS, e.Authority)
	require.EqualValues(t, 1, e.Attempt)
	_, err = DecodeQualityResult(withAttempt(election, 0))
	require.ErrorIs(t, err, ErrQualityResult, "an election result with attempt 0 is refused")

	// Only the registry itself may use 0.
	for _, authority := range []continuity.Authority{continuity.ServicePoS, continuity.PoA, continuity.Hybrid} {
		r := e
		r.Authority, r.Attempt = uint8(authority), 0
		if authority != continuity.ServicePoS {
			// these carry no service commitments
			r.StatHash, r.EvidenceDigest, r.QueueDigest, r.Classes = vrword.Word{}, vrword.Word{}, vrword.Word{}, QualityClasses{}
		}
		require.ErrorIs(t, r.validate(), ErrQualityResult, "authority %d", authority)
		r.Attempt = 1
		require.NoError(t, r.validate(), "authority %d", authority)
	}
}
