package consensus

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

type (
	QuorumInfo interface {
		GetQuorumThreshold() uint64
		GetMaxFaultyNodes() uint64
	}

	ConsensusWithSignatures struct {
		voteInfo   *drctypes.RoundInfo
		commitInfo *types.UnicitySeal
		signatures map[string]hex.Bytes
		// scheme 2: the seal signatures of the same voters, kept only for a committing statement
		scheme         uint64
		sealSignatures map[string]hex.Bytes
		// version 3 envelope (UTB epoch): the unsigned successor entry every vote of this group endorses and the endorsements, kept only for a
		// group whose votes carry one
		envelope     uint64
		utbUnsigned  []byte
		utbSignature map[string]hex.Bytes
	}

	VoteRegister struct {
		// the complete timeout messages that were verified and counted this round, by author (never persisted)
		verifiedTimeouts map[string]verifiedTimeout
		// Hash of ConsensusInfo to signatures/votes for it
		hashToSignatures map[voteID]*ConsensusWithSignatures
		// Tracks all timeout votes for this round
		// if 2f+1 or threshold votes, then TC is formed
		timeoutCert *drctypes.TimeoutCert
		// timeoutWeight is the weight of the signers in timeoutCert, summed as they are added (see InsertTimeoutVote)
		timeoutWeight quorumweight.Tally
		// Helper, to avoid duplicate votes
		authorToVote map[string]authorVote
	}

	// sha256 hash is used to create ID for a vote
	voteID = [sha256.Size]byte

	// authorVote is what an author voted for in the round, and the groups its vote is counted in. The endorsement of a trust-base entry has its
	// own signature, so whoever passes a vote on (pass_on.go) can remove it, or add one the voter signed with an earlier vote. The same statement
	// with and without an endorsement therefore is no equivocation: it counts in both groups, once in each, and the binding of the certificate
	// (storage.UTBBinding) decides which one holds. Two endorsed entries are two statements.
	authorVote struct {
		statement voteID // the group of the statement without an endorsement
		plain     bool
		endorsed  voteID // the group with one, zero: none
	}
)

type profile2QuorumInfo struct{ QuorumInfo }

func (q profile2QuorumInfo) GetRootNodes() []*types.NodeInfo {
	if members, ok := q.QuorumInfo.(interface{ GetRootNodes() []*types.NodeInfo }); ok {
		return members.GetRootNodes()
	}
	return nil
}

func (profile2QuorumInfo) usesStakeWeighting() {}

var ErrVoteIsNil = errors.New("vote is nil")

func NewVoteRegister() *VoteRegister {
	return &VoteRegister{
		hashToSignatures: make(map[voteID]*ConsensusWithSignatures),
		timeoutCert:      nil,
		authorToVote:     make(map[string]authorVote),
	}
}

func (v *VoteRegister) InsertVote(vote *abdrc.VoteMsg, quorumInfo QuorumInfo) (*drctypes.QuorumCert, error) {
	if vote == nil {
		return nil, ErrVoteIsNil
	}

	// Get hash of consensus structure
	bs, err := vote.LedgerCommitInfo.SigBytes()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal unicity seal: %w", err)
	}
	commitInfoHash := sha256.Sum256(bs)
	domainBound := vote.Scheme == votesig.SchemeDomainBound
	committing := len(vote.LedgerCommitInfo.Hash) != 0 || vote.LedgerCommitInfo.RootChainRoundNumber != 0
	if domainBound {
		// votes of the two schemes are never grouped, and so never counted, together: the group key carries the scheme. The
		// native seal bytes bind the vote info hash (and with it the epoch and round) and the commit data, which together
		// determine the signed statement PV.
		commitInfoHash = sha256.Sum256(append([]byte{byte(votesig.SchemeDomainBound)}, bs...))
		if committing && len(vote.SealSignature) == 0 {
			return nil, fmt.Errorf("%w: committing scheme 2 vote from %q has no seal signature", votesig.ErrSignerSets, vote.Author)
		}
	}

	statement := commitInfoHash // without an endorsement
	if votesig.IsEnvelopeUTB(vote.Envelope) {
		// a group of one envelope version never mixes with another one, and votes endorsing different entries (or one endorsing and one not) are different
		// statements: the group key carries the envelope and the endorsed entry, so they are never counted together
		group := func(mark ...byte) voteID {
			return sha256.Sum256(append(append([]byte("utb-envelope"), mark...), commitInfoHash[:]...))
		}
		statement = group(byte(vote.Envelope), 0)
		if vote.UTB != nil {
			id := vote.UTB.EntryID()
			commitInfoHash = group(append([]byte{byte(vote.Envelope), 1}, id[:]...)...)
		} else {
			commitInfoHash = statement
		}
	} else if vote.UTB != nil {
		return nil, fmt.Errorf("%w: endorsement outside the endorsement envelope from %q", votesig.ErrEnvelope, vote.Author)
	}

	// has the author already voted in this round?
	prev, voted := v.authorToVote[vote.Author]
	if voted {
		// Check if vote has changed
		if statement != prev.statement || vote.UTB != nil && prev.endorsed != (voteID{}) && prev.endorsed != commitInfoHash {
			// new equivocating vote, this is a security event
			return nil, fmt.Errorf("equivocating vote, previous %X, new %X", prev.statement, commitInfoHash)
		}
		if vote.UTB == nil && prev.plain || vote.UTB != nil && prev.endorsed == commitInfoHash {
			return nil, fmt.Errorf("%w: duplicate vote from %q", quorumweight.ErrDuplicateSigner, vote.Author)
		}
	}
	// Store vote from author
	prev.statement = statement
	if vote.UTB == nil {
		prev.plain = true
	} else {
		prev.endorsed = commitInfoHash
	}
	v.authorToVote[vote.Author] = prev
	// register commit hash
	// Create new entry if not present
	if _, present := v.hashToSignatures[commitInfoHash]; !present {
		v.hashToSignatures[commitInfoHash] = &ConsensusWithSignatures{
			commitInfo: vote.LedgerCommitInfo,
			voteInfo:   vote.VoteInfo,
			signatures: make(map[string]hex.Bytes),
		}
		if votesig.IsEnvelopeUTB(vote.Envelope) {
			g := v.hashToSignatures[commitInfoHash]
			g.envelope = vote.Envelope
			if vote.UTB != nil {
				g.utbUnsigned, g.utbSignature = bytes.Clone(vote.UTB.Unsigned), make(map[string]hex.Bytes)
			}
		}
		if domainBound {
			v.hashToSignatures[commitInfoHash].scheme = votesig.SchemeDomainBound
			if committing {
				v.hashToSignatures[commitInfoHash].sealSignatures = make(map[string]hex.Bytes)
			}
		}
	}
	// Add signature from vote
	quorum := v.hashToSignatures[commitInfoHash]
	quorum.signatures[vote.Author] = vote.Signature
	if quorum.sealSignatures != nil {
		quorum.sealSignatures[vote.Author] = vote.SealSignature
	}
	if quorum.utbSignature != nil {
		quorum.utbSignature[vote.Author] = vote.UTB.Signature
	}
	// Check QC
	weight, err := signedWeight(quorum.signatures, quorumInfo)
	if err != nil {
		return nil, fmt.Errorf("vote weight: %w", err)
	}
	if reached(weight, quorumInfo) {
		// Freeze each snapshot. A matching later vote before round advance
		// produces a new QC, never mutates a certificate already handed out.
		qc := drctypes.NewQuorumCertificateFromVote(quorum.voteInfo, quorum.commitInfo, maps.Clone(quorum.signatures))
		if quorum.scheme == votesig.SchemeDomainBound {
			// the certificate is made of the two signature maps of the one set of voters; the seal map is the only one a UC takes
			qc.Scheme, qc.SealSignatures = votesig.SchemeDomainBound, maps.Clone(quorum.sealSignatures)
		}
		if votesig.IsEnvelopeUTB(quorum.envelope) {
			qc.Envelope = quorum.envelope
			if quorum.utbSignature != nil {
				qc.UTB = &drctypes.UTBCertificate{Unsigned: bytes.Clone(quorum.utbUnsigned), Signatures: maps.Clone(quorum.utbSignature)}
			}
		}
		return qc, nil
	}
	// Vote registered, no QC could be formed
	return nil, nil
}

/*
InsertTimeoutVote returns non nil TC when quorum has been achieved.
Second return value is number of signatures in the TC.
*/
func (v *VoteRegister) InsertTimeoutVote(timeout *abdrc.TimeoutMsg, quorumInfo QuorumInfo, remember ...timeoutMemo) (*drctypes.TimeoutCert, uint64, error) {
	// Create partial timeout cert on first vote received
	scheme := timeoutScheme(timeout)
	if v.timeoutCert == nil {
		v.timeoutCert = &drctypes.TimeoutCert{
			Timeout:    timeout.Timeout,
			Signatures: make(map[string]*drctypes.TimeoutVote),
			Scheme:     scheme,
		}
	}
	// the certificate is of one scheme: a vote of the other one is refused, never mixed into it
	if v.timeoutCert.Scheme != scheme {
		return nil, 0, fmt.Errorf("%w: timeout vote of %q is scheme %d, the certificate being formed is scheme %d", votesig.ErrScheme, timeout.Author, scheme, v.timeoutCert.Scheme)
	}
	// The signers' weight is summed as they are added, not recounted over the whole certificate for every vote (that was O(n) per vote, and
	// O(n^2) under stake weighting, where authorWeight scans the committee: #982). The sum equals the recount: every signer of the certificate
	// is of the certificate's epoch (TimeoutCert.Add refuses another), the manager registers a vote only of its current trust base's epoch
	// (checkWeightEpoch), and an installed epoch's committee and weights never change, so no counted signer's weight changes while the
	// register lives. The author's weight and the new sum are established before the certificate is touched: a vote that has no weight (not
	// a member of a weighted committee) or would overflow the sum is refused and leaves the certificate as it was.
	w, err := authorWeight(quorumInfo, timeout.Author)
	if err != nil {
		return nil, 0, fmt.Errorf("timeout vote weight: %w", err)
	}
	if _, err := quorumweight.Add(v.timeoutWeight.Weight(), w); err != nil {
		return nil, 0, fmt.Errorf("timeout vote weight: %w", err)
	}
	// append signature
	if err := v.timeoutCert.Add(timeout.Author, timeout.Timeout, timeout.Signature); err != nil {
		return nil, 0, fmt.Errorf("failed to add vote to timeout certificate: %w", err)
	}
	// cannot fail: Add refused a signer already in the certificate and the sum was checked above
	if err := v.timeoutWeight.Add(timeout.Author, w); err != nil {
		return nil, 0, fmt.Errorf("timeout vote weight: %w", err)
	}
	sigCount := v.timeoutWeight.Weight()
	// The vote is counted and its weight accounted: only now is the exact message remembered (an error above, including one after Add has
	// stored the signature, remembers nothing).
	if len(remember) > 0 {
		v.NoteVerifiedTimeout(timeout.Author, timeout.Timeout.Round, timeout.Timeout.Epoch, remember[0].digest, remember[0].ctx)
	}
	if reached(sigCount, quorumInfo) {
		return v.timeoutCert, sigCount, nil
	}
	// No quorum yet, but also no error all is fine
	return nil, sigCount, nil
}

// reached is the quorum test over an already checked weight sum.
func reached(weight uint64, quorum QuorumInfo) bool {
	return quorumweight.Reached(weight, quorum.GetQuorumThreshold())
}

// authorWeight is the weight of one author: the member's stake under profile 2, 1 per author otherwise. An author that
// is not a member of a weighted committee is an error, not weight 0.
func authorWeight(quorum QuorumInfo, author string) (uint64, error) {
	if _, enabled := quorum.(interface{ usesStakeWeighting() }); !enabled {
		return 1, nil
	}
	if members, ok := quorum.(interface{ GetRootNodes() []*types.NodeInfo }); ok {
		for _, member := range members.GetRootNodes() {
			if member != nil && member.NodeID == author {
				return member.Stake, nil
			}
		}
		return 0, fmt.Errorf("%w: %q", quorumweight.ErrUnknownSigner, author)
	}
	return 1, nil
}

func signedWeight(votes map[string]hex.Bytes, quorum QuorumInfo) (uint64, error) {
	var tally quorumweight.Tally
	for author := range votes {
		w, err := authorWeight(quorum, author)
		if err != nil {
			return 0, err
		}
		if err := tally.Add(author, w); err != nil {
			return 0, err
		}
	}
	return tally.Weight(), nil
}

func signedTimeoutWeight(votes map[string]*drctypes.TimeoutVote, quorum QuorumInfo) (uint64, error) {
	var tally quorumweight.Tally
	for author := range votes {
		w, err := authorWeight(quorum, author)
		if err != nil {
			return 0, err
		}
		if err := tally.Add(author, w); err != nil {
			return 0, err
		}
	}
	return tally.Weight(), nil
}

// committeeWeight is the total voting weight of the committee through the checked tally: the member's stake under
// profile 2 and 1 per unique member otherwise (the same unit weight authorWeight gives each signer). It reports false
// for a QuorumInfo that does not list its members, which only a test double can be.
func committeeWeight(quorum QuorumInfo) (uint64, bool, error) {
	members, ok := quorum.(interface{ GetRootNodes() []*types.NodeInfo })
	if !ok {
		return 0, false, nil
	}
	_, weighted := quorum.(interface{ usesStakeWeighting() })
	var tally quorumweight.Tally
	for _, member := range members.GetRootNodes() {
		if member == nil {
			return 0, true, quorumweight.ErrUnknownSigner
		}
		w := uint64(1)
		if weighted {
			w = member.Stake
		}
		if err := tally.Add(member.NodeID, w); err != nil {
			return 0, true, err
		}
	}
	if tally.Weight() == 0 {
		return 0, true, quorumweight.ErrZeroWeight
	}
	return tally.Weight(), true, nil
}

// maxFaultyWeight is the timeout-vote weight that is still tolerated before the pacemaker jumps to the timeout state:
// total weight - threshold, with the total taken through committeeWeight. A committee that is empty or whose total
// overflows can never amplify, so it returns the largest value.
func maxFaultyWeight(quorum QuorumInfo) uint64 {
	total, listed, err := committeeWeight(quorum)
	if !listed {
		return quorum.GetMaxFaultyNodes() // a test double without members; a production trust base always lists them
	}
	if err != nil {
		return math.MaxUint64
	}
	if threshold := quorum.GetQuorumThreshold(); total >= threshold {
		return total - threshold
	}
	return 0
}

// verifyContext is the authenticated configuration a timeout message was verified under: the signing configuration of every epoch whose
// trust base or rule the verification used (the vote's epoch, its high QC's, its last TC's and that TC's high QC's). A trust base of an
// installed epoch never changes (TrustBaseStore.Store refuses a second one), so epoch plus signing configuration identify the rules.
type verifyContext struct {
	n      int
	epochs [4]uint64
	cfgs   [4]votesig.Config
}

// timeoutMemo is what the handler asks the register to remember once the vote is verified, counted and its weight accounted.
type timeoutMemo struct {
	digest [32]byte
	ctx    verifyContext
}

// verifiedTimeout is the memory of one counted timeout vote: the digest of the complete message that was verified and registered.
type verifiedTimeout struct {
	round, epoch uint64
	digest       [32]byte
	ctx          verifyContext
}

// VerifiedTimeoutHit reports whether the author's counted vote of this round and epoch was exactly this message (same digest of the
// complete envelope) verified under the same context. A hit lets the caller skip only the message's signature verification.
func (v *VoteRegister) VerifiedTimeoutHit(author string, round, epoch uint64, digest [32]byte, ctx verifyContext) bool {
	e, ok := v.verifiedTimeouts[author]
	return ok && e.round == round && e.epoch == epoch && e.digest == digest && e.ctx == ctx
}

// NoteVerifiedTimeout remembers the digest of a message that was verified AND counted. The first remembered digest of an author is kept: a
// different message of the same author never replaces it.
func (v *VoteRegister) NoteVerifiedTimeout(author string, round, epoch uint64, digest [32]byte, ctx verifyContext) {
	if _, ok := v.verifiedTimeouts[author]; ok {
		return
	}
	if v.verifiedTimeouts == nil {
		v.verifiedTimeouts = make(map[string]verifiedTimeout)
	}
	v.verifiedTimeouts[author] = verifiedTimeout{round: round, epoch: epoch, digest: digest, ctx: ctx}
}

func (v *VoteRegister) Reset() {
	clear(v.verifiedTimeouts)
	clear(v.hashToSignatures)
	clear(v.authorToVote)
	v.timeoutCert = nil
	v.timeoutWeight = quorumweight.Tally{}
}

// timeoutScheme is the wire scheme of a timeout vote: 2 for the domain-bound form, 0 for the legacy one (0 and 1 are the same form).
func timeoutScheme(t *abdrc.TimeoutMsg) uint64 {
	if t.Scheme == votesig.SchemeDomainBound {
		return votesig.SchemeDomainBound
	}
	return 0
}
