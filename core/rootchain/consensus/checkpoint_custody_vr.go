package consensus

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	"github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The handoff signatures of a root with signer custody. There is no general signer: each operation constructs and checks its own signing
// domain, and the journal records it under the admission it needs.
//
//   - IssueReadiness and IssueSupportCommitment: a member's readiness of one view and its rule-support commitments, under the readiness
//     admission (custody, the generation's permission and gate, an executing root with its duties reconstructed; no membership);
//   - VREndorser: the handoff service's assembly (as a view's assembler) and possession-miss statements, under the full voting admission;
//     it signs nothing else.

// ErrNoCustody is returned by the typed operations of a root without signer custody.
var ErrNoCustody = errors.New("this root has no signer custody")

// SignerCustody reports whether this root signs through signer custody: its handoff member and service then sign only through the typed
// operations.
func (x *ConsensusManager) SignerCustody() bool { return x.voting != nil }

// CustodyPublicKey is the root key in signer custody (nil without custody).
func (x *ConsensusManager) CustodyPublicKey() []byte {
	if x.voting == nil {
		return nil
	}
	return x.voting.journal.PublicKey()
}

// ReadinessAdmitted reports whether a readiness may be issued or re-offered now.
func (x *ConsensusManager) ReadinessAdmitted() error {
	if x.voting == nil {
		return ErrNoCustody
	}
	_, err := x.voting.admitReadiness()
	return err
}

// ReadinessRequest is one readiness the member asks for: over a fully verified assembly of the committed view (the caller verified it),
// the derived successor body and the attempt, with this member's support commitments; Support selects the incumbent support binding.
type ReadinessRequest struct {
	Assembly    handoffview.Assembly
	Attempt     uint64
	Body        q3format.BodyV3
	TrustBase   []byte
	Commitments []rulesupport.SupportCommitment
	Support     bool
}

// successorTrustBase is the successor trust base a readiness signs: the body's committee with its weights and threshold, for its epoch from
// its earliest activation, unsigned; its signing bytes.
func successorTrustBase(b q3format.BodyV3) ([]byte, error) {
	nodes := make([]*types.NodeInfo, len(b.Members))
	for i, m := range b.Members {
		nodes[i] = &types.NodeInfo{NodeID: m.NodeID, SigKey: bytes.Clone(m.ConsensusKey), Stake: m.Weight}
	}
	tb, err := quorumweight.NewTrustBase(types.NetworkID(b.Network), nodes, types.WithEpoch(b.Epoch), types.WithEpochStart(b.EarliestActivation),
		types.WithQuorumThreshold(b.RootThreshold))
	if err != nil {
		return nil, err
	}
	return tb.SigBytes()
}

// IssueReadiness issues this root's readiness of one view: at most one candidate per (intent, view), recorded before it is returned. The
// same candidate again gets the recorded readiness back; another candidate is refused.
func (x *ConsensusManager) IssueReadiness(req ReadinessRequest) (handoffview.Readiness, error) {
	if x.voting == nil {
		return handoffview.Readiness{}, ErrNoCustody
	}
	a := req.Assembly
	if !vrword.AreWords(a.IntentDigest) || len(a.Candidate) == 0 {
		return handoffview.Readiness{}, errors.New("a readiness needs the assembly's intent and candidate")
	}
	if err := req.Body.Validate(); err != nil {
		return handoffview.Readiness{}, fmt.Errorf("the readiness body: %w", err)
	}
	tbs, err := successorTrustBase(req.Body)
	if err != nil {
		return handoffview.Readiness{}, fmt.Errorf("the successor trust base: %w", err)
	}
	if !bytes.Equal(tbs, req.TrustBase) {
		return handoffview.Readiness{}, errors.New("the trust base is not the body's successor trust base")
	}
	pub := x.voting.journal.PublicKey()
	for _, c := range req.Commitments {
		msg, err := c.SignedBytes()
		if err != nil {
			return handoffview.Readiness{}, err
		}
		if c.Network != req.Body.Network || !bytes.Equal(c.RootKeyHash, keccakOf(pub)) || possession.VerifySignature(pub, c.Sig, msg) != nil {
			return handoffview.Readiness{}, errors.New("a support commitment is not this root's")
		}
	}
	cd := sha256.Sum256(a.Candidate)
	self := x.id.String()
	out, err := x.voting.journal.IssueView(x.voting.admitReadiness, signerjournal.ViewIssue{Intent: [32]byte(a.IntentDigest), View: a.Slot,
		CandidateDigest: cd, Support: req.Support}, func(sign func([]byte) ([]byte, error)) ([]byte, error) {
		receipt, err := q3format.SignReceipt(q3format.ContextFor(req.Body, req.Attempt, cd), self, scopedSigner(sign))
		if err != nil {
			return nil, err
		}
		enc, err := handoffview.EncodeReadinessReceipt(receipt)
		if err != nil {
			return nil, err
		}
		rs, err := handoffview.RuleSupportDigest(req.Commitments)
		if err != nil {
			return nil, err
		}
		tbSig, err := sign(tbs)
		if err != nil {
			return nil, err
		}
		id := req.Body.Identity()
		r := handoffview.Readiness{IntentDigest: bytes.Clone(a.IntentDigest), Slot: a.Slot, CandidateDigest: cd[:], BodyID: id[:],
			RuleSupportDigest: rs[:], Commitments: req.Commitments, Receipt: enc, TrustBaseSig: tbSig}
		env, err := r.EnvelopeBytes()
		if err != nil {
			return nil, err
		}
		if r.EnvelopeSig, err = sign(env); err != nil {
			return nil, err
		}
		return r.Encode()
	})
	if err != nil {
		return handoffview.Readiness{}, err
	}
	return handoffview.DecodeReadiness(out)
}

// IssueSupportCommitment signs one rule-support commitment of this root's binding: the network and the root key hash must be this root's.
func (x *ConsensusManager) IssueSupportCommitment(network uint64, c rulesupport.SupportCommitment) (rulesupport.SupportCommitment, error) {
	if x.voting == nil {
		return c, ErrNoCustody
	}
	if c.Network != network || !bytes.Equal(c.RootKeyHash, keccakOf(x.voting.journal.PublicKey())) {
		return c, errors.New("a support commitment of another network or key")
	}
	msg, err := c.SignedBytes()
	if err != nil {
		return c, err
	}
	c.Sig, err = x.voting.journal.SignStatement(x.voting.admitReadiness, msg)
	return c, err
}

// scopedSigner lends the journal's signing function to a builder that takes a Signer; it is valid only while the journal's operation runs.
type scopedSigner func([]byte) ([]byte, error)

func (s scopedSigner) SignBytes(data []byte) ([]byte, error) { return s(data) }
func (s scopedSigner) SignHash([]byte) ([]byte, error) {
	return nil, errors.New("a scoped readiness signer signs bytes only")
}
func (s scopedSigner) Verifier() (abcrypto.Verifier, error) { return nil, errors.New("no verifier") }
func (s scopedSigner) MarshalPrivateKey() ([]byte, error) {
	return nil, errors.New("a key in signer custody cannot be exported")
}

// VREndorser is the handoff service's signer of a root with signer custody: it signs an assembly (one candidate per intent and view) and a
// possession-miss statement, each under the full voting admission, and refuses any other bytes. Nil for a root without custody.
func (x *ConsensusManager) VREndorser() abcrypto.Signer {
	if x.voting == nil {
		return nil
	}
	return vrEndorser{x: x}
}

type vrEndorser struct{ x *ConsensusManager }

func (e vrEndorser) admit() (uint64, error) {
	epoch := e.x.InstalledRootEpoch()
	return epoch, e.x.voting.admitMemberSignature(epoch, requireApplied)
}

func (e vrEndorser) SignBytes(data []byte) ([]byte, error) {
	var parts []types.RawCBOR
	if err := types.Cbor.Unmarshal(data, &parts); err != nil || len(parts) == 0 {
		return nil, errors.New("the handoff endorser signs only assembly and possession-miss statements")
	}
	var domain string
	if err := types.Cbor.Unmarshal(parts[0], &domain); err != nil {
		return nil, errors.New("the handoff endorser signs only assembly and possession-miss statements")
	}
	switch domain {
	case handoffview.AssemblyDomain:
		var a struct {
			_       struct{} `cbor:",toarray"`
			Domain  string
			Version uint64
			Intent  []byte
			Slot    uint64
			Digest  []byte
		}
		if err := types.Cbor.Unmarshal(data, &a); err != nil || a.Version != 1 || !vrword.AreWords(a.Intent, a.Digest) {
			return nil, errors.New("a malformed assembly statement")
		}
		canonical, err := types.Cbor.Marshal([]any{handoffview.AssemblyDomain, uint64(1), a.Intent, a.Slot, a.Digest})
		if err != nil || !bytes.Equal(canonical, data) {
			return nil, errors.New("an assembly statement that is not canonical")
		}
		return e.x.voting.journal.IssueAssembly(e.admit, [32]byte(a.Intent), a.Slot, [32]byte(a.Digest), data)
	case possession.PoPMissDomain:
		var m struct {
			_         struct{} `cbor:",toarray"`
			Domain    string
			Version   uint64
			Request   []byte
			StakingID uint64
		}
		if err := types.Cbor.Unmarshal(data, &m); err != nil || m.Version != 1 || len(m.Request) != 32 {
			return nil, errors.New("a malformed possession-miss statement")
		}
		canonical, err := possession.MissStatementBytes([32]byte(m.Request), m.StakingID)
		if err != nil || !bytes.Equal(canonical, data) {
			return nil, errors.New("a possession-miss statement that is not canonical")
		}
		return e.x.voting.journal.SignStatement(e.admit, data)
	}
	return nil, fmt.Errorf("the handoff endorser does not sign the %q domain", domain)
}

func (e vrEndorser) SignHash([]byte) ([]byte, error) {
	return nil, errors.New("the handoff endorser signs no prehashed digest")
}

func (e vrEndorser) Verifier() (abcrypto.Verifier, error) { return e.x.voting.journal.Verifier() }

func (e vrEndorser) MarshalPrivateKey() ([]byte, error) {
	return nil, errors.New("a key in signer custody cannot be exported")
}

// NoteOwnReadiness judges a readiness whose envelope this root's key verifiably signed, delivered by another sender, against the journal: a
// readiness of a view the journal released none for, or of another candidate than the journal's, was signed by another instance of the key.
func (x *ConsensusManager) NoteOwnReadiness(r handoffview.Readiness) {
	if x.voting == nil || !vrword.AreWords(r.IntentDigest, r.CandidateDigest) {
		return
	}
	if done, _ := x.custodyStart("readiness"); done {
		return
	}
	rec, ok, err := x.voting.journal.View([32]byte(r.IntentDigest), r.Slot)
	if err != nil {
		return
	}
	if !ok {
		_ = x.fault(fmt.Sprintf("a readiness of view %d of intent %x signed by this key was not released from this journal", r.Slot, r.IntentDigest[:8]))
		return
	}
	if !bytes.Equal(rec.CandidateDigest[:], r.CandidateDigest) {
		_ = x.fault(fmt.Sprintf("a readiness of view %d of intent %x signed by this key names another candidate than the journal's", r.Slot, r.IntentDigest[:8]))
	}
}

func keccakOf(b []byte) []byte {
	w := vrword.Keccak(b)
	return w[:]
}
