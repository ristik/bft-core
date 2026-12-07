/*
Package activationproof verifies a root activation for a party that holds no root state of its own: a signing authority advancing
its scope (#1085), and the shard node's installer, which shares the candidate and configuration rules below.

Everything is verified from a pin the verifier was enrolled with (the deployment's genesis root trust base and whether its chain is
a UTB chain), extended only by activation bundles the verifier authenticates itself, one epoch at a time. A bundle is the root's
staged activation (Bundle, the q3active.Bundle encoding): the envelope whose last link is the activation, the old committee's committed checkpoint and the
committed candidate preimage. Nothing here takes a result, a projection or a configuration from whoever supplies the bundle.
*/
package activationproof

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrLineage is a bundle that does not extend (or exactly repeat) the verifier's lineage: a wrong network or genesis, a broken
	// predecessor, an old commit the previous committee did not sign, a conflicting entry, a skipped epoch.
	ErrLineage = errors.New("activationproof: the activation does not extend the verified lineage")
	// ErrCandidate is a committed candidate that is not the one the activated body binds, or not a coupled assignment of that body's own
	// committee.
	ErrCandidate = errors.New("activationproof: the delivered candidate is not the one the activated V3 body binds")
	// ErrShard is a checkpoint that does not certify this shard at the configuration the verifier holds, or an activated configuration
	// that is not this shard's.
	ErrShard = errors.New("activationproof: the activation does not carry this shard's configuration")
	// ErrCheckpoint is an activation of a chain of the checkpoint profile whose endorsed successor trust-base entry is not the one the verified
	// state at H gives.
	ErrCheckpoint = errors.New("activationproof: the endorsed successor trust-base entry does not open to the verified state at H")
)

// MaxBundleBytes bounds one bundle here: the envelope's own bound. A transport bounds it further (the signing authority's operator frame
// is ~2 MiB, see service.MaxAdvanceProofBytes); a root's one-activation bundle is far below either.
const MaxBundleBytes = q3format.MaxEnvelopeBytes

// Lineage is a verifier's own authenticated root history: the Q3 history rooted at its pinned genesis, and for every epoch the root
// trust base a certificate of that epoch is verified with, hash-chained the way a root installs it (PreviousEntryHash is the
// predecessor's hash). It is immutable and persistent: Extend returns a new tip node that points at the lineage it extends, so an
// extension copies nothing, and the trust of the tip and its predecessor (all an advance reads) is found in one or two steps.
type Lineage struct {
	hist     *q3format.History // the history through this node's epoch: its tip is this node's entry
	prevHash []byte            // the PreviousEntryHash of this epoch's trust base
	parent   *Lineage          // the lineage this one extends; nil at the genesis
}

// NewLineage starts a lineage at the deployment's genesis root trust base (epoch 1). utb says the chain is a UTB chain, one of q3format.Q3ConfigUTB.
func NewLineage(genesis *types.RootTrustBaseV1, utb bool) (*Lineage, error) {
	tuple := q3format.Q3Config
	if utb {
		tuple = q3format.Q3ConfigUTB
	}
	cfg, err := q3format.ConfigOf(genesis, tuple)
	if err != nil {
		return nil, errors.Join(ErrLineage, err)
	}
	return NewPinnedLineage(genesis, cfg)
}

// NewPinnedLineage starts a lineage at the deployment's genesis root trust base and its pinned protocol tuple.
func NewPinnedLineage(genesis *types.RootTrustBaseV1, cfg q3format.ProtocolConfig) (*Lineage, error) {
	if genesis == nil {
		return nil, fmt.Errorf("%w: no genesis pin", ErrLineage)
	}
	h, err := q3format.NewHistory(genesis)
	if err != nil {
		return nil, errors.Join(ErrLineage, err)
	}
	if h, err = h.WithProtocol(cfg); err != nil {
		return nil, errors.Join(ErrLineage, err)
	}
	return &Lineage{hist: h, prevHash: bytes.Clone(genesis.PreviousEntryHash)}, nil
}

// Tip is the last epoch the lineage holds.
func (l *Lineage) Tip() uint64 { return l.hist.Tip().Epoch() }

// UTBFinal says that the pinned chain endorses the successor entry only once the handoff is final (vote codec 4, #1493).
func (l *Lineage) UTBFinal() bool { return l.hist.UTBFinal() }

// History is the verified history through the lineage's tip. It is immutable.
func (l *Lineage) History() *q3format.History { return l.hist }

// Network is the pinned network.
func (l *Lineage) Network() types.NetworkID { return types.NetworkID(l.hist.Network()) }

// Trust is the root trust base of an epoch the lineage holds (a copy).
func (l *Lineage) Trust(epoch uint64) (*types.RootTrustBaseV1, error) {
	n := l
	for n != nil && n.Tip() > epoch {
		n = n.parent
	}
	if n == nil || n.Tip() != epoch {
		return nil, fmt.Errorf("%w: epoch %d is not in the lineage (tip %d)", ErrLineage, epoch, l.Tip())
	}
	tb := n.hist.Tip().Projection()
	tb.PreviousEntryHash = bytes.Clone(n.prevHash)
	return tb, nil
}

// Step is one verified bundle: the epoch it activates, whether it only repeated an entry the lineage already held, and what an
// installer of that epoch needs from it.
type Step struct {
	Epoch  uint64
	Replay bool
	Entry  q3format.Entry
	Proof  handoff.OldCommitProof
	Bundle Bundle
}

// Bundle is the root's staged activation in its canonical encoding, the one q3active.Bundle encodes: the envelope, the old committee's
// committed checkpoint and the committed candidate preimage. It is decoded here rather than by q3active so that a verifier outside the
// root (the signing authority) does not depend on the root's install runtime and stores (TestTheBundleDecodersAgree keeps them one format).
type Bundle struct {
	_         struct{} `cbor:",toarray"`
	Envelope  []byte
	Snapshot  *abdrc.CommittedBlock
	Candidate []byte
}

// DecodeBundle accepts exactly one canonical encoding, with the envelope decoded and its last link naming the activation (as
// q3active.DecodeBundle).
func DecodeBundle(raw []byte) (Bundle, q3format.Envelope, error) {
	var b Bundle
	if len(raw) == 0 || len(raw) > q3format.MaxEnvelopeBytes {
		return b, q3format.Envelope{}, fmt.Errorf("%w: %d bytes", ErrLineage, len(raw))
	}
	if err := types.Cbor.Unmarshal(raw, &b); err != nil {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: %v", ErrLineage, err)
	}
	if again, err := types.Cbor.Marshal(b); err != nil || !bytes.Equal(again, raw) {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: the bundle is not canonical", ErrLineage)
	}
	if len(b.Envelope) == 0 || b.Snapshot == nil {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: an envelope and a snapshot are required", ErrLineage)
	}
	env, err := q3format.DecodeEnvelope(b.Envelope)
	if err != nil {
		return Bundle{}, q3format.Envelope{}, errors.Join(ErrLineage, err)
	}
	if len(env.Links) == 0 {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: the envelope has no link", ErrLineage)
	}
	return b, env, nil
}

// Extend authenticates one bundle against the lineage and returns the lineage it extends to, leaving l unchanged. A bundle for an epoch
// the lineage holds must be exactly that entry (Replay); otherwise it must activate the next epoch: an earlier epoch missing from the
// lineage is ErrLineage (send the bundles in epoch order), never a reason to trust the bundle's own claim.
func (l *Lineage) Extend(raw []byte) (*Lineage, Step, error) {
	if len(raw) == 0 || len(raw) > MaxBundleBytes {
		return nil, Step{}, fmt.Errorf("%w: a bundle of %d bytes", ErrLineage, len(raw))
	}
	b, env, err := DecodeBundle(raw)
	if err != nil {
		return nil, Step{}, errors.Join(ErrLineage, err)
	}
	// one activation per bundle: the last link is the activation, and every earlier one must be an entry the lineage already holds
	// (VerifyEnvelope then only checks that it is exactly that entry), so one call verifies at most one new link
	link := env.Links[len(env.Links)-1]
	epoch := link.Body.Epoch
	tip := l.Tip()
	if epoch > tip+1 {
		return nil, Step{}, fmt.Errorf("%w: epoch %d, the lineage holds epochs up to %d: send the bundles in order", ErrLineage, epoch, tip)
	}
	next, err := l.hist.VerifyEnvelope(env)
	if err != nil {
		return nil, Step{}, errors.Join(ErrLineage, err)
	}
	entry, err := next.ForEpoch(epoch)
	if err != nil || entry.Claim() != link.Claim {
		return nil, Step{}, fmt.Errorf("%w: the verified history derives another record for epoch %d", ErrLineage, epoch)
	}
	var proof handoff.OldCommitProof
	if err := types.Cbor.Unmarshal(link.Proof, &proof); err != nil {
		return nil, Step{}, fmt.Errorf("%w: old commit proof: %v", ErrLineage, err)
	}
	step := Step{Epoch: epoch, Replay: epoch <= tip, Entry: entry, Proof: proof, Bundle: b}
	if step.Replay {
		return l, step, nil
	}
	prev, err := l.Trust(tip)
	if err != nil {
		return nil, Step{}, err
	}
	prevID, err := prev.Hash(crypto.SHA256)
	if err != nil {
		return nil, Step{}, err
	}
	return &Lineage{hist: next, prevHash: prevID, parent: l}, step, nil
}

// Transition is what an activation installs for one shard: the full configuration hash it certifies from the activation, and the
// activated configuration of a coupled change (nil for a root-only change, which keeps the configuration).
type Transition struct {
	NextConfHash []byte
	Conf         *types.PartitionDescriptionRecord
}

// ShardTransition verifies, for one shard, the activation of step (a non-replay Extend of prev): the old committee's commit once more
// under prev's own keys, weights and scheme of the epoch it ends, the committed checkpoint against that commit and against activeConf
// (the configuration hash the verifier holds for the shard: a checkpoint of another configuration is refused, which also authenticates
// the verifier's own), and the committed candidate against the activated body. It returns the configuration the shard runs from the
// activation.
func ShardTransition(prev *Lineage, step Step, partition types.PartitionID, shard types.ShardID, activeConf []byte) (Transition, error) {
	verified, _, ok := step.Entry.Handoff()
	if !ok || step.Epoch < 2 || prev.Tip()+1 != step.Epoch {
		return Transition{}, fmt.Errorf("%w: epoch %d is not the activation that follows %d", ErrLineage, step.Epoch, prev.Tip())
	}
	old, err := prev.Trust(step.Epoch - 1)
	if err != nil {
		return Transition{}, err
	}
	oldSigning, err := prev.hist.Signing(step.Epoch - 1)
	if err != nil {
		return Transition{}, errors.Join(ErrLineage, err)
	}
	rec, endorsement, err := handoff.VerifyActivationProof(step.Proof, old, oldSigning)
	if err != nil || !bytes.Equal(rec.RecordID[:], verified.RecordID) {
		return Transition{}, fmt.Errorf("%w: the proof is not the one that activated epoch %d", ErrLineage, step.Epoch)
	}
	if _, err := handoffdelivery.VerifySnapshot(step.Proof, rec, step.Bundle.Snapshot, partition, shard, activeConf); err != nil {
		return Transition{}, errors.Join(ErrShard, err)
	}
	if err := CheckCheckpoint(prev.hist, step.Entry, step.Proof, rec, endorsement, step.Bundle.Snapshot, partition, shard); err != nil {
		return Transition{}, err
	}
	if err := AuthenticateCandidate(step.Entry, step.Proof.Record, step.Bundle.Candidate); err != nil {
		return Transition{}, err
	}
	next, conf, err := NextConf(activeConf, step.Proof, step.Bundle.Candidate)
	if err != nil {
		return Transition{}, err
	}
	if conf != nil && (conf.PartitionID != partition || !conf.ShardID.Equal(shard) || conf.NetworkID != prev.Network()) {
		return Transition{}, fmt.Errorf("%w: the activated configuration is for network %d partition %d shard %s", ErrShard, conf.NetworkID, conf.PartitionID, conf.ShardID)
	}
	return Transition{NextConfHash: next, Conf: conf}, nil
}

// CheckCheckpoint opens the endorsed successor trust-base entry of an activation on a chain of the checkpoint profile (q3format.History.Checkpoint)
// where a shard holds the verified state at H: the old committee's commit rec and its endorsement, verified by handoff.VerifyActivationProof, and the
// snapshot of H, verified against rec by handoffdelivery.VerifySnapshot (its every leaf is under rec's root). hist holds the activation's predecessor
// epoch. The entry is built with the one builder (checkpoint.Successor) from the predecessor's entry in hist, the activated entry's projection and the
// state at H, and the whole unsigned entry is compared with the endorsed bytes, before anything is installed. On any other chain (by the activated
// entry's tuple and hist's pin) it checks nothing.
//
// The descriptor's shard is the sole EVM shard of H, which the roots select by partition type at Prepare, Freeze and H. A shard holds no other
// partition's type, so the leaf is bound to the caller's own shard (partition, shard), which its pinned configuration authenticates and which on this
// profile is the EVM shard: the shard installer, the restore pins and the signing authority all serve it. Its leaf must certify the frozen parent; no
// other leaf is tried, whatever the endorsement commits to.
func CheckCheckpoint(hist *q3format.History, entry q3format.Entry, proof handoff.OldCommitProof, rec handoff.VerifiedRecord, endorsement *rctypes.UTBCertificate,
	head *abdrc.CommittedBlock, partition types.PartitionID, shard types.ShardID) error {
	cfg, ok := entry.Config()
	if !(ok && cfg.Checkpoint()) && (hist == nil || !hist.Checkpoint()) {
		return nil
	}
	if hist == nil {
		return fmt.Errorf("%w: no verified history holds the predecessor entry", ErrCheckpoint)
	}
	if endorsement == nil || head == nil || head.Control == nil || entry.Epoch() == 0 {
		return fmt.Errorf("%w: no endorsement or no state at H", ErrCheckpoint)
	}
	var leaf *abdrc.ShardInfo
	for i := range head.ShardInfo {
		if l := &head.ShardInfo[i]; l.Partition == partition && l.Shard.Equal(shard) {
			leaf = l
		}
	}
	if leaf == nil || leaf.IR == nil || !bytes.Equal(leaf.IR.BlockHash, head.Control.FrozenParent) {
		return fmt.Errorf("%w: epoch %d: the EVM shard %d/%s does not certify the frozen parent at H", ErrCheckpoint, entry.Epoch(), partition, shard)
	}
	prev, err := hist.UTBEntry(entry.Epoch() - 1)
	if err != nil {
		return errors.Join(ErrCheckpoint, err)
	}
	state := checkpoint.State{Record: proof.Record, FrozenParent: bytes.Clone(head.Control.FrozenParent), Root: bytes.Clone(rec.StateRoot[:]),
		Partition: leaf.Partition, Shard: leaf.Shard, ConfHash: bytes.Clone(leaf.ShardConfHash), IR: leaf.IR}
	built, err := checkpoint.Successor(checkpoint.Checkpoint, prev, utb.FromProjection(entry.Projection()), &state)
	if err == nil {
		err = handoff.CheckEndorsedEntry(endorsement, built)
	}
	if err != nil {
		return fmt.Errorf("%w: epoch %d: %w", ErrCheckpoint, entry.Epoch(), err)
	}
	return nil
}

// OpenCheckpoint is CheckCheckpoint for a step of an Extend of prev, for a verifier that adopts the step whether or not it changes its shard's
// configuration (a restore pin, a signing authority): the old committee's commit is verified once more under prev's keys, weights and scheme of the epoch
// it ends, the snapshot against it (every leaf under its root), and the entry is opened against the leaf of (partition, shard). A replay, an epoch
// before the first activation and a chain of any other profile open nothing.
func OpenCheckpoint(prev *Lineage, step Step, partition types.PartitionID, shard types.ShardID) error {
	if step.Replay || step.Epoch < 2 {
		return nil
	}
	cfg, ok := step.Entry.Config()
	if !(ok && cfg.Checkpoint()) && !prev.hist.Checkpoint() {
		return nil
	}
	verified, _, ok := step.Entry.Handoff()
	if !ok || prev.Tip()+1 != step.Epoch {
		return fmt.Errorf("%w: epoch %d is not the activation that follows %d", ErrLineage, step.Epoch, prev.Tip())
	}
	old, err := prev.Trust(step.Epoch - 1)
	if err != nil {
		return err
	}
	oldSigning, err := prev.hist.Signing(step.Epoch - 1)
	if err != nil {
		return errors.Join(ErrLineage, err)
	}
	rec, endorsement, err := handoff.VerifyActivationProof(step.Proof, old, oldSigning)
	if err != nil || !bytes.Equal(rec.RecordID[:], verified.RecordID) {
		return fmt.Errorf("%w: the proof is not the one that activated epoch %d", ErrLineage, step.Epoch)
	}
	head := step.Bundle.Snapshot
	var conf []byte
	if head != nil {
		for _, l := range head.ShardInfo {
			if l.Partition == partition && l.Shard.Equal(shard) {
				conf = l.ShardConfHash
			}
		}
	}
	if _, err := handoffdelivery.VerifySnapshot(step.Proof, rec, head, partition, shard, conf); err != nil {
		return errors.Join(ErrCheckpoint, err)
	}
	return CheckCheckpoint(prev.hist, step.Entry, step.Proof, rec, endorsement, head, partition, shard)
}

// AuthenticateCandidate checks the delivered candidate preimage against the verified entry before anything is installed from it: its
// digest is the one the body's change record binds (for this network, predecessor, attempt and earliest activation), it is the
// candidate of THIS handoff, its coupled assignment is valid, and its root members are exactly the body's committee, entity for entity
// and weight for weight. An absent preimage must be the operator candidate the body's own members derive (a root-only change), so a
// candidate cannot be dropped.
func AuthenticateCandidate(entry q3format.Entry, r handoffstate.OrderedHandoffRecord, candidate []byte) error {
	body, err := q3format.DecodeBody(entry.BodyEncoding())
	if err != nil {
		return errors.Join(ErrCandidate, err)
	}
	var digest [32]byte
	if len(candidate) != 0 {
		digest = sha256.Sum256(candidate)
	} else if digest, err = handoffstate.D4OperatorCandidateDigest(body.Members); err != nil {
		return errors.Join(ErrCandidate, err)
	}
	if !bytes.Equal(body.ChangeRecordHash, handoffstate.D4CandidateContextHash(r.Network, r.PredecessorBodyID, r.Attempt, digest[:], body.EarliestActivation)) {
		return fmt.Errorf("%w: its digest is not the body's change record", ErrCandidate)
	}
	if len(candidate) == 0 {
		return nil
	}
	c, err := assignment.DecodeCommittedCandidate(candidate)
	if err != nil {
		return errors.Join(ErrCandidate, err)
	}
	if c.Network != r.Network || !bytes.Equal(c.Predecessor, r.PredecessorBodyID) || c.Attempt != r.Attempt {
		return fmt.Errorf("%w: it is the candidate of another handoff", ErrCandidate)
	}
	if _, err := c.Successor(); err != nil { // the assignment's own validity, proofs of possession and coupling
		return errors.Join(ErrCandidate, err)
	}
	if len(c.RootMembers) != len(body.Members) {
		return fmt.Errorf("%w: %d root members for a committee of %d", ErrCandidate, len(c.RootMembers), len(body.Members))
	}
	committee := make(map[string]trust.Member, len(body.Members))
	for _, m := range body.Members {
		committee[m.NodeID] = m
	}
	for _, m := range c.RootMembers {
		b, ok := committee[m.NodeID]
		if !ok || b.Weight != m.Weight || !bytes.Equal(b.ConsensusKey, m.Key) {
			return fmt.Errorf("%w: root member %q is not the body's", ErrCandidate, m.NodeID)
		}
	}
	return nil
}

// NextConf is the full shard configuration hash the root certifies once the activation takes effect, and the configuration itself for
// a coupled change: the candidate's activated assignment, or the unchanged configuration (nil) for a root-only one (the same rule
// handoffdelivery.Verify applies to a V2 bundle).
func NextConf(active []byte, proof handoff.OldCommitProof, candidate []byte) ([]byte, *types.PartitionDescriptionRecord, error) {
	if len(candidate) == 0 {
		return bytes.Clone(active), nil, nil
	}
	_, activated, err := assignment.ActivatedFromPreimage(candidate, proof.Record.ActivationRound)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: candidate: %w", ErrCandidate, err)
	}
	h, err := activated.Hash(crypto.SHA256)
	if err != nil || len(h) != 32 {
		return nil, nil, fmt.Errorf("%w: activated configuration hash", ErrCandidate)
	}
	return h, activated, nil
}
