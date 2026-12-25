package q3active

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrBundle is returned for a staged bundle that is not one canonical encoding, or that does not carry the activation it is for.
var ErrBundle = errors.New("q3active: invalid activation bundle")

// ErrOwnEvidenceRefused is BundleFor's refusal of the evidence a validator assembled from its own committed checkpoint: its own verified
// history does not authenticate the link. The validator holds the evidence, so this is not missing evidence; a history that still lacks the
// previous epoch (q3format.ErrMissingHistory) is not this.
var ErrOwnEvidenceRefused = errors.New("q3active: this validator's own activation evidence does not verify against its history")

// ownRefused marks a history refusal of the validator's own link.
func ownRefused(err error) error {
	if errors.Is(err, q3format.ErrMissingHistory) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrOwnEvidenceRefused, err)
}

// Bundle is the unit the install journal stages and replays: the proof envelope that authenticates the activation (the old
// committee's commit proof of the activating link), the native recovery checkpoint of the old epoch that the root installs its anchor
// from, and the EVM assignment candidate when the handoff carries one. Nothing in it is trusted: the envelope is verified by the
// receiver's own history, forward from its pin, and the checkpoint is re-authenticated against that verified entry.
//
// The envelope of an activation carries only the activating link (#1035). Its lineage is the receiver's own verified history: a
// receiver that lacks earlier epochs takes them first, each from its own bundle and in epoch order, so what one bundle carries does
// not grow with the number of epochs. A bundle that an earlier version staged with the whole lineage (at most q3format.MaxLinks
// links) still decodes, verifies and replays: its retained links are references to verified entries.
type Bundle struct {
	_         struct{} `cbor:",toarray"`
	Envelope  []byte
	Snapshot  *abdrc.CommittedBlock
	Candidate []byte
}

// EncodeBundle is the canonical staged bundle.
func EncodeBundle(b Bundle) ([]byte, error) {
	if len(b.Envelope) == 0 || b.Snapshot == nil {
		return nil, fmt.Errorf("%w: an envelope and a snapshot are required", ErrBundle)
	}
	raw, err := types.Cbor.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	return raw, nil
}

// DecodeBundle accepts exactly one canonical encoding, with the envelope decoded and its last link naming the activation.
func DecodeBundle(raw []byte) (Bundle, q3format.Envelope, error) {
	var b Bundle
	if len(raw) == 0 || len(raw) > q3format.MaxEnvelopeBytes {
		return b, q3format.Envelope{}, fmt.Errorf("%w: %d bytes", ErrBundle, len(raw))
	}
	if err := types.Cbor.Unmarshal(raw, &b); err != nil {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	if again, err := types.Cbor.Marshal(b); err != nil || !bytes.Equal(again, raw) {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: not canonical", ErrBundle)
	}
	if len(b.Envelope) == 0 || b.Snapshot == nil {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: an envelope and a snapshot are required", ErrBundle)
	}
	if err := b.Snapshot.CheckStructure(); err != nil {
		return Bundle{}, q3format.Envelope{}, errors.Join(ErrBundle, err)
	}
	env, err := q3format.DecodeEnvelope(b.Envelope)
	if err != nil {
		return Bundle{}, q3format.Envelope{}, errors.Join(ErrBundle, err)
	}
	if len(env.Links) == 0 {
		return Bundle{}, q3format.Envelope{}, fmt.Errorf("%w: the envelope has no link", ErrBundle)
	}
	return b, env, nil
}

// activatingProof is the old committee's commit proof of the envelope's last link, decoded. The history has already required its
// bytes to be canonical when it verified the link.
func activatingProof(env q3format.Envelope) (handoff.OldCommitProof, error) {
	var p handoff.OldCommitProof
	if err := types.Cbor.Unmarshal(env.Links[len(env.Links)-1].Proof, &p); err != nil {
		return p, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	return p, nil
}

// StagedBundle is the bundle of an activation exactly as the journal staged it, for a node that has already installed (or begun to install)
// that epoch: it needs no live evidence from the committed tree, which no longer holds the old tip once the roots have moved on. ok is false
// when the journal holds no activation of the epoch. It scans the journal: a serving path uses StagedBundleAt, one indexed read.
func (r *Runtime) StagedBundle(epoch uint64) (b Bundle, ok bool, err error) {
	staged, err := r.journal.Staged()
	if err != nil {
		return Bundle{}, false, err
	}
	for _, a := range staged {
		if a.Claim.Epoch != epoch {
			continue
		}
		b, _, err := DecodeBundle(a.Bundle)
		return b, err == nil, err
	}
	return Bundle{}, false, nil
}

// StagedBundleAt is StagedBundle by one indexed, cancellation-aware read of the epoch's stage (q3install.Journal.StagedEpoch): bounded
// work whatever the history's length, and no journal lock held, so an untrusted reader cannot contend with activation or recovery.
func (r *Runtime) StagedBundleAt(ctx context.Context, epoch uint64) (b Bundle, ok bool, err error) {
	a, ok, err := r.journal.StagedEpoch(ctx, epoch)
	if err != nil || !ok {
		return Bundle{}, false, err
	}
	b, _, err = DecodeBundle(a.Bundle)
	return b, err == nil, err
}

// BundleFor assembles the staged bundle of the activation a validator holds the evidence of (consensus.Q3ActivationEvidence): the link, the
// committed checkpoint and the candidate preimage. The history derives the link's claim and verifies the old committee's commit proof under
// its own epoch's keys, weights and scheme. The envelope carries that one link: a receiver verifies it against its own history, which must
// already hold the previous epoch (q3format.ErrMissingHistory otherwise), so the bundle stays the same size however long the chain is. An
// activation the journal already holds is returned as the journal staged it. Nothing the caller passes is trusted: a link the history does
// not authenticate is an error.
func (r *Runtime) BundleFor(l q3format.Link, head *abdrc.CommittedBlock, candidate []byte) (Bundle, error) {
	if a, ok, err := r.journal.StagedEpoch(context.Background(), l.Body.Epoch); err != nil || ok { // one indexed read, never a journal scan
		if err != nil {
			return Bundle{}, err
		}
		b, _, err := DecodeBundle(a.Bundle)
		return b, err // already staged: serve exactly what the journal holds
	}
	h := r.History()
	if _, err := h.ForEpoch(l.Body.Epoch); err == nil {
		return Bundle{}, fmt.Errorf("%w: epoch %d is in the history but was never staged here", ErrBundle, l.Body.Epoch)
	}
	next, err := h.WithV3(l)
	if err != nil {
		return Bundle{}, ownRefused(err)
	}
	l.Claim = next.Tip().Claim()
	p, err := activatingProof(q3format.Envelope{Links: []q3format.Link{l}})
	if err != nil {
		return Bundle{}, err
	}
	env := q3format.Envelope{RootInput: p.Record.Bytes(), TargetParent: bytes.Clone(l.Evidence.FrozenParent),
		Links: []q3format.Link{l}}
	raw, err := env.Encode()
	if err != nil {
		return Bundle{}, err
	}
	if _, err := h.VerifyEnvelope(env); err != nil {
		return Bundle{}, ownRefused(err)
	}
	return Bundle{Envelope: raw, Snapshot: head, Candidate: bytes.Clone(candidate)}, nil
}
