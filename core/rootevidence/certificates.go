package rootevidence

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

// CertificateSource supplies indexed, retained control-cut certificates and their durable arrival order.
type CertificateSource interface {
	CutCertificateSource() ([16]byte, error)
	BackfillCutCertificates() (bool, error)
	CutCertificateEvents(uint64, int) ([]storage.CutCertificateEvent, error)
	VisitCutCertificates(uint64, uint64, string, func(*types.QuorumCert) bool) error
}

// WithCertificates enables certificate evidence before the observer is started.
func (o *Observer) WithCertificates(source CertificateSource) *Observer {
	o.cuts = source
	return o
}

// SameEvidence checks whether the reconstruction can replace this exact original.
func (o *Observation) SameEvidence(rebuilt *Observation) bool {
	return o.Slot() == rebuilt.Slot() && bytes.Equal(o.Key, rebuilt.Key) && bytes.Equal(o.S.PV, rebuilt.S.PV) &&
		bytes.Equal(o.S.SealBytes, rebuilt.S.SealBytes) && bytes.Equal(o.S.Signature, rebuilt.S.Signature) &&
		bytes.Equal(o.S.SealSignature, rebuilt.S.SealSignature)
}

func (o *Observer) conflictingCertificate(v *Observation) (other *Observation, err error) {
	var bad error
	digest := v.S.Digest()
	err = o.cuts.VisitCutCertificates(v.Epoch, v.Round, v.Author, func(qc *types.QuorumCert) bool {
		rebuilt, err := Reconstruct(qc, v.Author, o.tbs)
		if err != nil {
			bad = err
			return true
		}
		if bytes.Equal(rebuilt.Key, v.Key) && rebuilt.S.Digest() != digest {
			other = rebuilt
			return false
		}
		return true
	})
	return other, errors.Join(err, bad)
}

type certificateScan struct {
	cursorKey     []byte
	pendingPrefix []byte
	after         uint64
	dirty         bool
	retryAfter    uint64
	backfill      bool
}

const cutBatch = 8

func (s *certificateScan) pendingKey(seq uint64) []byte {
	return binary.BigEndian.AppendUint64(bytes.Clone(s.pendingPrefix), seq)
}

func (o *Observer) scanCertificates(ctx context.Context, scan *certificateScan) error {
	if scan.cursorKey == nil {
		id, err := o.cuts.CutCertificateSource()
		if err != nil {
			return err
		}
		key := append([]byte("cert/cursor/"), id[:]...)
		if _, err = o.journal.readCursor(key, &scan.after); err != nil {
			return err
		}
		scan.cursorKey = key
		scan.pendingPrefix = append([]byte("cert/pending/"), id[:]...)
	}
	if scan.backfill {
		more, err := o.cuts.BackfillCutCertificates()
		if err != nil {
			return err
		}
		scan.backfill = more
	}
	events, err := o.cuts.CutCertificateEvents(scan.after, cutBatch)
	if err != nil {
		return err
	}
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch err := o.checkCertificateEvent(ctx, event); {
		case err == ErrBudget:
			if err := o.journal.deferCertificateEvent(scan.cursorKey, scan.pendingKey(event.Seq), event.Seq); err != nil {
				return err
			}
			o.log.WarnContext(ctx, "evidence certificate event deferred at journal budget: coverage is incomplete", "sequence", event.Seq)
		case err != nil:
			return fmt.Errorf("checking certificates at cut sequence %d: %w", event.Seq, err)
		default:
			if o.journal.rolling != nil {
				scan.dirty = true
				break
			}
			if err := o.journal.db.Write(scan.cursorKey, event.Seq); err != nil {
				return err
			}
		}
		scan.after = event.Seq
	}
	return o.retryCertificateEvents(ctx, scan)
}

// Retry a bounded, rotating page of deferred events after the new events. One
// oversized event cannot block another, either during the initial scan or retry.
func (o *Observer) retryCertificateEvents(ctx context.Context, scan *certificateScan) error {
	if scan.retryAfter == math.MaxUint64 {
		scan.retryAfter = 0
	}
	seqs, err := o.journal.pendingEvents(scan)
	if err != nil {
		return err
	}
	if len(seqs) == 0 {
		scan.retryAfter = 0
		return nil
	}
	for _, seq := range seqs {
		if err := ctx.Err(); err != nil {
			return err
		}
		scan.retryAfter = seq
		events, err := o.cuts.CutCertificateEvents(seq-1, 1)
		if err != nil {
			return err
		}
		if len(events) == 0 || events[0].Seq != seq {
			return fmt.Errorf("pending evidence certificate event %d is unavailable", seq)
		}
		switch err := o.checkCertificateEvent(ctx, events[0]); {
		case err == ErrBudget:
			// The original refusal is already durable. Leave this event queued.
		case err != nil:
			return err
		default:
			if err := o.journal.deletePending(scan.pendingKey(seq)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *Observer) checkCertificateEvent(ctx context.Context, event storage.CutCertificateEvent) error {
	var deferred error
	for _, qc := range event.Cut.Cut.Certificates() {
		switch err := o.checkCertificate(ctx, qc); {
		case err == ErrBudget:
			deferred = err
		case err != nil:
			return err
		}
	}
	return deferred
}

func (o *Observer) checkCertificate(ctx context.Context, qc *types.QuorumCert) error {
	if qc == nil || qc.Scheme != votesig.SchemeDomainBound {
		return nil
	}
	var deferred error
	for _, author := range slices.Sorted(maps.Keys(qc.Signatures)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		v, err := Reconstruct(qc, author, o.tbs)
		if err != nil {
			return err
		}
		if !o.inRange(v.Round) {
			continue
		}
		held, err := o.held(v.Slot())
		if err != nil {
			return err
		}
		if held != nil && held.Paired() {
			continue
		}
		var other *Observation
		if held != nil && held.First.Digest() != v.S.Digest() {
			other = &Observation{Author: held.Author, Key: held.Key, Epoch: held.Epoch, Round: held.Round, S: held.First}
		} else {
			other, err = o.conflictingCertificate(v)
			if err != nil {
				return err
			}
		}
		if other != nil {
			res, err := o.journal.recordWithCertificate(other, v, false)
			if err == ErrBudget {
				deferred = err
				continue
			}
			if err != nil {
				return err
			}
			if res == Paired {
				delete(o.pending, v.Slot())
				o.log.WarnContext(ctx, "two different signed statements of one slot", "author", author, "epoch", v.Epoch, "round", v.Round)
			}
		}
	}
	return deferred
}

// Keep the recovery boundary around journal access only. Certificate
// verification and reads of the consensus store remain outside it.
func (j *Journal) readCursor(key []byte, after *uint64) (found bool, err error) {
	if j.rolling != nil {
		defer j.recoverStore(&err)
	}
	return j.db.Read(key, after)
}

func (j *Journal) deletePending(key []byte) (err error) {
	if j.rolling != nil {
		defer j.recoverStore(&err)
	}
	return j.db.Delete(key)
}

func (j *Journal) pendingEvents(scan *certificateScan) (seqs []uint64, err error) {
	if j.rolling != nil {
		defer j.recoverStore(&err)
	}
	it := j.db.Find(scan.pendingKey(scan.retryAfter + 1))
	for ; it.Valid() && len(seqs) < cutBatch; it.Next() {
		key := it.Key()
		if !bytes.HasPrefix(key, scan.pendingPrefix) {
			break
		}
		if len(key) != len(scan.pendingPrefix)+8 {
			_ = it.Close()
			return nil, errors.New("invalid pending evidence certificate event key")
		}
		seq := binary.BigEndian.Uint64(key[len(scan.pendingPrefix):])
		if seq == 0 {
			_ = it.Close()
			return nil, errors.New("invalid pending evidence certificate event sequence")
		}
		seqs = append(seqs, seq)
	}
	if err := it.Close(); err != nil {
		return nil, err
	}
	return seqs, nil
}
