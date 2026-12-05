package rootevidence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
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
	VisitCutCertificateRefs(uint64, uint64, string, func(storage.CutCertificateRef, *types.QuorumCert) bool) error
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
	cursorKey    []byte
	after        uint64
	backfill     bool
	compactAfter uint64
	compactDone  bool
}

func (o *Observer) scanCertificates(ctx context.Context, scan *certificateScan) error {
	if scan.cursorKey == nil {
		id, err := o.cuts.CutCertificateSource()
		if err != nil {
			return err
		}
		key := append([]byte("cert/cursor/"), id[:]...)
		if _, err = o.journal.db.Read(key, &scan.after); err != nil {
			return err
		}
		scan.cursorKey = key
	}
	if scan.backfill {
		more, err := o.cuts.BackfillCutCertificates()
		if err != nil {
			return err
		}
		scan.backfill = more
	}
	const cutBatch = 8
	events, err := o.cuts.CutCertificateEvents(scan.after, cutBatch)
	if err != nil {
		return err
	}
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		for i, qc := range event.Cut.Cut.Certificates() {
			if err := o.checkCertificate(ctx, qc, storage.CutCertificateRef{Cut: event.Cut.Key, Index: uint8(i)}); err != nil {
				return fmt.Errorf("checking certificates at cut sequence %d: %w", event.Seq, err)
			}
		}
		if err := o.journal.db.Write(scan.cursorKey, event.Seq); err != nil {
			return err
		}
		scan.after = event.Seq
	}
	if o.journal.compacting && !scan.backfill && !scan.compactDone {
		return o.compactPrevious(ctx, scan)
	}
	return nil
}

func (o *Observer) compactPrevious(ctx context.Context, scan *certificateScan) error {
	page, err := o.journal.Export(scan.compactAfter, 16)
	if err != nil {
		return err
	}
	for _, record := range page.Records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !record.Paired() {
			v := &Observation{Author: record.Author, Key: record.Key, Epoch: record.Epoch, Round: record.Round, S: record.First}
			if err := o.compactReceived(v); err != nil {
				return err
			}
		}
	}
	scan.compactAfter, scan.compactDone = page.NextSeq, !page.More
	return nil
}

func (o *Observer) checkCertificate(ctx context.Context, qc *types.QuorumCert, ref storage.CutCertificateRef) error {
	if qc == nil || qc.Scheme != votesig.SchemeDomainBound {
		return nil
	}
	for _, author := range slices.Sorted(maps.Keys(qc.Signatures)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		v, err := Reconstruct(qc, author, o.tbs)
		if err != nil {
			return err
		}
		held, err := o.journal.Get(v.Slot())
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
			if err != nil {
				return err
			}
			if res == Paired {
				o.log.WarnContext(ctx, "two different signed statements of one slot", "author", author, "epoch", v.Epoch, "round", v.Round)
			}
		} else if held != nil && o.journal.compacting {
			if err := o.compactAt(v, ref); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *Observer) compactAt(v *Observation, ref storage.CutCertificateRef) error {
	cfg, err := o.tbs.SigningConfig(v.Epoch)
	if err != nil {
		return err
	}
	return o.journal.compact(v, ref, cfg)
}

func (o *Observer) compactReceived(v *Observation) error {
	var ref storage.CutCertificateRef
	var exact bool
	err := o.cuts.VisitCutCertificateRefs(v.Epoch, v.Round, v.Author, func(candidate storage.CutCertificateRef, qc *types.QuorumCert) bool {
		rebuilt, err := Reconstruct(qc, v.Author, o.tbs)
		if err == nil && v.SameEvidence(rebuilt) {
			ref, exact = candidate, true
		}
		return !exact
	})
	if err != nil || !exact {
		return err
	}
	return o.compactAt(v, ref)
}
