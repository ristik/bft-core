package archivewiring

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

const (
	archiveAuditBudget = 500 * time.Millisecond
	archiveAuditBatch  = 8
	archiveAuditLimit  = 64 // bound local reads as well as network time
)

func (w *FrontierWorker) runAudit(parent context.Context, replicas replicaReader) {
	ctx, cancel := context.WithTimeout(parent, archiveAuditBudget)
	defer cancel()
	err := w.audit(ctx, replicas, new(ReadBackCache))
	if w.Log == nil || parent.Err() != nil {
		return
	}
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		w.Log.WarnContext(parent, "archive audit waiting", "err", err)
	}
	now := time.Now()
	if now.Sub(w.lastAuditLog) < time.Minute {
		return
	}
	w.lastAuditLog = now
	statusCtx, stopStatus := context.WithTimeout(parent, 100*time.Millisecond)
	defer stopStatus()
	status, err := w.archiveAuditStatus(statusCtx, now)
	if status != nil && err == nil {
		var age any
		if status.OldestUncheckedAgeSeconds != nil {
			age = *status.OldestUncheckedAgeSeconds
		}
		w.Log.InfoContext(parent, "archive audit progress", "oldestUncheckedHeight", status.OldestUncheckedHeight,
			"oldestUncheckedAgeSeconds", age, "trackingAgeSeconds", status.TrackingAgeSeconds)
	}
}

func (w *FrontierWorker) audit(ctx context.Context, reader replicaReader, readBacks *ReadBackCache) error {
	if reader.host == nil {
		return nil
	}
	f, err := w.Journal.LoadFrontier(ctx, w.Context, w.Limits)
	if err != nil {
		return err
	}
	state, err := w.Journal.ReadArchiveAudit(f, time.Now())
	if err != nil || state.End == 0 {
		return err
	}
	checked, checkErr := w.auditRecords(ctx, reader, readBacks, state)
	// Make the verified prefix durable even if the remaining checks ran out of time.
	return errors.Join(checkErr, w.Journal.SaveArchiveAudit(state, checked, time.Now()))
}

func (w *FrontierWorker) auditRecords(ctx context.Context, reader replicaReader, readBacks *ReadBackCache,
	state configuredprogress.ArchiveAuditProgress) (uint64, error) {
	readable := reader.readable()
	availability := ReplicaAvailability{Context: ctx, Host: reader.host, Replicas: readable, Limits: reader.limits, ReadBacks: readBacks}
	binding := CertifiedBinding{Context: w.Context, Subject: w.Subject}
	down := make(map[peer.ID]bool)
	checked, end := state.Through, state.Through+min(state.End-state.Through, archiveAuditLimit)
	for checked < end {
		if err := ctx.Err(); err != nil {
			return checked, err
		}
		page, err := w.Journal.LoadCoverage(ctx, w.Context, w.Limits, checked, int(min(end-checked, archiveAuditBatch)))
		if err != nil || len(page) == 0 {
			return checked, err
		}
		if readBacks != nil && len(page) > 1 {
			// Use part of the audit budget for prefetch. A slow or old peer and a
			// different representation still leave time for exact single reads.
			batchCtx, cancel := context.WithTimeout(ctx, archiveAuditBudget/3)
			blocks := make([][32]byte, 0, len(page))
			for _, r := range page {
				blocks = append(blocks, r.Subject.BlockHash)
			}
			readBackRun(batchCtx, readBacks, reader.host, readable, w.Subject, blocks, [32]byte{}, reader.limits)
			cancel()
		}
		for _, r := range page {
			if err := ctx.Err(); err != nil {
				return checked, err
			}
			rec, err := reader.promisedMaterial(ctx, binding, r)
			if err != nil {
				return checked, fmt.Errorf("checking archive height %d: %w", r.Height, errors.Join(err, ctx.Err()))
			}
			if reader.ensureCopies(ctx, availability, down, r, rec, true) < replicaCopies {
				return checked, fmt.Errorf("checking archive height %d: %w", r.Height, errors.Join(frontier.ErrUnavailable, ctx.Err()))
			}
			checked = r.Height
		}
	}
	return checked, nil
}

type ArchiveAuditStatus struct {
	OldestUncheckedHeight     uint64  `json:"oldestUncheckedHeight"`
	OldestUncheckedAgeSeconds *uint64 `json:"oldestUncheckedAgeSeconds"` // nil until the record has a successful audit
	TrackingAgeSeconds        uint64  `json:"trackingAgeSeconds"`
	Error                     string  `json:"error,omitempty"`
}

func archiveAuditStatus(journal *configuredprogress.Store, f configuredprogress.FrontierSnapshot, now time.Time) (*ArchiveAuditStatus, error) {
	state, err := journal.ReadArchiveAudit(f, now)
	if err != nil || state.End == 0 {
		return nil, err
	}
	out := ArchiveAuditStatus{OldestUncheckedHeight: state.Through + 1,
		TrackingAgeSeconds: uint64(max(0, now.Sub(state.TrackingSince)) / time.Second)}
	if !state.NextVerifiedAt.IsZero() {
		age := uint64(max(0, now.Sub(state.NextVerifiedAt)) / time.Second)
		out.OldestUncheckedAgeSeconds = &age
	}
	return &out, nil
}

func (w *FrontierWorker) archiveAuditStatus(ctx context.Context, now time.Time) (*ArchiveAuditStatus, error) {
	f, err := w.Journal.LoadFrontier(ctx, w.Context, w.Limits)
	if err != nil {
		return nil, err
	}
	return archiveAuditStatus(w.Journal, f, now)
}
