package archivewiring

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

const (
	archiveAuditBudget      = 500 * time.Millisecond
	archiveAuditRetryBudget = frontierInterval // one frontier interval for one incomplete height
	archiveAuditBatch       = 8
	archiveAuditLimit       = 64 // bound local reads as well as network time
	archiveAuditExtra       = archiveAuditBudget / 2
)

func (w *FrontierWorker) runAudit(parent context.Context, replicas replicaReader) {
	budget := archiveAuditBudget
	if w.auditRetryHeight != 0 {
		budget = archiveAuditRetryBudget
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	err := w.audit(ctx, replicas, new(ReadBackCache))
	if w.Log == nil || parent.Err() != nil {
		return
	}
	now := time.Now()
	if now.Sub(w.lastAuditLog) < time.Minute {
		return
	}
	w.lastAuditLog = now
	if err != nil {
		w.Log.WarnContext(parent, "archive audit waiting", "err", err)
	}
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
	state, err := readArchiveAuditFresh(ctx, w.Journal, f, w.Context, w.Limits, time.Now())
	if err != nil || state.End == 0 {
		return err
	}
	checked, repairs, checkErr := w.auditRecords(ctx, reader, readBacks, state)
	w.auditRetryHeight = 0
	if checked < state.End && checkErr != nil {
		w.auditRetryHeight = checked + 1
	}
	// Make the verified prefix durable even if the remaining checks ran out of time.
	saveErr := w.Journal.SaveArchiveAudit(state, checked, time.Now())
	if saveErr == nil && len(repairs) != 0 {
		backfillCtx, stop := context.WithTimeout(ctx, archiveAuditBudget)
		defer stop()
		reader.repairExtraCopies(backfillCtx, repairs)
	}
	return errors.Join(checkErr, saveErr)
}

func (w *FrontierWorker) auditRecords(ctx context.Context, reader replicaReader, readBacks *ReadBackCache,
	state configuredprogress.ArchiveAuditProgress) (uint64, []auditRepair, error) {
	readable := reader.readable()
	binding := CertifiedBinding{Context: w.Context, Subject: w.Subject}
	down := make(map[peer.ID]bool)
	var repairs []auditRepair
	checked, end := state.Through, state.Through+min(state.End-state.Through, archiveAuditLimit)
	if checked < end && checked+1 == w.auditRetryHeight {
		// Give the incomplete height the retry budget without prefetching or starting later heights.
		end = checked + 1
	}
	for checked < end {
		if err := ctx.Err(); err != nil {
			return checked, repairs, err
		}
		pageSize := int(min(end-checked, archiveAuditBatch))
		page, err := w.Journal.LoadCoverage(ctx, w.Context, w.Limits, checked, pageSize)
		if err != nil || len(page) == 0 {
			return checked, repairs, err
		}
		if readBacks != nil && len(page) > 1 {
			// Use part of the audit budget for prefetch. A slow or old peer and a
			// different representation still leave time for exact single reads.
			batchCtx, cancel := context.WithTimeout(ctx, archiveAuditBudget/3)
			blocks := make([][32]byte, 0, len(page))
			for _, r := range page {
				blocks = append(blocks, r.Subject.BlockHash)
			}
			var available []peer.ID
			for _, id := range readable {
				if !down[id] {
					available = append(available, id)
				}
			}
			readBackRun(batchCtx, readBacks, reader.host, available, w.Subject, blocks, [32]byte{}, reader.limits)
			cancel()
		}
		for _, r := range page {
			if err := ctx.Err(); err != nil {
				return checked, repairs, err
			}
			extra, err := reader.auditCopies(ctx, binding, r, readable, down, readBacks)
			if err != nil {
				return checked, repairs, fmt.Errorf("checking archive height %d: %w", r.Height, err)
			}
			repairs = append(repairs, extra...)
			checked = r.Height
			if deadline, ok := ctx.Deadline(); ok && len(repairs) > 0 && time.Until(deadline) <= archiveAuditExtra {
				return checked, repairs, nil // save the verified prefix before using the tail for backfill
			}
		}
	}
	return checked, repairs, nil
}

type auditRepair struct {
	replica peer.ID
	promise frontier.Record
	check   bool // a read or repair was still outstanding when the required copies were verified
}

// auditCopies reads the holders in parallel so a stalled acknowledger cannot monopolize
// the pass. It repairs up to two copies now and returns optional repairs for later.
func (rdr replicaReader) auditCopies(ctx context.Context, binding CertifiedBinding, r frontier.Record,
	readable []peer.ID, down map[peer.ID]bool, cache *ReadBackCache) ([]auditRepair, error) {
	want := r.Acks[0].ManifestDigest
	rec, _ := rdr.store.GetExact(r.Subject, want)
	type result struct {
		id     peer.ID
		record *archive.Record // a successful read or a repair with exact readback
		repair bool
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Each peer has at most one outstanding operation, so canceled senders can exit.
	results := make(chan result, len(readable))
	held := make(map[peer.ID]bool, len(readable))
	reading := make(map[peer.ID]bool, len(readable))
	repairing := make(map[peer.ID]bool)
	if rec != nil {
		for _, id := range readable {
			if cache.holds(id, r.Subject, want) {
				held[id] = true
			}
		}
	}
	for _, id := range readable {
		if down[id] || held[id] || len(held) >= replicaCopies {
			continue
		}
		reading[id] = true
		go func() {
			got, _ := readReplica(workCtx, rdr.host, id, r.Subject, want, rdr.limits)
			results <- result{id: id, record: got}
		}()
	}
	// GetExact and readReplica both verify the manifest digest. Authenticate
	// the source before any repair can publish its bytes.
	if rec != nil && binding.VerifyCertified(r, rec) != nil {
		return nil, frontier.ErrInvalid
	}
	var missing []peer.ID
	for len(held) < replicaCopies && len(reading)+len(repairing) > 0 {
		var got result
		select {
		case got = <-results:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if got.repair {
			delete(repairing, got.id)
			if got.record == nil {
				down[got.id] = true
			}
		} else {
			delete(reading, got.id)
			if got.record == nil && slices.Contains(rdr.replicas, got.id) {
				missing = append(missing, got.id)
			}
		}
		if got.record != nil {
			held[got.id] = true
			if rec == nil {
				if binding.VerifyCertified(r, got.record) != nil {
					return nil, frontier.ErrInvalid
				}
				if err := putExact(rdr.store, r.Subject, got.record); err != nil {
					return nil, err
				}
				rec = got.record
			}
		}
		if rec == nil || len(held) >= replicaCopies || ctx.Err() != nil {
			continue
		}
		// A failed exact read can be repaired while other reads are still outstanding.
		for _, id := range missing {
			repairing[id] = true
			go func(source *archive.Record) {
				if PutAndReadBack(workCtx, rdr.host, id, r.Subject, source, rdr.limits) != nil {
					source = nil
				}
				results <- result{id: id, record: source, repair: true}
			}(rec)
		}
		missing = missing[:0]
	}
	if len(held) < replicaCopies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Stream deadlines can fire before the context timer signals this goroutine.
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return nil, context.DeadlineExceeded
		}
		return nil, frontier.ErrUnavailable
	}
	cancel()
	var extra []auditRepair
	for _, id := range rdr.replicas {
		if !held[id] && !down[id] {
			extra = append(extra, auditRepair{id, r, reading[id] || repairing[id]})
		}
	}
	return extra, nil
}

func (rdr replicaReader) repairExtraCopies(ctx context.Context, repairs []auditRepair) {
	down := make(map[peer.ID]bool)
	for _, repair := range repairs {
		if ctx.Err() != nil {
			return
		}
		if down[repair.replica] {
			continue
		}
		r := repair.promise
		if repair.check {
			if _, err := readReplica(ctx, rdr.host, repair.replica, r.Subject, r.Acks[0].ManifestDigest, rdr.limits); err == nil {
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		rec, err := rdr.store.GetExact(r.Subject, r.Acks[0].ManifestDigest)
		if err != nil {
			continue
		}
		err = PutAndReadBack(ctx, rdr.host, repair.replica, r.Subject, rec, rdr.limits)
		down[repair.replica] = err != nil
	}
}

type ArchiveAuditStatus struct {
	OldestUncheckedHeight     uint64  `json:"oldestUncheckedHeight"`
	OldestUncheckedAgeSeconds *uint64 `json:"oldestUncheckedAgeSeconds"` // nil until the record has a successful audit
	TrackingAgeSeconds        uint64  `json:"trackingAgeSeconds"`
	Error                     string  `json:"error,omitempty"`
}

func readArchiveAuditFresh(ctx context.Context, journal *configuredprogress.Store, f configuredprogress.FrontierSnapshot,
	journalContext configuredprogress.Context, limits configuredprogress.JournalLimits, now time.Time) (configuredprogress.ArchiveAuditProgress, error) {
	state, err := journal.ReadArchiveAudit(f, now)
	if !errors.Is(err, configuredprogress.ErrArchiveAuditAhead) {
		return state, err
	}
	fresh, loadErr := journal.LoadFrontier(ctx, journalContext, limits)
	if loadErr != nil {
		return state, errors.Join(err, loadErr)
	}
	return journal.ReadArchiveAudit(fresh, now)
}

func archiveAuditStatus(ctx context.Context, journal *configuredprogress.Store, f configuredprogress.FrontierSnapshot,
	journalContext configuredprogress.Context, limits configuredprogress.JournalLimits, now time.Time) (*ArchiveAuditStatus, error) {
	state, err := readArchiveAuditFresh(ctx, journal, f, journalContext, limits, now)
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
	return archiveAuditStatus(ctx, w.Journal, f, w.Context, w.Limits, now)
}
