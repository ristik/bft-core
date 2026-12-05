package archivewiring

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

const (
	archiveAuditBudget = 500 * time.Millisecond
	archiveAuditBatch  = 8
	archiveAuditLimit  = 64 // bound local reads as well as network time
	archiveAuditExtra  = archiveAuditBudget / 2
)

func (w *FrontierWorker) runAudit(parent context.Context, replicas replicaReader) {
	ctx, cancel := context.WithTimeout(parent, archiveAuditBudget)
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
	if saveErr == nil {
		reader.repairExtraCopies(ctx, repairs)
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
	for checked < end {
		if err := ctx.Err(); err != nil {
			return checked, repairs, err
		}
		pageSize := int(min(end-checked, archiveAuditBatch))
		if checked+1 == w.auditRetryHeight {
			// An incomplete position gets the full remaining budget on its next pass.
			pageSize = 1
		}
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
				return checked, repairs, fmt.Errorf("checking archive height %d: %w", r.Height, errors.Join(err, ctx.Err()))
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
	check   bool // the exact read was canceled after two other holders answered
}

// auditCopies reads the holders in parallel so a stalled acknowledger cannot monopolize
// the pass. It repairs up to two copies now and returns optional repairs for later.
func (rdr replicaReader) auditCopies(ctx context.Context, binding CertifiedBinding, r frontier.Record,
	readable []peer.ID, down map[peer.ID]bool, cache *ReadBackCache) ([]auditRepair, error) {
	want := r.Acks[0].ManifestDigest
	rec, _ := rdr.store.GetExact(r.Subject, want)
	restoreLocal := rec == nil
	type readResult struct {
		id       peer.ID
		record   *archive.Record
		canceled bool
	}
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan readResult, len(readable))
	var copies, pending int
	held := make(map[peer.ID]bool, len(readable))
	canceled := make(map[peer.ID]bool)
	if !restoreLocal {
		for _, id := range readable {
			if cache.holds(id, r.Subject, want) {
				held[id] = true
				copies++
			}
		}
	}
	for _, id := range readable {
		if down[id] || held[id] || copies >= replicaCopies {
			continue
		}
		pending++
		go func() {
			got, _ := readReplica(readCtx, rdr.host, id, r.Subject, want, rdr.limits)
			results <- readResult{id: id, record: got, canceled: errors.Is(readCtx.Err(), context.Canceled)}
		}()
	}
	for range pending {
		got := <-results
		if got.record != nil {
			held[got.id] = true
			copies++
			if rec == nil {
				rec = got.record
			}
			if copies == replicaCopies {
				cancel() // the two exact readbacks are sufficient
			}
		} else if got.canceled {
			canceled[got.id] = true
		}
	}
	if rec == nil {
		return nil, frontier.ErrUnavailable
	}
	digest, err := archive.ManifestDigest(r.Subject, rec)
	if err != nil || digest != want || binding.VerifyCertified(r, rec) != nil {
		return nil, frontier.ErrInvalid
	}
	if restoreLocal {
		if err := putExact(rdr.store, r.Subject, rec); err != nil {
			return nil, err
		}
	}
	var extra []auditRepair
	for _, id := range rdr.replicas {
		if held[id] || down[id] {
			continue
		}
		if copies >= replicaCopies {
			extra = append(extra, auditRepair{id, r, canceled[id]})
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, archiveAuditBudget/2)
		err := PutAndReadBack(attempt, rdr.host, id, r.Subject, rec, rdr.limits)
		cancel()
		if err == nil {
			copies++
		} else {
			down[id] = true
		}
	}
	if copies < replicaCopies {
		return nil, frontier.ErrUnavailable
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
