package archivewiring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"go.opentelemetry.io/otel/metric"
)

var ErrConfig = errors.New("archive wiring: invalid replica configuration")

// replicaCopies is the number of verified remote copies that makes a block durably archived (archivepolicy.K). A third replica is
// published to as well, but never required.
const replicaCopies = 2

// ackSet is the set of replicas (by index into Replicas) holding a verified copy.
type ackSet uint8

func (a ackSet) count() int {
	n := 0
	for ; a != 0; a &= a - 1 {
		n++
	}
	return n
}

// validSources reports whether r is a usable list of archive sources to read from: two or more distinct, non-empty peer IDs. Reading is
// not the durability policy: a policy's replicas plus the retained holders of earlier policies may be any number (successive unfinished
// migrations keep every holder), and a restore tries them in order, so no source that may hold the needed history is dropped.
func validSources(r []peer.ID) bool {
	if len(r) < replicaCopies {
		return false
	}
	for i, id := range r {
		if id == "" || slices.Contains(r[:i], id) {
			return false
		}
	}
	return true
}

// validReplicas reports whether r is a usable replica list: two or three distinct, non-empty peer IDs.
func validReplicas(r []peer.ID) bool {
	if len(r) < replicaCopies || len(r) > 3 {
		return false
	}
	for i, id := range r {
		if id == "" {
			return false
		}
		for _, other := range r[:i] {
			if other == id {
				return false
			}
		}
	}
	return true
}

type Publisher struct {
	Journal        *configuredprogress.Store
	Context        configuredprogress.Context
	JournalLimits  configuredprogress.JournalLimits
	Archive        *archive.Store
	Subject        archive.Context
	Host           shardnode.EvidenceHost
	Replicas       []peer.ID
	Limits         Limits
	Log            *slog.Logger
	Metrics        *Metrics
	BundleVerifier BundleVerifier
	ReceiptSource  ReceiptSource
	// Policy, when set, is the versioned replica policy Replicas follows (bft-core#1030): on a switch the per-replica loops stop, the
	// acknowledgements of replicas that stay are kept, and loops for the new set start. Retained holders of earlier policies are not
	// published to.
	Policy *ReplicaPolicy
	// Serves, when set, withholds a record from the replicas as the node's archive server withholds it from readers (BaseServing): a copy on
	// a replica would be served there without this node's rule. The record is offered again in every pass.
	Serves func(archive.Request, *archive.Record) bool

	mu              sync.Mutex
	ack             map[[32]byte]ackSet
	bundleAck       map[uint64]uint8
	bundleConflict  map[uint64]uint8 // per epoch, the replicas that refused our bundle as semantically different: never retried
	cursor          int
	localOK         map[[32]byte]struct{} // blocks whose local archive record this process has already written or verified
	replicaCursor   []int                 // one per replica, sized in Run
	status          Status
	replicaProgress []ReplicaProgress
	hasArchiveWork  bool
	warned          map[string]time.Time // last WARN per message and error, see warnThrottled
}

// ReceiptSource is the execution RPC boundary used only while capturing an
// archive record. Extraction and verification never depend on it.
type ReceiptSource interface {
	GetBlockReceipts(context.Context, [32]byte) ([][]byte, error)
}

func (p *Publisher) fromJournal(ctx context.Context, e configuredprogress.JournalEntry) (archive.Request, *archive.Record, error) {
	q, rec, err := FromJournal(ctx, p.Context, p.Subject, nil, e)
	if err != nil {
		return q, nil, err
	}
	rec, err = p.withReceipts(ctx, q, rec)
	return q, rec, err
}

func (p *Publisher) withReceipts(ctx context.Context, q archive.Request, rec *archive.Record) (*archive.Record, error) {
	var envelopes [][]byte
	var err error
	if p.ReceiptSource != nil {
		envelopes, err = captureBlockReceipts(ctx, p.ReceiptSource, q.BlockHash)
	} else {
		var body gethtypes.Body
		if rlp.DecodeBytes(rec.Body, &body) != nil || len(body.Transactions) != 0 {
			return nil, archive.ErrUnavailable
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: capturing certified block receipts: %w", archive.ErrUnavailable, err)
	}
	return WithReceiptList(rec, envelopes)
}

// Receipt RPC visibility can lag certification briefly while the execution
// client commits the canonical block. Retry only explicitly temporary null
// responses, with a bound so malformed receipts or a stuck node stay loud.
func captureBlockReceipts(ctx context.Context, source ReceiptSource, hash [32]byte) ([][]byte, error) {
	const retryBound = 5 * time.Second
	const retryInterval = 100 * time.Millisecond
	retryCtx, cancel := context.WithTimeout(ctx, retryBound)
	defer cancel()
	var lastRetryable error
	for {
		envelopes, err := source.GetBlockReceipts(retryCtx, hash)
		if err == nil {
			return envelopes, nil
		}
		if retryCtx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if lastRetryable != nil {
				return nil, lastRetryable
			}
			return nil, err
		}
		var retryable interface{ Temporary() bool }
		if !errors.As(err, &retryable) || !retryable.Temporary() {
			return nil, err
		}
		lastRetryable = err
		ticker := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			ticker.Stop()
			return nil, ctx.Err()
		case <-retryCtx.Done():
			ticker.Stop()
			return nil, lastRetryable
		case <-ticker.C:
		}
	}
}

type Status struct{ Pending, Acknowledged, Lagging int64 }

// ReplicaProgress is process-local transfer diagnostics. Durable acknowledgements
// are read from the journal frontier and remain the authority for pruning.
type ReplicaProgress struct {
	Replica                string `json:"replica"`
	LastAcknowledgedHeight uint64 `json:"lastAcknowledgedHeight"`
	Error                  string `json:"error,omitempty"`
}

// Snapshot is diagnostic only. Durable availability is re-established through
// verified read-back after restart; this in-memory count never licenses prune.
func (p *Publisher) Snapshot() Status { p.mu.Lock(); defer p.mu.Unlock(); return p.status }

// variableText matches the parts of an error text that change between retries of the same failure (heights, hashes, durations).
var variableText = regexp.MustCompile(`0x[0-9a-fA-F]+|[0-9a-fA-F]{16,}|[0-9]+`)

// warnThrottled logs a recurring wait at WARN the first time and again after a minute, and at DEBUG in between: a stopped replica is
// retried every two seconds and must not bury the log. A different failure (the error text with numbers and hashes removed) is a new message and logs at WARN at once.
func (p *Publisher) warnThrottled(ctx context.Context, msg string, err error, attrs ...any) {
	key := msg + "\x00" + fmt.Sprint(attrs...) + "\x00" + variableText.ReplaceAllString(err.Error(), "#")
	p.mu.Lock()
	if p.warned == nil {
		p.warned = make(map[string]time.Time)
	}
	last, seen := p.warned[key]
	quiet := seen && time.Since(last) < time.Minute
	if !quiet {
		if len(p.warned) > 64 {
			clear(p.warned) // bounded: error texts can vary without end
		}
		p.warned[key] = time.Now()
	}
	p.mu.Unlock()
	if quiet {
		p.Log.DebugContext(ctx, msg, append(attrs, "err", err)...)
		return
	}
	p.Log.WarnContext(ctx, msg, append(attrs, "err", err)...)
}

// sizeState sizes the per-replica state to Replicas. The caller holds p.mu.
func (p *Publisher) sizeState() {
	if len(p.replicaCursor) != len(p.Replicas) {
		p.replicaCursor = make([]int, len(p.Replicas))
		p.replicaProgress = make([]ReplicaProgress, len(p.Replicas))
	}
}

// ReplicaProgress returns a copy of the latest per-peer transfer diagnostics.
func (p *Publisher) ReplicaProgress() []ReplicaProgress {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sizeState()
	return append([]ReplicaProgress(nil), p.replicaProgress...)
}

// UnverifiedReplicas counts current-policy replicas without a successful publication read-back in this process, or with a
// subsequent failure. It is zero before the publisher sees any certified history. The frontier independently verifies pruning.
func (p *Publisher) UnverifiedReplicas() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hasArchiveWork {
		return 0
	}
	p.sizeState()
	count := 0
	for _, progress := range p.replicaProgress {
		if progress.LastAcknowledgedHeight == 0 || progress.Error != "" {
			count++
		}
	}
	return count
}

// Validate checks the complete static policy before the node starts.
func (p *Publisher) Validate() error {
	if p.Journal == nil || p.Archive == nil || p.Host == nil || !validReplicas(p.Replicas) || !p.Limits.valid() {
		return ErrConfig
	}
	var q archive.Request
	q.Context = p.Subject
	q.BlockHash[0] = 1
	if _, err := archive.EncodeRequest(q); err != nil {
		return fmt.Errorf("%w: %v", ErrConfig, err)
	}
	return nil
}

// Run uses the journal as its durable pending queue. Scans and transfers run
// outside the certification path. One pass processes at most four records and
// rotates its starting point so a failed replica cannot starve later records.
func (p *Publisher) Run(ctx context.Context) error {
	var changed <-chan struct{}
	if p.Policy != nil {
		changed = p.Policy.Changed()
		snap := p.Policy.Snapshot()
		p.mu.Lock()
		p.Replicas = snap.Replicas
		p.mu.Unlock()
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Log == nil {
		p.Log = slog.New(slog.DiscardHandler)
	}
	p.mu.Lock()
	if p.ack == nil {
		p.ack = make(map[[32]byte]ackSet)
	}
	if p.bundleAck == nil {
		p.bundleAck = make(map[uint64]uint8)
	}
	p.sizeState()
	p.mu.Unlock()
	start := func() func() {
		replicaCtx, cancel := context.WithCancel(ctx)
		var workers sync.WaitGroup
		for i := range p.Replicas {
			workers.Add(1)
			go func(index int) {
				defer workers.Done()
				p.replicaLoop(replicaCtx, index)
			}(i)
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				if err := p.publishBundles(replicaCtx); err != nil && replicaCtx.Err() == nil {
					p.warnThrottled(replicaCtx, "handoff bundle replication waiting", err)
				}
				select {
				case <-replicaCtx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		return func() { cancel(); workers.Wait() }
	}
	stop := start()
	defer func() { stop() }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if err := p.pass(ctx); err != nil && ctx.Err() == nil {
			p.warnThrottled(ctx, "archive publication waiting", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
			changed = p.Policy.Changed()
			snap := p.Policy.Snapshot()
			if !slices.Equal(snap.Replicas, p.Replicas) && validReplicas(snap.Replicas) {
				stop()
				p.switchReplicas(snap.Replicas)
				p.Log.InfoContext(ctx, "archive publisher follows the replica policy", "replicas", names(snap.Replicas), "version", snap.Version)
				stop = start()
			}
		case <-ticker.C:
		}
	}
}

// switchReplicas replaces the replica set while no replica loop runs. The volatile acknowledgements, bundle state and diagnostics of a
// replica that stays move to its new index; a new replica starts with none (everything still pending is published to it).
func (p *Publisher) switchReplicas(next []peer.ID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sizeState()
	old := p.Replicas
	to := make([]int, len(old))
	for i, id := range old {
		to[i] = slices.Index(next, id)
	}
	remap := func(bits uint8) uint8 {
		var out uint8
		for i := range old {
			if bits&(1<<i) != 0 && to[i] >= 0 {
				out |= 1 << to[i]
			}
		}
		return out
	}
	for k, v := range p.ack {
		p.ack[k] = ackSet(remap(uint8(v)))
	}
	for k, v := range p.bundleAck {
		p.bundleAck[k] = remap(v)
	}
	for k, v := range p.bundleConflict {
		p.bundleConflict[k] = remap(v)
	}
	cursor, progress := make([]int, len(next)), make([]ReplicaProgress, len(next))
	for j, id := range next {
		progress[j].Replica = id.String()
		if i := slices.Index(old, id); i >= 0 {
			cursor[j], progress[j] = p.replicaCursor[i], p.replicaProgress[i]
		}
	}
	p.Replicas, p.replicaCursor, p.replicaProgress = slices.Clone(next), cursor, progress
}

func (p *Publisher) publishBundles(ctx context.Context) error {
	if !canPublish(p.Host) {
		return nil
	}
	epochs, err := p.Archive.BundleEpochs(p.Subject)
	if err != nil {
		return err
	}
	var waiting error
	for _, epoch := range epochs {
		// A bundle every replica has acknowledged (or refused as conflicting) needs nothing more: it is not read and verified again
		// on every pass (bft-core#1018).
		p.mu.Lock()
		settled := len(p.Replicas) > 0 && p.bundleAck[epoch]|p.bundleConflict[epoch] == uint8(1<<len(p.Replicas)-1)
		p.mu.Unlock()
		if settled {
			continue
		}
		q := archive.BundleRequest{Context: p.Subject, Epoch: epoch}
		raw, err := p.Archive.GetBundle(q)
		if err != nil {
			return err
		}
		if p.BundleVerifier == nil {
			return ErrConfig
		}
		if err := p.BundleVerifier(ctx, q, raw); err != nil {
			return err
		}
		p.mu.Lock()
		bits := p.bundleAck[epoch] | p.bundleConflict[epoch]
		p.mu.Unlock()
		for i, id := range p.Replicas {
			if bits&(1<<i) != 0 {
				continue
			}
			if err := PutBundleAndReadBack(ctx, p.Host, id, q, raw, p.Limits, p.BundleVerifier); err != nil {
				if errors.Is(err, ErrArchiveReadOnly) {
					return waiting
				}
				if errors.Is(err, archive.ErrBundleConflict) {
					// The replica holds a verified bundle for this epoch that is semantically different from ours: two honest
					// bundles for one epoch cannot differ, so this is equivocation or a bug. Retrying cannot change it, and the
					// copy is never acknowledged, so record it once at ERROR and stop offering this bundle to this replica.
					log := p.Log
					if log == nil {
						log = slog.New(slog.DiscardHandler)
					}
					log.ErrorContext(ctx, "CONFLICTING HANDOFF BUNDLE: the replica refused our bundle as semantically different from the one it holds for this epoch; not retrying (equivocation or a bug)",
						"epoch", epoch, "replica", id.String(), "err", err)
					p.mu.Lock()
					if p.bundleConflict == nil {
						p.bundleConflict = make(map[uint64]uint8)
					}
					p.bundleConflict[epoch] |= 1 << i
					p.mu.Unlock()
					continue
				}
				waiting = errors.Join(waiting, fmt.Errorf("epoch %d replica %s: %w", epoch, id, err))
				continue
			}
			p.mu.Lock()
			p.bundleAck[epoch] |= 1 << i
			p.mu.Unlock()
		}
	}
	return waiting
}

func (p *Publisher) pass(ctx context.Context) error {
	image, err := p.Journal.LoadJournal(ctx, p.Context, p.JournalLimits)
	if err != nil {
		return err
	}
	entries := make([]configuredprogress.JournalEntry, 0, len(image.Candidates))
	for _, e := range image.Candidates {
		if e.Certified {
			entries = append(entries, e)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Candidate.Number < entries[j].Candidate.Number })
	var first error
	handle := func(e configuredprogress.JournalEntry, hash [32]byte) {
		q := archive.Request{Context: p.Subject, BlockHash: hash}
		_, expected, eerr := p.fromJournal(ctx, e)
		if eerr == nil {
			_, eerr = p.journalCopy(q, e, expected)
			if errors.Is(eerr, archive.ErrUnavailable) {
				eerr = putRepresentation(p.Archive, q, expected, e)
			}
		}
		if eerr != nil && first == nil {
			first = eerr
		}
		if eerr == nil {
			p.mu.Lock()
			if p.localOK == nil {
				p.localOK = make(map[[32]byte]struct{})
			}
			p.localOK[ackKey(e)] = struct{}{}
			p.mu.Unlock()
		}
	}
	// The records still to publish, lowest block first: the frontier prunes contiguously from its anchor, so the lowest block without a local
	// archive record is the one pruning waits for, and a restart empties the acknowledgements, which makes every journal block pending again.
	// A pass handles the lowest budget-1 of them that this process has not yet archived locally, and one more from the rotating cursor, so that a record that keeps failing cannot starve the
	// ones behind it. The budget grows with the journal's fill, because a journal that fills faster than it is published stops the node
	// (bft-core#843: after a rejoin the pass reached the block the frontier needed only after the journal was full).
	usage := JournalUsage{CandidatesUsed: len(image.Candidates), CandidatesCap: p.JournalLimits.Candidates, ObservationsUsed: len(image.Observations),
		ObservationsCap: p.JournalLimits.Observations, BytesUsed: image.Bytes, BytesCap: p.JournalLimits.Bytes}
	budget := publisherPassRecords
	if usage.Percent() >= publisherBusyPercent {
		budget = publisherBusyPassRecords
	}
	var pending []int
	for i, e := range entries {
		key := ackKey(e)
		p.mu.Lock()
		bits := p.ack[key]
		_, done := p.localOK[key]
		p.mu.Unlock()
		if bits.count() < replicaCopies && !done {
			pending = append(pending, i)
		}
	}
	chosen := make(map[int]bool, budget)
	for _, i := range pending {
		if len(chosen) >= budget-1 {
			break
		}
		chosen[i] = true
	}
	p.mu.Lock()
	start := p.cursor
	p.mu.Unlock()
	if len(entries) > 0 {
		for k := 0; k < len(entries) && len(chosen) < budget; k++ {
			index := (start + k) % len(entries)
			if chosen[index] {
				continue
			}
			p.mu.Lock()
			bits := p.ack[ackKey(entries[index])]
			p.mu.Unlock()
			if bits.count() >= replicaCopies {
				continue
			}
			chosen[index] = true
			p.mu.Lock()
			p.cursor = (index + 1) % len(entries)
			p.mu.Unlock()
			break
		}
	}
	for i, e := range entries {
		if !chosen[i] {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var hash [32]byte
		copy(hash[:], e.Candidate.Hash)
		handle(e, hash)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hasArchiveWork = p.hasArchiveWork || len(entries) > 0 || image.Frontier != nil && image.Frontier.Anchor != nil
	live := make(map[[32]byte]struct{}, len(entries))
	var status Status
	for _, e := range entries {
		h := ackKey(e)
		live[h] = struct{}{}
		switch n := p.ack[h].count(); {
		case n >= replicaCopies:
			status.Acknowledged++
		case n == 0:
			status.Pending++
		default:
			status.Lagging++
		}
	}
	for h := range p.ack {
		if _, ok := live[h]; !ok {
			delete(p.ack, h)
		}
	}
	for h := range p.localOK {
		if _, ok := live[h]; !ok {
			delete(p.localOK, h)
		}
	}
	p.status = status
	if p.Metrics != nil {
		p.Metrics.set(status)
	}
	return first
}

// publisherPassRecords is how many records one publication pass handles; the busy budget applies while the journal is at least
// publisherBusyPercent full.
const (
	replicaPassRecords       = 4
	replicaBusyPassRecords   = 16
	publisherPassRecords     = 4
	publisherBusyPassRecords = 16
	publisherBusyPercent     = 50
)

// ackKey is the key of the publisher's volatile per-block caches (acknowledgements, locally archived): the block hash, mixed with the selected manifest digest once the journal
// adopted another representation of the block (bft-core#876). An acknowledgement of the OTHER manifest, a transfer in flight when the selection committed, must not count for the
// selected one.
func ackKey(e configuredprogress.JournalEntry) [32]byte {
	var h [32]byte
	copy(h[:], e.Candidate.Hash)
	if e.Archive == nil {
		return h
	}
	return sha256.Sum256(append(h[:], e.Archive.NewDigest[:]...))
}

// localRepresentation is the receipt-complete record of the block's representation in the local archive: the selected one if the journal adopted another representation, the
// block's own otherwise. A selected representation that is missing is missing: there is no fallback to the other one.
func localRepresentation(store *archive.Store, q archive.Request, e configuredprogress.JournalEntry) (*archive.Record, error) {
	if e.Archive != nil {
		return store.GetExactReceiptComplete(q, e.Archive.NewDigest)
	}
	return store.GetReceiptComplete(q)
}

const restoreAdvice = "if this stays, restore this node into fresh paths with `ubft shard-node restore`, keeping the signing authority and its state"

// journalCopy is the local archive's copy of the record this journal gives for the block (expected). Usually it is the only copy. But a catch-up
// also stores the records it reads from other nodes, and those can carry another valid certificate of the same result, or the score pairs that
// this journal lacks. Such a record is no contradiction: the journal's own copy is then looked up next to it (ErrUnavailable until the publisher
// has stored it), and the frontier worker adopts the replicas' version by its usual rules. Any other difference is an error.
func journalCopy(store *archive.Store, binding CertifiedBinding, q archive.Request, e configuredprogress.JournalEntry, expected *archive.Record) (*archive.Record, error) {
	rec, err := localRepresentation(store, q, e)
	if err != nil || SameArchiveCore(q, rec, expected) {
		return rec, err
	}
	fail := func(err error) error {
		return fmt.Errorf("%w: the archived record of block %d is not a certified record of the block in the execution journal (%v); %s",
			ErrBinding, e.Candidate.Number, err, restoreAdvice)
	}
	if e.Archive != nil {
		return nil, fail(errors.New("it differs from the selected one"))
	}
	if !archive.HasReceiptList(expected) {
		envelopes, err := DecodeReceiptList(rec)
		if err != nil {
			return nil, fail(err)
		}
		if expected, err = WithReceiptList(expected, envelopes); err != nil {
			return nil, fail(err)
		}
	}
	if err := equivalentRepresentation(binding, e.Candidate.Number, e.Candidate.StateRoot, q, expected, rec); err != nil {
		return nil, fail(err)
	}
	digest, err := archive.ManifestDigest(q, expected)
	if err != nil {
		return nil, err
	}
	return store.GetExactReceiptComplete(q, digest)
}

// journalCopy also compares the receipts: the publisher reads them itself.
func (p *Publisher) journalCopy(q archive.Request, e configuredprogress.JournalEntry, expected *archive.Record) (*archive.Record, error) {
	rec, err := journalCopy(p.Archive, CertifiedBinding{Context: p.Context, Subject: p.Subject}, q, e, expected)
	if err != nil {
		return nil, err
	}
	if !sameManifest(q, rec, expected) {
		return nil, ErrBinding
	}
	return rec, nil
}

func sameManifest(q archive.Request, a, b *archive.Record) bool {
	x, errX := archive.ManifestDigest(q, a)
	y, errY := archive.ManifestDigest(q, b)
	return errX == nil && errY == nil && x == y
}

// putRepresentation stores the block's representation: a variant object when the journal selected another one (and only that one), the block's own
// record otherwise, next to a different valid record of the block if a catch-up stored one first.
func putRepresentation(store *archive.Store, q archive.Request, rec *archive.Record, e configuredprogress.JournalEntry) error {
	if e.Archive == nil {
		return putExact(store, q, rec)
	}
	digest, err := archive.ManifestDigest(q, rec)
	if err != nil {
		return err
	}
	if digest != e.Archive.NewDigest {
		return ErrBinding
	}
	return store.PutVariant(q, rec)
}

func certifiedEntries(image configuredprogress.JournalSnapshot) []configuredprogress.JournalEntry {
	entries := make([]configuredprogress.JournalEntry, 0, len(image.Candidates))
	for _, e := range image.Candidates {
		if e.Certified {
			entries = append(entries, e)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Candidate.Number < entries[j].Candidate.Number })
	return entries
}

// Each replica owns an independent bounded retry loop. A lost peer cannot
// consume the healthy peer's deadline or cursor.
func (p *Publisher) replicaLoop(ctx context.Context, index int) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		passStart := time.Now()
		err := p.replicaPass(ctx, index)
		if ctx.Err() == nil {
			attrs := []slog.Attr{slog.String("replica", p.Replicas[index].String()), slog.Duration("took", time.Since(passStart))}
			if err != nil {
				attrs = append(attrs, slog.String("err", err.Error()))
			}
			p.Log.LogAttrs(ctx, slog.LevelDebug, "archive: replica pass", attrs...)
		}
		if err != nil && ctx.Err() == nil {
			p.warnThrottled(ctx, "archive replica waiting", err, "replica", p.Replicas[index])
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *Publisher) replicaPass(ctx context.Context, index int) error {
	if !canPublish(p.Host) {
		return nil
	}
	image, err := p.Journal.LoadJournal(ctx, p.Context, p.JournalLimits)
	if err != nil {
		return err
	}
	entries := certifiedEntries(image)
	if len(entries) == 0 {
		return nil
	}
	mask := ackSet(1 << index)
	p.mu.Lock()
	p.sizeState()
	start := p.replicaCursor[index]
	p.mu.Unlock()
	var first error
	// The blocks this replica has not acknowledged, LOWEST first: the frontier prunes contiguously from its anchor, so the lowest unacknowledged block
	// is the one pruning waits for, and a restart empties the acknowledgements (every block pending again). The budget is replicaPassRecords, replicaBusyPassRecords
	// while the journal is at least publisherBusyPercent full; all but one slot go to the lowest blocks and one to the rotating cursor, so that a record the replica
	// keeps refusing cannot starve the ones behind it (bft-core#876).
	usage := JournalUsage{CandidatesUsed: len(image.Candidates), CandidatesCap: p.JournalLimits.Candidates, ObservationsUsed: len(image.Observations),
		ObservationsCap: p.JournalLimits.Observations, BytesUsed: image.Bytes, BytesCap: p.JournalLimits.Bytes}
	budget := replicaPassRecords
	if usage.Percent() >= publisherBusyPercent {
		budget = replicaBusyPassRecords
	}
	var todo []int
	p.mu.Lock()
	for position, e := range entries {
		if p.ack[ackKey(e)]&mask == 0 {
			todo = append(todo, position)
		}
	}
	p.mu.Unlock()
	chosen := make([]int, 0, budget)
	taken := make(map[int]bool, budget)
	for _, position := range todo {
		if len(chosen) >= budget-1 {
			break
		}
		chosen = append(chosen, position)
		taken[position] = true
	}
	for j := 0; j < len(entries) && len(chosen) < budget; j++ {
		position := (start + j) % len(entries)
		if taken[position] {
			continue
		}
		p.mu.Lock()
		acked := p.ack[ackKey(entries[position])]&mask != 0
		p.mu.Unlock()
		if acked {
			continue
		}
		chosen = append(chosen, position)
		taken[position] = true
		p.mu.Lock()
		p.replicaCursor[index] = (position + 1) % len(entries)
		p.mu.Unlock()
		break
	}
	for _, position := range chosen {
		e := entries[position]
		var hash [32]byte
		copy(hash[:], e.Candidate.Hash)
		q := archive.Request{Context: p.Subject, BlockHash: hash}
		var rec *archive.Record
		_, expected, err := FromJournal(ctx, p.Context, p.Subject, nil, e)
		if err == nil {
			rec, err = journalCopy(p.Archive, CertifiedBinding{Context: p.Context, Subject: p.Subject}, q, e, expected)
			if errors.Is(err, archive.ErrUnavailable) {
				// Not a replica failure: this node's own record is not built yet and the local publisher will reconstruct it. Recording it
				// against the replica made every replica look failed at once, which the operator status reads as a frozen frontier.
				continue
			}
		}
		// the rule depends on the resulting certificate, so it judges the very record that is sent
		if err == nil && p.Serves != nil && !p.Serves(q, rec) {
			continue
		}
		if err == nil {
			if expected, err = p.withReceipts(ctx, q, expected); err == nil && !sameManifest(q, rec, expected) {
				err = ErrBinding
			}
		}
		if err == nil {
			err = PutAndReadBack(ctx, p.Host, p.Replicas[index], q, rec, p.Limits)
		}
		if errors.Is(err, ErrArchiveReadOnly) {
			return first
		}
		if err != nil {
			p.setReplicaError(index, err.Error())
			if first == nil {
				first = fmt.Errorf("replica %s: %w", p.Replicas[index], err)
			}
			continue
		}
		p.mu.Lock()
		p.ack[ackKey(e)] |= mask
		if e.Candidate.Number > p.replicaProgress[index].LastAcknowledgedHeight {
			p.replicaProgress[index].LastAcknowledgedHeight = e.Candidate.Number
		}
		p.replicaProgress[index].Replica = p.Replicas[index].String()
		p.replicaProgress[index].Error = ""
		p.mu.Unlock()
		if p.Log != nil {
			p.Log.InfoContext(ctx, "archive replica ack catch-up", "replica", p.Replicas[index].String(), "block", fmt.Sprintf("%x", hash[:]))
		}
	}
	return first
}

func (p *Publisher) setReplicaError(index int, message string) {
	p.mu.Lock()
	p.sizeState()
	p.replicaProgress[index].Replica = p.Replicas[index].String()
	p.replicaProgress[index].Error = message
	p.mu.Unlock()
}

// JournalVerifier accepts a remote publication only when this replica's own
// independently checked journal names the same certified association and bytes.
// A lagging replica refuses and can accept the retry after catch-up.
func JournalVerifier(store *configuredprogress.Store, c configuredprogress.Context, limits configuredprogress.JournalLimits, subject archive.Context, receiptSources ...ReceiptSource) Verifier {
	return func(ctx context.Context, q archive.Request, rec *archive.Record) error {
		if store == nil || rec == nil {
			return ErrBinding
		}
		image, err := store.LoadJournal(ctx, c, limits)
		if err != nil {
			return err
		}
		for _, entry := range image.Candidates {
			if !entry.Certified || !bytes.Equal(entry.Candidate.Hash, q.BlockHash[:]) {
				continue
			}
			wantQ, wantRec, err := FromJournal(ctx, c, subject, nil, entry)
			if err != nil {
				return err
			}
			var envelopes [][]byte
			if len(receiptSources) != 0 && receiptSources[0] != nil {
				envelopes, err = receiptSources[0].GetBlockReceipts(ctx, wantQ.BlockHash)
			} else {
				var body gethtypes.Body
				if rlp.DecodeBytes(wantRec.Body, &body) != nil || len(body.Transactions) != 0 {
					return archive.ErrUnavailable
				}
			}
			if err != nil {
				return err
			}
			wantRec, err = WithReceiptList(wantRec, envelopes)
			if err != nil {
				return err
			}
			got, err := archive.EncodeResponse(archive.Response{Request: q, Outcome: archive.OK, Record: rec})
			if err != nil {
				return err
			}
			want, err := archive.EncodeResponse(archive.Response{Request: wantQ, Outcome: archive.OK, Record: wantRec})
			if err != nil {
				return err
			}
			if !bytes.Equal(got, want) {
				return ErrBinding
			}
			return nil
		}
		covered := store.VerifyCoveredArchive(ctx, c, limits, q, rec)
		if covered == nil {
			return nil
		}
		// ErrUncertified, with the reason the covered-record check gave: this journal has no hot certified entry for the block, and the covered fallback
		// then said why it cannot vouch for the offered record (bft-core#876: the bare sentinel hid whether coverage was missing, another manifest, another context or a store error)
		return fmt.Errorf("%w: block %x has no hot certified entry in this journal, and %w", ErrUncertified, q.BlockHash[:8], covered)
	}
}

type Metrics struct {
	mu           sync.Mutex
	status       Status
	registration metric.Registration
}

func NewMetrics(meter metric.Meter) (*Metrics, error) {
	if meter == nil {
		return nil, ErrConfig
	}
	m := &Metrics{}
	pending, err := meter.Int64ObservableGauge("archive.pending_records")
	if err != nil {
		return nil, err
	}
	acknowledged, err := meter.Int64ObservableGauge("archive.acknowledged_records")
	if err != nil {
		return nil, err
	}
	lagging, err := meter.Int64ObservableGauge("archive.lagging_records")
	if err != nil {
		return nil, err
	}
	m.registration, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		m.mu.Lock()
		s := m.status
		m.mu.Unlock()
		observer.ObserveInt64(pending, s.Pending)
		observer.ObserveInt64(acknowledged, s.Acknowledged)
		observer.ObserveInt64(lagging, s.Lagging)
		return nil
	}, pending, acknowledged, lagging)
	return m, err
}

func (m *Metrics) set(s Status) { m.mu.Lock(); m.status = s; m.mu.Unlock() }
func (m *Metrics) Close() error {
	if m == nil || m.registration == nil {
		return nil
	}
	return m.registration.Unregister()
}
