package archivewiring

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-go-base/types"
)

type JournalUsage struct {
	CandidatesUsed   int   `json:"candidatesUsed"`
	CandidatesCap    int   `json:"candidatesCap"`
	ObservationsUsed int   `json:"observationsUsed"`
	ObservationsCap  int   `json:"observationsCap"`
	BytesUsed        int64 `json:"bytesUsed"`
	BytesCap         int64 `json:"bytesCap"`
}

// capacityWarnPercent is the journal fill level at which operators are warned (and the frontier worker logs): the hard limits stop
// admission, so the warning has to come while archiving can still catch up.
const capacityWarnPercent = 75

// Percent returns the highest fill level of the three journal limits, in whole percent; a zero cap counts as unlimited.
func (u JournalUsage) Percent() int {
	pct := 0
	for _, f := range [][2]int64{{int64(u.CandidatesUsed), int64(u.CandidatesCap)}, {int64(u.ObservationsUsed), int64(u.ObservationsCap)}, {u.BytesUsed, u.BytesCap}} {
		if f[1] > 0 && int(f[0]*100/f[1]) > pct {
			pct = int(f[0] * 100 / f[1])
		}
	}
	return pct
}

// ArchiveHealth summarizes what pruning depends on: two verified remote copies. Healthy replicas are those without a transfer error
// and with an observed acknowledgement; Frozen is true when fewer than CopiesRequired are healthy, which is when the frontier and
// pruning stop. UncoveredBlocks is the certified suffix above the prune frontier that has no durable coverage yet.
type ArchiveHealth struct {
	CopiesRequired        int      `json:"copiesRequired"`
	ReplicasConfigured    int      `json:"replicasConfigured"`
	ReplicasHealthy       int      `json:"replicasHealthy"`
	FailedReplicas        []string `json:"failedReplicas,omitempty"`
	Frozen                bool     `json:"frozen"`
	OldestUncoveredHeight uint64   `json:"oldestUncoveredHeight,omitempty"`
	UncoveredBlocks       uint64   `json:"uncoveredBlocks"`
	JournalPercent        int      `json:"journalPercent"`
	CapacityWarning       bool     `json:"capacityWarning"`
}

type BlockPin struct {
	Height          uint64  `json:"height"`
	Hash            string  `json:"hash"`
	StateRoot       string  `json:"stateRoot,omitempty"`
	RootEpoch       uint64  `json:"rootEpoch,omitempty"`
	RootRound       uint64  `json:"rootRound,omitempty"`
	InputShardEpoch *uint64 `json:"inputShardEpoch,omitempty"` // epoch of the verified UC's input, including genesis epoch zero
}

type ReplicaReport struct {
	Replica                string `json:"replica"`
	LastAcknowledgedHeight uint64 `json:"lastAcknowledgedHeight"`
	Error                  string `json:"error,omitempty"`
}

type AuthorityReport struct {
	RootEpoch     uint64 `json:"rootEpoch"`
	ShardEpoch    uint64 `json:"shardEpoch"`
	ReservedRound uint64 `json:"reservedRound"`
	Reachable     bool   `json:"reachable"`
	Generation    uint64 `json:"generation,omitempty"`
	SessionIssued bool   `json:"sessionIssued,omitempty"`
	Error         string `json:"error,omitempty"`
}

// How a node's journal and archive began (OperatorStatus.StartedFrom).
const (
	StartedFromGenesis       = "genesis"        // every block was executed and archived here
	StartedFromReplay        = "replay"         // an archive restore replayed and archived every block up to RestoreBase
	StartedFromCertifiedBase = "certified-base" // the execution client imported the state of RestoreBase; nothing below it is here
)

type OperatorStatus struct {
	CurrentRootEpoch     uint64 `json:"currentRootEpoch"`
	UTBEpoch             uint64 `json:"utbEpoch,omitempty"`             // last finalized entry of the locally verified UTB chain
	UTBSourceUnavailable bool   `json:"utbSourceUnavailable,omitempty"` // last background round had no usable source
	// StartedFrom is how this node's history began, from its durable journal. HistoryFrom is the first block it holds a certified record
	// of; FollowOnly says that it never votes, also when the shard configuration names it.
	StartedFrom          string              `json:"startedFrom"`
	HistoryFrom          uint64              `json:"historyFrom"`
	FollowOnly           bool                `json:"followOnly"`
	ActivatedHandoffs    []uint64            `json:"activatedHandoffs"`
	Journal              JournalUsage        `json:"journal"`
	CertifiedTip         *BlockPin           `json:"certifiedTip,omitempty"`
	CertifiedTipVerified bool                `json:"certifiedTipVerified,omitempty"` // a locally verified UC and TR name this durable record
	PruneFrontier        *BlockPin           `json:"pruneFrontier,omitempty"`
	RestoreBase          *BlockPin           `json:"restoreBase,omitempty"`
	LatestLocalV2        *BlockPin           `json:"latestLocalV2Archive,omitempty"`
	Replicas             []ReplicaReport     `json:"replicas"`
	Archive              ArchiveHealth       `json:"archive"`
	Authority            *AuthorityReport    `json:"authority,omitempty"`
	Policy               *PolicyReport       `json:"archivePolicy,omitempty"`
	ArchiveAudit         *ArchiveAuditStatus `json:"archiveAudit,omitempty"`
}

// PolicyReport is the archive replica policy in force and its migration (bft-core#1030). A retired machine that is a retained holder
// still holds copies this writer promised. No writer reporting it as retained is necessary before powering it off, not sufficient: see
// MigrationScope.
type PolicyReport struct {
	// Version is this node's local count of policy changes; it is not comparable between writers.
	Version uint64 `json:"version"`
	Digest  string `json:"digest,omitempty"`
	// ShardEpoch is the installed shard epoch the policy in force was derived from (the one its digest commits). A later assignment
	// that derives the same replicas keeps the policy, so it can lag the installed epoch and differ between writers (bft-core#1044).
	ShardEpoch uint64 `json:"shardEpoch"`
	// CheckedShardEpoch is the latest installed shard epoch whose assignment was evaluated and derived these replicas: compare this one
	// between writers to see that each follows the installed assignment.
	CheckedShardEpoch uint64   `json:"checkedShardEpoch"`
	Replicas          []string `json:"replicas"`
	Retained          []string `json:"retained,omitempty"`
	MigrationSince    uint64   `json:"migrationSince,omitempty"`
	MigrationThrough  uint64   `json:"migrationThrough,omitempty"`
	MigrationBacklog  uint64   `json:"migrationBacklog"`
	MigrationDone     bool     `json:"migrationComplete"`
	// MigrationScope says what completion proves: not UTB/Q3 history, record proofs or evidence outside the archive.
	MigrationScope string `json:"migrationScope"`
}

// PolicyReportOf reports a policy snapshot.
func PolicyReportOf(s ReplicaPolicySnapshot) *PolicyReport {
	r := &PolicyReport{Version: s.Version, ShardEpoch: s.Epoch, CheckedShardEpoch: s.Checked, Replicas: names(s.Replicas), Retained: names(s.Retained), MigrationDone: len(s.Retained) == 0,
		MigrationScope: "this writer's promised block records and retained activation bundles only"}
	if s.Digest != ([32]byte{}) {
		r.Digest = fmt.Sprintf("0x%x", s.Digest)
	}
	if m := s.Migration; m != nil {
		r.MigrationSince, r.MigrationThrough, r.MigrationBacklog, r.MigrationDone = m.Since, m.Through, m.Backlog(), m.Complete() && len(s.Retained) == 0
	}
	return r
}

// ReadOperatorStatus uses the node's existing authenticated journal and archive
// readers. Replica heights come from durable frontier acknowledgements; errors
// are the publisher's latest process-local transfer diagnostics.
func ReadOperatorStatus(ctx context.Context, journal *configuredprogress.Store, journalContext configuredprogress.Context,
	limits configuredprogress.JournalLimits, local *archive.Store, subject archive.Context,
	replicas []peer.ID, currentRootEpoch uint64, activated []uint64,
	progress []ReplicaProgress, authority *AuthorityReport) (OperatorStatus, error) {
	var out OperatorStatus
	if journal == nil {
		return out, configuredprogress.ErrSettings
	}
	image, err := journal.LoadJournal(ctx, journalContext, limits)
	if err != nil {
		return out, fmt.Errorf("loading verified journal status: %w", err)
	}
	out.CurrentRootEpoch = currentRootEpoch
	out.StartedFrom, out.HistoryFrom = StartedFromGenesis, 1
	if base := image.RestoreBase; base != nil {
		out.StartedFrom = StartedFromReplay
		if base.CertifiedBase {
			out.StartedFrom, out.HistoryFrom, out.FollowOnly = StartedFromCertifiedBase, base.Height, true
		}
	}
	out.ActivatedHandoffs = append([]uint64(nil), activated...)
	out.Journal = JournalUsage{CandidatesUsed: len(image.Candidates), CandidatesCap: limits.Candidates,
		ObservationsUsed: len(image.Observations), ObservationsCap: limits.Observations,
		BytesUsed: image.Bytes, BytesCap: limits.Bytes}
	var auditFrontier configuredprogress.FrontierSnapshot
	if image.Frontier != nil {
		auditFrontier = *image.Frontier
	}
	out.ArchiveAudit, err = archiveAuditStatus(ctx, journal, auditFrontier, journalContext, limits, time.Now())
	if err != nil {
		out.ArchiveAudit = &ArchiveAuditStatus{Error: err.Error()}
	}
	verifiedTip := func(pin *BlockPin) {
		if out.CertifiedTip == nil || pin.Height > out.CertifiedTip.Height ||
			(pin.Height == out.CertifiedTip.Height && !out.CertifiedTipVerified && pin.Hash == out.CertifiedTip.Hash &&
				pin.StateRoot == out.CertifiedTip.StateRoot) {
			out.CertifiedTip = pin
			out.CertifiedTipVerified = pin.RootEpoch != 0 && pin.RootEpoch <= currentRootEpoch
		}
	}
	if image.Frontier != nil && image.Frontier.Anchor != nil {
		a := image.Frontier.Anchor
		out.PruneFrontier = &BlockPin{Height: a.Height, Hash: fmt.Sprintf("0x%x", a.Subject.BlockHash),
			StateRoot: fmt.Sprintf("0x%x", a.StateRoot), RootEpoch: a.Epoch, RootRound: a.Round}
		if uc := image.Frontier.ResultingUC; uc != nil && uc.InputRecord != nil {
			inputEpoch := uc.InputRecord.Epoch
			out.PruneFrontier.InputShardEpoch = &inputEpoch
		}
		verifiedTip(out.PruneFrontier)
	}
	if image.RestoreBase != nil {
		a := image.RestoreBase
		out.RestoreBase = &BlockPin{Height: a.Height, Hash: fmt.Sprintf("0x%x", a.Hash), StateRoot: fmt.Sprintf("0x%x", a.StateRoot), RootRound: a.RootRound}
		out.CertifiedTip = cloneHigherPin(out.CertifiedTip, out.RestoreBase)
	}
	for _, entry := range image.Candidates {
		if !entry.Certified || entry.ResultingUC == nil || len(entry.Candidate.Hash) != 32 || len(entry.Candidate.StateRoot) != 32 {
			continue
		}
		inputEpoch := entry.ResultingUC.InputRecord.Epoch
		pin := &BlockPin{Height: entry.Candidate.Number, Hash: fmt.Sprintf("0x%x", entry.Candidate.Hash),
			StateRoot: fmt.Sprintf("0x%x", entry.Candidate.StateRoot), RootEpoch: entry.ResultingUC.GetRootEpoch(),
			RootRound: entry.ResultingUC.GetRootRoundNumber(), InputShardEpoch: &inputEpoch}
		verifiedTip(pin)
	}
	if local != nil {
		q, rec, latestErr := local.GetLatestReceiptComplete(archive.RoundRequest{Context: subject, Round: math.MaxUint64})
		if latestErr == nil {
			var header gethtypes.Header
			var uc types.UnicityCertificate
			if rlp.DecodeBytes(rec.Header, &header) != nil || header.Number == nil || types.Cbor.Unmarshal(rec.ResultingUC, &uc) != nil ||
				uc.InputRecord == nil || len(uc.InputRecord.BlockHash) != 32 || fmt.Sprintf("0x%x", q.BlockHash) != fmt.Sprintf("0x%x", uc.InputRecord.BlockHash) {
				return out, archive.ErrCorrupt
			}
			out.LatestLocalV2 = &BlockPin{Height: header.Number.Uint64(), Hash: fmt.Sprintf("0x%x", q.BlockHash),
				StateRoot: fmt.Sprintf("0x%x", header.Root), RootEpoch: uc.GetRootEpoch(), RootRound: uc.GetRoundNumber()}
			if out.CertifiedTip == nil || out.LatestLocalV2.Height > out.CertifiedTip.Height {
				out.CertifiedTip = cloneHigherPin(out.CertifiedTip, out.LatestLocalV2)
				out.CertifiedTipVerified = false
			}
		} else if !errors.Is(latestErr, archive.ErrUnavailable) {
			return out, fmt.Errorf("reading latest local receipt-complete archive record: %w", latestErr)
		}
	}
	out.Replicas = make([]ReplicaReport, 0, len(replicas))
	for i, id := range replicas {
		if id == "" {
			continue
		}
		name := id.String()
		report := ReplicaReport{Replica: name}
		// by name when the publisher names its replicas (across a policy switch the indexes can differ for a moment), else by index
		if j := slices.IndexFunc(progress, func(rp ReplicaProgress) bool { return rp.Replica == name }); j >= 0 {
			report.LastAcknowledgedHeight, report.Error = progress[j].LastAcknowledgedHeight, progress[j].Error
		} else if i < len(progress) && slices.IndexFunc(replicas, func(id peer.ID) bool { return id.String() == progress[i].Replica }) < 0 {
			report.LastAcknowledgedHeight = progress[i].LastAcknowledgedHeight
			report.Error = progress[i].Error
		}
		if report.Replica == "" && i < len(progress) {
			report.Replica = progress[i].Replica
		}
		if image.Frontier != nil && image.Frontier.Anchor != nil {
			for _, ack := range image.Frontier.Anchor.Acks {
				if ack.Replica == report.Replica && image.Frontier.Anchor.Height > report.LastAcknowledgedHeight {
					report.LastAcknowledgedHeight = image.Frontier.Anchor.Height
				}
			}
		}
		if report.LastAcknowledgedHeight == 0 && report.Error == "" {
			report.Error = "no durable acknowledgement observed"
		}
		out.Replicas = append(out.Replicas, report)
	}
	out.Archive = archiveHealth(out)
	if authority != nil {
		copy := *authority
		out.Authority = &copy
	}
	return out, nil
}

func archiveHealth(s OperatorStatus) ArchiveHealth {
	h := ArchiveHealth{CopiesRequired: replicaCopies, ReplicasConfigured: len(s.Replicas), JournalPercent: s.Journal.Percent()}
	h.CapacityWarning = h.JournalPercent >= capacityWarnPercent
	for _, r := range s.Replicas {
		if r.Error == "" {
			h.ReplicasHealthy++
		} else {
			h.FailedReplicas = append(h.FailedReplicas, r.Replica)
		}
	}
	h.Frozen = h.ReplicasHealthy < h.CopiesRequired
	if s.CertifiedTip != nil {
		covered := uint64(0)
		if s.PruneFrontier != nil {
			covered = s.PruneFrontier.Height
		} else if s.RestoreBase != nil {
			covered = s.RestoreBase.Height
		}
		if s.CertifiedTip.Height > covered {
			h.OldestUncoveredHeight, h.UncoveredBlocks = covered+1, s.CertifiedTip.Height-covered
		}
	}
	return h
}

func cloneHigherPin(current, candidate *BlockPin) *BlockPin {
	if candidate == nil || (current != nil && current.Height >= candidate.Height) {
		return current
	}
	copy := *candidate
	return &copy
}
