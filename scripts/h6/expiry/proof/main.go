package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"time"

	"go.etcd.io/bbolt"

	epochformat "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

func main() {
	if len(os.Args) != 8 {
		fmt.Fprintln(os.Stderr, "usage: h6-proof <db-snapshot> <genesis-trust-base> <old-trust-base> <scheme> <freeze|commit|abort|abort-1|abort-0> <attempt> <out.json>")
		os.Exit(2)
	}
	scheme, err := strconv.ParseUint(os.Args[4], 10, 8)
	if err != nil || (scheme != votesig.SchemeLegacy && scheme != votesig.SchemeDomainBound) {
		fmt.Fprintln(os.Stderr, "old epoch signing scheme must be 1 or 2")
		os.Exit(2)
	}
	attempt, err := strconv.ParseUint(os.Args[6], 10, 64)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid attempt:", err)
		os.Exit(2)
	}
	if err := capture(os.Args[1], os.Args[2], os.Args[3], os.Args[5], attempt, scheme, os.Args[7]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readTrust(path string) (*types.RootTrustBaseV1, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var trust types.RootTrustBaseV1
	if err := json.Unmarshal(raw, &trust); err != nil {
		return nil, err
	}
	return &trust, nil
}

func capture(snapshot, genesisTrust, trust, kind string, attempt, scheme uint64, output string) error {
	match := func(rKind string, _ uint64) bool { return rKind == kind }
	switch kind {
	case "abort-1":
		match = func(rKind string, protected uint64) bool { return rKind == "abort" && protected == 1 }
	case "abort-0":
		match = func(rKind string, protected uint64) bool { return rKind == "abort" && protected == 0 }
	case "freeze", "commit", "abort":
	default:
		return fmt.Errorf("unknown capture kind %q", kind)
	}
	genesis, err := readTrust(genesisTrust)
	if err != nil {
		return err
	}
	history, err := epochformat.NewHistory(genesis)
	if err != nil {
		return err
	}
	tb, err := readTrust(trust)
	if err != nil {
		return err
	}
	if history.Network() != uint64(tb.NetworkID) {
		return errors.New("old trust base belongs to a different network")
	}
	db, err := bbolt.Open(snapshot, 0400, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return err
	}
	defer db.Close()
	var head *storage.ExecutedBlock
	var carried [][]byte
	if err := db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte("blocks"))
		if bucket == nil {
			return errors.New("snapshot has no blocks")
		}
		var seen []storage.ExecutedBlock
		if err := bucket.ForEach(func(_ []byte, raw []byte) error {
			var b storage.ExecutedBlock
			if err := types.Cbor.Unmarshal(raw, &b); err != nil {
				return err
			}
			seen = append(seen, b)
			return nil
		}); err != nil {
			return err
		}
		for i := range seen {
			b := &seen[i]
			control := b.ShardState.Control
			if b.CommitQc == nil || control == nil {
				continue
			}
			r, err := storage.DecodeOrderedHandoffRecord(control.RecordBytes)
			if err == nil && match(r.Kind, control.ProtectedBlocks) && r.Epoch == tb.Epoch && r.Attempt == attempt &&
				(head == nil || b.GetRound() < head.GetRound()) {
				head = b
			}
		}
		if head != nil {
			for i := range seen {
				b := &seen[i]
				if b.GetRound() == head.ShardState.Control.OrderedRound && b.BlockData.Payload != nil {
					records := b.BlockData.Payload.HandoffRecords
					if len(records) > 0 && bytes.Equal(records[0], head.ShardState.Control.RecordBytes) {
						carried = records
					}
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if head == nil {
		return fmt.Errorf("snapshot has no committed %s", kind)
	}
	c := head.ShardState.Control
	r, err := storage.DecodeOrderedHandoffRecord(c.RecordBytes)
	if err != nil {
		return err
	}
	if c.CommitDeadlineRounds != 24 || c.CommitExpiryRound == 0 || c.Network != r.Network ||
		c.Epoch != r.Epoch || c.Attempt != r.Attempt || c.OrderedRound != r.OrderedRound ||
		r.Epoch != tb.Epoch || r.Network != uint64(tb.NetworkID) {
		return errors.New("the commitment lacks the expiry rule or does not match the old trust base")
	}
	tree, _, err := head.ShardState.UnicityTree(crypto.SHA256)
	if err != nil {
		return err
	}
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	if err != nil {
		return err
	}
	boundRoot, err := handoff.ControlRoot(c, path)
	if err != nil {
		return err
	}
	q := head.CommitQc
	round := head.GetRound()
	seal := q.LedgerCommitInfo
	if seal == nil || q.VoteInfo == nil || seal.RootChainRoundNumber != round || q.GetParentRound() != round || q.GetRound() != round+1 ||
		seal.NetworkID != tb.NetworkID || seal.Epoch != tb.Epoch || q.VoteInfo.Epoch != tb.Epoch || !bytes.Equal(seal.Hash, boundRoot) ||
		!bytes.Equal(head.RootHash, boundRoot) {
		return errors.New("commit QC does not authenticate the selected control and carrier")
	}
	cfg := votesig.Config{Scheme: scheme, Network: uint64(tb.NetworkID), Genesis: history.Genesis(), UTB: true}
	if err := q.VerifyScheme(tb, cfg); err != nil {
		return fmt.Errorf("verify old committee QC: %w", err)
	}
	names := make([]string, 0, len(q.Signatures))
	for name := range q.Signatures {
		names = append(names, name)
	}
	sort.Strings(names)
	proofBytes, err := types.Cbor.Marshal([]any{c, path, q})
	if err != nil {
		return err
	}
	out := map[string]any{
		"network": r.Network, "epoch": r.Epoch, "attempt": r.Attempt, "phase": c.Phase, "kind": r.Kind,
		"frozenId": hex.EncodeToString(r.FrozenID), "frozenParent": hex.EncodeToString(c.FrozenParent),
		"predecessorBodyId": hex.EncodeToString(r.PredecessorBodyID), "activationRound": r.ActivationRound,
		"nextBodyId": hex.EncodeToString(r.NextBodyID), "recordId": hex.EncodeToString(r.ID()),
		"orderedRound": r.OrderedRound, "committedRound": round, "qcRound": q.GetRound(),
		"expiryRound": c.CommitExpiryRound, "deadline": c.CommitDeadlineRounds, "protected": c.ProtectedBlocks,
		"outcome": storage.HandoffTerminalOutcome(c), "commitSigners": names, "record": c.RecordBytes, "carriedRecords": carried,
		"proofCBOR": proofBytes, "controlRoot": hex.EncodeToString(boundRoot),
	}
	if r.Kind == "commit" {
		p := handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: r, Control: *c, ControlPath: path, CommitQC: q}
		if _, err := handoff.VerifyOldCommitProofSigning(p, tb, cfg); err != nil {
			return fmt.Errorf("verify successor handoff: %w", err)
		}
		out["utbEntryId"] = fmt.Sprintf("0x%x", q.UTB.EntryID())
	}
	if state, err := registry.DecodeRootState(c.VR); err == nil {
		out["backoffAttempt"] = state.Backoff.Attempt
		out["stagedResult"] = fmt.Sprintf("0x%x", state.StagedResult)
		out["stagedBody"] = fmt.Sprintf("0x%x", state.StagedBody)
	}
	pos, err := rootrecords.DecodeState(c.Pos)
	if err != nil {
		return err
	}
	records := []rootrecords.Record{}
	var candidate []byte
	if err := db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("metadata"))
		if b == nil || pos.Count > 1024 {
			return errors.New("unexpected root record store")
		}
		// a Freeze's control state names the candidate; a Commit binds it, with the body and the parent, in the frozen commitment
		bound := func(raw []byte) (bool, error) {
			sum := sha256.Sum256(raw)
			if r.Kind == "freeze" {
				return bytes.Equal(sum[:], c.CandidateDigest), nil
			}
			body, err := epochformat.DecodeBody(b.Get(append([]byte("handoff/body/"), r.NextBodyID...)))
			if err != nil {
				return false, fmt.Errorf("the successor body: %w", err)
			}
			return bytes.Equal(r.FrozenID, handoffstate.D4FrozenID(r.NextBodyID, body.StateSummary, c.FrozenParent, sum[:], r.Attempt, r.PredecessorBodyID)), nil
		}
		if r.Kind == "freeze" || r.Kind == "commit" {
			for _, prefix := range []string{"handoff/vrcandidate/", "handoff/candidate/"} {
				raw := b.Get(append([]byte(prefix), r.NextBodyID...))
				if len(raw) == 0 {
					continue
				}
				ok, err := bound(raw)
				if err != nil {
					return err
				}
				if ok {
					candidate = bytes.Clone(raw)
					break
				}
			}
		}
		for i := uint64(0); i < pos.Count; i++ {
			key := binary.BigEndian.AppendUint64([]byte("p85/record/"), i)
			var record rootrecords.Record
			if err := types.Cbor.Unmarshal(b.Get(key), &record); err != nil {
				return err
			}
			records = append(records, record)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := rootrecords.Verify(records); err != nil {
		return err
	}
	if len(records) > 0 && records[len(records)-1].ID != pos.Tip {
		return errors.New("root records do not match the authenticated tip")
	}
	out["rootRecords"] = records
	if candidate != nil {
		c, err := assignment.DecodeCommittedCandidate(candidate)
		if err != nil {
			return fmt.Errorf("decode the authenticated candidate: %w", err)
		}
		assignmentID, err := c.AssignmentID()
		if err != nil {
			return fmt.Errorf("derive the assignment: %w", err)
		}
		out["candidate"] = c
		out["assignmentId"] = fmt.Sprintf("0x%x", assignmentID)
	}
	closed := []string{}
	for _, record := range records {
		if record.Kind == rootrecords.KindSessionClosed {
			closed = append(closed, fmt.Sprintf("0x%x", record.Data))
		}
	}
	out["closedResults"] = closed
	out["pendingHandoffs"] = pos.Pending
	for key, shard := range head.ShardState.States {
		if shard.LastCR == nil {
			continue
		}
		raw, err := types.Cbor.Marshal(shard.LastCR)
		if err != nil {
			return err
		}
		out[fmt.Sprintf("partition%dLastCertificate", key.PartitionID)] = raw
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(output, append(data, '\n'), 0644)
}
