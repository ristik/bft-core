package storage

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"

	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

var (
	cutVotePrefix    = []byte("p85/cert/vote/")
	cutEventPrefix   = []byte("p85/cert/event/")
	cutIndexedPrefix = []byte("p85/cert/indexed/")
	cutEventHead     = []byte("p85/cert/head")
	cutScanCursor    = []byte("p85/cert/backfill")
	cutSourceID      = []byte("p85/cert/source")
	errCutIndex      = errors.New("invalid retained certificate index")
)

// Certificates returns the two certificates of a cut in reference order.
func (c DurableCut) Certificates() [2]*types.QuorumCert {
	return [2]*types.QuorumCert{c.Qc, c.CommitQc}
}

// CutCertificateEvent is a durable notification for the certificates actually retained in a cut.
type CutCertificateEvent struct {
	Seq uint64
	Cut CutEntry
}

func voteCutKey(epoch, round uint64) []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(bytes.Clone(cutVotePrefix), epoch), round)
}

func cutEventKey(seq uint64) []byte {
	return binary.BigEndian.AppendUint64(bytes.Clone(cutEventPrefix), seq)
}

func indexCutCertificates(meta metadataBucket, key []byte, cut DurableCut) error {
	marked := append(bytes.Clone(cutIndexedPrefix), key...)
	old, err := cutHistoryOf(meta).value(marked)
	if err != nil || old != nil {
		return err
	}
	indexed := false
	for i, qc := range cut.Certificates() {
		if qc == nil || qc.VoteInfo == nil || qc.Scheme != votesig.SchemeDomainBound || len(qc.Signatures) == 0 {
			continue
		}
		ref := append(voteCutKey(qc.VoteInfo.Epoch, qc.VoteInfo.RoundNumber), key...)
		if err := putExactHistory(meta, append(ref, byte(i)), []byte{}); err != nil {
			return err
		}
		indexed = true
	}
	if !indexed {
		return nil
	}
	var seq uint64
	if head := meta.Get(cutEventHead); head != nil {
		if len(head) != 8 || binary.BigEndian.Uint64(head) == math.MaxUint64 {
			return errCutIndex
		}
		seq = binary.BigEndian.Uint64(head)
	}
	seq++
	if err := putExactHistory(meta, cutEventKey(seq), key); err != nil {
		return err
	}
	if err := meta.Put(cutEventHead, binary.BigEndian.AppendUint64(nil, seq)); err != nil {
		return err
	}
	return putExactHistory(meta, marked, []byte{1})
}

// BackfillCutCertificates indexes a bounded batch of cuts written before the index existed.
// New commits and restored cuts are indexed when they are retained, even below the backfill cursor.
func (db BoltDB) BackfillCutCertificates() (more bool, err error) {
	err = db.updateReplica(func(_ *bbolt.Tx, meta metadataBucket) error {
		resume := meta.Get(cutScanCursor)
		if len(resume) == 1 && resume[0] == 0 {
			return nil
		}
		start := keyCut
		if resume != nil {
			start = resume
		}
		history := cutHistoryOf(meta)
		// Collect a bounded page first; inserting an index can invalidate the
		// working bucket's cursor. The durable cursor shares this snapshot.
		var page []CutEntry
		if err := history.walk(keyCut, start, resume != nil, func(key, raw []byte) (bool, error) {
			k, err := parseCutKey(key)
			if err != nil {
				return false, err
			}
			cut, err := decodeCut(history, raw)
			if err != nil {
				return false, err
			}
			page = append(page, CutEntry{Key: k, Cut: cut})
			return len(page) < MaxCutPage, nil
		}); err != nil {
			return err
		}
		for _, entry := range page {
			if err := indexCutCertificates(meta, entry.Key.bytes(), entry.Cut); err != nil {
				return err
			}
		}
		if len(page) == MaxCutPage {
			more = true
			return meta.Put(cutScanCursor, page[len(page)-1].Key.bytes())
		}
		return meta.Put(cutScanCursor, []byte{0})
	})
	return more, err
}

// CutCertificateSource identifies this durable event stream, including across restart.
func (db BoltDB) CutCertificateSource() (id [16]byte, err error) {
	err = db.updateReplica(func(_ *bbolt.Tx, meta metadataBucket) error {
		if raw := meta.Get(cutSourceID); raw != nil {
			if len(raw) != len(id) {
				return errCutIndex
			}
			copy(id[:], raw)
			return nil
		}
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		return meta.Put(cutSourceID, id[:])
	})
	return id, err
}

func retainedIndexedCut(history historySnapshot, key []byte) (e CutEntry, err error) {
	e.Key, err = parseCutKey(key)
	if err != nil {
		return e, err
	}
	raw, err := history.value(key)
	if err != nil {
		return e, err
	}
	if raw == nil {
		return e, ErrCutUnavailable
	}
	if e.Cut, err = decodeCut(history, raw); err == nil {
		err = VerifyDurableCut(e.Key, e.Cut)
	}
	return e, err
}

// CutCertificateEvents returns a bounded page after the committed observer cursor.
func (db BoltDB) CutCertificateEvents(after uint64, limit int) (out []CutCertificateEvent, err error) {
	if after == math.MaxUint64 || limit <= 0 {
		return nil, nil
	}
	limit = min(limit, MaxCutPage)
	err = db.viewHistory(func(history historySnapshot) error {
		return history.walk(cutEventPrefix, cutEventKey(after+1), false, func(key, ref []byte) (bool, error) {
			if len(key) != len(cutEventPrefix)+8 {
				return false, errCutIndex
			}
			e, err := retainedIndexedCut(history, ref)
			if err != nil {
				return false, err
			}
			out = append(out, CutCertificateEvent{Seq: binary.BigEndian.Uint64(key[len(cutEventPrefix):]), Cut: e})
			return len(out) < limit, nil
		})
	})
	return out, err
}

// VisitCutCertificates visits retained certificates at the given voting coordinates that carry the author's vote.
// An empty author visits all certificates at those coordinates.
// The callback runs under a read transaction and must not call back into the cut database.
func (db BoltDB) VisitCutCertificates(epoch, round uint64, author string, visit func(*types.QuorumCert) bool) error {
	prefix := voteCutKey(epoch, round)
	return db.viewHistory(func(history historySnapshot) error {
		return history.walk(prefix, prefix, false, func(key, _ []byte) (bool, error) {
			if len(key) != len(prefix)+len(keyCut)+57 || key[len(key)-1] > 1 {
				return false, errCutIndex
			}
			e, err := retainedIndexedCut(history, key[len(prefix):len(key)-1])
			if err != nil {
				return false, err
			}
			qc := e.Cut.Certificates()[key[len(key)-1]]
			if qc == nil || qc.VoteInfo == nil || qc.VoteInfo.Epoch != epoch || qc.VoteInfo.RoundNumber != round {
				return false, errCutIndex
			}
			if author == "" || len(qc.Signatures[author]) > 0 {
				return visit(qc), nil
			}
			return true, nil
		})
	})
}
