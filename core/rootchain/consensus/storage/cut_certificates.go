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
	basetypes "github.com/unicitynetwork/bft-go-base/types"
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

// CutCertificateRef names a retained certificate inside an immutable cut.
type CutCertificateRef struct {
	Cut   CutKey
	Index uint8
}

func voteCutKey(epoch, round uint64) []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(bytes.Clone(cutVotePrefix), epoch), round)
}

func cutEventKey(seq uint64) []byte {
	return binary.BigEndian.AppendUint64(bytes.Clone(cutEventPrefix), seq)
}

func indexCutCertificates(meta *bbolt.Bucket, key []byte, cut DurableCut) error {
	marked := append(bytes.Clone(cutIndexedPrefix), key...)
	if meta.Get(marked) != nil {
		return nil
	}
	indexed := false
	for i, qc := range cut.Certificates() {
		if qc == nil || qc.VoteInfo == nil || qc.Scheme != votesig.SchemeDomainBound || len(qc.Signatures) == 0 {
			continue
		}
		ref := append(voteCutKey(qc.VoteInfo.Epoch, qc.VoteInfo.RoundNumber), key...)
		if err := meta.Put(append(ref, byte(i)), []byte{}); err != nil {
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
	if err := meta.Put(cutEventKey(seq), key); err != nil {
		return err
	}
	if err := meta.Put(cutEventHead, binary.BigEndian.AppendUint64(nil, seq)); err != nil {
		return err
	}
	return meta.Put(marked, []byte{1})
}

// BackfillCutCertificates indexes a bounded batch of cuts written before the index existed.
// New commits and restored cuts are indexed when they are retained, even below the backfill cursor.
func (db BoltDB) BackfillCutCertificates() (more bool, err error) {
	err = db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		c := meta.Cursor()
		resume := meta.Get(cutScanCursor)
		if len(resume) == 1 && resume[0] == 0 {
			return nil
		}
		key, raw := c.Seek(keyCut)
		if resume != nil {
			key, raw = c.Seek(resume)
			if bytes.Equal(key, resume) {
				key, raw = c.Next()
			}
		}
		for i := 0; bytes.HasPrefix(key, keyCut); i++ {
			// Seek again after Put, which can invalidate a Bolt cursor's position.
			last := bytes.Clone(key)
			var cut DurableCut
			if err := basetypes.Cbor.Unmarshal(raw, &cut); err != nil {
				return err
			}
			if err := indexCutCertificates(meta, last, cut); err != nil {
				return err
			}
			if i+1 == MaxCutPage {
				more = true
				return meta.Put(cutScanCursor, last)
			}
			c.Seek(last)
			key, raw = c.Next()
		}
		return meta.Put(cutScanCursor, []byte{0})
	})
	return more, err
}

// CutCertificateSource identifies this durable event stream, including across restart.
func (db BoltDB) CutCertificateSource() (id [16]byte, err error) {
	err = db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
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

func retainedIndexedCut(meta *bbolt.Bucket, key []byte) (e CutEntry, err error) {
	e.Key, err = parseCutKey(key)
	if err != nil {
		return e, err
	}
	if raw := meta.Get(key); raw != nil {
		if err = basetypes.Cbor.Unmarshal(raw, &e.Cut); err == nil {
			err = VerifyDurableCut(e.Key, e.Cut)
		}
		return e, err
	}
	return e, ErrCutUnavailable
}

// CutCertificateEvents returns a bounded page after the committed observer cursor.
func (db BoltDB) CutCertificateEvents(after uint64, limit int) (out []CutCertificateEvent, err error) {
	if after == math.MaxUint64 {
		return nil, nil
	}
	err = db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		c := meta.Cursor()
		for key, ref := c.Seek(cutEventKey(after + 1)); bytes.HasPrefix(key, cutEventPrefix) && len(out) < min(limit, MaxCutPage); key, ref = c.Next() {
			if len(key) != len(cutEventPrefix)+8 {
				return errCutIndex
			}
			e, err := retainedIndexedCut(meta, ref)
			if err != nil {
				return err
			}
			out = append(out, CutCertificateEvent{Seq: binary.BigEndian.Uint64(key[len(cutEventPrefix):]), Cut: e})
		}
		return nil
	})
	return out, err
}

// VisitCutCertificates visits retained certificates at the given voting coordinates that carry the author's vote.
// An empty author visits all certificates at those coordinates.
// The callback runs under a read transaction and must not call back into the cut database.
func (db BoltDB) VisitCutCertificates(epoch, round uint64, author string, visit func(*types.QuorumCert) bool) error {
	return db.VisitCutCertificateRefs(epoch, round, author, func(_ CutCertificateRef, qc *types.QuorumCert) bool {
		return visit(qc)
	})
}

// VisitCutCertificateRefs also provides the immutable cut position of each result.
func (db BoltDB) VisitCutCertificateRefs(epoch, round uint64, author string, visit func(CutCertificateRef, *types.QuorumCert) bool) error {
	prefix := voteCutKey(epoch, round)
	return db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		c := meta.Cursor()
		for key, _ := c.Seek(prefix); bytes.HasPrefix(key, prefix); key, _ = c.Next() {
			if len(key) != len(prefix)+len(keyCut)+57 || key[len(key)-1] > 1 {
				return errCutIndex
			}
			e, err := retainedIndexedCut(meta, key[len(prefix):len(key)-1])
			if err != nil {
				return err
			}
			qc := e.Cut.Certificates()[key[len(key)-1]]
			if qc == nil || qc.VoteInfo == nil || qc.VoteInfo.Epoch != epoch || qc.VoteInfo.RoundNumber != round {
				return errCutIndex
			}
			ref := CutCertificateRef{Cut: e.Key, Index: key[len(key)-1]}
			if (author == "" || len(qc.Signatures[author]) > 0) && !visit(ref, qc) {
				break
			}
		}
		return nil
	})
}
