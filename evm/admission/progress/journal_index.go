package configuredprogress

import (
	"bytes"
	"sort"
	"sync"

	bolt "go.etcd.io/bbolt"
)

// The journal index (bft-core#1480). Admitting one block used to decode every retained candidate and observation several times (the dead-candidate
// eviction, the lookup of observations that name a new candidate, the counts), so the cost of a block grew with the number of blocks the journal
// held. The index keeps, in memory, what those steps need to find without a scan: the key, size, round and kind of every candidate, the key, size and
// target of every observation, the uncertified and the locally built candidates, and the observations by target.
//
// It is derived data and never the authority:
//   - It is built from the database by a full scan the first time a write transaction needs it after the store opened.
//   - It is tied to the database commit id it describes. A write transaction that finds a different commit id (any other writer committed in
//     between: frontier advance, pruning, restore, archive selection, ...) discards it and scans again.
//   - A transaction changes it only through the journalTx below, and the changes are applied only after the transaction committed
//     (bolt's commit handler). A transaction that fails or is rolled back leaves the index as it was: the capacity refusals a catch-up meets are
//     such transactions.
//   - The limits, the bounds, the eviction rules and what is written are unchanged; only how the keys to look at are found.
//
// Tests compare the index with a full scan after random operations, crash points and reopens.

type journalCandidateInfo struct {
	size    int // len(key) + len(value), as journalCount adds it up
	round   uint64
	uncert  bool // Status 0 and no resulting pair: the only candidates the dead-candidate eviction can remove
	local   bool
	deleted bool // overlay only
}

type journalObservationInfo struct {
	size    int
	target  string
	deleted bool // overlay only
}

type journalIndexBase struct {
	txid     int // the database commit this describes
	cands    map[string]journalCandidateInfo
	obs      map[string]journalObservationInfo
	uncert   map[string]struct{}
	local    map[string]struct{}
	byTarget map[string]map[string]struct{}
	bytes    int64
}

type journalIndex struct {
	mu   sync.Mutex
	base *journalIndexBase
}

// JournalUsage reads the committed candidate count, observation count and
// encoded key and value bytes charged by admission. It is for diagnostics.
func (s *Store) JournalUsage() (candidates, observations int, size int64, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if b == nil || b.Get(journalMetaKey) == nil {
			return ErrSettings
		}
		s.jix.mu.Lock()
		if base := s.jix.base; base != nil && base.txid == tx.ID() {
			candidates, observations, size = len(base.cands), len(base.obs), base.bytes
			s.jix.mu.Unlock()
			return nil
		}
		s.jix.mu.Unlock()
		var countErr error
		candidates, observations, size, countErr = journalCount(b)
		return countErr
	})
	return
}

func newJournalIndexBase(txid int) *journalIndexBase {
	return &journalIndexBase{txid: txid, cands: map[string]journalCandidateInfo{}, obs: map[string]journalObservationInfo{}, uncert: map[string]struct{}{}, local: map[string]struct{}{}, byTarget: map[string]map[string]struct{}{}}
}

func (x *journalIndexBase) setCand(k string, c journalCandidateInfo) {
	x.delCand(k)
	x.cands[k] = c
	x.bytes += int64(c.size)
	if c.uncert {
		x.uncert[k] = struct{}{}
	}
	if c.local {
		x.local[k] = struct{}{}
	}
}

func (x *journalIndexBase) delCand(k string) {
	if old, ok := x.cands[k]; ok {
		x.bytes -= int64(old.size)
		delete(x.cands, k)
		delete(x.uncert, k)
		delete(x.local, k)
	}
}

func (x *journalIndexBase) setObs(k string, o journalObservationInfo) {
	x.delObs(k)
	x.obs[k] = o
	x.bytes += int64(o.size)
	if o.target != "" {
		set := x.byTarget[o.target]
		if set == nil {
			set = map[string]struct{}{}
			x.byTarget[o.target] = set
		}
		set[k] = struct{}{}
	}
}

func (x *journalIndexBase) delObs(k string) {
	if old, ok := x.obs[k]; ok {
		x.bytes -= int64(old.size)
		delete(x.obs, k)
		if set := x.byTarget[old.target]; set != nil {
			delete(set, k)
			if len(set) == 0 {
				delete(x.byTarget, old.target)
			}
		}
	}
}

func candidateInfo(k, raw []byte) (journalCandidateInfo, error) {
	w, err := decodeCandidate(raw)
	if err != nil {
		return journalCandidateInfo{}, err
	}
	return journalCandidateInfo{size: len(k) + len(raw), round: w.Round, uncert: w.Status == 0 && len(w.ResultingUC) == 0 && len(w.ResultingTR) == 0, local: w.LocallyBuilt}, nil
}

func observationInfo(k, raw []byte) (journalObservationInfo, error) {
	w, err := decodeObservation(raw)
	if err != nil {
		return journalObservationInfo{}, err
	}
	return journalObservationInfo{size: len(k) + len(raw), target: string(w.TargetHash)}, nil
}

// scanJournalIndex builds the index from the database: every candidate and observation record, decoded once. The hard limits are enforced on
// the raw records before the one that would cross a limit is decoded, as journalCount does: a damaged or oversized journal is ErrBounds, however
// its excess decodes, and costs no more than the limits allow.
func scanJournalIndex(b *bolt.Bucket, txid int) (*journalIndexBase, error) {
	x := newJournalIndexBase(txid)
	curs := b.Cursor()
	var candidates, observations int
	var n int64
	for k, raw := curs.Seek(journalCandidatePrefix); k != nil && bytes.HasPrefix(k, journalCandidatePrefix); k, raw = curs.Next() {
		candidates++
		n += int64(len(k) + len(raw))
		if candidates > MaxJournalCandidates || n > MaxJournalBytes {
			return nil, ErrBounds
		}
		c, err := candidateInfo(k, raw)
		if err != nil {
			return nil, err
		}
		x.setCand(string(k), c)
	}
	for k, raw := curs.Seek(journalObservationPrefix); k != nil && bytes.HasPrefix(k, journalObservationPrefix); k, raw = curs.Next() {
		observations++
		n += int64(len(k) + len(raw))
		if observations > MaxJournalObservations || n > MaxJournalBytes {
			return nil, ErrBounds
		}
		o, err := observationInfo(k, raw)
		if err != nil {
			return nil, err
		}
		x.setObs(string(k), o)
	}
	return x, nil
}

// journalTx is one write transaction's view of the index: the base it started from and the changes the transaction made so far.
type journalTx struct {
	ix    *journalIndex
	base  *journalIndexBase
	txid  int
	cands map[string]journalCandidateInfo
	obs   map[string]journalObservationInfo
}

// journalTx returns the index for the write transaction tx, scanning the database when the index is absent or describes another commit. The
// changes the transaction records are applied when, and only when, it commits.
func (s *Store) journalTx(tx *bolt.Tx, b *bolt.Bucket) (*journalTx, error) {
	ix := &s.jix
	ix.mu.Lock()
	base := ix.base
	if base == nil || base.txid != tx.ID()-1 {
		var err error
		if base, err = scanJournalIndex(b, tx.ID()-1); err != nil {
			ix.mu.Unlock()
			return nil, err
		}
		ix.base = base
	}
	ix.mu.Unlock()
	j := &journalTx{ix: ix, base: base, txid: tx.ID(), cands: map[string]journalCandidateInfo{}, obs: map[string]journalObservationInfo{}}
	tx.OnCommit(j.apply)
	return j, nil
}

// apply runs after the commit, with the database's write lock already released: another writer may have started. It applies the changes only if
// the index still is the one this transaction started from; otherwise that writer found the commit ids apart and rebuilt it.
func (j *journalTx) apply() {
	j.ix.mu.Lock()
	defer j.ix.mu.Unlock()
	if j.ix.base != j.base || j.base.txid != j.txid-1 {
		return
	}
	for k, c := range j.cands {
		if c.deleted {
			j.base.delCand(k)
		} else {
			j.base.setCand(k, c)
		}
	}
	for k, o := range j.obs {
		if o.deleted {
			j.base.delObs(k)
		} else {
			j.base.setObs(k, o)
		}
	}
	j.base.txid = j.txid
}

func (j *journalTx) candidate(k string) (journalCandidateInfo, bool) {
	if c, ok := j.cands[k]; ok {
		return c, !c.deleted
	}
	c, ok := j.base.cands[k]
	return c, ok
}

func (j *journalTx) putCandidate(key, raw []byte) error {
	c, err := candidateInfo(key, raw)
	if err != nil {
		return err
	}
	j.cands[string(key)] = c
	return nil
}

func (j *journalTx) deleteCandidate(key []byte) {
	j.cands[string(key)] = journalCandidateInfo{deleted: true}
}

func (j *journalTx) putObservation(key, raw []byte) error {
	o, err := observationInfo(key, raw)
	if err != nil {
		return err
	}
	j.obs[string(key)] = o
	return nil
}

func (j *journalTx) deleteObservation(key []byte) {
	j.obs[string(key)] = journalObservationInfo{deleted: true}
}

// count is journalCount from the index: how many candidates and observations the journal holds, and their bytes (keys and values).
func (j *journalTx) count() (candidates, observations int, n int64, err error) {
	candidates, observations, n = len(j.base.cands), len(j.base.obs), j.base.bytes
	for k, c := range j.cands {
		if old, ok := j.base.cands[k]; ok {
			candidates--
			n -= int64(old.size)
		}
		if !c.deleted {
			candidates++
			n += int64(c.size)
		}
	}
	for k, o := range j.obs {
		if old, ok := j.base.obs[k]; ok {
			observations--
			n -= int64(old.size)
		}
		if !o.deleted {
			observations++
			n += int64(o.size)
		}
	}
	if candidates > MaxJournalCandidates || observations > MaxJournalObservations || n > MaxJournalBytes {
		return 0, 0, 0, ErrBounds
	}
	return
}

func sortedKeys(set map[string]struct{}) [][]byte {
	out := make([][]byte, 0, len(set))
	for k := range set {
		out = append(out, []byte(k))
	}
	sort.Slice(out, func(a, b int) bool { return bytes.Compare(out[a], out[b]) < 0 })
	return out
}

// candidateKeys returns, in key order, the keys of the retained candidates for which pick holds.
func (j *journalTx) candidateKeys(base map[string]struct{}, pick func(journalCandidateInfo) bool) [][]byte {
	set := map[string]struct{}{}
	for k := range base {
		if _, over := j.cands[k]; !over {
			set[k] = struct{}{}
		}
	}
	for k, c := range j.cands {
		if !c.deleted && pick(c) {
			set[k] = struct{}{}
		}
	}
	return sortedKeys(set)
}

// uncertified: the candidates with Status 0 and no resulting pair, in key order.
func (j *journalTx) uncertified() [][]byte {
	return j.candidateKeys(j.base.uncert, func(c journalCandidateInfo) bool { return c.uncert })
}

// locallyBuilt: the candidates this node built, in key order.
func (j *journalTx) locallyBuilt() [][]byte {
	return j.candidateKeys(j.base.local, func(c journalCandidateInfo) bool { return c.local })
}

// observationsOf returns, in key order, the keys of the retained observations that name the block target.
func (j *journalTx) observationsOf(target []byte) [][]byte {
	set := map[string]struct{}{}
	for k := range j.base.byTarget[string(target)] {
		if _, over := j.obs[k]; !over {
			set[k] = struct{}{}
		}
	}
	for k, o := range j.obs {
		if !o.deleted && o.target == string(target) && len(target) != 0 {
			set[k] = struct{}{}
		}
	}
	return sortedKeys(set)
}
