package configuredprogress

import (
	"bytes"
	"context"
	"errors"
	"math/rand"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

// indexOracle recomputes, by a plain scan of the records, everything the journal index claims to hold.
type indexOracle struct {
	candidates, observations int
	bytes                    int64
	uncertified, local       []string
	byTarget                 map[string][]string
}

func scanOracle(t *testing.T, b *bolt.Bucket) indexOracle {
	t.Helper()
	o := indexOracle{byTarget: map[string][]string{}}
	n := 0
	candidates, observations, total, err := journalCount(b)
	require.NoError(t, err)
	o.candidates, o.observations, o.bytes = candidates, observations, total
	curs := b.Cursor()
	for k, raw := curs.Seek(journalCandidatePrefix); k != nil && bytes.HasPrefix(k, journalCandidatePrefix); k, raw = curs.Next() {
		w, err := decodeCandidate(raw)
		require.NoError(t, err)
		if w.Status == 0 && len(w.ResultingUC) == 0 && len(w.ResultingTR) == 0 {
			o.uncertified = append(o.uncertified, string(k))
		}
		if w.LocallyBuilt {
			o.local = append(o.local, string(k))
		}
		n++
	}
	for k, raw := curs.Seek(journalObservationPrefix); k != nil && bytes.HasPrefix(k, journalObservationPrefix); k, raw = curs.Next() {
		w, err := decodeObservation(raw)
		require.NoError(t, err)
		if len(w.TargetHash) != 0 {
			o.byTarget[string(w.TargetHash)] = append(o.byTarget[string(w.TargetHash)], string(k))
		}
	}
	require.Equal(t, n, o.candidates)
	return o
}

// requireIndexMatchesScan checks the index, when it describes the current commit, against a scan, through the same read the production code takes.
func requireIndexMatchesScan(t *testing.T, s *Store, step string) {
	t.Helper()
	require.NoError(t, s.db.View(func(tx *bolt.Tx) error {
		s.jix.mu.Lock()
		defer s.jix.mu.Unlock()
		base := s.jix.base
		if base == nil || base.txid != tx.ID() {
			return nil // absent or describing an older commit: the next writer scans again
		}
		o := scanOracle(t, tx.Bucket(bucketName))
		require.Equal(t, o.candidates, len(base.cands), "%s: candidates", step)
		require.Equal(t, o.observations, len(base.obs), "%s: observations", step)
		require.Equal(t, o.bytes, base.bytes, "%s: bytes", step)
		keys := func(set map[string]struct{}) []string {
			var out []string
			for k := range set {
				out = append(out, k)
			}
			sort.Strings(out)
			return out
		}
		require.Equal(t, o.uncertified, keys(base.uncert), "%s: uncertified", step)
		require.Equal(t, o.local, keys(base.local), "%s: locally built", step)
		require.Len(t, base.byTarget, len(o.byTarget), "%s: targets", step)
		for target, want := range o.byTarget {
			require.Equal(t, want, keys(base.byTarget[target]), "%s: observations of a target", step)
		}
		return nil
	}))
}

// requireEvictionAgrees runs the index eviction and the full-scan eviction for the pair, each in a transaction that is rolled back, and compares what they delete.
func requireEvictionAgrees(t *testing.T, s *Store, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) int {
	t.Helper()
	rollback := errors.New("rollback")
	deleted := func(f func(b *bolt.Bucket, tx *bolt.Tx) (int, error)) []string {
		var before, after []string
		var n int
		err := s.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(bucketName)
			before = candidateKeys(b)
			var e error
			if n, e = f(b, tx); e != nil {
				return e
			}
			after = candidateKeys(b)
			return rollback
		})
		require.ErrorIs(t, err, rollback)
		var gone []string
		for _, k := range before {
			i := sort.SearchStrings(after, k)
			if i == len(after) || after[i] != k {
				gone = append(gone, k)
			}
		}
		require.Equal(t, len(gone), n)
		return gone
	}
	viaIndex := deleted(func(b *bolt.Bucket, tx *bolt.Tx) (int, error) {
		jx, err := s.journalTx(tx, b)
		if err != nil {
			return 0, err
		}
		return evictDeadCandidates(b, jx, uc, tr)
	})
	viaScan := deleted(func(b *bolt.Bucket, tx *bolt.Tx) (int, error) { return evictDeadCandidatesScan(b, uc, tr) })
	require.Equal(t, viaScan, viaIndex)
	return len(viaScan)
}

func candidateKeys(b *bolt.Bucket) []string {
	var out []string
	curs := b.Cursor()
	for k, _ := curs.Seek(journalCandidatePrefix); k != nil && bytes.HasPrefix(k, journalCandidatePrefix); k, _ = curs.Next() {
		out = append(out, string(k))
	}
	return out
}

var errInjected = errors.New("injected")

// bft-core#1480: random admissions, refusals at the bounds, observations before their bodies, local proposals, uncertified branches, dead-candidate
// eviction, writes that fail at their crash points, writers that bypass the index and reopens. After every step the index equals a scan, and the
// index eviction deletes what the scan eviction deletes.
func TestJournalIndexEquivalentToScanUnderRandomOperations(t *testing.T) {
	for _, seed := range []int64{1, 2, 3, 4, 5, 6} {
		seed := seed
		t.Run("seed", func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			f := newFixture(t, 0)
			limits := JournalLimits{Candidates: 6, Observations: 12, Bytes: 16 << 20} // small: refusals at the bounds
			if seed <= 3 {
				limits = JournalLimits{Candidates: 48, Observations: 90, Bytes: 16 << 20} // large: room for the eviction to matter
			}
			chain := newCatchupChain(f, 60)
			s, path := openJournal(t, f, limits)
			// The test changes the fault hook between operations. Sample inline
			// so a sample cannot read the hook during one of those changes.
			s.jc.inline = true
			defer func() { s.Close() }()
			ctx := context.Background()
			admitJournal(t, s, f, chain.obs[0])
			head := 0            // the newest certificate committed
			var unresolved []int // heights whose certificate is committed without its body
			branch := byte(0)
			sawRefusal, sawEviction, sawFault := false, false, false
			evictedTotal := 0

			fault := func() func() {
				if rng.Intn(4) != 0 {
					return func() {}
				}
				names := []string{"before-candidate-put", "before-candidate-commit", "before-journal-observation-put", "before-journal-observation-commit", "before-observation-commit"}
				name := names[rng.Intn(len(names))]
				s.checkpoint = func(n string) error {
					if n == name {
						sawFault = true
						return errInjected
					}
					return nil
				}
				return func() { s.checkpoint = nil }
			}
			note := func(err error) {
				if err != nil && errors.Is(err, ErrCapacity) {
					sawRefusal = true
				}
			}
			uncertified := func(round uint64, auth int, local bool) JournalCandidate {
				branch++
				return JournalCandidate{Round: round, Number: round, ParentNumber: round - 1, Hash: bytes.Repeat([]byte{0xb0, branch}, 16), StateRoot: bytes.Repeat([]byte{0xc0, branch}, 16),
					ParentHash: chain.hash[round-1], ParentState: chain.root[round-1], Raw: []byte{0x81, 0x42, branch}, BlockSize: 3, LocallyBuilt: local,
					AuthorizingUC: chain.obs[auth].Certificate(), AuthorizingTR: chain.obs[auth].TechnicalRecord()}
			}
			for step := 0; step < 90; step++ {
				done := fault()
				name := ""
				switch op := rng.Intn(10); {
				case step >= 45 && op < 4: // a repeat of the newest certificate with a later technical round: it kills the uncertified candidates of the round above it
					name = "repeat"
					ir := *chain.obs[head].Certificate().InputRecord
					repeat := f.observation(&ir, chain.obs[head].TechnicalRecord().Round+uint64(1+rng.Intn(2)), 1000+uint64(step))
					p, _, err := s.PrepareObservation(ctx, f.ctx, repeat)
					if err == nil {
						evictedTotal += requireEvictionAgrees(t, s, repeat.Certificate(), repeat.TechnicalRecord())
						_, _, err = s.CommitObservation(p)
					}
					note(err)
				case step < 45 && op < 3 && head < 58:
					name = "admit block"
					err := chain.admit(ctx, s, limits, head+1)
					if err == nil {
						head++
					}
					note(err)
				case step < 45 && op == 3 && head < 58:
					name = "certificate before body"
					p, _, err := s.PrepareObservation(ctx, f.ctx, chain.obs[head+1])
					if err == nil {
						_, _, err = s.CommitObservation(p)
					}
					if err == nil {
						head++
						unresolved = append(unresolved, head)
					}
					note(err)
				case op == 4 && len(unresolved) > 0:
					name = "body after certificate"
					j := unresolved[0]
					cand := JournalCandidate{Round: uint64(j), Number: uint64(j), ParentNumber: uint64(j - 1), Hash: chain.hash[j], StateRoot: chain.root[j], ParentHash: chain.hash[j-1], ParentState: chain.root[j-1],
						Raw: []byte{1, 2, 3}, BlockSize: 3, AuthorizingUC: chain.obs[j-1].Certificate(), AuthorizingTR: chain.obs[j-1].TechnicalRecord()}
					err := s.PutJournalCandidate(ctx, f.ctx, limits, cand)
					if err == nil {
						unresolved = unresolved[1:]
					}
					note(err)
				case op == 5 || op == 6:
					name = "uncertified branch"
					note(s.PutJournalCandidate(ctx, f.ctx, limits, uncertified(uint64(head+1), head, false)))
				case op == 7:
					name = "local proposal"
					note(s.PutJournalCandidate(ctx, f.ctx, limits, uncertified(uint64(head+1), head, true)))
				case op == 8:
					name = "same candidate again"
					j := 1 + rng.Intn(head+1)
					if j > head {
						j = head
					}
					if j >= 1 {
						note(chain.admit(ctx, s, limits, j))
					}
				case op == 9:
					if rng.Intn(2) == 0 {
						name = "writer that bypasses the index"
						require.NoError(t, s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketName).Put([]byte("bypass"), []byte{byte(step)}) }))
					} else {
						name = "reopen"
						done()
						done = func() {}
						require.NoError(t, s.Close())
						var err error
						s, err = OpenConfiguredV2(path, Settings{Retain: 3})
						require.NoError(t, err)
						s.jc.inline = true
						require.NoError(t, s.EnableJournal(ctx, f.ctx, limits))
					}
				}
				done()
				requireIndexMatchesScan(t, s, name)
				// the production path still accepts the journal it keeps
				_, err := s.LoadJournal(ctx, f.ctx, limits)
				require.NoError(t, err, name)
				if name == "repeat" {
					sawEviction = true
				}
			}
			t.Logf("seed %d: head %d, refusals %v, faults %v, repeats %v, dead candidates evicted %d", seed, head, sawRefusal, sawFault, sawEviction, evictedTotal)
			if seed <= 3 {
				require.Positive(t, evictedTotal, "the run must evict dead candidates, or it proves nothing about the eviction")
			}
		})
	}
}

// A refused or failed write leaves the index as it was, and a writer that bypasses it is noticed by the commit id.
func TestJournalIndexIgnoresRolledBackTransactions(t *testing.T) {
	f := newFixture(t, 0)
	limits := JournalLimits{Candidates: 2, Observations: 8, Bytes: 16 << 20}
	chain := newCatchupChain(f, 6)
	s, _ := openJournal(t, f, limits)
	defer s.Close()
	ctx := context.Background()
	admitJournal(t, s, f, chain.obs[0])
	require.NoError(t, chain.admit(ctx, s, limits, 1))
	require.NoError(t, chain.admit(ctx, s, limits, 2))
	requireIndexMatchesScan(t, s, "two admitted")
	s.jix.mu.Lock()
	before := len(s.jix.base.cands)
	baseTx := s.jix.base.txid
	s.jix.mu.Unlock()
	require.Equal(t, 2, before)
	// the journal is full of certified blocks: the third is refused, and the transaction that refused it changed nothing
	require.ErrorIs(t, chain.admit(ctx, s, limits, 3), ErrCapacity)
	s.jix.mu.Lock()
	require.Equal(t, 2, len(s.jix.base.cands))
	require.Equal(t, baseTx, s.jix.base.txid)
	s.jix.mu.Unlock()
	requireIndexMatchesScan(t, s, "after the refusal")
	// a write that fails after it put the candidate
	s.checkpoint = func(n string) error {
		if n == "before-candidate-commit" {
			return errInjected
		}
		return nil
	}
	limits2 := JournalLimits{Candidates: 2, Observations: 8, Bytes: 16 << 20}
	require.ErrorIs(t, s.PutJournalCandidate(ctx, f.ctx, limits2, JournalCandidate{Round: 3, Number: 3, ParentNumber: 2, Hash: chain.hash[3], StateRoot: chain.root[3], ParentHash: chain.hash[2], ParentState: chain.root[2],
		Raw: []byte{1}, BlockSize: 1, AuthorizingUC: chain.obs[2].Certificate(), AuthorizingTR: chain.obs[2].TechnicalRecord()}), ErrCapacity)
	s.checkpoint = nil
	requireIndexMatchesScan(t, s, "after the failed write")
}

// The race detector: writers through the store while another goroutine reads the journal.
func TestJournalIndexConcurrentWriters(t *testing.T) {
	f := newFixture(t, 0)
	limits := JournalLimits{Candidates: 64, Observations: 128, Bytes: 16 << 20}
	chain := newCatchupChain(f, 30)
	s, _ := openJournal(t, f, limits)
	defer s.Close()
	ctx := context.Background()
	admitJournal(t, s, f, chain.obs[0])
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			// a writer that bypasses the index, so that the commit ids and the index's rebuilds interleave with the store's writers
			_ = s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketName).Put([]byte("bypass"), []byte{1}) })
		}
	}()
	for j := 1; j <= 30; j++ {
		require.NoError(t, chain.admit(ctx, s, limits, j))
	}
	close(stop)
	wg.Wait()
	_, err := s.LoadJournal(ctx, f.ctx, limits)
	require.NoError(t, err)
	// one more write by the store, then the index must describe the database
	require.NoError(t, s.PutJournalCandidate(ctx, f.ctx, limits, JournalCandidate{Round: 31, Number: 31, ParentNumber: 30, Hash: bytes.Repeat([]byte{9}, 32), StateRoot: bytes.Repeat([]byte{8}, 32), ParentHash: chain.hash[30], ParentState: chain.root[30],
		Raw: []byte{1}, BlockSize: 1, AuthorizingUC: chain.obs[30].Certificate(), AuthorizingTR: chain.obs[30].TechnicalRecord()}))
	requireIndexMatchesScan(t, s, "after concurrent writers")
}

// At the observation bound a repeat certificate frees the earlier repeats of the same input record (bft-core#1019, rule 2); the index follows the deletions.
func TestJournalIndexFollowsSupersededObservations(t *testing.T) {
	f := newFixture(t, 0)
	limits := JournalLimits{Candidates: 8, Observations: 6, Bytes: 16 << 20}
	chain := newCatchupChain(f, 3)
	s, _ := openJournal(t, f, limits)
	defer s.Close()
	ctx := context.Background()
	admitJournal(t, s, f, chain.obs[0])
	for j := 1; j <= 3; j++ {
		require.NoError(t, chain.admit(ctx, s, limits, j))
	}
	ir := *chain.obs[3].Certificate().InputRecord
	for i := 0; i < 12; i++ {
		repeat := f.observation(&ir, chain.obs[3].TechnicalRecord().Round+uint64(i+1), 1000+uint64(i))
		p, _, err := s.PrepareObservation(ctx, f.ctx, repeat)
		require.NoError(t, err)
		_, _, err = s.CommitObservation(p)
		require.NoError(t, err, "repeat %d: the bound is met by freeing the superseded repeats", i)
		requireIndexMatchesScan(t, s, "repeat")
		s.jix.mu.Lock()
		require.LessOrEqual(t, len(s.jix.base.obs), limits.Observations)
		s.jix.mu.Unlock()
	}
}

// bft-core#1481 review 2: rebuilding the index enforces the hard limits before it decodes the record that would cross one, as the count it
// replaced did on raw key and value sizes. The journal is filled exactly to the limit with valid records, and the first record beyond it is
// malformed: the rebuild gives ErrBounds, not the decode error of that record, and leaves the index it had. At the limit itself it succeeds.
func TestJournalIndexRebuildEnforcesTheHardLimitsBeforeDecoding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix []byte
		limit  int
	}{
		{"observations", journalObservationPrefix, MaxJournalObservations},
		{"candidates", journalCandidatePrefix, MaxJournalCandidates},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, 0)
			limits := JournalLimits{Candidates: 8, Observations: 16, Bytes: 16 << 20}
			chain := newCatchupChain(f, 2)
			s, _ := openJournal(t, f, limits)
			defer s.Close()
			admitJournal(t, s, f, chain.obs[0])
			require.NoError(t, chain.admit(context.Background(), s, limits, 1))
			s.jix.mu.Lock()
			prior := s.jix.base
			s.jix.mu.Unlock()
			require.NotNil(t, prior)
			rebuild := func() error {
				return s.db.Update(func(tx *bolt.Tx) error {
					_, err := s.journalTx(tx, tx.Bucket(bucketName))
					return err
				})
			}
			// a writer that bypasses the index: valid copies of a record of the kind, up to exactly the limit of that kind
			require.NoError(t, s.db.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket(bucketName)
				var valid []byte
				have := 0
				c := b.Cursor()
				for k, v := c.Seek(tc.prefix); k != nil && bytes.HasPrefix(k, tc.prefix); k, v = c.Next() {
					if valid == nil {
						valid = bytes.Clone(v)
					}
					have++
				}
				require.NotEmpty(t, valid)
				for i := 0; have < tc.limit; i++ {
					if err := b.Put(append(bytes.Clone(tc.prefix), 'z', byte(i>>8), byte(i)), valid); err != nil {
						return err
					}
					have++
				}
				return nil
			}))
			require.NoError(t, rebuild(), "exactly at the limit, with valid records, the index is rebuilt")
			s.jix.mu.Lock()
			rebuilt := s.jix.base
			s.jix.mu.Unlock()
			require.NotSame(t, prior, rebuilt)
			// the first record beyond the limit is malformed (it sorts last and was never decoded before the count crossed)
			require.NoError(t, s.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(bucketName).Put(append(bytes.Clone(tc.prefix), 'z', 0xff, 0xff, 0xff), []byte("junk"))
			}))
			require.ErrorIs(t, rebuild(), ErrBounds)
			s.jix.mu.Lock()
			require.Same(t, rebuilt, s.jix.base, "the index it had is untouched by the refusal")
			s.jix.mu.Unlock()
		})
	}
}

// the combined raw size is a limit too, judged before the record that crosses it is decoded. The journal is filled with candidate records that are
// each valid and within their own bound (4 MiB of body), up to a single byte below the combined limit, and a small malformed observation is the
// first record beyond it: the rebuild gives ErrBounds, which only the cumulative check can; with it removed the malformed record's decode
// error comes out instead.
func TestJournalIndexRebuildEnforcesTheByteLimitBeforeDecoding(t *testing.T) {
	f := newFixture(t, 0)
	limits := JournalLimits{Candidates: 8, Observations: 16, Bytes: 16 << 20}
	chain := newCatchupChain(f, 2)
	s, _ := openJournal(t, f, limits)
	defer s.Close()
	admitJournal(t, s, f, chain.obs[0])
	require.NoError(t, chain.admit(context.Background(), s, limits, 1))
	rebuild := func() error {
		return s.db.Update(func(tx *bolt.Tx) error {
			_, err := s.journalTx(tx, tx.Bucket(bucketName))
			return err
		})
	}
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		var total int64
		var valid []byte
		for _, prefix := range [][]byte{journalCandidatePrefix, journalObservationPrefix} {
			c := b.Cursor()
			for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
				total += int64(len(k) + len(v))
				if valid == nil && bytes.Equal(prefix, journalCandidatePrefix) {
					valid = bytes.Clone(v)
				}
			}
		}
		require.NotNil(t, valid)
		w, err := decodeCandidate(valid)
		require.NoError(t, err)
		// fillers of 4 MiB, then smaller ones, each valid on its own, until less than one small record fits below the limit
		n := 0
		for _, size := range []int{4 << 20, 64 << 10, 1 << 10, 0} {
			w.Raw = make([]byte, size)
			filler, err := encodeCandidate(w)
			require.NoError(t, err)
			_, err = decodeCandidate(filler)
			require.NoError(t, err, "each filler record is valid on its own")
			for {
				key := append(bytes.Clone(journalCandidatePrefix), 'z', byte(n>>8), byte(n))
				if total+int64(len(key)+len(filler)) > MaxJournalBytes-64 {
					break
				}
				require.NoError(t, b.Put(key, filler))
				total += int64(len(key) + len(filler))
				n++
			}
		}
		// a malformed observation, small, that is the first record to take the total past the limit (it sorts after every candidate)
		key := append(bytes.Clone(journalObservationPrefix), 'z', 0xff)
		require.GreaterOrEqual(t, MaxJournalBytes-total-int64(len(key))+1, int64(0))
		junk := make([]byte, MaxJournalBytes-total-int64(len(key))+1)
		require.Less(t, len(junk), 1<<10, "the excess record is small next to the fillers")
		return b.Put(key, junk)
	}))
	require.ErrorIs(t, rebuild(), ErrBounds)
}
