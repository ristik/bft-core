package storage

import (
	"bytes"
	"crypto"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// These tests look at the certificates a commit hands out, not only at the state: every record a shard gets is certified once, and with
// the seal that becomes the shard's reference, so a shard that signs for the certificate it was sent signs the time the chain expects.

// shardRecord names what a certificate certifies: the shard's input and technical record.
type shardRecord struct {
	key  types.PartitionShardID
	hash string
}

func recordOf(t testing.TB, key types.PartitionShardID, ir *types.InputRecord, tr certification.TechnicalRecord) shardRecord {
	t.Helper()
	raw, err := types.Cbor.Marshal([]any{ir, tr})
	require.NoError(t, err)
	return shardRecord{key: key, hash: string(raw)}
}

func responseKey(cr *certification.CertificationResponse) types.PartitionShardID {
	return types.PartitionShardID{PartitionID: cr.Partition, ShardID: cr.Shard.Key()}
}

func sealOf(cr *certification.CertificationResponse) rctypes.ShardReference {
	s := cr.UC.UnicitySeal
	return rctypes.ShardReference{Round: s.RootChainRoundNumber, Time: s.Timestamp, Epoch: s.Epoch}
}

// deliveries follows a chain and checks each commit's certificates against the references of the next block.
type deliveries struct {
	c         *testChain
	refs      map[types.PartitionShardID]rctypes.ShardReference
	changes   []shardRecord       // the records the chain made, in order
	certified map[shardRecord]int // how often each was certified
	last      map[types.PartitionShardID]*certification.CertificationResponse
}

func follow(c *testChain) *deliveries {
	return &deliveries{c: c, refs: map[types.PartitionShardID]rctypes.ShardReference{}, certified: map[shardRecord]int{}, last: map[types.PartitionShardID]*certification.CertificationResponse{}}
}

func (d *deliveries) next(changed, timedOut []types.PartitionID) {
	t := d.c.t
	t.Helper()
	qc := d.c.propose(changed, timedOut)
	block, err := d.c.store.Block(d.c.round)
	require.NoError(t, err)
	for key := range block.ShardState.Changed {
		si := block.ShardState.States[key]
		d.changes = append(d.changes, recordOf(t, key, si.IR, si.TR))
	}
	d.c.process(qc)
	sent := map[types.PartitionShardID]*certification.CertificationResponse{}
	for _, cr := range d.c.issued {
		key := responseKey(cr)
		require.NotContains(t, sent, key, "one certificate per shard and commit")
		sent[key], d.last[key] = cr, cr
		d.certified[recordOf(t, key, cr.UC.InputRecord, cr.Technical)]++
	}
	parents, err := d.c.store.RequestParents(d.c.round, qc)
	require.NoError(t, err)
	for _, si := range parents.Shards() {
		key := types.PartitionShardID{PartitionID: si.PartitionID, ShardID: si.ShardID.Key()}
		now := rctypes.ShardReference{Round: si.Reference.Round, Time: si.Reference.Time, Epoch: si.Reference.Epoch}
		if cr := sent[key]; cr != nil {
			require.Equal(t, sealOf(cr), now, "round %d: the certificate carries the seal the next block judges the shard by", d.c.round)
		} else {
			require.Equal(t, d.refs[key], now, "round %d: no certificate, so no other reference", d.c.round)
		}
		d.refs[key] = now
	}
}

// settle adds blocks without changes until nothing is pending.
func (d *deliveries) settle() {
	for range 3 {
		d.next(nil, nil)
	}
}

func deliveryChain(t *testing.T) *testChain {
	return newTestChainOn(t, t.TempDir(), newDB(t), chainShard{partition: 1, epochStarts: []uint64{1}}, chainShard{partition: 2, epochStarts: []uint64{1}}, chainShard{partition: 3, epochStarts: []uint64{1}})
}

func (d *deliveries) requireEachOnce() {
	t := d.c.t
	t.Helper()
	require.NotEmpty(t, d.changes)
	for _, r := range d.changes {
		require.Equal(t, 1, d.certified[r], "a record of partition %s", r.key.PartitionID)
	}
	require.Len(t, d.certified, len(d.changes), "nothing else is certified")
}

func TestWithoutGapsEachChangeIsCertifiedOnceWithTheReferenceSeal(t *testing.T) {
	d := follow(deliveryChain(t))
	d.settle()
	for i := range 40 {
		switch i % 4 {
		case 0:
			d.next([]types.PartitionID{1, 2}, nil)
		case 1:
			d.next([]types.PartitionID{2, 3}, nil)
		case 2:
			d.next([]types.PartitionID{1}, nil)
		default:
			d.next(nil, nil)
		}
		if i == 20 { // T2 of the shard that is quiet from here
			for range 10 {
				d.next([]types.PartitionID{1}, nil)
			}
			d.next(nil, []types.PartitionID{3})
		}
	}
	d.settle()
	d.requireEachOnce()
	require.Greater(t, len(d.changes), 40)
}

// After gaps one certificate commits several blocks at once: each shard waiting in any of them is certified once, with the seal of the
// newest block, which is its reference from then on.
func TestAfterGapsEachWaitingShardIsCertifiedOnceWithTheReferenceSeal(t *testing.T) {
	t.Run("one gap, and three in a row", func(t *testing.T) {
		for _, gaps := range []int{1, 3} {
			d := follow(deliveryChain(t))
			d.settle()
			committed := d.c.store.CommittedRound()
			for i := range gaps {
				d.c.skip = 1
				d.next([]types.PartitionID{types.PartitionID(i + 1)}, nil)
				require.Empty(t, d.c.issued)
			}
			require.Greater(t, d.c.round, committed+uint64(gaps))
			d.next(nil, nil)
			require.Len(t, d.c.issued, gaps, "one certificate commits all of them")
			for _, cr := range d.c.issued {
				require.Equal(t, d.c.round-1, cr.UC.GetRootRoundNumber())
			}
			d.settle()
			d.requireEachOnce()
		}
	})
	t.Run("random gaps", func(t *testing.T) {
		for seed := range uint64(20) {
			rnd := rand.New(rand.NewPCG(seed, 1))
			d := follow(deliveryChain(t))
			d.settle()
			for range 80 {
				d.c.skip = uint64(max(0, rnd.IntN(6)-3))
				var changed []types.PartitionID
				for p := types.PartitionID(1); p <= 3; p++ {
					if rnd.IntN(2) == 0 {
						changed = append(changed, p)
					}
				}
				d.next(changed, nil)
			}
			d.settle()
			d.requireEachOnce()
		}
	})
}

// A shard's configuration can switch while its last change still waits. If one commit covers both, only the newer record is certified.
func TestAShardThatChangesAgainWhileItWaitsGetsTheNewestRecord(t *testing.T) {
	const start = 8
	chain := func() *deliveries {
		d := follow(newTestChainOn(t, t.TempDir(), newDB(t), chainShard{partition: 1, epochStarts: []uint64{1, start}}, chainShard{partition: 2, epochStarts: []uint64{1}}))
		for d.c.round < start-2 {
			d.next(nil, nil)
		}
		return d
	}
	key := types.PartitionShardID{PartitionID: 1, ShardID: types.ShardID{}.Key()}

	t.Run("no gap: both, one after the other", func(t *testing.T) {
		d := chain()
		n := len(d.changes)
		d.next([]types.PartitionID{1}, nil)
		d.next(nil, nil)
		require.Len(t, d.changes, n+2, "premise: a request in one block, the switch in the next")
		d.settle()
		d.requireEachOnce()
	})
	t.Run("a gap between them: the newest only", func(t *testing.T) {
		d := chain()
		n := len(d.changes)
		d.next([]types.PartitionID{1}, nil)
		d.c.skip = 1
		d.next(nil, nil)
		require.Len(t, d.changes, n+2, "premise: a request in one block, the switch in the next")
		require.Empty(t, d.c.issued)
		d.next(nil, nil)
		require.Len(t, d.c.issued, 1)
		require.EqualValues(t, 1, d.c.issued[0].Technical.Epoch)
		require.Equal(t, sealOf(d.last[key]), d.refs[key])
		d.settle()
		require.Zero(t, d.certified[d.changes[n]], "the record that was replaced before it was certified")
		require.Equal(t, 1, d.certified[d.changes[n+1]])
	})
}

// A shard that starts later has no reference until its first record is certified, and does not disturb the others.
func TestAShardThatStartsLaterIsCertifiedBeforeItsFirstRequest(t *testing.T) {
	const start = 7
	d := follow(newTestChainOn(t, t.TempDir(), newDB(t), chainShard{partition: 1, epochStarts: []uint64{1}}, chainShard{partition: 2, epochStarts: []uint64{start}}))
	key := types.PartitionShardID{PartitionID: 2, ShardID: types.ShardID{}.Key()}
	d.settle()
	for d.c.round < start-1 {
		d.next([]types.PartitionID{1}, nil)
	}
	require.NotContains(t, d.refs, key)
	d.next([]types.PartitionID{1}, nil)
	parents, err := d.c.store.RequestParents(d.c.round, d.c.highQc)
	require.NoError(t, err)
	si, _ := parents.Shard(2, types.ShardID{})
	require.True(t, si.Reference.Inherited)
	require.False(t, si.Reference.Known())
	require.Zero(t, d.refs[key].Round)
	d.next([]types.PartitionID{1}, nil)
	require.Equal(t, uint64(start), d.refs[key].Round, "certified by the seal of its first block")
	for range 6 {
		d.next([]types.PartitionID{1, 2}, nil)
	}
	d.settle()
	d.requireEachOnce()
}

// replayOn builds another root over the chain's blocks that processes only some of the certificates. judged, if set, gets the snapshot
// that root would select the requests of the next block with, for each block.
func (c *testChain) replayOn(t testing.TB, db PersistentStore, processes func(i int) bool, issued func([]*certification.CertificationResponse), judged func(i int, p *RequestParents)) {
	t.Helper()
	store, err := New(crypto.SHA256, db, c.orch, c.log, GenesisPins{})
	require.NoError(t, err)
	c.feed(t, store, processes, issued, judged)
}

// feed gives a root the chain's blocks after the one it has committed.
func (c *testChain) feed(t testing.TB, store *BlockStore, processes func(i int) bool, issued func([]*certification.CertificationResponse), judged func(i int, p *RequestParents)) {
	t.Helper()
	from := store.CommittedRound()
	for i, b := range c.blocks {
		if b.Round <= from {
			continue
		}
		root, err := store.Add(b, chainVerifierT2{store, c.t2})
		require.NoError(t, err)
		require.EqualValues(t, c.qcs[i].VoteInfo.CurrentRootHash, root)
		if processes(i) {
			certs, err := store.ProcessQc(c.qcs[i])
			require.NoError(t, err)
			if issued != nil {
				issued(certs)
			}
		}
		if judged != nil {
			parents, err := store.RequestParents(b.Round, c.qcs[i])
			require.NoError(t, err)
			judged(i, parents)
		}
	}
}

// replay is what another root that processes only some of the certificates hands out: the last one per shard and the seal of each record.
func (d *deliveries) replay(t *testing.T, processes func(i int) bool) (map[types.PartitionShardID]*certification.CertificationResponse, map[shardRecord]rctypes.ShardReference) {
	t.Helper()
	last, seals := map[types.PartitionShardID]*certification.CertificationResponse{}, map[shardRecord]rctypes.ShardReference{}
	d.c.replayOn(t, newDB(t), processes, func(certs []*certification.CertificationResponse) {
		for _, cr := range certs {
			last[responseKey(cr)] = cr
			seals[recordOf(t, responseKey(cr), cr.UC.InputRecord, cr.Technical)] = sealOf(cr)
		}
	}, nil)
	return last, seals
}

func gappyChain(t *testing.T, seed uint64) *deliveries {
	rnd := rand.New(rand.NewPCG(seed, 2))
	d := follow(deliveryChain(t))
	d.settle()
	for range 60 {
		d.c.skip = uint64(max(0, rnd.IntN(6)-4))
		d.next([]types.PartitionID{types.PartitionID(1 + rnd.IntN(3))}, nil)
	}
	d.settle()
	return d
}

func newDB(t *testing.T) PersistentStore {
	t.Helper()
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "blocks.db"), WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Two roots that commit at different moments certify a record with the same round and time. The one that commits rarely may leave out a
// record that has been replaced by then, never the newest one.
func TestRootsThatCommitAtDifferentMomentsCertifyWithTheSameSeal(t *testing.T) {
	for seed := range uint64(5) {
		d := gappyChain(t, seed)
		_, prompt := d.replay(t, func(int) bool { return true })
		require.Len(t, prompt, len(d.certified))
		rnd := rand.New(rand.NewPCG(seed, 3))
		last, late := d.replay(t, func(i int) bool { return i == len(d.c.blocks)-1 || rnd.IntN(4) == 0 })
		require.Less(t, len(late), len(prompt), "premise: some commits were skipped over")
		for r, seal := range late {
			require.Equal(t, prompt[r], seal)
		}
		for key, cr := range d.last {
			require.Equal(t, sealOf(cr), sealOf(last[key]))
			require.True(t, bytes.Equal(cr.UC.InputRecord.Hash, last[key].UC.InputRecord.Hash))
		}
	}
}

// A root that stops after it stored a commit and before it sent the certificates, and one that takes over the state of another root, both
// hold the certificate with the reference seal: it is what the handshake and the refusal of a stale request send to the shard.
func TestAStoredOrRecoveredRootHoldsTheCertificateWithTheReferenceSeal(t *testing.T) {
	requireHeld := func(d *deliveries, store *BlockStore) {
		t.Helper()
		for key, ref := range d.refs {
			si := store.ShardInfo(key.PartitionID, types.ShardID{})
			require.NotNil(t, si)
			require.Equal(t, ref, sealOf(si.LastCR), "partition %s", key.PartitionID)
			require.Equal(t, sealOf(d.last[key]), sealOf(si.LastCR))
		}
	}
	for _, gap := range []uint64{0, 1} {
		dir := t.TempDir()
		db, err := NewBoltStorage(filepath.Join(dir, "blocks.db"), WithNoSync())
		require.NoError(t, err)
		d := follow(newTestChainOn(t, dir, db, chainShard{partition: 1, epochStarts: []uint64{1}}, chainShard{partition: 2, epochStarts: []uint64{1}}))
		d.settle()
		d.c.skip = gap
		d.next([]types.PartitionID{1, 2}, nil)
		d.next(nil, nil) // commits the change; its certificates are due now and are not sent
		require.Len(t, d.c.issued, 2)

		recovered, _, err := d.c.recoverInto(received(t, d.c.state()))
		require.NoError(t, err)
		requireHeld(d, recovered)

		require.NoError(t, db.Close())
		again, err := NewBoltStorage(filepath.Join(dir, "blocks.db"), WithNoSync())
		require.NoError(t, err)
		reopened, err := New(crypto.SHA256, again, d.c.orch, d.c.log, GenesisPins{})
		require.NoError(t, err)
		requireHeld(d, reopened)
		require.NoError(t, again.Close())
	}
}

// Round 4853 of a test network: a leader completed the certificate of its predecessor's block and committed with it, but nobody saw its
// proposal. The others went on from an older certificate and committed the same change later, with a later seal. A timeout and a request at
// the exact boundary are then judged alike by every root, whichever of the certificates it saw and committed with, and whoever leads next.
func TestEveryCommitTimingJudgesTimeoutsAndRequestsAlike(t *testing.T) {
	d := follow(deliveryChain(t))
	c := d.c
	c.t2 = 4
	d.settle()
	// hidden proposes a block whose certificate only an early root sees; the chain goes on from the block's parent after a gap
	hidden := func(changed ...types.PartitionID) int {
		tip := c.round
		c.propose(changed, nil)
		c.round, c.skip = tip, 2
		return len(c.blocks) - 1
	}
	first := len(c.blocks)
	d.next([]types.PartitionID{1}, nil)
	early := []int{hidden(2)}
	d.next(nil, nil)
	require.Empty(t, c.issued, "premise: the gap delays the commit of the change")
	d.next(nil, nil)
	key := types.PartitionShardID{PartitionID: 1, ShardID: types.ShardID{}.Key()}
	require.Equal(t, c.round-1, d.refs[key].Round, "premise: the change has a later seal than the one the early root commits it with")
	d.next([]types.PartitionID{1}, nil) // a request built on that seal
	early = append(early, hidden(3))
	d.next(nil, nil)
	d.next(nil, nil)
	reference := d.refs[key].Round
	for c.round < reference+c.t2-1 {
		d.next(nil, nil)
	}
	d.next(nil, []types.PartitionID{1}) // T2 to the round after the reference seal
	early = append(early, hidden())
	d.next(nil, nil)
	d.next(nil, nil)
	require.Equal(t, 1, d.certified[d.changes[len(d.changes)-1]], "premise: the repeat is certified")
	last := len(c.blocks)

	want := make([][]*ShardInfo, last)
	c.replayOn(t, newMemoryStore(), func(i int) bool { return !slices.Contains(early, i) }, nil, func(i int, p *RequestParents) { want[i] = p.Shards() })
	// every combination of the certificates the root commits with when they arrive, those of the first and the last two blocks always among them
	first, last = first+1, last-2
	free := last - first
	require.LessOrEqual(t, free, 12)
	for timing := range uint64(1) << free {
		processes := func(i int) bool { return i < first || i >= last || timing>>(i-first)&1 == 1 }
		c.replayOn(t, newMemoryStore(), processes, nil, func(i int, p *RequestParents) {
			require.Len(t, p.Shards(), len(want[i]))
			for j, si := range p.Shards() {
				require.Equal(t, want[i][j].Reference, si.Reference, "timing %b, block %d", timing, i)
				require.Equal(t, want[i][j].RoundTag(), si.RoundTag())
			}
		})
	}
}
