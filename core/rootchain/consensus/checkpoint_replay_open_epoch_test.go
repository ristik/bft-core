package consensus

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

type replayGapPosition struct{ epoch, round, parent uint64 }

// replayGapWorld is a committed chain over several epochs and one checkpoint follower's real store on it.
type replayGapWorld struct {
	t       *testing.T
	path    string
	db      storage.BoltDB
	chain   []replayGapPosition
	index   map[[2]uint64]int
	cross   []suffixCrossing // crossing out of epoch 2+i
	epoch   uint64           // where the store stands
	round   uint64
	at      int // index in chain of the last block this store committed or jumped to; -1 at the first anchor
	acked   map[int]bool
	start   int // index of the first position after the first gap's start; -1 without a gap
	size    uint64
	dropped int
	log     []string
}

func replayGapObservation(p replayGapPosition) storage.ObservationInput {
	h := sha256.Sum256(fmt.Appendf(nil, "%d/%d", p.epoch, p.round))
	return storage.ObservationInput{RootEpoch: p.epoch, RootRound: p.round, ParentRound: p.parent, BlockHash: h, StateRoot: sha256.Sum256(h[:])}
}

func replayGapBlock(p replayGapPosition) *storage.ExecutedBlock {
	h := bytes.Repeat([]byte{byte(p.round), byte(p.epoch)}, 16)
	b := &storage.ExecutedBlock{BlockData: &drctypes.BlockData{Epoch: p.epoch, Round: p.round, Qc: &drctypes.QuorumCert{
		VoteInfo:         &drctypes.RoundInfo{RoundNumber: p.parent, ParentRoundNumber: p.parent - 1, Epoch: p.epoch, CurrentRootHash: h},
		LedgerCommitInfo: &basetypes.UnicitySeal{Version: 1, Hash: h}}},
		ShardState: storage.ShardStates{States: map[basetypes.PartitionShardID]*storage.ShardInfo{}}, HashAlgo: crypto.SHA256}
	b.CommitQc = b.BlockData.Qc
	return b
}

func newReplayGapWorld(t *testing.T, chain []replayGapPosition, cross []suffixCrossing, firstAnchor uint64, size uint64) *replayGapWorld {
	w := &replayGapWorld{t: t, path: filepath.Join(t.TempDir(), "rootchain.db"), chain: chain, cross: cross, index: map[[2]uint64]int{}, at: -1,
		acked: map[int]bool{}, start: -1, size: size}
	for i, p := range chain {
		w.index[[2]uint64{p.epoch, p.round}] = i
	}
	w.open()
	require.NoError(t, w.db.MarkCheckpointFollower([32]byte{1}))
	w.anchor(2, firstAnchor, &storage.AnchorOwed{BelowEpoch: 1, Below: 1, Epoch: 1, Sealed: 3})
	t.Cleanup(func() { _ = w.db.Close() })
	return w
}

func (w *replayGapWorld) open() {
	db, err := storage.OpenRootBoltStorageWithDurability(w.path, storage.RootDurability{})
	require.NoError(w.t, err)
	w.db = db
}

func (w *replayGapWorld) anchor(epoch, slot uint64, owed *storage.AnchorOwed) {
	a := &drctypes.EpochAnchor{Epoch: epoch, Slot: slot, GenesisID: bytes.Repeat([]byte{1}, 32), StateRoot: bytes.Repeat([]byte{4}, 32)}
	root := &storage.ExecutedBlock{BlockData: &drctypes.BlockData{Version: 3, Epoch: epoch, Round: slot, Payload: &drctypes.Payload{Version: 3}, Anchor: a},
		ShardState: storage.ShardStates{States: map[basetypes.PartitionShardID]*storage.ShardInfo{}}}
	require.NoError(w.t, w.db.InstallEpochAnchorRoot(root, a, owed))
	w.epoch, w.round = epoch, slot
}

// enter installs the next epoch's anchor over whatever the store has not committed of its own epoch.
func (w *replayGapWorld) enter() {
	c := w.cross[w.epoch-2]
	sealed := w.chain[w.index[[2]uint64{c.epoch, c.sealed}]]
	head := replayGapObservation(sealed)
	from, at := w.round, w.at
	w.log = append(w.log, fmt.Sprintf("anchor into %d from (%d,%d), S=%d slot=%d", w.epoch+1, w.epoch, w.round, c.sealed, c.anchor))
	w.anchor(w.epoch+1, c.anchor, &storage.AnchorOwed{BelowEpoch: c.epoch, Below: from, Epoch: c.epoch, Sealed: c.sealed, Head: &head})
	if from < c.sealed && w.start < 0 {
		w.start = at + 1
	}
	for w.at+1 < len(w.chain) && w.chain[w.at+1].epoch < w.epoch {
		w.at++
	}
}

func (w *replayGapWorld) live(n int) {
	if w.at+1 >= len(w.chain) {
		return
	}
	if next := w.chain[w.at+1]; next.epoch != w.epoch {
		w.enter()
	} else if c := w.crossing(w.epoch); c != nil && w.round >= c.sealed && n%2 == 0 {
		w.enter() // the switch can come before the outgoing tail is committed here
	}
	var obs []storage.ObservationInput
	for ; n > 0 && w.at+1 < len(w.chain) && w.chain[w.at+1].epoch == w.epoch; n-- {
		w.at++
		obs = append(obs, replayGapObservation(w.chain[w.at]))
	}
	if len(obs) == 0 {
		return
	}
	w.round = w.chain[w.at].round
	w.log = append(w.log, fmt.Sprintf("live %d to (%d,%d)", len(obs), w.epoch, w.round))
	require.NoError(w.t, w.db.CommitBlock(replayGapBlock(w.chain[w.at]), nil, nil, obs))
}

func (w *replayGapWorld) crossing(epoch uint64) *suffixCrossing {
	if i := int(epoch) - 2; i < len(w.cross) {
		return &w.cross[i]
	}
	return nil
}

func (w *replayGapWorld) jump(n int) {
	to := min(w.at+n, len(w.chain)-1)
	if to <= w.at {
		return
	}
	for w.epoch < w.chain[to].epoch {
		w.enter()
	}
	if to <= w.at {
		return
	}
	below := w.round
	head := w.chain[to]
	w.log = append(w.log, fmt.Sprintf("jump (%d,%d)->(%d,%d)", w.epoch, below, head.epoch, head.round))
	require.NoError(w.t, w.db.CommitBlockReplay(replayGapBlock(head), below, []storage.ObservationInput{replayGapObservation(head)}))
	if head.round > below+1 && w.start < 0 {
		w.start = w.at + 1
	}
	w.at, w.round = to, head.round
}

func (w *replayGapWorld) ack(n int) {
	pending, _, err := w.db.PendingObservations(n)
	require.NoError(w.t, err)
	for _, o := range pending {
		require.NoError(w.t, w.db.AckObservation(o.ID(), [32]byte{1}))
		w.acked[w.index[[2]uint64{o.RootEpoch, o.RootRound}]] = true
	}
	if len(pending) > 0 {
		w.log = append(w.log, fmt.Sprintf("ack %d", len(pending)))
	}
}

// restart reopens the store; with loss the unsynced replica is gone and the store falls back to its durable root.
func (w *replayGapWorld) restart(loss bool) {
	require.NoError(w.t, w.db.Close())
	if loss {
		require.NoError(w.t, os.Remove(w.path+".chain"))
	}
	w.open()
	if !loss {
		return
	}
	blocks, err := w.db.LoadBlocks()
	require.NoError(w.t, err)
	require.NotEmpty(w.t, blocks)
	var root *storage.ExecutedBlock
	for _, b := range blocks {
		if root == nil || b.BlockData.Epoch > root.BlockData.Epoch || b.BlockData.Epoch == root.BlockData.Epoch && b.GetRound() > root.GetRound() {
			root = b
		}
	}
	w.epoch, w.round = root.BlockData.Epoch, root.GetRound()
	w.at = -1
	for i, p := range w.chain {
		if p.epoch < w.epoch || p.epoch == w.epoch && p.round <= w.round {
			w.at = i
		}
	}
	_, cur, err := w.db.PendingObservations(0)
	require.NoError(w.t, err)
	for i := range w.acked {
		p := w.chain[i]
		if !cur.Set || p.epoch > cur.ID.Epoch || p.epoch == cur.ID.Epoch && p.round > cur.ID.Round {
			delete(w.acked, i)
		}
	}
	gap, err := w.db.ReadCheckpointReplayGap()
	require.NoError(w.t, err)
	if gap == nil {
		w.start = -1
	}
	w.log = append(w.log, fmt.Sprintf("power loss, back at (%d,%d) cursor (%d,%d)", w.epoch, w.round, cur.ID.Epoch, cur.ID.Round))
}

// tail reports whether a position is an old epoch's block after its sealed snapshot, which a crossing may leave out.
func (w *replayGapWorld) tail(i int) bool {
	c := w.crossing(w.chain[i].epoch)
	return c != nil && w.chain[i].round > c.sealed
}

func replayGapBefore(ae, ar, be, br uint64) bool { return ae < be || ae == be && ar < br }

func replayGapTop(g *storage.CheckpointReplayGap) (uint64, uint64) {
	if g.RoundEpoch == 0 {
		return g.BelowEpoch, g.Round
	}
	return g.RoundEpoch, g.Round
}

// check: whatever the record or the open queue claims is really there, and the history the observer took has no hole.
func (w *replayGapWorld) check() (complete bool) {
	t := w.t
	fail := func(f string, a ...any) { t.Fatalf(f+"\nhistory: %q", append(a, w.log)...) }
	gap, err := w.db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	rec, err := w.db.SuffixReplay()
	require.NoError(t, err)
	pending, cur, err := w.db.PendingObservations(1 << 20)
	require.NoError(t, err)
	have := map[int]bool{}
	for i := range w.acked {
		have[i] = true
	}
	for _, o := range pending {
		have[w.index[[2]uint64{o.RootEpoch, o.RootRound}]] = true
	}
	if gap == nil {
		return true
	}
	topEpoch, top := replayGapTop(gap)
	covers := rec != nil && rec.BelowEpoch == gap.BelowEpoch && rec.Below == gap.Below && !replayGapBefore(rec.ToEpoch, rec.To, topEpoch, top)
	for i := w.start; i <= w.at; i++ {
		p := w.chain[i]
		claimed := covers || rec != nil && rec.BelowEpoch == gap.BelowEpoch && rec.Below == gap.Below && !replayGapBefore(rec.ToEpoch, rec.To, p.epoch, p.round)
		if claimed && !have[i] && !w.tail(i) {
			fail("(%d,%d) is claimed as covered but neither queued nor consumed: gap %+v rec %+v cursor %+v", p.epoch, p.round, gap, rec, cur.ID)
		}
		if cur.Set && !replayGapBefore(cur.ID.Epoch, cur.ID.Round, p.epoch, p.round) && !w.acked[i] && !w.tail(i) {
			fail("the cursor (%d,%d) passed (%d,%d), which the observer never took", cur.ID.Epoch, cur.ID.Round, p.epoch, p.round)
		}
	}
	return covers && cur.Set && !replayGapBefore(cur.ID.Epoch, cur.ID.Round, topEpoch, top)
}

// fetch runs up to steps chunks of the worker's loop with sources that hold everything above floor; it reports whether nothing is owed.
func (w *replayGapWorld) fetch(steps int, floor int) (done bool, err error) {
	gap, err := w.db.ReadCheckpointReplayGap()
	require.NoError(w.t, err)
	head, err := w.db.ReadReplayGapHead()
	require.NoError(w.t, err)
	if gap == nil {
		return true, nil
	}
	require.NotNil(w.t, head, "history %q", w.log)
	rec, err := w.db.SuffixReplay()
	require.NoError(w.t, err)
	owed, ok := storage.OwedReplay(rec, gap, gap.BelowEpoch, gap.BelowEpoch, gap.Below, head.RootEpoch, head.RootRound)
	if !ok {
		return true, nil
	}
	rng := suffixRange{fromEpoch: owed.BelowEpoch, from: owed.Below + 1, toEpoch: owed.ToEpoch, to: owed.To}
	cross := w.cross[rng.fromEpoch-2 : rng.toEpoch-2]
	discarded := 0
	for ; steps > 0; steps-- {
		rec, err := w.db.SuffixReplay()
		require.NoError(w.t, err)
		var runs []storage.SuffixSegment
		if rec != nil {
			runs = append(runs, storage.SuffixSegment{BelowEpoch: rec.BelowEpoch, Below: rec.Below, ToEpoch: rec.ToEpoch, To: rec.To})
			if rec.Pending != nil {
				runs = append(runs, *rec.Pending)
			}
		}
		c, more, err := planSuffixChunk(rng, cross, runs, w.size)
		var unfit *unfitRunError
		if errors.As(err, &unfit) && discarded < 2 {
			require.NoError(w.t, w.db.DiscardSuffixRun(unfit.pending))
			discarded++
			w.dropped++
			w.log = append(w.log, "dropped a run: "+err.Error())
			continue
		}
		if err != nil {
			return false, err
		}
		if !more {
			return true, nil
		}
		var set []storage.ObservationInput
		for i, p := range w.chain {
			if p.epoch == c.epoch && p.round >= c.from && p.round <= c.end {
				if i < floor {
					return false, fmt.Errorf("the source no longer holds (%d,%d)", p.epoch, p.round)
				}
				set = append(set, replayGapObservation(p))
			}
		}
		if len(set) == 0 || set[len(set)-1].RootRound != c.end {
			return false, fmt.Errorf("no committed block at the chunk's end %+v", c)
		}
		first := set[0]
		var after storage.ObservationID
		switch { // judgeSuffixReplay's own choice
		case first.ParentRound == c.base && (c.below == nil || *c.below == c.base):
			after = c.after
		case c.below != nil:
			if first.ParentRound != *c.below {
				return false, fmt.Errorf("the set continues from round %d, the chunk from round %d", first.ParentRound, *c.below)
			}
			after = storage.ObservationID{Epoch: c.epoch, Round: *c.below}
		case first.ParentRound > c.base && first.ParentRound < c.from:
			after = storage.ObservationID{Epoch: c.epoch, Round: first.ParentRound}
		default:
			return false, fmt.Errorf("the set starts at (%d,%d) after %d", first.RootEpoch, first.RootRound, first.ParentRound)
		}
		w.log = append(w.log, fmt.Sprintf("stage (%d,%d]..(%d,%d)", after.Epoch, after.Round, c.epoch, c.end))
		if _, err := w.db.StageSuffixReplay(after.Epoch, after.Round, c.epoch, c.end, set); err != nil {
			return false, err
		}
		w.check()
	}
	return false, nil
}

// settle is a source that answers everything again: within a few attempts the store must be whole.
func (w *replayGapWorld) settle() {
	var err error
	for range 12 {
		var done bool
		done, err = w.fetch(400, 0)
		w.ack(1 << 20)
		if complete := w.check(); done && complete {
			return
		}
	}
	gap, _ := w.db.ReadCheckpointReplayGap()
	rec, _ := w.db.SuffixReplay()
	n := len(w.log)
	w.t.Fatalf("the duty never closes although the sources hold everything: %v\ngap %+v\nrecord %+v\nlast steps %q", err, gap, rec, w.log[max(0, n-24):])
}

func replayGapChain(rnd *rand.Rand, epochs int, perEpoch int) (chain []replayGapPosition, cross []suffixCrossing, firstAnchor uint64) {
	firstAnchor = 40
	anchor := firstAnchor
	for e := uint64(2); e < uint64(2+epochs); e++ {
		round := anchor
		n := perEpoch + rnd.Intn(perEpoch)
		sealedAt := n - 1 - rnd.Intn(4)
		var sealed uint64
		for i := range n {
			parent := round
			round++
			if rnd.Intn(5) == 0 {
				round += uint64(1 + rnd.Intn(3))
			}
			chain = append(chain, replayGapPosition{e, round, parent})
			if i == sealedAt {
				sealed = round
			}
		}
		if int(e) == 1+epochs {
			break
		}
		next := round + uint64(rnd.Intn(3))
		if rnd.Intn(3) == 0 {
			next = max(sealed-1, anchor+1) // the seal came late: the epochs' rounds overlap
		}
		cross = append(cross, suffixCrossing{epoch: e, sealed: sealed, root: []byte{1}, anchor: next})
		anchor = next
	}
	return chain, cross, firstAnchor
}

// Random histories of one store: live commits, jumps, epoch switches, partial reconstructions, acknowledgements, restarts, power loss.
func TestReplayGapRandomHistories(t *testing.T) {
	prior := storage.GatedQueueWindow
	t.Cleanup(func() { storage.GatedQueueWindow = prior })
	dropped := 0
	for seed := range 300 {
		t.Run(strconv.Itoa(seed), func(t *testing.T) {
			rnd := rand.New(rand.NewSource(int64(seed)))
			storage.GatedQueueWindow = uint64(8 + rnd.Intn(60))
			size := uint64(5 + rnd.Intn(30))
			chain, cross, first := replayGapChain(rnd, 1+rnd.Intn(3), 40)
			w := newReplayGapWorld(t, chain, cross, first, size)
			for range 60 {
				switch rnd.Intn(12) {
				case 0, 1, 2, 3, 4:
					w.live(1 + rnd.Intn(4))
				case 5:
					w.jump(2 + rnd.Intn(8))
				case 6, 7, 8:
					w.ack(1 + rnd.Intn(12))
				case 9, 10:
					_, _ = w.fetch(1+rnd.Intn(3), 0)
				case 11:
					w.restart(rnd.Intn(2) == 0)
				}
				w.check()
			}
			w.settle()
			dropped += w.dropped
		})
	}
	t.Logf("runs dropped by the plan: %d", dropped)
}

// The first gap stays open over an epoch switch while the root keeps committing. The sources come back; the range of the new epoch is deeper
// than one chunk.
func TestReplayGapOpenAcrossEpochAndChunkBoundary(t *testing.T) {
	prior := storage.GatedQueueWindow
	storage.GatedQueueWindow = 40
	t.Cleanup(func() { storage.GatedQueueWindow = prior })
	var chain []replayGapPosition
	for r := uint64(41); r <= 63; r++ {
		chain = append(chain, replayGapPosition{2, r, r - 1})
	}
	for r := uint64(64); r <= 140; r++ {
		chain = append(chain, replayGapPosition{3, r, r - 1})
	}
	cross := []suffixCrossing{{epoch: 2, sealed: 60, root: []byte{1}, anchor: 63}}
	for _, tc := range []struct {
		name string
		run  func(w *replayGapWorld)
	}{
		{"commits past the queue window, no second jump", func(w *replayGapWorld) {
			w.live(1)
			w.jump(10)
			for range 60 {
				w.live(1)
			}
		}},
		{"a second jump in the new epoch", func(w *replayGapWorld) {
			w.live(1)
			w.jump(10)
			for range 30 {
				w.live(1)
			}
			w.jump(5)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newReplayGapWorld(t, chain, cross, 40, 20)
			tc.run(w)
			w.settle()
			t.Logf("dropped %d runs", w.dropped)
		})
	}
}

// The same with the limits a release uses: the queue window and the export bound for a committee of up to 38 members.
func TestReplayGapOpenAcrossEpochAtReleaseLimits(t *testing.T) {
	require.EqualValues(t, 4096, storage.GatedQueueWindow)
	size := min(backfillChunk, uint64(storage.ReplayChunkFor(7)))
	require.EqualValues(t, 4096, size)
	var chain []replayGapPosition
	for r := uint64(41); r <= 603; r++ {
		chain = append(chain, replayGapPosition{2, r, r - 1})
	}
	for r := uint64(604); r <= 9000; r++ {
		chain = append(chain, replayGapPosition{3, r, r - 1})
	}
	w := newReplayGapWorld(t, chain, []suffixCrossing{{epoch: 2, sealed: 600, root: []byte{1}, anchor: 603}}, 40, size)
	w.live(1)
	w.jump(3)
	for w.round < 6500 {
		w.live(1)
	}
	w.log = nil
	for range 4 {
		if done, err := w.fetch(400, 0); err != nil {
			t.Logf("attempt: %v", err)
		} else if done {
			break
		}
	}
	w.ack(1 << 20)
	gap, err := w.db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	_, cur, err := w.db.PendingObservations(0)
	require.NoError(t, err)
	require.Equal(t, uint64(6500), cur.ID.Round, "gap %+v cursor %+v steps %q", gap, cur.ID, w.log)
	require.True(t, w.check(), "the full reconstructed history reached the observer")
}
