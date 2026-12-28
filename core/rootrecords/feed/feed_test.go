package recordsfeed

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

func id32(b byte) [32]byte { return [32]byte{b, b, b, b} }

func closureData(hRound uint64) []byte {
	a, h, r, e, k := id32(1), id32(2), id32(3), id32(4), id32(5)
	var w [32]byte
	binary.BigEndian.PutUint64(w[24:], hRound)
	return bytes.Join([][]byte{a[:], w[:], h[:], r[:], e[:], k[:]}, nil)
}

// chain is a root's source log and the source state that commits it: epoch 1 hands off at H = 100 to epoch 2 (first round 101), whose
// first block closes epoch 1 (a Closure at index 0), followed by n SessionClosed records.
type chain struct {
	state   rootrecords.State
	records []rootrecords.Record
}

func buildChain(t *testing.T, n int) chain {
	t.Helper()
	s := rootrecords.NewState(1, 1)
	s, err := s.Commit(100, 2, 101, true, id32(9))
	require.NoError(t, err)
	s, err = s.Block(2, 105)
	require.NoError(t, err)
	var recs []rootrecords.Record
	var rec rootrecords.Record
	s, rec, err = s.Close(1, closureData(100), 105, 1_500)
	require.NoError(t, err)
	recs = append(recs, rec)
	for i := 0; i < n; i++ {
		var rid [32]byte
		binary.BigEndian.PutUint64(rid[:], uint64(i)+1)
		s, rec, err = s.SessionClosed(rid, 106+uint64(i), 1_501+uint64(i))
		require.NoError(t, err)
		recs = append(recs, rec)
	}
	return chain{state: s, records: recs}
}

// cutOf is the committed block's control state and the tree path of its leaf, and the origin that block's certificate names.
func (c chain) cutOf(t *testing.T, round, refTime uint64) (Cut, observation.RootOriginV2) {
	t.Helper()
	control := &handoffstate.ControlState{Network: 5, Epoch: 2, Phase: "idle", PreviousDigest: make([]byte, 32), Pos: c.state.Bytes()}
	other := make([]byte, 32)
	other[0] = 7
	tree, err := types.NewUnicityTree(crypto.SHA256, []*types.UnicityTreeData{
		{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: control.Digest()},
		{Partition: 7, ShardTreeRoot: other},
	})
	require.NoError(t, err)
	path, err := tree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	return Cut{Control: control, Path: path}, observation.RootOriginV2{NetworkID: 5, RootRound: round, RootEpoch: 2, ReferenceTime: refTime, UnicityTreeRoot: tree.RootHash()}
}

type fakeRemote struct {
	cut        Cut
	cutErr     error
	askedFor   []CutKey
	records    []rootrecords.Record
	recordsErr error
	calls      int
	tamper     func(from uint64, batch []rootrecords.Record) []rootrecords.Record
}

func (f *fakeRemote) Cut(_ context.Context, key CutKey) (Cut, error) {
	f.askedFor = append(f.askedFor, key)
	return f.cut, f.cutErr
}

func (f *fakeRemote) Records(_ context.Context, from uint64, max int) ([]rootrecords.Record, error) {
	f.calls++
	if f.recordsErr != nil {
		return nil, f.recordsErr
	}
	end := min(from+uint64(max), uint64(len(f.records)))
	if from >= end {
		return nil, nil
	}
	batch := append([]rootrecords.Record(nil), f.records[from:end]...)
	for i := range batch {
		batch[i].Data = bytes.Clone(batch[i].Data)
	}
	if f.tamper != nil {
		batch = f.tamper(from, batch)
	}
	return batch, nil
}

func TestCursorReplacesAnInvalidHeldCut(t *testing.T) {
	c := buildChain(t, 2)
	cut, origin := c.cutOf(t, 200, 9000)
	key := keyOf(t, origin)
	remote := &fakeRemote{cut: cut, records: c.records}
	src := NewSource(remote)
	src.cuts = map[CutKey]Cut{key: {}}
	src.cutOrder = []CutKey{key}
	_, err := src.Cursor(t.Context(), origin)
	require.NoError(t, err)
	held, err := src.ControlCut(key)
	require.NoError(t, err)
	require.Equal(t, cut, held)
	_, err = src.Cursor(t.Context(), origin)
	require.NoError(t, err)
	require.Equal(t, []CutKey{key}, remote.askedFor)
	require.Equal(t, []CutKey{key}, src.cutOrder)
}

func TestACutIsVerifiedAgainstTheOriginsTreeRootAndYieldsTheCursor(t *testing.T) {
	c := buildChain(t, 3)
	cut, origin := c.cutOf(t, 110, 1_600)
	state, cursor, err := VerifyCut(cut, origin)
	require.NoError(t, err)
	require.Equal(t, c.state.Digest(), state.Digest())
	wantProgress, err := c.state.Progress(110)
	require.NoError(t, err)
	require.Equal(t, rootrecords.Cursor{Progress: wantProgress, UCTime: 1_600, TargetCount: 4, TargetTip: c.records[3].ID}, cursor)
}

func TestACutIsRefusedUnlessEveryLinkToTheOriginHolds(t *testing.T) {
	c := buildChain(t, 3)
	good, origin := c.cutOf(t, 110, 1_600)
	cloneCut := func() Cut {
		ctl := *good.Control
		ctl.Pos = bytes.Clone(ctl.Pos)
		path := *good.Path
		return Cut{Control: &ctl, Path: &path}
	}
	other := buildChain(t, 5)
	otherCut, otherOrigin := other.cutOf(t, 110, 1_600)

	// a control state with garbage where the source state goes, placed honestly in a tree of its own
	garbage := &handoffstate.ControlState{Network: 5, Epoch: 2, Phase: "idle", PreviousDigest: make([]byte, 32), Pos: []byte{1, 2, 3}}
	gtree, err := types.NewUnicityTree(crypto.SHA256, []*types.UnicityTreeData{{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: garbage.Digest()}})
	require.NoError(t, err)
	gpath, err := gtree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)
	noPos := &handoffstate.ControlState{Network: 5, Epoch: 2, Phase: "idle", PreviousDigest: make([]byte, 32)}
	ntree, err := types.NewUnicityTree(crypto.SHA256, []*types.UnicityTreeData{{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: noPos.Digest()}})
	require.NoError(t, err)
	npath, err := ntree.Certificate(handoffstate.D4ControlPartition)
	require.NoError(t, err)

	cases := map[string]func() (Cut, observation.RootOriginV2){
		"a tampered source state": func() (Cut, observation.RootOriginV2) {
			c := cloneCut()
			c.Control.Pos[len(c.Control.Pos)-1] ^= 1
			return c, origin
		},
		"a tampered control field": func() (Cut, observation.RootOriginV2) {
			c := cloneCut()
			c.Control.Epoch++
			return c, origin
		},
		"another block's tree root": func() (Cut, observation.RootOriginV2) {
			o := origin
			o.UnicityTreeRoot = bytes.Clone(origin.UnicityTreeRoot)
			o.UnicityTreeRoot[0] ^= 1
			return cloneCut(), o
		},
		"a path of a tree with another sibling": func() (Cut, observation.RootOriginV2) {
			sibling := make([]byte, 32)
			sibling[0] = 99
			tree, err := types.NewUnicityTree(crypto.SHA256, []*types.UnicityTreeData{
				{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: good.Control.Digest()},
				{Partition: 7, ShardTreeRoot: sibling},
			})
			require.NoError(t, err)
			path, err := tree.Certificate(handoffstate.D4ControlPartition)
			require.NoError(t, err)
			return Cut{Control: good.Control, Path: path}, origin
		},
		"another chain's cut under this origin": func() (Cut, observation.RootOriginV2) { return otherCut, origin },
		"no control state":                      func() (Cut, observation.RootOriginV2) { return Cut{Path: good.Path}, origin },
		"no path":                               func() (Cut, observation.RootOriginV2) { return Cut{Control: good.Control}, origin },
		"an origin without a tree root": func() (Cut, observation.RootOriginV2) {
			o := origin
			o.UnicityTreeRoot = nil
			return good, o
		},
		"a state that is not the canonical source state": func() (Cut, observation.RootOriginV2) {
			o := origin
			o.UnicityTreeRoot = gtree.RootHash()
			return Cut{Control: garbage, Path: gpath}, o
		},
		"a control state without a source state": func() (Cut, observation.RootOriginV2) {
			o := origin
			o.UnicityTreeRoot = ntree.RootHash()
			return Cut{Control: noPos, Path: npath}, o
		},
		"a round before the epoch's first": func() (Cut, observation.RootOriginV2) {
			_, o := c.cutOf(t, 50, 1_600)
			return good, o
		},
		"a UC time before the log's last record": func() (Cut, observation.RootOriginV2) {
			_, o := c.cutOf(t, 110, 1_000)
			return good, o
		},
	}
	_ = otherOrigin
	for name, build := range cases {
		cut, o := build()
		_, _, err := VerifyCut(cut, o)
		require.ErrorIs(t, err, ErrAuth, name)
	}
}

func TestTheSourceVerifiesAndRetainsTheLogTheCutAuthenticates(t *testing.T) {
	c := buildChain(t, 300) // more than one batch
	cut, origin := c.cutOf(t, 500, 9_000)
	remote := &fakeRemote{cut: cut, records: c.records}
	src := NewSource(remote)
	_, err := src.Record(0)
	require.ErrorIs(t, err, ErrUnavailable, "nothing is believed before a cut")

	cursor, err := src.Cursor(context.Background(), origin)
	require.NoError(t, err)
	require.EqualValues(t, 301, cursor.TargetCount)
	require.Equal(t, 2, remote.calls, "301 records in batches of %d", MaxBatch)
	for i := range c.records {
		r, err := src.Record(uint64(i))
		require.NoError(t, err)
		require.Equal(t, c.records[i], r)
	}
	_, err = src.Record(301)
	require.ErrorIs(t, err, ErrUnavailable)

	// a later origin of the same log fetches only what is new
	more := buildChain(t, 310)
	cut2, origin2 := more.cutOf(t, 600, 9_100)
	remote.cut, remote.records = cut2, more.records
	_, err = src.Cursor(context.Background(), origin2)
	require.NoError(t, err)
	require.Equal(t, 3, remote.calls, "only the ten new records were fetched")
	// a log that is the same count again costs nothing
	_, err = src.Cursor(context.Background(), origin2)
	require.NoError(t, err)
	require.Equal(t, 3, remote.calls)
}

func TestAnEmptyLogIsAuthenticatedAsEmptyWithoutAFetch(t *testing.T) {
	s := rootrecords.NewState(1, 1)
	c := chain{state: s}
	cut, origin := c.cutOf(t, 10, 100)
	remote := &fakeRemote{cut: cut}
	cursor, err := NewSource(remote).Cursor(context.Background(), origin)
	require.NoError(t, err)
	require.Zero(t, cursor.TargetCount)
	require.Zero(t, remote.calls)
}

func TestARootCannotSubstituteWhatItServes(t *testing.T) {
	c := buildChain(t, 5)
	cut, origin := c.cutOf(t, 200, 9_000)
	for name, tamper := range map[string]func(uint64, []rootrecords.Record) []rootrecords.Record{
		"changed content under its identifier":  func(_ uint64, b []rootrecords.Record) []rootrecords.Record { b[2].Progress++; return b },
		"a rewritten identifier":                func(_ uint64, b []rootrecords.Record) []rootrecords.Record { b[2].ID[0] ^= 1; return b },
		"a broken link":                         func(_ uint64, b []rootrecords.Record) []rootrecords.Record { b[3].Predecessor[0] ^= 1; return b },
		"a skipped record":                      func(_ uint64, b []rootrecords.Record) []rootrecords.Record { return append(b[:2], b[3:]...) },
		"a closure naming another closed epoch": func(_ uint64, b []rootrecords.Record) []rootrecords.Record { b[0].ClosedEpoch = 7; return b },
		"a closed epoch on a session close":     func(_ uint64, b []rootrecords.Record) []rootrecords.Record { b[1].ClosedEpoch = 1; return b },
		"too many records":                      func(_ uint64, b []rootrecords.Record) []rootrecords.Record { return append(b, b[0]) },
	} {
		remote := &fakeRemote{cut: cut, records: c.records, tamper: tamper}
		src := NewSource(remote)
		_, err := src.Cursor(context.Background(), origin)
		require.Error(t, err, name)
		require.False(t, errors.Is(err, ErrWire), name)
		_, rerr := src.Record(0)
		require.ErrorIs(t, rerr, ErrUnavailable, "%s: nothing unverified is retained", name)
	}
}

func TestAForkedTailIsRefusedAtTheAuthenticatedTip(t *testing.T) {
	c := buildChain(t, 5)
	fork := buildChain(t, 5)
	// a fork that agrees up to index 3 and then continues with other valid records
	s := c.state
	_ = s
	cut, origin := c.cutOf(t, 200, 9_000)
	forked := append([]rootrecords.Record(nil), c.records[:4]...)
	var rid [32]byte
	rid[0] = 0xee
	st := rootrecords.NewState(1, 1)
	st, _ = st.Commit(100, 2, 101, true, id32(9))
	st, _ = st.Block(2, 105)
	st, _, _ = st.Close(1, closureData(100), 105, 1_500)
	for i := 0; i < 3; i++ {
		var r [32]byte
		binary.BigEndian.PutUint64(r[:], uint64(i)+1)
		st, _, _ = st.SessionClosed(r, 106+uint64(i), 1_501+uint64(i))
	}
	_, r4, err := st.SessionClosed(rid, 120, 1_999)
	require.NoError(t, err)
	_, r5, err := func() (rootrecords.State, rootrecords.Record, error) {
		n, _, e := st.SessionClosed(rid, 120, 1_999)
		if e != nil {
			return rootrecords.State{}, rootrecords.Record{}, e
		}
		var r2 [32]byte
		r2[0] = 0xef
		return n.SessionClosed(r2, 121, 2_000)
	}()
	require.NoError(t, err)
	forked = append(forked, r4, r5)
	_ = fork
	remote := &fakeRemote{cut: cut, records: forked}
	src := NewSource(remote)
	_, err = src.Cursor(context.Background(), origin)
	require.ErrorIs(t, err, ErrAuth, "a well-formed log that ends at another tip is not the authenticated log")
	_, rerr := src.Record(0)
	require.ErrorIs(t, rerr, ErrUnavailable)
}

func TestWithholdingIsUnavailabilityNeverAnEmptyFeed(t *testing.T) {
	c := buildChain(t, 5)
	cut, origin := c.cutOf(t, 200, 9_000)
	for name, remote := range map[string]*fakeRemote{
		"no cut":            {cutErr: errors.New("pruned"), records: c.records},
		"a failing fetch":   {cut: cut, recordsErr: errors.New("down")},
		"an empty response": {cut: cut},
	} {
		_, err := NewSource(remote).Cursor(context.Background(), origin)
		require.ErrorIs(t, err, ErrUnavailable, name)
	}
}

func TestACachedLogThatDisagreesWithTheAuthenticatedTipIsRefused(t *testing.T) {
	a := buildChain(t, 5)
	cutA, originA := a.cutOf(t, 200, 9_000)
	src := NewSource(&fakeRemote{cut: cutA, records: a.records})
	_, err := src.Cursor(context.Background(), originA)
	require.NoError(t, err)
	// the same length, another log: the cache is never silently replaced
	b := buildChain(t, 5)
	b.records[3].Predecessor = a.records[3].Predecessor
	st := b.state
	st.Tip[0] ^= 1
	cutB, originB := chain{state: st}.cutOf(t, 201, 9_001)
	src.remotes = []Remote{&fakeRemote{cut: cutB, records: a.records}}
	_, err = src.Cursor(context.Background(), originB)
	require.ErrorIs(t, err, ErrAuth)
}

// The route is what a pair's B1 config consumes.

// The request names the committed block the way the origin does: network, root epoch, root round and tree root. A round alone names
// nothing a shard can verify (rounds overlap across epochs).
func TestTheSourceAsksForTheCutTheOriginNames(t *testing.T) {
	c := buildChain(t, 3)
	cut, origin := c.cutOf(t, 110, 1_600)
	remote := &fakeRemote{cut: cut, records: c.records}
	_, err := NewSource(remote).Cursor(context.Background(), origin)
	require.NoError(t, err)
	require.Len(t, remote.askedFor, 1)
	want := CutKey{Network: origin.NetworkID, Epoch: origin.RootEpoch, Round: origin.RootRound}
	copy(want.TreeRoot[:], origin.UnicityTreeRoot)
	require.Equal(t, want, remote.askedFor[0])
}

func TestACutOfAnotherNetworkIsNotAuthenticated(t *testing.T) {
	c := buildChain(t, 3)
	cut, origin := c.cutOf(t, 110, 1_600)
	origin.NetworkID++ // the tree root is the origin's, but the origin names another network
	_, _, err := VerifyCut(cut, origin)
	require.ErrorIs(t, err, ErrAuth)
}

func TestACutKeyNeedsATreeRootOfTheRightWidth(t *testing.T) {
	_, err := KeyOf(observation.RootOriginV2{RootRound: 1, UnicityTreeRoot: []byte{1}})
	require.ErrorIs(t, err, ErrAuth)
}

// A source mirrors exactly what it verified: a follower whose only remote is that mirror (a Source as ServerSource) reaches the same
// cursor and log without any root, and an unverified cut is never served.
func TestAVerifiedSourceMirrorsItsCutsAndRecordsToAFollower(t *testing.T) {
	c := buildChain(t, 300)
	cut, origin := c.cutOf(t, 500, 9_000)
	mirror := NewSource(&fakeRemote{cut: cut, records: c.records})
	key, err := KeyOf(origin)
	require.NoError(t, err)
	_, err = mirror.ControlCut(key)
	require.ErrorIs(t, err, ErrUnavailable, "nothing unverified is mirrored")
	want, err := mirror.Cursor(context.Background(), origin)
	require.NoError(t, err)

	follower := NewSource(mirrorRemote{mirror})
	got, err := follower.Cursor(context.Background(), origin)
	require.NoError(t, err)
	require.Equal(t, want, got)
	for i := range c.records {
		r, err := follower.Record(uint64(i))
		require.NoError(t, err)
		require.Equal(t, c.records[i], r)
	}
	_, err = mirror.Records(uint64(len(c.records))+1, 4)
	require.ErrorIs(t, err, ErrUnavailable)
}

// mirrorRemote serves a ServerSource as a Remote, as the libp2p server and client do between two nodes.
type mirrorRemote struct{ s ServerSource }

func (m mirrorRemote) Cut(_ context.Context, key CutKey) (Cut, error) { return m.s.ControlCut(key) }
func (m mirrorRemote) Records(_ context.Context, from uint64, max int) ([]rootrecords.Record, error) {
	return m.s.Records(from, max)
}

// Historical root-free recovery survives the bounded cache and a restart, through the production construction only (NewSource, then
// SetCutStore): a mirror that verified more origins than its cache holds restarts with nothing but its durable store, restores its record
// log from it, and a follower catching up from the first origin verifies every origin through that mirror alone.
func TestHistoricalCutsAndRecordsOutliveTheCacheAndARestart(t *testing.T) {
	defer func(n int) { maxMirroredCuts = n }(maxMirroredCuts)
	maxMirroredCuts = 4 // the bound is an optimization; the test exceeds it many times over
	db := memorydb.New()
	type origin struct {
		origin observation.RootOriginV2
	}
	var origins []origin
	remote := &fakeRemote{}
	mirror := NewSource(remote)
	require.NoError(t, mirror.SetCutStore(KVCutStore{DB: db}))
	for i := 0; i < 40; i++ {
		c := buildChain(t, 3+i)
		cut, o := c.cutOf(t, uint64(500+10*i), uint64(9_000+i))
		remote.cut, remote.records = cut, c.records
		_, err := mirror.Cursor(context.Background(), o)
		require.NoError(t, err)
		origins = append(origins, origin{o})
	}
	require.NoError(t, mirror.PersistenceError())

	restarted := NewSource() // the process restarted: only the durable store
	require.NoError(t, restarted.SetCutStore(KVCutStore{DB: db}))
	follower := NewSource(mirrorRemote{restarted})
	for i, o := range origins {
		_, err := follower.Cursor(context.Background(), o.origin)
		require.NoError(t, err, "origin %d", i)
	}
	_, err := restarted.Record(0)
	require.ErrorIs(t, err, ErrUnavailable, "a record loaded from disk is not used by the node itself before a cut re-authenticates it")
	_, err = mirror.cutsOnly(origins[0].origin)
	require.ErrorIs(t, err, ErrUnavailable, "the control: the in-memory cache alone has lost the first origin's cut")
}

// failingDB fails every write after the first n.
type failingDB struct {
	keyvaluedb.KeyValueDB
	writes atomic.Int32
	n      int32
}

func (d *failingDB) Write(k []byte, v any) error {
	if d.writes.Add(1) > d.n {
		return errors.New("disk full")
	}
	return d.KeyValueDB.Write(k, v)
}

// A retention failure is surfaced, not silently turned into the volatile cache: the source reports it (and its hook fires) while its own
// verification keeps working; a retained log that does not verify is refused at load.
func TestRetentionFailuresAreSurfaced(t *testing.T) {
	c := buildChain(t, 5)
	cut, o := c.cutOf(t, 500, 9_000)
	src := NewSource(&fakeRemote{cut: cut, records: c.records})
	db := &failingDB{KeyValueDB: memorydb.New(), n: 2}
	require.NoError(t, src.SetCutStore(KVCutStore{DB: db}))
	var hooked []error
	src.OnPersistError(func(err error) { hooked = append(hooked, err) })
	_, err := src.Cursor(context.Background(), o)
	require.NoError(t, err, "verification does not depend on retention")
	require.Error(t, src.PersistenceError())
	require.NotEmpty(t, hooked)

	// a tampered retained log: the second record's identifier no longer chains
	good := memorydb.New()
	store := KVCutStore{DB: good}
	require.NoError(t, store.AppendRecords(c.records))
	bad := c.records[1]
	bad.ID[0] ^= 0xff
	require.NoError(t, store.AppendRecords([]rootrecords.Record{bad}))
	require.ErrorIs(t, NewSource().SetCutStore(store), ErrAuth)
}

func (s *Source) cutsOnly(o observation.RootOriginV2) (Cut, error) {
	key, err := KeyOf(o)
	if err != nil {
		return Cut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cut, ok := s.cuts[key]; ok {
		return cut, nil
	}
	return Cut{}, ErrUnavailable
}
