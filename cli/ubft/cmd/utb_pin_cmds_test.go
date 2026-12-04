package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
)

// served builds a page function over in-memory servers: the source name selects the history, and its tip may be cut or the source made unreachable.
type served struct {
	srv map[string]*gettrustbase.Server
	err map[string]error
}

func (s served) page(_ context.Context, src string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
	if e := s.err[src]; e != nil {
		return nil, nil, e
	}
	req := &gettrustbase.Request{Version: gettrustbase.Version, Network: 5, FromEpoch: from, MaxEntries: 64, MaxBytes: uint32(types.DefaultTrustBaseMaxResponse)}
	if to != 0 {
		req.ToEpoch = &to
	}
	enc, err := s.srv[src].Respond(req).Encode()
	if err != nil {
		return nil, nil, err
	}
	resp, _, err := types.DecodeTrustBaseResponse(enc, types.TrustBasePageLimits)
	if err != nil {
		return nil, nil, err
	}
	var ents [][]byte
	for _, e := range resp.Entries {
		ents = append(ents, e)
	}
	return resp, ents, nil
}

func newServed(t *testing.T, c *utbchain.Chain, upTo map[string]uint64) served {
	s := served{srv: map[string]*gettrustbase.Server{}, err: map[string]error{}}
	for name, tip := range upTo {
		srv, err := gettrustbase.NewServer(c.Store(t, tip), gettrustbase.Config{})
		require.NoError(t, err)
		s.srv[name] = srv
	}
	return s
}

func entryID(t *testing.T, b []byte) [32]byte {
	e, err := types.DecodeRootTrustBaseV2(b)
	require.NoError(t, err)
	id, err := e.EntryID()
	require.NoError(t, err)
	return id
}

func TestCompareSources(t *testing.T) {
	c := utbchain.New(t, 10)
	good := entryID(t, c.Entries[5]) // epoch 7
	o := compareOptions{Epoch: 7, MinSources: 2}
	ctx := context.Background()

	t.Run("fresh sources agree", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 10, "b": 10, "c": 8})
		rep, err := compareSources(ctx, []string{"a", "b", "c"}, s.page, o)
		require.NoError(t, err)
		require.Equal(t, good, rep.Agreed.EntryID)
		require.Equal(t, c.Entries[5], rep.Agreed.Entry)
	})
	t.Run("a stale source is an error unless allowed", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 10, "b": 10, "old": 5})
		rep, err := compareSources(ctx, []string{"a", "b", "old"}, s.page, o)
		require.Error(t, err)
		require.Equal(t, "behind", rep.Results[2].Status)
		o2 := o
		o2.AllowUnavailable = true
		_, err = compareSources(ctx, []string{"a", "b", "old"}, s.page, o2)
		require.NoError(t, err)
	})
	t.Run("an unavailable source", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 10, "b": 10})
		s.err["down"] = errors.New("connection refused")
		_, err := compareSources(ctx, []string{"a", "b", "down"}, s.page, o)
		require.Error(t, err)
		o2 := o
		o2.AllowUnavailable = true
		_, err = compareSources(ctx, []string{"a", "b", "down"}, s.page, o2)
		require.NoError(t, err)
	})
	t.Run("too few agreeing sources", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 10})
		_, err := compareSources(ctx, []string{"a"}, s.page, o)
		require.ErrorContains(t, err, "at least 2")
	})
	t.Run("a divergent source is a disagreement", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 10, "b": 10})
		// a different history at epoch 7 under the same genesis
		f := utbchain.Facts(c.Members, 7, 700)
		f.StateHash = []byte("divergent-history-state-hash!!!!")
		prev, err := types.DecodeRootTrustBaseV2(c.Entries[4])
		require.NoError(t, err)
		e, err := buildAlt(c.Members, prev, f)
		require.NoError(t, err)
		forked := s.page
		pf := func(ctx context.Context, src string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
			resp, ents, err := forked(ctx, src, from, to)
			if src == "b" && err == nil && len(ents) == 1 {
				ents = [][]byte{e}
			}
			return resp, ents, err
		}
		_, err = compareSources(ctx, []string{"a", "b"}, pf, o)
		require.ErrorIs(t, err, ErrSourcesDisagree)
	})
	t.Run("wrong network and expected identity", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 10, "b": 10})
		o2 := o
		n := uint64(9)
		o2.Network = &n
		_, err := compareSources(ctx, []string{"a", "b"}, s.page, o2)
		require.ErrorContains(t, err, "network")
		o3 := o
		other := [32]byte{1}
		o3.ExpectID = &other
		_, err = compareSources(ctx, []string{"a", "b"}, s.page, o3)
		require.ErrorContains(t, err, "expected")
		o4 := o
		o4.ExpectID = &good
		_, err = compareSources(ctx, []string{"a", "b"}, s.page, o4)
		require.NoError(t, err)
	})
	t.Run("an invalid entry from a source", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 10, "b": 10})
		pf := func(ctx context.Context, src string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
			resp, ents, err := s.page(ctx, src, from, to)
			if src == "b" && err == nil {
				ents = [][]byte{{1, 2, 3}}
			}
			return resp, ents, err
		}
		_, err := compareSources(ctx, []string{"a", "b"}, pf, o)
		require.ErrorContains(t, err, "invalid entry")
	})
}

func TestSyncPinnedFromURLsIsBoundedByTheStoreNotTheSource(t *testing.T) {
	c := utbchain.New(t, 12)
	genesis, pin := c.Genesis, c.Pin(t)
	open := func() *utbstore.Store {
		s, err := utbstore.OpenPinned(memorydb.New(), genesis, pin, utbstore.Pin{Epoch: 5, EntryID: entryID(t, c.Entries[3]), Entry: c.Entries[3]})
		require.NoError(t, err)
		return s
	}
	s := newServed(t, c, map[string]uint64{"full": 12, "short": 8})
	store := open()
	n, err := syncPinnedFromURLs(context.Background(), store, []string{"short", "full"}, s.page)
	require.NoError(t, err)
	require.Equal(t, 7, n)
	require.Equal(t, uint64(12), store.Tip().Epoch)

	// an unreachable source gives no progress and is reported
	s.err["down"] = errors.New("down")
	store = open()
	n, err = syncPinnedFromURLs(context.Background(), store, []string{"down"}, s.page)
	require.Error(t, err)
	require.Zero(t, n)
	require.Equal(t, uint64(5), store.Tip().Epoch)

	// a source claiming a far tip but serving a forged entry is refused by the store
	pf := func(ctx context.Context, src string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
		resp, ents, err := s.page(ctx, "full", from, to)
		if err == nil && len(ents) > 0 {
			ents[0] = append([]byte{}, ents[0]...)
			ents[0][len(ents[0])-3] ^= 0xff
		}
		return resp, ents, err
	}
	store = open()
	_, err = syncPinnedFromURLs(context.Background(), store, []string{"x"}, pf)
	require.Error(t, err)
	require.Equal(t, uint64(5), store.Tip().Epoch)
}

func TestPinFlagsValidateAndOpenTheStore(t *testing.T) {
	c := utbchain.New(t, 6)
	dir := t.TempDir()
	genesisFile := filepath.Join(dir, "genesis.cbor")
	gb, err := c.Genesis.MarshalCBOR()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(genesisFile, gb, 0o644))
	entryFile := filepath.Join(dir, "pin.cbor")
	require.NoError(t, os.WriteFile(entryFile, c.Entries[3], 0o644)) // epoch 5
	genesisID := fmt.Sprintf("0x%x", c.Pin(t))
	pinID := fmt.Sprintf("0x%x", entryID(t, c.Entries[3]))
	base := &baseFlags{}
	db := filepath.Join(dir, "utb.db")

	var none utbPinFlags
	p, err := none.pin()
	require.NoError(t, err)
	require.Nil(t, p, "no pin flags: the genesis-rooted start, unchanged")

	for name, f := range map[string]utbPinFlags{
		"an entry file without the id": {EntryFile: entryFile},
		"malformed id":                 {ID: "0x12"},
		"missing entry file":           {ID: pinID, EntryFile: filepath.Join(dir, "nope")},
	} {
		f := f
		_, err := f.pin()
		require.Error(t, err, name)
	}

	good := utbPinFlags{ID: pinID, EntryFile: entryFile}
	pin, err := good.pin()
	require.NoError(t, err)
	st, closeDB, err := openUTBEntryStoreAt(base, genesisFile, genesisID, db, "x", nil, pin)
	require.NoError(t, err)
	require.Equal(t, uint64(5), st.Tip().Epoch)
	_, err = st.Append(c.Entries[4])
	require.NoError(t, err)
	closeDB()

	// restart: the entry file is no longer needed, the database holds the pin
	again := utbPinFlags{ID: pinID}
	pin, err = again.pin()
	require.NoError(t, err)
	st, closeDB, err = openUTBEntryStoreAt(base, genesisFile, genesisID, db, "x", nil, pin)
	require.NoError(t, err)
	require.Equal(t, uint64(6), st.Tip().Epoch)
	closeDB()

	// another pin never moves the base
	other := utbPinFlags{ID: fmt.Sprintf("0x%x", entryID(t, c.Entries[4]))}
	pin, err = other.pin()
	require.NoError(t, err)
	_, _, err = openUTBEntryStoreAt(base, genesisFile, genesisID, db, "x", nil, pin)
	require.ErrorIs(t, err, utbstore.ErrPin)

	// a root, the bundle tools and the evidence tool open without a pin: they refuse the pinned database with a clear reason
	_, _, err = openUTBEntryStore(base, genesisFile, genesisID, db, "x", nil)
	require.ErrorIs(t, err, utbstore.ErrPinnedDB)
	require.ErrorContains(t, err, "pinned entry")
}

// The shard node's own start-up step (shardNodeRun calls openShardUTBStore with its flags): the pin is honoured, a restart keeps it, another pin is
// refused, pin flags without the UTB profile are refused, and the age of the pin is announced as not checked.
func TestShardNodeStartUpOpensTheStoreAtTheOperatorsPin(t *testing.T) {
	c := utbchain.New(t, 6)
	dir := t.TempDir()
	genesisFile := filepath.Join(dir, "genesis.cbor")
	gb, err := c.Genesis.MarshalCBOR()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(genesisFile, gb, 0o644))
	entryFile := filepath.Join(dir, "pin.cbor")
	require.NoError(t, os.WriteFile(entryFile, c.Entries[3], 0o644))
	pinID := fmt.Sprintf("0x%x", entryID(t, c.Entries[3]))
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	flags := func(pin utbPinFlags) *shardNodeRunFlags {
		return &shardNodeRunFlags{baseFlags: &baseFlags{HomeDir: dir}, UTBGenesisFile: genesisFile, UTBGenesisID: fmt.Sprintf("0x%x", c.Pin(t)), UTBPin: pin,
			UTBEntriesDBFile: filepath.Join(dir, "shard.db")}
	}
	st, closeDB, err := openShardUTBStore(flags(utbPinFlags{ID: pinID, EntryFile: entryFile}), nil, log)
	require.NoError(t, err)
	pin, pinned := st.Pinned()
	require.True(t, pinned, "the store starts at the pin, not at the genesis")
	require.Equal(t, uint64(5), pin.Epoch)
	require.Contains(t, logs.String(), "NOT checked")
	_, err = st.Append(c.Entries[4])
	require.NoError(t, err)
	closeDB()

	st, closeDB, err = openShardUTBStore(flags(utbPinFlags{ID: pinID}), nil, log)
	require.NoError(t, err)
	require.Equal(t, uint64(6), st.Tip().Epoch, "a restart keeps the progress")
	closeDB()

	_, _, err = openShardUTBStore(flags(utbPinFlags{ID: fmt.Sprintf("0x%x", entryID(t, c.Entries[4]))}), nil, log)
	require.ErrorIs(t, err, utbstore.ErrPin, "another pin is refused")
	_, _, err = openShardUTBStore(flags(utbPinFlags{}), nil, log)
	require.ErrorIs(t, err, utbstore.ErrPinnedDB, "no pin on a pinned database is refused")

	noProfile := flags(utbPinFlags{ID: pinID})
	noProfile.UTBGenesisFile = ""
	_, _, err = openShardUTBStore(noProfile, nil, log)
	require.ErrorContains(t, err, "needs --utb-genesis")
	plain := flags(utbPinFlags{})
	plain.UTBGenesisFile = ""
	st, _, err = openShardUTBStore(plain, nil, log)
	require.NoError(t, err)
	require.Nil(t, st)

	src, err := os.ReadFile("shard_node_run.go")
	require.NoError(t, err)
	require.Contains(t, string(src), "openShardUTBStore(flags, trustBases[0], operatorLog)", "shardNodeRun opens its store through the pin-aware step")
}

func TestPinnedBundleCacheRefusesAnIncompleteHistory(t *testing.T) {
	c := utbchain.New(t, 6)
	pinned, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), utbstore.Pin{EntryID: entryID(t, c.Entries[3]), Entry: c.Entries[3]})
	require.NoError(t, err)
	cache := &utbBundleCache{src: pinned, budget: 1 << 20}
	_, err = cache.get()
	require.ErrorIs(t, err, gettrustbase.ErrIncompleteHistory)
	full := &utbBundleCache{src: c.Store(t, 6), budget: 1 << 20}
	_, err = full.get()
	require.NoError(t, err)
}

func TestSyncReportsAConflictingSourceEvenWhenAnotherAddedEntries(t *testing.T) {
	c := utbchain.New(t, 12)
	s := newServed(t, c, map[string]uint64{"good": 12})
	forged := func(ctx context.Context, src string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
		if src != "bad" {
			return s.page(ctx, src, from, to)
		}
		resp, ents, err := s.page(ctx, "good", from, to)
		if err == nil && len(ents) > 0 {
			ents[0] = append([]byte{}, ents[0]...)
			ents[0][len(ents[0])-3] ^= 0xff
		}
		return resp, ents, err
	}
	st, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), utbstore.Pin{EntryID: entryID(t, c.Entries[3]), Entry: c.Entries[3]})
	require.NoError(t, err)
	n, err := syncPinnedFromURLs(context.Background(), st, []string{"good", "bad"}, forged)
	require.NoError(t, err, "the second source has nothing newer to offer after the first filled the store")
	require.Equal(t, 7, n)
	st2, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), utbstore.Pin{EntryID: entryID(t, c.Entries[3]), Entry: c.Entries[3]})
	require.NoError(t, err)
	// the conflicting source is asked first and added nothing, the good one then adds entries: the refusal is still reported
	n, err = syncPinnedFromURLs(context.Background(), st2, []string{"bad", "good"}, forged)
	require.Error(t, err)
	require.Positive(t, n)
	require.Equal(t, uint64(12), st2.Tip().Epoch)
}

func TestCompareCountsASourceOnce(t *testing.T) {
	c := utbchain.New(t, 10)
	s := newServed(t, c, map[string]uint64{"a": 10})
	_, err := compareSources(context.Background(), []string{"a", "a", "a/"}, s.page, compareOptions{Epoch: 7, MinSources: 2})
	require.ErrorContains(t, err, "at least 2")
}

func TestPinFlagsOfTheShardNodeAreOnlyTheIDAndTheEntry(t *testing.T) {
	cmd := shardNodeRunCmd(&baseFlags{})
	for _, f := range []string{"utb-pin-id", "utb-pin-entry"} {
		require.NotNil(t, cmd.Flags().Lookup(f), f)
	}
	for _, f := range []string{"utb-pin-seal", "utb-max-pin-age", "utb-pin-warn-age", "utb-pin-epoch"} {
		require.Nil(t, cmd.Flags().Lookup(f), f)
	}
	require.Nil(t, rootNodeRunCmd(&baseFlags{}).Flags().Lookup("utb-pin-id"), "a root takes no pin")
}

// buildAlt builds an alternative entry that is correctly signed by the first three members.
func buildAlt(ms []utbchain.Member, prev *types.RootTrustBaseV2, f utb.SuccessorFacts) ([]byte, error) {
	e, err := utb.BuildUnsigned(prev, f)
	if err != nil {
		return nil, err
	}
	for _, m := range ms[:3] {
		if err := e.Sign(m.ID, m.Signer); err != nil {
			return nil, err
		}
	}
	return e.MarshalCBOR()
}
