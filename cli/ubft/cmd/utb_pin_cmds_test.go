package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		s := newServed(t, c, map[string]uint64{"http://a": 10, "http://b": 10, "http://c": 8})
		rep, err := compareSources(ctx, []string{"http://a", "http://b", "http://c"}, s.page, o)
		require.NoError(t, err)
		require.Equal(t, good, rep.Agreed.EntryID)
		require.Equal(t, c.Entries[5], rep.Agreed.Entry)
	})
	t.Run("a stale source is an error unless allowed", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"http://a": 10, "http://b": 10, "http://old": 5})
		rep, err := compareSources(ctx, []string{"http://a", "http://b", "http://old"}, s.page, o)
		require.Error(t, err)
		require.Equal(t, "behind", rep.Results[2].Status)
		o2 := o
		o2.AllowUnavailable = true
		_, err = compareSources(ctx, []string{"http://a", "http://b", "http://old"}, s.page, o2)
		require.NoError(t, err)
	})
	t.Run("an unavailable source", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"http://a": 10, "http://b": 10})
		s.err["http://down"] = errors.New("connection refused")
		_, err := compareSources(ctx, []string{"http://a", "http://b", "http://down"}, s.page, o)
		require.Error(t, err)
		o2 := o
		o2.AllowUnavailable = true
		_, err = compareSources(ctx, []string{"http://a", "http://b", "http://down"}, s.page, o2)
		require.NoError(t, err)
	})
	t.Run("too few agreeing sources", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"http://a": 10, "http://old": 5})
		_, err := compareSources(ctx, []string{"http://a"}, s.page, o)
		require.ErrorContains(t, err, "at least 2 are required by --min-sources")
		_, err = compareSources(ctx, []string{"http://a", "http://old"}, s.page, o)
		require.ErrorContains(t, err, "at least 2 are required by --min-sources")
		one := compareOptions{Epoch: 7, MinSources: 1, ExpectID: &good}
		rep, err := compareSources(ctx, []string{"http://a"}, s.page, one)
		require.NoError(t, err)
		require.Equal(t, good, rep.Agreed.EntryID)
	})
	t.Run("a divergent source is a disagreement", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"http://a": 10, "http://b": 10})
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
			if src == "http://b" && err == nil && len(ents) == 1 {
				ents = [][]byte{e}
			}
			return resp, ents, err
		}
		_, err = compareSources(ctx, []string{"http://a", "http://b"}, pf, o)
		require.ErrorIs(t, err, ErrSourcesDisagree)
	})
	t.Run("wrong network and expected identity", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"http://a": 10, "http://b": 10})
		o2 := o
		n := uint64(9)
		o2.Network = &n
		_, err := compareSources(ctx, []string{"http://a", "http://b"}, s.page, o2)
		require.ErrorContains(t, err, "network")
		o3 := o
		other := [32]byte{1}
		o3.ExpectID = &other
		rep, err := compareSources(ctx, []string{"http://a", "http://b"}, s.page, o3)
		require.ErrorContains(t, err, fmt.Sprintf("entry 0x%x but --expect-id requires 0x%x", good, other))
		require.Nil(t, rep.Agreed)
		o4 := o
		o4.ExpectID = &good
		_, err = compareSources(ctx, []string{"http://a", "http://b"}, s.page, o4)
		require.NoError(t, err)
	})
	t.Run("an invalid entry from a source", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"http://a": 10, "http://b": 10})
		pf := func(ctx context.Context, src string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
			resp, ents, err := s.page(ctx, src, from, to)
			if src == "http://b" && err == nil {
				ents = [][]byte{{1, 2, 3}}
			}
			return resp, ents, err
		}
		_, err := compareSources(ctx, []string{"http://a", "http://b"}, pf, o)
		require.ErrorContains(t, err, "invalid entry")
	})
}

func TestUTBCompareRejectsAnExplicitEmptyOrInvalidID(t *testing.T) {
	for _, id := range []string{"", "0x01", "not hex"} {
		cmd := trustBaseUTBCompareCmd()
		cmd.SetArgs([]string{"--source", "unused", "--epoch", "7", "--expect-id", id})
		require.ErrorContains(t, cmd.Execute(), "--expect-id must be a 32-byte hex string")
	}
}

func TestUTBCompareWritesConfirmationOnlyAfterIndependentAgreement(t *testing.T) {
	c := utbchain.New(t, 2)
	to := uint64(2)
	req := &gettrustbase.Request{Version: gettrustbase.Version, Network: 5, FromEpoch: 2, ToEpoch: &to, MaxEntries: 1, MaxBytes: uint32(types.DefaultTrustBaseMaxResponse)}
	s := newServed(t, c, map[string]uint64{"source": 2})
	page, err := s.srv["source"].Respond(req).Encode()
	require.NoError(t, err)
	serve := func() string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(page)
		}))
		t.Cleanup(server.Close)
		return server.URL
	}
	a, b := serve(), serve()
	id := fmt.Sprintf("0x%x", entryID(t, c.Entries[0]))
	path := filepath.Join(t.TempDir(), "pin-confirmation.json")
	compare := func(sourcesAndPin ...string) error {
		cmd := trustBaseUTBCompareCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"--epoch", "2", "--network", "5", "--confirmation-out", path}, sourcesAndPin...))
		return cmd.Execute()
	}
	require.ErrorContains(t, compare("--source", a, "--source", b), "requires an independent --expect-id")
	require.ErrorContains(t, compare("--source", a, "--source", a+"/", "--expect-id", id), "at least 2")
	require.NoFileExists(t, path)

	t.Run("two paths on one origin", func(t *testing.T) {
		require.ErrorContains(t, compare("--source", a+"/one", "--source", a+"/two", "--expect-id", id), "at least 2")
		require.NoFileExists(t, path)
	})
	t.Run("two origins redirect to one responder", func(t *testing.T) {
		redirect := func() string {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, a+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			}))
			t.Cleanup(server.Close)
			return server.URL
		}
		require.ErrorContains(t, compare("--source", redirect(), "--source", redirect(), "--expect-id", id), "at least 2")
		require.NoFileExists(t, path)
	})
	fullWidth := strings.Replace(a, "127.0.0.1", "１２７．０．０．１", 1)
	t.Run("ordinary and full-width spellings of one loopback origin", func(t *testing.T) {
		require.NotEqual(t, a, fullWidth, "the fixture must listen on IPv4 loopback")
		require.ErrorContains(t, compare("--source", fullWidth, "--source", a, "--expect-id", id), "1 agreeing source(s)")
		require.NoFileExists(t, path)
	})

	before := time.Now().Unix()
	require.NoError(t, compare("--source", fullWidth, "--source", b, "--expect-id", id))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var saved struct {
		Network     types.NetworkID `json:"network"`
		Epoch       uint64          `json:"epoch"`
		EntryID     string          `json:"entryId"`
		ConfirmedAt int64           `json:"confirmedAt"`
	}
	require.NoError(t, json.Unmarshal(raw, &saved))
	require.EqualValues(t, 5, saved.Network)
	require.EqualValues(t, 2, saved.Epoch)
	require.Equal(t, id, saved.EntryID)
	require.GreaterOrEqual(t, saved.ConfirmedAt, before)
	require.LessOrEqual(t, saved.ConfirmedAt, time.Now().Unix())
	require.ErrorContains(t, compare("--source", a, "--source", b, "--expect-id", fmt.Sprintf("0x%064x", 0)), "--expect-id requires")
	stillSaved, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, stillSaved)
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
	const base, explicitPort, qualifiedName = "http://a", "HTTP://A:080/path", "http://a./"
	c := utbchain.New(t, 10)
	s := newServed(t, c, map[string]uint64{base: 10, explicitPort: 10, qualifiedName: 10})
	report, err := compareSources(context.Background(), []string{base, explicitPort, qualifiedName}, s.page, compareOptions{Epoch: 7, MinSources: 2})
	require.ErrorContains(t, err, "at least 2")
	require.Len(t, report.Results, 1)
}

func TestUTBSourceOriginNormalizesSchemeHostAndPort(t *testing.T) {
	for _, test := range []struct{ source, want string }{
		{"http://EXAMPLE.org:080/one", "http://example.org:80"},
		{"http://Mirror_Internal.example/one", "http://mirror_internal.example:80"},
		{"https://example.ORG./two", "https://example.org:443"},
		{"https://example.org:444", "https://example.org:444"},
		{"https://[2001:0db8::1]:443/api", "https://[2001:db8::1]:443"},
		{"http://BÜCHER.example/one", "http://xn--bcher-kva.example:80"},
		{"http://xn--bcher-kva.example/two", "http://xn--bcher-kva.example:80"},
	} {
		got, err := utbSourceOrigin(test.source)
		require.NoError(t, err, test.source)
		require.Equal(t, test.want, got, test.source)
	}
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

// forkStore serves a history that equals the chain up to epoch `common` and then leaves it (every later entry correctly signed by the same committee,
// with other contents) up to epoch `to`.
func forkStore(t *testing.T, c *utbchain.Chain, common, to uint64) *gettrustbase.Server {
	st := c.Store(t, common)
	prev, err := types.DecodeRootTrustBaseV2(c.Entries[common-2])
	require.NoError(t, err)
	for e := common + 1; e <= to; e++ {
		f := utbchain.Facts(c.Members, e, e*100)
		f.StateHash = bytes.Repeat([]byte{0x99}, 32)
		b, err := buildAlt(c.Members, prev, f)
		require.NoError(t, err)
		_, err = st.Append(b)
		require.NoError(t, err)
		prev, err = types.DecodeRootTrustBaseV2(b)
		require.NoError(t, err)
	}
	srv, err := gettrustbase.NewServer(st, gettrustbase.Config{})
	require.NoError(t, err)
	return srv
}

// R1 of the second review: a source on a conflicting history is reported whatever its length and its place in the source list, because the store keeps
// the first history that arrives and a later "nothing newer" answer carries the source's end, which is compared with the entry the store holds.
func TestSyncNamesEveryConflictingSourceInAllSixForkCases(t *testing.T) {
	c := utbchain.New(t, 14)
	pin := utbstore.Pin{EntryID: entryID(t, c.Entries[1]), Entry: c.Entries[1]} // epoch 3
	for name, tc := range map[string]struct {
		order    []string
		forkTo   uint64
		wantTip  uint64
		wantFork bool // the store ended on the fork
	}{
		"real, then a fork of the same length": {[]string{"real", "fork"}, 12, 12, false},
		"real, then a shorter fork":            {[]string{"real", "fork"}, 9, 12, false},
		"a fork of the same length, then real": {[]string{"fork", "real"}, 12, 12, true},
		"a longer fork, then real":             {[]string{"fork", "real"}, 14, 14, true},
		"a shorter fork, then real":            {[]string{"fork", "real"}, 9, 9, true},
		"real, then a longer fork":             {[]string{"real", "fork"}, 14, 12, false},
	} {
		t.Run(name, func(t *testing.T) {
			real, err := gettrustbase.NewServer(c.Store(t, 12), gettrustbase.Config{})
			require.NoError(t, err)
			s := served{srv: map[string]*gettrustbase.Server{"real": real, "fork": forkStore(t, c, 5, tc.forkTo)}, err: map[string]error{}}
			st, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), pin)
			require.NoError(t, err)
			_, err = syncPinnedFromURLs(context.Background(), st, tc.order, s.page)
			require.Error(t, err, "a conflicting source must give a non-zero exit")
			require.ErrorContains(t, err, tc.order[1], "the message names the source that disagrees with the first")
			if tc.wantFork {
				require.ErrorContains(t, err, "already have followed", "and says the store may have followed the conflicting history")
			}
			require.Equal(t, tc.wantTip, st.Tip().Epoch)
		})
	}
	t.Run("agreeing sources, also of different lengths, are not reported", func(t *testing.T) {
		s := newServed(t, c, map[string]uint64{"a": 12, "b": 12, "c": 8})
		st, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), pin)
		require.NoError(t, err)
		n, err := syncPinnedFromURLs(context.Background(), st, []string{"c", "a", "b"}, s.page)
		require.NoError(t, err)
		require.Equal(t, 9, n)
	})
}

// The two start-up wires that only a whole node would show, pinned by their syntax: shardNodeRun must not clear or replace the pin before the store is
// opened, and the store it opens must be the one handed to the certification client.
func TestShardNodeRunKeepsThePinAndPassesTheStoreToItsClient(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "shard_node_run.go", nil, 0)
	require.NoError(t, err)
	var fn *ast.FuncDecl
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == "shardNodeRun" {
			fn = f
		}
	}
	require.NotNil(t, fn)
	opened, passed := false, false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && (sel.Sel.Name == "UTBPin" || sel.Sel.Name == "UTBGenesisFile" || sel.Sel.Name == "ID" || sel.Sel.Name == "EntryFile") {
					t.Errorf("shardNodeRun assigns %s before it opens the store", sel.Sel.Name)
				}
			}
			if call, ok := firstCall(x.Rhs); ok && call == "openShardUTBStore" {
				opened = true
			}
		case *ast.KeyValueExpr:
			if k, ok := x.Key.(*ast.Ident); ok && k.Name == "UTBStore" {
				if v, ok := x.Value.(*ast.Ident); ok && v.Name == "utbEntries" {
					passed = true
				}
			}
		}
		return true
	})
	require.True(t, opened, "shardNodeRun opens its entry store through openShardUTBStore")
	require.True(t, passed, "the opened store is passed to the certification client as UTBStore")
}

func firstCall(exprs []ast.Expr) (string, bool) {
	for _, e := range exprs {
		if c, ok := e.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok {
				return id.Name, true
			}
		}
	}
	return "", false
}

// phased serves each source from its own server, and after a source has answered "nothing newer" once (the end of its pages) the next question to it is
// the final comparison: that one is answered by the late server (the source moved forward), or by a status (the source is busy).
type phased struct {
	early, late map[string]*gettrustbase.Server
	busy        map[string]bool
	ended       map[string]bool
}

func (p *phased) page(_ context.Context, src string, from, to uint64) (*types.TrustBaseResponse, [][]byte, error) {
	srv := p.early[src]
	if p.ended[src] {
		if p.busy[src] {
			return &types.TrustBaseResponse{Version: types.TrustBaseResponseVersion, Network: 5, Status: types.TrustBaseStatusBusy}, nil, nil
		}
		if l := p.late[src]; l != nil {
			srv = l
		}
	}
	s := served{srv: map[string]*gettrustbase.Server{src: srv}, err: map[string]error{}}
	resp, ents, err := s.page(context.Background(), src, from, to)
	if err == nil && resp.Status == types.TrustBaseStatusNotYetAvailable {
		p.ended[src] = true
	}
	return resp, ents, err
}

// Round 3 of the review: a source whose final answer is not "nothing newer" is still compared (its first entry must follow the store's tip) or reported
// as not comparable; an honest source that moved forward stays quiet.
func TestSyncFinalComparisonHandlesSourcesThatMovedOrAreBusy(t *testing.T) {
	c := utbchain.New(t, 14)
	pin := utbstore.Pin{EntryID: entryID(t, c.Entries[3]), Entry: c.Entries[3]} // epoch 5
	srv := func(st *utbstore.Store) *gettrustbase.Server {
		s, err := gettrustbase.NewServer(st, gettrustbase.Config{})
		require.NoError(t, err)
		return s
	}
	run := func(order []string, p *phased) (*utbstore.Store, error) {
		p.ended = map[string]bool{}
		st, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), pin)
		require.NoError(t, err)
		_, err = syncPinnedFromURLs(context.Background(), st, order, p.page)
		return st, err
	}
	newP := func() *phased {
		return &phased{
			early: map[string]*gettrustbase.Server{"real": srv(c.Store(t, 12)), "fork": forkStore(t, c, 5, 12), "real2": srv(c.Store(t, 12))},
			late:  map[string]*gettrustbase.Server{},
			busy:  map[string]bool{},
		}
	}
	t.Run("fork, then real; the real source moved forward before the comparison", func(t *testing.T) {
		p := newP()
		p.late["real"] = srv(c.Store(t, 14))
		st, err := run([]string{"fork", "real"}, p)
		require.Error(t, err)
		require.ErrorContains(t, err, "real")
		require.ErrorContains(t, err, "conflicting")
		require.Equal(t, uint64(12), st.Tip().Epoch)
	})
	t.Run("fork, then real; the real source is busy the second time", func(t *testing.T) {
		p := newP()
		p.busy["real"] = true
		_, err := run([]string{"fork", "real"}, p)
		require.Error(t, err)
		require.ErrorContains(t, err, "could not compare")
		require.ErrorContains(t, err, "real")
	})
	t.Run("real, then fork; the fork moved forward before the comparison", func(t *testing.T) {
		p := newP()
		p.late["fork"] = forkStore(t, c, 5, 14)
		st, err := run([]string{"real", "fork"}, p)
		require.Error(t, err)
		require.ErrorContains(t, err, "fork")
		require.ErrorContains(t, err, "conflicting")
		require.Equal(t, uint64(12), st.Tip().Epoch)
	})
	t.Run("real, then fork; the fork is busy the second time", func(t *testing.T) {
		p := newP()
		p.busy["fork"] = true
		_, err := run([]string{"real", "fork"}, p)
		require.ErrorContains(t, err, "could not compare")
	})
	t.Run("honest sources that moved forward, or one of them, stay quiet", func(t *testing.T) {
		p := newP()
		p.late["real"] = srv(c.Store(t, 14))
		p.late["real2"] = srv(c.Store(t, 14))
		st, err := run([]string{"real", "real2"}, p)
		require.NoError(t, err)
		require.Equal(t, uint64(12), st.Tip().Epoch)
		p = newP()
		p.late["real2"] = srv(c.Store(t, 14))
		_, err = run([]string{"real", "real2"}, p)
		require.NoError(t, err)
	})
}

func TestTheConflictHintAlsoAppearsWhenALaterRunAddedNothing(t *testing.T) {
	c := utbchain.New(t, 14)
	fork := forkStore(t, c, 5, 12)
	st, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), utbstore.Pin{EntryID: entryID(t, c.Entries[3]), Entry: c.Entries[3]})
	require.NoError(t, err)
	s := served{srv: map[string]*gettrustbase.Server{"fork": fork}, err: map[string]error{}}
	_, err = syncPinnedFromURLs(context.Background(), st, []string{"fork"}, s.page)
	require.NoError(t, err)
	// a later run against the genuine source: nothing is added, the entries are refused, and the operator is told what that means
	real, err := gettrustbase.NewServer(c.Store(t, 14), gettrustbase.Config{})
	require.NoError(t, err)
	s2 := served{srv: map[string]*gettrustbase.Server{"real": real}, err: map[string]error{}}
	n, err := syncPinnedFromURLs(context.Background(), st, []string{"real"}, s2.page)
	require.Zero(t, n)
	require.ErrorContains(t, err, "already have followed")
}
