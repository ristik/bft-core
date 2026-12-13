package cmd

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

const rootUTBHistoryPath = "/api/v1/utb/history"

// Serve the same bounded, finalized pages as the peer protocol on the local operator RPC.
func rootUTBHistoryHandler(server *gettrustbase.Server) http.HandlerFunc {
	readers := make(chan struct{}, 4)
	return func(w http.ResponseWriter, r *http.Request) {
		if !operatorRequest(w, r, "application/cbor") {
			return
		}
		select {
		case readers <- struct{}{}:
			defer func() { <-readers }()
		default:
			http.Error(w, "UTB history readers busy", http.StatusServiceUnavailable)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, gettrustbase.MaxRequestBytes))
		if err != nil {
			http.Error(w, "invalid UTB history request body", http.StatusBadRequest)
			return
		}
		request, err := gettrustbase.DecodeRequest(raw)
		if err != nil {
			http.Error(w, "invalid UTB history request", http.StatusBadRequest)
			return
		}
		page, err := server.Respond(request).Encode()
		if err != nil || len(page) > types.DefaultTrustBaseMaxResponse {
			http.Error(w, "could not encode UTB history page", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		_, _ = w.Write(page)
	}
}

// shardUTBEntriesDBFileName is the default file of a shard node's store of finalized entries.
const shardUTBEntriesDBFileName = "shard-utb-entries.db"

// openUTBStore opens the permanent store of finalized signed trust-base entries, rooted in the genesis entry file and its pinned EntryID. The profile
// needs the handoff profile (the entries are produced by handoffs) and a pin: a genesis file alone authenticates nothing.
func (f *rootNodeRunFlags) openUTBStore(genesisTrustBase *types.RootTrustBaseV1) (*utbstore.Store, func() error, error) {
	if !f.HandoffProfile {
		return nil, nil, errors.New("--utb-genesis requires profile 2")
	}
	return openUTBEntryStoreWithBatch(f.baseFlags, f.UTBGenesisFile, f.UTBGenesisID, f.UTBEntriesDBFile,
		rootUTBEntriesDBFileName, genesisTrustBase, nil, f.NoBoundarySync)
}

// openUTBEntryStore opens the store of finalized entries rooted in the genesis entry file and its pin, after checking that the file is the genesis entry
// the deployment's own genesis trust base builds. Roots and shard nodes use it alike.
func openUTBEntryStore(base *baseFlags, genesisFile, genesisID, dbFile, defaultDBName string, genesisTrustBase *types.RootTrustBaseV1) (*utbstore.Store, func(), error) {
	return openUTBEntryStoreAt(base, genesisFile, genesisID, dbFile, defaultDBName, genesisTrustBase, nil)
}

// openUTBEntryStoreAt is openUTBEntryStore with an optional pin: the store then starts at the operator's trusted non-genesis entry (the genesis entry
// and its pin stay the deployment check). A nil pin is the unchanged genesis-rooted start.
func openUTBEntryStoreAt(base *baseFlags, genesisFile, genesisID, dbFile, defaultDBName string, genesisTrustBase *types.RootTrustBaseV1, startPin *utbstore.Pin) (*utbstore.Store, func(), error) {
	store, closeDB, err := openUTBEntryStoreWithBatch(base, genesisFile, genesisID, dbFile, defaultDBName, genesisTrustBase, startPin, false)
	if err != nil {
		return nil, nil, err
	}
	return store, func() {
		if err := closeDB(); err != nil {
			slog.Error("closing the trust-base entry store", "error", err)
		}
	}, nil
}

func openUTBEntryStoreWithBatch(base *baseFlags, genesisFile, genesisID, dbFile, defaultDBName string,
	genesisTrustBase *types.RootTrustBaseV1, startPin *utbstore.Pin, batchWrites bool,
) (*utbstore.Store, func() error, error) {
	if genesisID == "" {
		return nil, nil, errors.New("--utb-genesis requires --utb-genesis-id: the genesis entry is authenticated by its pinned identity")
	}
	raw, err := os.ReadFile(genesisFile)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the UTB genesis entry: %w", err)
	}
	genesis, err := types.DecodeRootTrustBaseV2(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("the UTB genesis entry: %w", err)
	}
	pinBytes, err := hex.DecodeString(strings.TrimPrefix(genesisID, "0x"))
	if err != nil || len(pinBytes) != types.TrustBaseV2IDLen {
		return nil, nil, fmt.Errorf("--utb-genesis-id must be a 0x-prefixed %d-byte hex string", types.TrustBaseV2IDLen)
	}
	var pin [types.TrustBaseV2IDLen]byte
	copy(pin[:], pinBytes)
	// A nil trust base is the offline tooling (export, import): it has only the pin, which utbstore.Open checks against the genesis entry.
	if genesisTrustBase != nil {
		// the pinned genesis entry must be the one the root's own genesis trust base builds, so a mismatch is a start-up error and not a surprise at the
		// first handoff (when the old committee would endorse a successor linked to an entry no other component derives)
		want, err := utb.BuildUnsigned(nil, utb.FromProjection(genesisTrustBase))
		if err != nil {
			return nil, nil, fmt.Errorf("the UTB genesis entry cannot be derived from the genesis trust base: %w", err)
		}
		wantID, err := want.EntryID()
		if err != nil {
			return nil, nil, err
		}
		gotID, err := genesis.EntryID()
		if err != nil {
			return nil, nil, err
		}
		if wantID != gotID || wantID != pin {
			return nil, nil, fmt.Errorf("the UTB genesis entry does not match the genesis trust base: the trust base builds %x, the file is %x, the pin is %x", wantID, gotID, pin)
		}
	}
	db, err := base.initDBWithBatch(dbFile, defaultDBName, batchWrites)
	if err != nil {
		return nil, nil, err
	}
	closeDB := func() error {
		if closer, ok := db.(io.Closer); ok {
			return closer.Close()
		}
		return nil
	}
	var store *utbstore.Store
	if startPin != nil {
		store, err = utbstore.OpenPinned(db, genesis, pin, *startPin)
	} else {
		store, err = utbstore.Open(db, genesis, pin)
	}
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("opening the UTB entry store: %w", err), closeDB())
	}
	return store, closeDB, nil
}
