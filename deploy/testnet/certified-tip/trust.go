package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/libp2p/go-libp2p/core/peer"
	ab "github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	gettrustbase "github.com/unicitynetwork/bft-core/core/trustbase/query"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/nb2ref"
)

const evmNetwork = 3

// tipTrust installs only pages authenticated from the generation's genesis
// EntryID. The aggregator supplies transport; the store supplies authority.
type tipTrust struct {
	store    *utbstore.Store
	input    *nb2ref.TrustInput
	config   nb2ref.Config
	client   *http.Client
	endpoint string
}

func openTrust(raw []byte, pin [32]byte, client *http.Client, endpoint string) (*tipTrust, error) {
	genesis, err := ab.DecodeRootTrustBaseV2(raw)
	if err != nil || genesis.NetworkID != evmNetwork {
		return nil, errUnavailable
	}
	store, err := utbstore.Open(memorydb.New(), genesis, pin)
	if err != nil {
		return nil, err
	}
	bundle, err := ab.EncodeTrustBaseBundle([][]byte{raw})
	if err != nil {
		return nil, err
	}
	input, err := nb2ref.LoadTrustInput(bundle, pin)
	if err != nil {
		return nil, err
	}
	return &tipTrust{store, input, nb2ref.Config{Network: evmNetwork, RootGenesis: pin, EVMPartition: 8,
		EVMShard: ab.ShardID{}.Bytes()}, client, endpoint}, nil
}

// Page adapts the aggregator's HTTP transport to the existing signed-history
// sync. Sync controls pagination and only Append can extend the store.
func (t *tipTrust) Page(ctx context.Context, _ peer.ID, page *gettrustbase.Request) (*ab.TrustBaseResponse, [][]byte, error) {
	target := t.endpoint + "?from=" + strconv.FormatUint(page.FromEpoch, 10) +
		"&maxEntries=" + strconv.FormatUint(uint64(page.MaxEntries), 10)
	if page.SnapshotEnd != nil {
		target += fmt.Sprintf("&snapshotEnd=%d&snapshotEntryId=0x%x", *page.SnapshotEnd, page.SnapshotEntryID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, errUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(ab.DefaultTrustBaseMaxResponse)+1))
	if err != nil {
		return nil, nil, err
	}
	response, _, err := ab.DecodeTrustBaseResponse(raw, ab.TrustBasePageLimits)
	if err != nil {
		return nil, nil, err
	}
	entries := make([][]byte, len(response.Entries))
	for i, entry := range response.Entries {
		entries[i] = entry
	}
	return response, entries, nil
}

func (t *tipTrust) refresh(ctx context.Context) error {
	_, err := gettrustbase.Sync(ctx, t, t.store, []peer.ID{"aggregator"}, gettrustbase.SyncOptions{
		Network: evmNetwork, Rounds: 1,
	})
	if err != nil {
		return err
	}
	// The NB2 verifier reads this ordered view. Every appended entry has
	// already been checked by the store against its authenticated predecessor.
	for epoch, tip := t.input.Entries[len(t.input.Entries)-1].Epoch, t.store.Tip().Epoch; epoch < tip; {
		epoch++
		entry, err := t.store.Entry(epoch)
		if err != nil {
			return err
		}
		t.input.Entries = append(t.input.Entries, entry)
	}
	return nil
}
