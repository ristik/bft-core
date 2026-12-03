package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ethereum/go-ethereum/common"
	eth "github.com/ethereum/go-ethereum/core/types"
	ab "github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	gettrustbase "github.com/unicitynetwork/bft-core/core/trustbase/query"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/nb2ref"
)

type upstreamFunc func(*http.Request) (*http.Response, error)

func (f upstreamFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func rawHead(t *testing.T, genesis string, number int64, timestamp uint64, committee *nb2ref.Committee, epoch, round uint64) (candidate, *eth.Header, *eth.Header) {
	t.Helper()
	root, zero := common.HexToHash("0xbeef"), uint64(0)
	parent := &eth.Header{Number: big.NewInt(number), Time: timestamp - 1, Root: root, Difficulty: big.NewInt(0),
		BaseFee: big.NewInt(1), WithdrawalsHash: &root, BlobGasUsed: &zero, ExcessBlobGas: &zero, ParentBeaconRoot: &root}
	child := eth.CopyHeader(parent)
	child.Number, child.ParentHash, child.Time = big.NewInt(number+1), parent.Hash(), timestamp
	parentJSON, _ := json.Marshal(parent)
	childJSON, _ := json.Marshal(child)
	record := []byte("fixture-technical-record")
	uc, err := committee.CertifyShards(nb2ref.SealOpts{Network: evmNetwork, Epoch: epoch, RootRound: round},
		[]nb2ref.ShardInput{{PDR: nb2ref.FixturePDR(evmNetwork, 8, ab.ShardID{}, 1, "validator"),
			IR: &ab.InputRecord{Version: 1, RoundNumber: round, Epoch: 1, PreviousHash: make([]byte, 32),
				Hash: parent.Root.Bytes(), SummaryValue: []byte{}, Timestamp: timestamp, BlockHash: parent.Hash().Bytes()}}}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	return candidate{genesis, parentJSON, childJSON, []string{"0x" + hex.EncodeToString(uc), "0x" + hex.EncodeToString(record)}}, parent, child
}

func TestCertifiedTip(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	genesis := "0x" + strings.Repeat("12", 32)
	key := secp.PrivKeyFromBytes([]byte{1})
	committee, err := nb2ref.NewCommittee("generation", 4)
	if err != nil {
		t.Fatal(err)
	}
	next, err := nb2ref.NewCommittee("next epoch", 4)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := committee.Genesis(evmNetwork, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := anchor.EntryID()
	if err != nil {
		t.Fatal(err)
	}
	anchorBytes, err := anchor.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := utbstore.Open(memorydb.New(), anchor, pin)
	if err != nil {
		t.Fatal(err)
	}
	trustServer, err := gettrustbase.NewServer(remote, gettrustbase.Config{})
	if err != nil {
		t.Fatal(err)
	}
	newer, parent, child := rawHead(t, genesis, 11, uint64(now.Unix()), committee, 1, 10)
	older, _, _ := rawHead(t, genesis, 8, uint64(now.Unix()-3), committee, 1, 8)
	higher, _, _ := rawHead(t, genesis, 12, uint64(now.Unix()), committee, 1, 11)
	badSignature, _, _ := rawHead(t, genesis, 13, uint64(now.Unix()), next, 1, 12)
	rotated, rotatedParent, _ := rawHead(t, genesis, 13, uint64(now.Unix()), next, 2, 20)
	wrong, _, _ := rawHead(t, "0x"+strings.Repeat("12", 31)+"34", 11, uint64(now.Unix()), committee, 1, 10)
	invalid := newer
	invalid.Witnesses = []string{newer.Witnesses[0], "0x8102"}
	peers := []string{"http://peer1", "http://peer2", "http://peer3", "http://peer4"}
	bodies := map[string]candidate{"peer1": older, "peer2": newer, "peer3": newer, "peer4": newer}
	var seen, trustReads atomic.Int64
	rpc := upstreamFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "aggregator" {
			trustReads.Add(1)
			from, _ := strconv.ParseUint(req.URL.Query().Get("from"), 10, 64)
			page := trustServer.Respond(&gettrustbase.Request{Version: gettrustbase.Version, Network: evmNetwork, FromEpoch: from,
				MaxEntries: ab.DefaultTrustBaseMaxEntries, MaxBytes: ab.DefaultTrustBaseMaxResponse})
			raw, err := page.Encode()
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, err
		}
		seen.Add(1)
		if req.Method != http.MethodGet {
			return nil, fmt.Errorf("unexpected peer request %s", req.Method)
		}
		c, ok := bodies[req.URL.Host]
		if !ok {
			return nil, fmt.Errorf("validator unavailable")
		}
		raw, _ := json.Marshal(c)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	client := &http.Client{Transport: rpc}
	trust, err := openTrust(anchorBytes, pin, client, "http://aggregator/api/v1/trustbases")
	if err != nil {
		t.Fatal(err)
	}
	s := &service{peers: peers, client: client, genesis: genesis, key: key, trust: trust,
		slots: make(chan struct{}, 32), now: func() time.Time { return now }}
	if err := trust.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := trust.input.VerifyEVMUC(hexBytes(newer.Witnesses[0], (len(newer.Witnesses[0])-2)/2), &trust.config); err != nil {
		t.Fatal(err)
	}
	call := func(method, params string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":"wallet","method":%q,"params":%s}`, method, params)
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		return rec
	}
	tip := func() *httptest.ResponseRecorder { return call(tipMethod, fmt.Sprintf(`[%q]`, genesis)) }

	if tip().Code != 503 {
		t.Fatal("tip must wait for the first validated sample")
	}
	s.sample(context.Background())
	reply := tip()
	var response struct {
		ID     string            `json:"id"`
		Result map[string]string `json:"result"`
	}
	if reply.Code != 200 || reply.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(reply.Body.Bytes(), &response) != nil || response.ID != "wallet" ||
		response.Result["hash"] != parent.Hash().Hex() || response.Result["number"] != "0xb" ||
		response.Result["validUntilMs"] != fmt.Sprintf("0x%x", now.UnixMilli()+1000) {
		t.Fatalf("the lagging first validator must not supply the tip: HTTP %d %s", reply.Code, reply.Body)
	}
	sig := hexBytes(response.Result["signature"], 65)
	message := "nb2/certified-tip/v1"
	framing, err := hex.DecodeString(genesis[2:] + "000000000000000b" + parent.Hash().Hex()[2:] + "0000000000000001" + fmt.Sprintf("%016x", now.UnixMilli()+1000))
	if err != nil || sig == nil || sig[64] > 1 {
		t.Fatal("invalid signature framing")
	}
	digest := sha256.Sum256(append([]byte(message), framing...))
	recovered, compressed, err := ecdsa.RecoverCompact(append([]byte{31 + sig[64]}, sig[:64]...), digest[:])
	if err != nil || !compressed || !bytes.Equal(recovered.SerializeCompressed(), key.PubKey().SerializeCompressed()) {
		t.Fatal("wallet wire signature does not recover the configured key")
	}

	health := httptest.NewRecorder()
	s.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var identity map[string]string
	if health.Code != 200 || json.Unmarshal(health.Body.Bytes(), &identity) != nil || len(identity) != 2 ||
		identity["genesis"] != genesis || identity["publicKey"] != "0x"+hex.EncodeToString(key.PubKey().SerializeCompressed()) {
		t.Fatal("health must return only the public identity")
	}

	before, trustBefore := seen.Load(), trustReads.Load()
	if call(tipMethod, `["0x00"]`).Code != 400 ||
		call("eth_sendRawTransaction", `["0x00"]`).Code != 400 ||
		call("eth_getBlockByNumber", `["0xb",true]`).Code != 400 {
		t.Fatal("bad requests must stop before reaching validators")
	}
	// Four freshness reads per wallet, below the public route's per-client
	// limit. The simultaneous wallets share no validator RPC quota.
	var clients sync.WaitGroup
	for range 24 {
		clients.Add(1)
		go func() {
			defer clients.Done()
			if tip().Code != 200 || call("eth_getBlockByNumber", `["0xb",false]`).Code != 200 ||
				call("eth_getBlockByNumber", `["0xc",false]`).Code != 200 ||
				call(companionMethod, fmt.Sprintf(`[%q]`, child.Hash().Hex())).Code != 200 {
				t.Error("concurrent wallet did not get the full freshness evidence")
			}
		}()
	}
	clients.Wait()
	if seen.Load() != before || trustReads.Load() != trustBefore {
		t.Fatal("public requests must never consume the private peer RPC budget")
	}
	delete(bodies, "peer4")
	s.sample(context.Background())
	if tip().Code != 200 {
		t.Fatal("one unreachable validator must not block a corroborated fresh head")
	}
	bodies["peer4"] = badSignature
	s.sample(context.Background())
	if tip().Code != 200 {
		t.Fatal("an unauthenticated higher claim must not block the valid head")
	}
	bodies["peer4"] = higher
	s.sample(context.Background())
	if tip().Code != 503 {
		t.Fatal("an uncorroborated higher candidate must pause publication")
	}
	bodies["peer4"] = wrong
	bodies["peer3"] = invalid
	s.sample(context.Background())
	if tip().Code != 503 {
		t.Fatal("wrong genesis and bad technical record must not count towards the live quorum")
	}
	// Preserve already-issued proofs until their signature expires.
	if call(companionMethod, fmt.Sprintf(`[%q]`, child.Hash().Hex())).Code != 200 {
		t.Fatal("an already issued attestation lost its proof before expiry")
	}
	now = now.Add(time.Second)
	if call(companionMethod, fmt.Sprintf(`[%q]`, child.Hash().Hex())).Code != 503 {
		t.Fatal("expired evidence must be unavailable")
	}
	// A genuine rotation is installed from the signed history page. The
	// previous committee's still-valid observation can be a lagging reply.
	transition, err := committee.Successor(anchor, next, 20)
	if err != nil {
		t.Fatal(err)
	}
	transitionBytes, err := transition.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Append(transitionBytes); err != nil {
		t.Fatal(err)
	}
	bodies["peer2"], bodies["peer3"], bodies["peer4"] = rotated, rotated, rotated
	s.sample(context.Background())
	reply = tip()
	if reply.Code != 200 || json.Unmarshal(reply.Body.Bytes(), &response) != nil ||
		response.Result["hash"] != rotatedParent.Hash().Hex() || response.Result["number"] != "0xd" {
		t.Fatal("signer must verify a new committee after fetching its authenticated epoch")
	}
	now = now.Add(5 * time.Second)
	s.sample(context.Background())
	if tip().Code != 503 {
		t.Fatal("agreement on a stalled chain must not renew old signatures")
	}
}
