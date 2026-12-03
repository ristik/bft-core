package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

type upstreamFunc func(*http.Request) (*http.Response, error)

func (f upstreamFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestCertifiedTip(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	genesis := "0x" + strings.Repeat("12", 32)
	parent := "0x" + strings.Repeat("34", 32)
	child := "0x" + strings.Repeat("56", 32)
	key := secp.PrivKeyFromBytes([]byte{1})
	childTime := now.Unix()
	companion := `{"status":"found","companion":{"witnesses":["0x81","0x82"]}}`
	var seen []string
	var delay time.Duration
	rpc := upstreamFunc(func(req *http.Request) (*http.Response, error) {
		var call request
		if err := json.NewDecoder(req.Body).Decode(&call); err != nil {
			t.Fatal(err)
		}
		seen = append(seen, call.Method)
		var result string
		switch call.Method {
		case "eth_getBlockByNumber":
			result = fmt.Sprintf(`{"number":"0xc","hash":%q,"parentHash":%q,"timestamp":"0x%x"}`, child, parent, childTime)
		case companionMethod:
			if string(call.Params) != fmt.Sprintf(`[%q]`, child) {
				t.Fatalf("companion request does not name child: %s", call.Params)
			}
			result = companion
			now = now.Add(delay)
		default:
			t.Fatalf("unexpected upstream method %s", call.Method)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"result":` + result + `}`))}, nil
	})
	s := &service{"http://rpc", &http.Client{Transport: rpc}, genesis, key, make(chan struct{}, 4), func() time.Time { return now }}
	call := func(method, params string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":"wallet","method":%q,"params":%s}`, method, params)
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		return rec
	}
	tip := func() *httptest.ResponseRecorder { return call(tipMethod, fmt.Sprintf(`[%q]`, genesis)) }

	reply := tip()
	var response struct {
		ID     string            `json:"id"`
		Result map[string]string `json:"result"`
	}
	if reply.Code != 200 || reply.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(reply.Body.Bytes(), &response) != nil || response.ID != "wallet" ||
		response.Result["hash"] != parent || response.Result["number"] != "0xb" ||
		response.Result["validUntilMs"] != fmt.Sprintf("0x%x", now.UnixMilli()+1000) {
		t.Fatalf("unexpected attestation: HTTP %d %s", reply.Code, reply.Body)
	}
	sig := hexBytes(response.Result["signature"], 65)
	message := "nb2/certified-tip/v1"
	framing, err := hex.DecodeString(genesis[2:] + "000000000000000b" + parent[2:] + "0000000000000000" + fmt.Sprintf("%016x", now.UnixMilli()+1000))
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

	before := len(seen)
	if call(tipMethod, `["0x00"]`).Code != 400 ||
		call("eth_sendRawTransaction", `["0x00"]`).Code != 400 ||
		call("eth_getBlockByNumber", `["0xb",true]`).Code != 400 || len(seen) != before {
		t.Fatal("bad requests must stop before reaching the gateway")
	}
	if call("eth_getBlockByNumber", `["0xb",false]`).Code != 200 ||
		call(companionMethod, fmt.Sprintf(`[%q]`, child)).Code != 200 {
		t.Fatal("wallet evidence reads must work on the separate endpoint")
	}

	companion = `{"status":"unknown"}`
	if tip().Code != 503 {
		t.Fatal("missing companion must pause admission")
	}
	companion = `{"status":"found","companion":{"witnesses":["0x81","0x82"]}}`
	childTime -= 6
	if tip().Code != 503 {
		t.Fatal("stale head must pause admission")
	}
	childTime = now.Unix()
	delay = 2 * time.Second
	if tip().Code != 503 {
		t.Fatal("a slow upstream must not produce an expired signature")
	}
}
