// The generation's NB2 certified-tip endpoint. The wallet verifies the certificate
// and its header binding independently of the signature made here.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const (
	listen          = ":8546"
	lifetime        = time.Second
	maxReply        = 8 << 20
	tipMethod       = "unicity_getCertifiedTipV1"
	companionMethod = "unicity_getSealCompanionV1"
)

var errUnavailable = errors.New("certified tip unavailable")

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type head struct {
	Number     string `json:"number"`
	Hash       string `json:"hash"`
	ParentHash string `json:"parentHash"`
	Timestamp  string `json:"timestamp"`
}

type service struct {
	rpcURL  string
	client  *http.Client
	genesis string
	key     *secp.PrivateKey
	slots   chan struct{}
	now     func() time.Time
}

func hexBytes(s string, size int) []byte {
	if len(s) != 2+2*size || !strings.HasPrefix(s, "0x") || strings.ToLower(s) != s {
		return nil
	}
	b, err := hex.DecodeString(s[2:])
	if err != nil {
		return nil
	}
	return b
}

func quantity(s string) (uint64, error) {
	if len(s) < 3 || !strings.HasPrefix(s, "0x") || (len(s) > 3 && s[2] == '0') {
		return 0, errUnavailable
	}
	return strconv.ParseUint(s[2:], 16, 64)
}

func (s *service) rpc(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	body, err := json.Marshal(request{"2.0", json.RawMessage("1"), method, params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.rpcURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil || len(raw) > maxReply {
		return nil, errUnavailable
	}
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &reply) != nil || len(reply.Result) == 0 || len(reply.Error) != 0 {
		return nil, errUnavailable
	}
	return reply.Result, nil
}

func (s *service) attestation(ctx context.Context) (map[string]string, error) {
	// Bind N to the parent of the latest canonical child. For lag zero, wait if
	// that child has not published its certificate companion yet.
	start := s.now()
	raw, err := s.rpc(ctx, "eth_getBlockByNumber", json.RawMessage(`["latest",false]`))
	var child head
	if err != nil || json.Unmarshal(raw, &child) != nil {
		return nil, errUnavailable
	}
	number, err := quantity(child.Number)
	stamp, stampErr := quantity(child.Timestamp)
	parent := hexBytes(child.ParentHash, 32)
	if err != nil || number < 2 || parent == nil || hexBytes(child.Hash, 32) == nil ||
		stampErr != nil || stamp > uint64(start.Unix()+1) || uint64(start.Unix()) > stamp+5 {
		return nil, errUnavailable
	}
	raw, err = s.rpc(ctx, companionMethod, json.RawMessage(`["`+child.Hash+`"]`))
	var certificate struct {
		Status    string `json:"status"`
		Companion struct {
			Witnesses []string `json:"witnesses"`
		} `json:"companion"`
	}
	expiry := start.Add(lifetime)
	if err != nil || json.Unmarshal(raw, &certificate) != nil || certificate.Status != "found" ||
		len(certificate.Companion.Witnesses) < 2 || len(certificate.Companion.Witnesses[0]) <= 2 ||
		len(certificate.Companion.Witnesses[1]) <= 2 || !s.now().Before(expiry) {
		return nil, errUnavailable
	}

	// SHA-256(domain || genesis || BE64(N) || hash || BE64(lag) || BE64(expiry)).
	message := append([]byte("nb2/certified-tip/v1"), hexBytes(s.genesis, 32)...)
	message = binary.BigEndian.AppendUint64(message, number-1)
	message = append(message, parent...)
	message = binary.BigEndian.AppendUint64(message, 0)
	message = binary.BigEndian.AppendUint64(message, uint64(expiry.UnixMilli()))
	digest := sha256.Sum256(message)
	signature := ecdsa.SignCompact(s.key, digest[:], true)
	recovery := signature[0] - 31
	if recovery > 1 {
		return nil, errUnavailable
	}
	return map[string]string{
		"number": "0x" + strconv.FormatUint(number-1, 16), "hash": child.ParentHash,
		"validUntilMs": "0x" + strconv.FormatInt(expiry.UnixMilli(), 16),
		"signature":    "0x" + hex.EncodeToString(append(signature[1:], recovery)),
	}, nil
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		if _, err := s.attestation(ctx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{
			"genesis": s.genesis, "publicKey": "0x" + hex.EncodeToString(s.key.PubKey().SerializeCompressed()),
		})
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	var req request
	var params []json.RawMessage
	if err != nil || json.Unmarshal(raw, &req) != nil || req.JSONRPC != "2.0" ||
		json.Unmarshal(req.Params, &params) != nil || params == nil ||
		len(req.ID) == 0 || req.ID[0] == '{' || req.ID[0] == '[' || req.ID[0] == 't' || req.ID[0] == 'f' {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var result any
	switch req.Method {
	case tipMethod:
		var genesis string
		if len(params) != 1 || json.Unmarshal(params[0], &genesis) != nil || genesis != s.genesis {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result, err = s.attestation(ctx)
	case "eth_blockNumber", "eth_getBlockByNumber", companionMethod:
		// The SDK opens the attested header and the child's companion here.
		// The gateway applies its existing method, parameter and response limits.
		if !evidenceParams(req.Method, params) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result, err = s.rpc(ctx, req.Method, req.Params)
	default:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

func evidenceParams(method string, params []json.RawMessage) bool {
	if method == "eth_blockNumber" {
		return len(params) == 0
	}
	var selector string
	if len(params) == 0 || json.Unmarshal(params[0], &selector) != nil {
		return false
	}
	if method == companionMethod {
		return len(params) == 1 && hexBytes(selector, 32) != nil
	}
	_, err := quantity(selector)
	return len(params) == 2 && string(params[1]) == "false" && err == nil
}

func main() {
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		response, err := client.Get("http://127.0.0.1" + listen + "/healthz")
		if err != nil || response.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		response.Body.Close()
		return
	}
	genesis := os.Getenv("EXECUTION_GENESIS")
	keyFile := "/run/certified-tip.key"
	info, err := os.Lstat(keyFile)
	if hexBytes(genesis, 32) == nil || err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
		log.Fatal("invalid certified-tip configuration")
	}
	raw, err := os.ReadFile(keyFile)
	var scalar secp.ModNScalar
	if err != nil || len(raw) != 32 || scalar.SetByteSlice(raw) || scalar.IsZero() {
		log.Fatal("invalid certified-tip key")
	}
	key := secp.NewPrivateKey(&scalar)
	clear(raw)
	scalar.Zero()
	s := &service{"http://rpc:8545", client, genesis, key, make(chan struct{}, 4), time.Now}
	server := &http.Server{
		Addr: listen, Handler: s, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 4 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if err := server.ListenAndServe(); err != nil {
		log.Fatal("certified-tip listener stopped")
	}
}
