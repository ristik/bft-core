// The generation's NB2 certified-tip endpoint. Validator corroboration and
// header binding gate the attestation. Wallets verify root signatures themselves.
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
	"sync"
	"time"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	eth "github.com/ethereum/go-ethereum/core/types"
)

const (
	listen          = ":8546"
	lifetime        = time.Second
	pollEvery       = 900 * time.Millisecond
	tipLagBlocks    = 1
	pollTimeout     = 500 * time.Millisecond
	maxReply        = 256 << 10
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

type candidate struct {
	Genesis   string          `json:"genesis"`
	Parent    json.RawMessage `json:"parent"`
	Child     json.RawMessage `json:"child"`
	Witnesses []string        `json:"witnesses"`
}

type certifiedHead struct {
	number        uint64
	parent, child string
	witnessDigest [32]byte
}

type snapshot struct {
	head        certifiedHead
	proof       candidate
	attestation map[string]string
	expires     time.Time
}

type service struct {
	peers   []string
	client  *http.Client
	genesis string
	key     *secp.PrivateKey
	slots   chan struct{}
	now     func() time.Time
	trust   *tipTrust

	mu       sync.Mutex
	latest   *snapshot
	recent   []*snapshot // keep evidence for attestations that can still be in use
	lastHead certifiedHead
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

func (s *service) readCandidate(ctx context.Context, peer string) candidate {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, peer, nil)
	if err != nil {
		return candidate{}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return candidate{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return candidate{}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	var proof candidate
	if err != nil || len(raw) > maxReply || json.Unmarshal(raw, &proof) != nil {
		return candidate{}
	}
	return proof
}

func (s *service) verifyCandidate(proof candidate, now time.Time) (snapshot, error) {
	if proof.Genesis != s.genesis || len(proof.Witnesses) != 2 {
		return snapshot{}, errUnavailable
	}
	var parent, child eth.Header
	if json.Unmarshal(proof.Parent, &parent) != nil || json.Unmarshal(proof.Child, &child) != nil ||
		!parent.Number.IsUint64() || !child.Number.IsUint64() || child.Number.Uint64() < 2 ||
		parent.Number.Uint64() != child.Number.Uint64()-1 ||
		child.Time > uint64(now.Unix()+1) || uint64(now.Unix()) > child.Time+5 {
		return snapshot{}, errUnavailable
	}
	parentHash, childHash := parent.Hash(), child.Hash()
	if child.ParentHash != parentHash {
		return snapshot{}, errUnavailable
	}
	ucBytes, ucErr := hex.DecodeString(strings.TrimPrefix(proof.Witnesses[0], "0x"))
	record, recordErr := hex.DecodeString(strings.TrimPrefix(proof.Witnesses[1], "0x"))
	recordHash := sha256.Sum256(record)
	if ucErr != nil || recordErr != nil || len(record) == 0 || len(record) > 4096 ||
		!strings.HasPrefix(proof.Witnesses[0], "0x") || !strings.HasPrefix(proof.Witnesses[1], "0x") {
		return snapshot{}, errUnavailable
	}
	uc, err := s.trust.input.VerifyEVMUC(ucBytes, &s.trust.config)
	if err != nil ||
		!bytes.Equal(uc.InputRecord.BlockHash, parentHash[:]) ||
		!bytes.Equal(uc.InputRecord.Hash, parent.Root[:]) || !bytes.Equal(uc.TRHash, recordHash[:]) {
		return snapshot{}, errUnavailable
	}
	// Re-encode just the checked headers; arbitrary RPC response fields cannot
	// change the reply picked from the agreeing validators.
	proof.Parent, _ = json.Marshal(&parent)
	proof.Child, _ = json.Marshal(&child)
	return snapshot{head: certifiedHead{parent.Number.Uint64(), parentHash.Hex(), childHash.Hex(), sha256.Sum256(ucBytes)},
		proof: proof}, nil
}

func (s *service) sample(ctx context.Context) {
	start := s.now()
	ctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	results := make(chan candidate, len(s.peers))
	for _, peer := range s.peers {
		go func() {
			results <- s.readCandidate(ctx, peer)
		}()
	}
	trustErr := s.trust.refresh(ctx)
	answers := 0
	var highest uint64
	votes := make(map[certifiedHead]int)
	proofs := make(map[certifiedHead]snapshot)
	for range s.peers {
		proof := <-results
		if trustErr != nil {
			continue
		}
		if result, err := s.verifyCandidate(proof, start); err == nil {
			answers++
			highest = max(highest, result.head.number)
			votes[result.head]++
			proofs[result.head] = result
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.latest = nil
	now := s.now()
	for len(s.recent) > 0 && !now.Before(s.recent[0].expires) {
		s.recent[0] = nil
		s.recent = s.recent[1:]
	}
	quorum := 2*len(s.peers)/3 + 1
	support := max(2, len(s.peers)-quorum+1)
	expiry := start.Add(lifetime)
	if answers < quorum || !now.Before(expiry) {
		return
	}
	var chosen snapshot
	for head, count := range votes {
		if head.number == highest && count >= support {
			if chosen.head.number != 0 {
				return
			}
			chosen = proofs[head]
		}
	}
	if chosen.head.number == 0 || chosen.head.number < s.lastHead.number ||
		(chosen.head.number == s.lastHead.number && chosen.head.parent != s.lastHead.parent) {
		return
	}
	chosen.attestation = s.sign(chosen.head, expiry)
	if chosen.attestation == nil {
		return
	}
	chosen.expires = expiry
	s.lastHead, s.latest = chosen.head, &chosen
	s.recent = append(s.recent, s.latest)
}

func (s *service) sign(head certifiedHead, expiry time.Time) map[string]string {
	// SHA-256(domain || genesis || BE64(N) || hash || BE64(lag) || BE64(expiry)).
	message := append([]byte("nb2/certified-tip/v1"), hexBytes(s.genesis, 32)...)
	message = binary.BigEndian.AppendUint64(message, head.number)
	message = append(message, hexBytes(head.parent, 32)...)
	message = binary.BigEndian.AppendUint64(message, tipLagBlocks)
	message = binary.BigEndian.AppendUint64(message, uint64(expiry.UnixMilli()))
	digest := sha256.Sum256(message)
	signature := ecdsa.SignCompact(s.key, digest[:], true)
	recovery := signature[0] - 31
	if recovery > 1 {
		return nil
	}
	return map[string]string{
		"number": "0x" + strconv.FormatUint(head.number, 16), "hash": head.parent,
		"validUntilMs": "0x" + strconv.FormatInt(expiry.UnixMilli(), 16),
		"signature":    "0x" + hex.EncodeToString(append(signature[1:], recovery)),
	}
}

func (s *service) response(method, selector string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if method == tipMethod || method == "eth_blockNumber" {
		if s.latest == nil || !now.Before(s.latest.expires) {
			return nil
		}
		if method == tipMethod {
			return s.latest.attestation
		}
		return "0x" + strconv.FormatUint(s.latest.head.number+1, 16)
	}
	for i := len(s.recent) - 1; i >= 0; i-- {
		item := s.recent[i]
		if !now.Before(item.expires) {
			break
		}
		if method == companionMethod && selector == item.head.child {
			return map[string]any{"status": "found", "companion": map[string]any{"witnesses": item.proof.Witnesses}}
		}
		if method == "eth_getBlockByNumber" {
			number, _ := quantity(selector)
			if number == item.head.number {
				return item.proof.Parent
			}
			if number == item.head.number+1 {
				return item.proof.Child
			}
		}
	}
	return nil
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
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		if s.response(tipMethod, "") == nil {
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
		result = s.response(tipMethod, "")
	case "eth_blockNumber", "eth_getBlockByNumber", companionMethod:
		// The wallet opens the evidence retained with its attested header.
		if !evidenceParams(req.Method, params) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var selector string
		if len(params) > 0 {
			_ = json.Unmarshal(params[0], &selector)
		}
		result = s.response(req.Method, selector)
	default:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if result == nil {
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
	count, err := strconv.Atoi(os.Getenv("VALIDATORS"))
	if err != nil || count < 3 || count > 16 {
		log.Fatal("invalid certified-tip validator count")
	}
	peers := make([]string, count)
	for i := range peers {
		peers[i] = "http://tip-peer" + strconv.Itoa(i+1) + listen
	}
	anchor := hexBytes(os.Getenv("UTB_GENESIS_ID"), 32)
	rawGenesis, err := os.ReadFile("/run/utb-genesis.cbor")
	if anchor == nil || err != nil {
		log.Fatal("missing certified-tip trust-base genesis")
	}
	trust, err := openTrust(rawGenesis, [32]byte(anchor), client, "http://tip-aggregator:8080/api/v1/trustbases")
	if err != nil {
		log.Fatal("invalid certified-tip trust-base genesis")
	}
	s := &service{peers: peers, client: client, genesis: genesis, key: key, slots: make(chan struct{}, 32),
		now: time.Now, trust: trust}
	go func() {
		ticker := time.NewTicker(pollEvery)
		defer ticker.Stop()
		for {
			s.sample(context.Background())
			<-ticker.C
		}
	}()
	server := &http.Server{
		Addr: listen, Handler: s, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 4 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if err := server.ListenAndServe(); err != nil {
		log.Fatal("certified-tip listener stopped")
	}
}
