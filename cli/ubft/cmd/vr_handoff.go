package cmd

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/rpc"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"

	"github.com/unicitynetwork/bft-core/core/signingauthority/service"
	"github.com/unicitynetwork/bft-core/evm/pos/reject"
	"github.com/unicitynetwork/bft-core/evm/pos/retire"
	evmstate "github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/registry/root"
	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// Roots derive the intent from certified registry state and exchange the handoff
// material over the peer protocol. An election handoff is ordered in one block.

// ErrVRHandoffCmd reports a refused VR handoff command.
var ErrVRHandoffCmd = errors.New("vr-handoff")

// vrSourcesFileName is the root's persisted VR sources (stage 0) in its home.
const vrSourcesFileName = "vr-sources.json"

// enableVRHandoff wires the VR handoff root side of a VR-mode manager: the observer over the execution client at rpcURL (eth_getProof
// and eth_call at the certified block hashes), the persisted sources, the intent provider and the Freeze witness builder.
func enableVRHandoff(ctx context.Context, cm *consensus.ConsensusManager, dep rootregistry.Deployment, pins vrstate.Pins, shardConfs []*types.PartitionDescriptionRecord,
	rpcURL, home, evmKeys, shardRPC string, signer abcrypto.Signer, host *network.Peer, writes, memberWrites *vrschedule.DeferredBoundaryWrites, authority ...vrEVMAuthority) (*vrroot.Coordinator, error) {
	if rpcURL == "" {
		return nil, fmt.Errorf("%w: a VR generation's roots read VR through --pos-evm-rpc", ErrVRHandoffCmd)
	}
	var evm *types.PartitionDescriptionRecord
	for _, c := range shardConfs {
		if _, ok := c.PartitionParams["validator_registry"]; ok {
			evm = c
		}
	}
	if evm == nil {
		return nil, fmt.Errorf("%w: no genesis shard configuration pins VR", ErrVRHandoffCmd)
	}
	client, err := rpc.DialContext(ctx, rpcURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVRHandoffCmd, err)
	}
	sources, err := vrschedule.NewSourcesWithBoundaryWrites(filepath.Join(home, vrSourcesFileName), writes)
	if err != nil {
		return nil, err
	}
	var member *vrroot.VRMemberConfig
	if !cm.IsCheckpointFollower() || cm.SignerCustody() {
		// a checkpoint-started member's readiness and support commitments are issued by its signer custody, only while the readiness
		// prerequisites hold (the coordinator wires the custody)
		member, err = vrMemberConfig(home, evmKeys, authority...)
		if err != nil {
			return nil, err
		}
	}
	shard, err := vrShardSink(shardRPC)
	if err != nil {
		return nil, err
	}
	evmConf, err := evm.Hash(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("%w: hashing the EVM shard configuration: %w", ErrVRHandoffCmd, err)
	}
	authoritySocket := ""
	checkpointPair := false
	if len(authority) > 0 {
		authoritySocket = authority[0].Socket
		checkpointPair = authority[0].CheckpointPair
	}
	if member != nil {
		member.DecisionWrites = memberWrites
		member.ShardDuty = pairedShardDuty(ctx, shardRPC, authoritySocket, shardReplayedOf(evm, evmConf, "", ""), checkpointPair)
	}
	var opener vrschedule.Opener
	if host != nil {
		opener = vrschedule.FromLibp2p(host)
	}
	cfg := vrroot.VRHandoffConfig{
		Intents:        &vrschedule.Intents{Deployment: dep, Pins: pins, Sources: sources, Outputs: vrschedule.NewOutputs()},
		EVM:            types.PartitionShardID{PartitionID: evm.PartitionID, ShardID: evm.ShardID.Key()},
		Signer:         signer,
		Opener:         opener,
		Member:         member,
		HoldHandoff:    devHandoffHold(home),
		ShardStaged:    shard,
		ShardStampPath: filepath.Join(home, "vr-shard-stamp"),
		BoundaryWrites: writes,
	}
	qualityProfile, err := assignment.QualityProfile(evm)
	if err != nil {
		return nil, err
	}
	setVRProofReaders(&cfg, vrschedule.RPC{Client: client, Pins: pins, StandingConsent: dep.StandingConsent, QualityProfile: qualityProfile})
	coordinator, err := vrroot.New(ctx, cm, cfg)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			coordinator.Close()
		}
	}()
	retirements, err := posretire.New(posretire.Config{
		Deployment: storage.PosDeployment{RootNetwork: dep.RootNetwork,
			Deployment: assignment.Deployment{NetworkWord: dep.NetworkWord, ChainID: dep.ChainID, Custody: dep.Registry}},
		VR:        &pins,
		Chain:     posretire.RPCChain{Client: client, Registry: dep.Registry},
		Proofs:    posretire.RPCProofs(client),
		StatePath: filepath.Join(home, posRetirementStateFileName),
	})
	if err != nil {
		return nil, err
	}
	cm.SetRetirementProposer(retirements)
	coordinator.RunWorker(retirements.Run)
	// RejectResult v2 (ristik/bft-core#1311): every root discovers VR's open output at each candidate parent's certified EVM state and,
	// once the due table makes it due (Expired, Invalidated), orders the rejection itself; no keeper or relay. Each root builds its own
	// (no signed submission): a leader orders what its own builder prepared, and every voter judges it by the full rule.
	rejections, err := posreject.New(posreject.Config{
		Deployment: storage.PosDeployment{RootNetwork: dep.RootNetwork,
			Deployment: assignment.Deployment{NetworkWord: dep.NetworkWord, ChainID: dep.ChainID, Custody: dep.Registry}},
		VR:      &pins,
		Proofs:  posreject.RPCProofs(client),
		Visible: evmstate.RPCBlockVisibility(client),
		Ready:   coordinator.Presence,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVRHandoffCmd, err)
	}
	cm.SetRejectionProposer(rejections)
	if host != nil {
		// the peer protocol: the installed root committee always, besides the current intent's members the service names
		svc, queue := coordinator.VRService()
		server := vrschedule.NewServer(svc, queue, func(id peer.ID) bool { return slices.Contains(cm.Validators(), id) }).
			WithSources(sources)
		host.RegisterProtocolHandler(vrschedule.ProtocolID, server.Handler)
		coordinator.RunWorker(func(ctx context.Context) { <-ctx.Done(); host.RemoveProtocolHandler(vrschedule.ProtocolID) })
	}
	ready = true
	return coordinator, nil
}

// enableVRHandoffInVRMode wires the VR handoff root side on a VR-mode root, one whose VR services (the generation's deployment and the
// state authority over the pinned VR) are installed: it is the root side of every VR generation's handoff, including the peer protocol. A root outside VR mode is unchanged. It must run after the VR services are installed (enableVRServices);
// checkVRHandoffWired, before the root starts, refuses a VR-mode root whose root side is off. It reports whether the root side is on.
func enableVRHandoffInVRMode(ctx context.Context, cm *consensus.ConsensusManager, shardConfs []*types.PartitionDescriptionRecord, rpcURL, home, evmKeys, shardRPC string,
	signer abcrypto.Signer, host *network.Peer, writes, memberWrites *vrschedule.DeferredBoundaryWrites, authority ...vrEVMAuthority) (*vrroot.Coordinator, error) {
	dep, pins, on, err := vrHandoffWiring(cm.VRServices(), rpcURL)
	if err != nil || !on {
		return nil, err
	}
	return enableVRHandoff(ctx, cm, dep, pins, shardConfs, rpcURL, home, evmKeys, shardRPC, signer, host, writes, memberWrites, authority...)
}

func setVRProofReaders(cfg *vrroot.VRHandoffConfig, reader vrschedule.RPC) {
	// The observation and witness workers can wait for the state at the certified hash.
	// Keep the reader used during execution on its immediate proof path.
	background := reader
	background.RetryMissingProofBlock = true
	cfg.Reader = reader
	cfg.ObservationReader = background
	cfg.Witness = background.OutputState
	cfg.StandingWitness = background.StandingOutputState
}

// vrEVMAuthority is the node's signing authority as the member reaches it: its possession-proof socket and the member's credential.
type vrEVMAuthority struct {
	Socket, Credential string
	CheckpointPair     bool
}

func (a vrEVMAuthority) empty() bool { return a.Socket == "" && a.Credential == "" }

// vrMemberFileName is the node's persisted member state (sticky proofs, signed views) in its home.
const vrMemberFileName = "vr-member.json"

// vrMemberConfig is the node's member participation (VT-09): every VR-mode node does the successor-member steps itself when an intent names
// it. The possession proof is signed by its EVM key, read from the EVM shard node's keys.json (--vr-evm-keys, the key the validator
// configuration names as evmKeys); without one the node signs readiness but cannot send its proof. The root process then holds that EVM
// validator key (and the file's auth key): a compromised root process compromises the EVM validator too, so give the flag only on a host that
// already holds both. The member refuses to sign when the key is not the EVM node the intent names for this node.
func vrMemberConfig(home, evmKeys string, authority ...vrEVMAuthority) (*vrroot.VRMemberConfig, error) {
	m := &vrroot.VRMemberConfig{Path: filepath.Join(home, vrMemberFileName)}
	m.Hold = devMemberHold(home)
	if len(authority) > 0 && !authority[0].empty() {
		// the EVM key stays in the node's signing authority: the member reaches its possession-proof endpoint (VT-09, #1201)
		a := authority[0]
		if evmKeys != "" {
			return nil, fmt.Errorf("%w: --vr-evm-keys and --vr-evm-authority-socket are two holders of the EVM key: give one", ErrVRHandoffCmd)
		}
		if a.Socket == "" || a.Credential == "" {
			return nil, fmt.Errorf("%w: --vr-evm-authority-socket needs --vr-evm-authority-credential", ErrVRHandoffCmd)
		}
		credential, err := readCredentialFile(a.Credential)
		if err != nil {
			return nil, fmt.Errorf("%w: loading the possession-proof credential: %v", ErrVRHandoffCmd, err)
		}
		c, err := service.NewPoPClient(service.ClientConfig{Dial: service.UnixDialer(a.Socket), Credential: credential, Timeout: vrschedule.AuthorityPoPTimeout})
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrVRHandoffCmd, err)
		}
		m.EVMPoP = vrschedule.AuthorityPoP{Client: c}
		return m, nil
	}
	if evmKeys == "" {
		return m, nil
	}
	dir := filepath.Dir(evmKeys)
	if filepath.Base(evmKeys) != keyConfFileName {
		return nil, fmt.Errorf("%w: --vr-evm-keys must name a %s", ErrVRHandoffCmd, keyConfFileName)
	}
	ks, err := homeKeys([]string{dir})
	if err != nil || len(ks) != 1 {
		return nil, fmt.Errorf("%w: --vr-evm-keys: %v (%d keys)", ErrVRHandoffCmd, err, len(ks))
	}
	for id, s := range ks { // exactly one entry: the file's own key
		m.EVMNodeID, m.EVMSigner = id, s
	}
	return m, nil
}

// vrHandoffWiring is what the installed VR services and --pos-evm-rpc decide: off outside VR mode; in VR mode the generation's deployment
// and pins, and an execution client is required. A VR-mode root cannot execute a HandoffView or a Freeze v5 without the intent it derives
// through that client (review #1188 r2 N1), so it is refused at startup rather than stall at the first handoff.
func vrHandoffWiring(reg *storage.VRServices, rpcURL string) (rootregistry.Deployment, vrstate.Pins, bool, error) {
	if reg == nil {
		return rootregistry.Deployment{}, vrstate.Pins{}, false, nil
	}
	if rpcURL == "" {
		return rootregistry.Deployment{}, vrstate.Pins{}, false, fmt.Errorf("%w: a VR-mode root derives the handoff intent through its execution client: --pos-evm-rpc is required", ErrVRHandoffCmd)
	}
	a, ok := reg.State.(vrstate.Authority)
	if !ok {
		return rootregistry.Deployment{}, vrstate.Pins{}, false, fmt.Errorf("%w: the VR state authority carries no pins", ErrVRHandoffCmd)
	}
	return reg.Deployment, a.Pins, true, nil
}

// checkVRHandoffWired refuses a VR-mode root whose handoff root side is off: its VR services were installed after the root side was wired
// (root-node run installs them first; review #1188 r2 N2).
func checkVRHandoffWired(reg *storage.VRServices, on bool) error {
	if reg != nil && !on {
		return fmt.Errorf("%w: the VR services were installed after the VR handoff root side was wired", ErrVRHandoffCmd)
	}
	return nil
}

// checkVRRejectionWired refuses a VR-mode root without its RejectResult v2 builder: an abandoned output would never be rejected, and the
// root epochs would freeze for good (#1311).
func checkVRRejectionWired(reg *storage.VRServices, rejections storage.RejectProposer) error {
	if reg != nil && rejections == nil {
		return fmt.Errorf("%w: a VR-mode root has no RejectResult builder", ErrVRHandoffCmd)
	}
	return nil
}

type vrHandoffOperator interface {
	VRIntent() (vrroot.VRIntentView, error)
	VRBody(candidate []byte) (q3format.BodyV3, []byte, error)
	VRStage(fromView uint64) (vrschedule.StageSet, [32]byte, error)
	VRMemberStatus() vrroot.VRMemberStatus
}

type vrStageResponse struct {
	Intent     hex.Bytes   `json:"intent"`
	PoPs       []hex.Bytes `json:"pops"`
	Assemblies []hex.Bytes `json:"assemblies"`
	Readiness  []hex.Bytes `json:"readiness"`
}

type vrIntentResponse struct {
	Intent     hex.Bytes `json:"intent"`
	Digest     hex.Bytes `json:"digest"`
	RootEpoch  uint64    `json:"rootEpoch"`
	View       uint64    `json:"view"`
	Incumbents []string  `json:"incumbents"`
	Assembler  string    `json:"assembler"`
}

type vrBodyRequest struct {
	Candidate hex.Bytes `json:"candidate"`
}

type vrBodyResponse struct {
	Body      hex.Bytes `json:"body"`
	TrustBase hex.Bytes `json:"trustBase"`
}

const maxVRHandoffRequest = 4 << 20

func vrHandoffError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, consensus.ErrVRHandoff) {
		status = http.StatusUnprocessableEntity
	}
	http.Error(w, err.Error(), status)
}

// registerVRHandoffRoutes serves the operator endpoints on the root's loopback RPC.
func registerVRHandoffRoutes(mux *http.ServeMux, op vrHandoffOperator) {
	mux.HandleFunc("GET /api/v1/vr/intent", func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		v, err := op.VRIntent()
		if err != nil {
			vrHandoffError(w, err)
			return
		}
		raw, err := v.Intent.Encode()
		if err != nil {
			vrHandoffError(w, err)
			return
		}
		writeVRJSON(w, vrIntentResponse{Intent: raw, Digest: v.Digest[:], RootEpoch: v.RootEpoch, View: v.View, Incumbents: v.Incumbents, Assembler: v.Assembler})
	})
	mux.HandleFunc("POST /api/v1/vr/body", func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var req vrBodyRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, maxVRHandoffRequest)).Decode(&req) != nil || len(req.Candidate) == 0 {
			http.Error(w, "invalid body request", http.StatusBadRequest)
			return
		}
		body, tb, err := op.VRBody(req.Candidate)
		if err != nil {
			vrHandoffError(w, err)
			return
		}
		writeVRJSON(w, vrBodyResponse{Body: body.Encode(), TrustBase: tb})
	})
	mux.HandleFunc("GET /api/v1/vr/member", func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		writeVRJSON(w, op.VRMemberStatus())
	})
	mux.HandleFunc("GET /api/v1/vr/stage", func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var from uint64
		if f := r.URL.Query().Get("from"); f != "" {
			if _, err := fmt.Sscan(f, &from); err != nil {
				http.Error(w, "invalid from", http.StatusBadRequest)
				return
			}
		}
		set, intent, err := op.VRStage(from)
		if err != nil {
			vrHandoffError(w, err)
			return
		}
		resp := vrStageResponse{Intent: intent[:]}
		for _, p := range set.PoPs {
			b, _ := types.Cbor.Marshal(p)
			resp.PoPs = append(resp.PoPs, b)
		}
		for _, a := range set.Assemblies {
			b, _ := types.Cbor.Marshal(a)
			resp.Assemblies = append(resp.Assemblies, b)
		}
		for _, rd := range set.Readiness {
			b, _ := rd.Encode()
			resp.Readiness = append(resp.Readiness, b)
		}
		writeVRJSON(w, resp)
	})
}

func writeVRJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// homeKeys reads the signing key and node id of every home's keys.json.
func homeKeys(homes []string) (map[string]abcrypto.Signer, error) {
	out := map[string]abcrypto.Signer{}
	for _, h := range homes {
		if signerjournal.IsCustodyHome(h) {
			// the key is in the home's key fence and signs only inside its root process, through the gated, typed readiness
			return nil, fmt.Errorf("%w: %s holds its consensus key in signer custody: the member key loader refuses it", ErrVRHandoffCmd, h)
		}
		// a checkpoint-started root without custody withholds its readiness; the member key loader refuses it too. A running root holds its
		// store's lock, so its store is not read: the import's provenance file marks a checkpoint-started home whether or not it runs.
		follower, _, err := storage.ProbeCheckpointFollower(filepath.Join(h, rootDBFileName))
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(h, rootCheckpointProvenanceName)); err == nil {
			follower = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if follower {
			return nil, fmt.Errorf("%w: %s is a checkpoint-started root without signer custody: it signs no readiness", ErrVRHandoffCmd, h)
		}
		raw, err := os.ReadFile(filepath.Join(h, keyConfFileName)) // #nosec G304 -- operator supplied home
		if err != nil {
			return nil, err
		}
		var kc KeyConf
		if err := json.Unmarshal(raw, &kc); err != nil {
			return nil, fmt.Errorf("%s: %w", h, err)
		}
		id, err := kc.NodeID()
		if err != nil {
			return nil, err
		}
		s, err := kc.Signer()
		if err != nil {
			return nil, err
		}
		out[id.String()] = s
	}
	return out, nil
}

// vrShardSink is the paired shard node's staged-successor endpoint (--vr-shard-rpc): the root posts the EVM node ids of the derived intent's
// successor to it, with the shard epoch it would install and a generation stamp. The endpoint is the shard node's local operator RPC, so only a
// loopback address is accepted, and redirects are never followed: the destination is the configured one throughout. An empty URL gives none.
func vrShardSink(rawURL string) (func(ctx context.Context, shardEpoch, stamp uint64, ids []string) error, error) {
	if rawURL == "" {
		return nil, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("%w: --vr-shard-rpc must be an http URL of the paired shard node's local RPC", ErrVRHandoffCmd)
	}
	if h := u.Hostname(); h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return nil, fmt.Errorf("%w: --vr-shard-rpc must be a loopback address (the shard node's operator RPC is local-only), got %s", ErrVRHandoffCmd, h)
	}
	target := strings.TrimRight(rawURL, "/") + "/api/v1/vr/staged"
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, shardEpoch, stamp uint64, ids []string) error {
		if ids == nil {
			ids = []string{} // an explicit empty list: the only way to clear
		}
		body, err := json.Marshal(vrStagedRequest{ShardEpoch: &shardEpoch, Stamp: &stamp, IDs: &ids})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("%w: the shard node refused the staged successor: %s: %s", ErrVRHandoffCmd, resp.Status, bytes.TrimSpace(raw))
		}
		return nil
	}, nil
}

// installVRCustodyProver gives a checkpoint-started root of a validator-registry deployment the certified-state reader its custody duty
// needs. The deployment keeps its record log on the SealRegistry, so the proof is the sealed record count and the v2 dedup key of every
// retirement, read at the exact EVM block the committed head certifies and verified against the head's certified state root. Without a
// reader the duty stays missing; the wiring never assumes a cursor.
func installVRCustodyProver(cm *consensus.ConsensusManager, evmRPC string, log *slog.Logger) {
	reg := cm.VRServices()
	if reg == nil {
		return
	}
	a, ok := reg.State.(vrstate.Authority)
	if !ok {
		return
	}
	client, err := rpc.Dial(evmRPC)
	if err != nil {
		log.Warn("no certified-state reader for the custody duty: the execution client is unreachable", "err", err)
		return
	}
	cm.SetCustodyProver(vrstate.RPCCustodyProver{Client: client, Pins: a.Pins})
	log.Info("checkpoint follower custody prover installed", "sealRegistry", fmt.Sprintf("%x", a.Pins.SealRegistry))
}
