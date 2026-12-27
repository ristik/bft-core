package cmd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	q3shard "github.com/unicitynetwork/bft-core/core/epoch/shard"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The validator supervisor observes the live authority through its operator
// credential. The shard and root receive only this bounded, read-only view.
// A pending joiner can stage before issuing its first certification session.
type checkpointDutyReport struct {
	NodeID               string `json:"nodeId"`
	RootEpoch            uint64 `json:"rootEpoch"`
	ShardEpoch           uint64 `json:"shardEpoch"`
	ShardConfHash        string `json:"shardConfHash"`
	Member               bool   `json:"member"`
	AuthorityGeneration  uint64 `json:"authorityGeneration"`
	AuthorityFingerprint string `json:"authorityFingerprint"`
	SessionIssued        bool   `json:"sessionIssued"`
}

var errCheckpointDuty = errors.New("checkpoint validator has no live admission for the installed scope")

// The runtime publishes completed handovers. Before the first one, the shard
// already holds genesis if its pinned UTB, installed trust and admitted head agree.
func checkpointInstalledEpoch(rt *q3active.Runtime, trust *q3shard.Q3TrustStore, entries *utbstore.Store,
	held func() (*types.UnicityCertificate, *certification.TechnicalRecord)) uint64 {
	if rt == nil || trust == nil {
		return 0
	}
	if epoch := rt.ActiveEpoch(); epoch != 0 {
		return epoch
	}
	// openShardUTBStore binds the operator's pin to the same genesis trust base
	// that opens the runtime. A staged successor is never an installed epoch.
	if entries == nil || entries.Tip().Epoch != 1 {
		return 0
	}
	if epoch, ok := trust.CurrentRootEpoch(); !ok || epoch != 1 {
		return 0
	}
	uc, tr := held()
	if uc == nil || uc.InputRecord == nil || tr == nil || uc.GetRootEpoch() != 1 || tr.HashMatches(uc.TRHash) != nil {
		return 0
	}
	return 1
}

func validateCheckpointDutyURL(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || !net.ParseIP(u.Hostname()).IsLoopback() {
		return errors.New("checkpoint voting needs a loopback HTTP --checkpoint-duty-rpc")
	}
	return nil
}

func readCheckpointDuty(ctx context.Context, base string, binding func() shardnode.Binding, epoch func() uint64) (checkpointDutyReport, error) {
	sampleCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	report, err := fetchCheckpointDuty(sampleCtx, base, "/checkpoint-duty")
	if err != nil {
		return report, err
	}
	if !report.matches(binding(), epoch()) {
		return report, errCheckpointDuty
	}
	return report, nil
}

func fetchCheckpointDuty(ctx context.Context, base, path string) (checkpointDutyReport, error) {
	var report checkpointDutyReport
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+path, nil)
	if err != nil {
		return report, errors.Join(errCheckpointDuty, err)
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return report, errors.Join(errCheckpointDuty, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return report, fmt.Errorf("%w: %s answered %d", errCheckpointDuty, req.URL, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&report); err != nil {
		return report, errors.Join(errCheckpointDuty, err)
	}
	return report, nil
}

func (r checkpointDutyReport) matches(binding shardnode.Binding, epoch uint64) bool {
	if r.NodeID == "" || r.NodeID != binding.NodeID || r.RootEpoch == 0 || r.RootEpoch != epoch ||
		r.ShardEpoch != binding.ShardEpoch || r.ShardConfHash == "" || r.ShardConfHash != binding.ShardConfHash ||
		r.AuthorityFingerprint == "" || r.Member != binding.Member {
		return false
	}
	if !r.Member {
		return true
	}
	key, err := hex.DecodeString(binding.SigKey)
	return err == nil && len(key) != 0 && r.SessionIssued && r.AuthorityGeneration > 0 &&
		r.AuthorityFingerprint == fmt.Sprintf("%x", sha256.Sum256(key))
}

// installedCheckpointBundle lets a stopped root's paired authority read the
// activations its shard follower already installed. The authority still verifies each proof.
func installedCheckpointBundle(rt *q3active.Runtime) http.HandlerFunc {
	return q3BodyEndpoint(func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in q3EpochRequest
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, q3BadRequest{err}
		}
		if in.Epoch <= 1 || in.Epoch > rt.ActiveEpoch() {
			return nil, errCheckpointDuty
		}
		bundle, ok, err := rt.StagedBundleAt(ctx, in.Epoch)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errCheckpointDuty
		}
		encoded, err := q3active.EncodeBundle(bundle)
		return q3BundleResponse{Epoch: in.Epoch, Bundle: hex.EncodeToString(encoded)}, err
	})
}

func checkpointShardConfiguration(current func() *types.PartitionDescriptionRecord, binding func() shardnode.Binding) http.HandlerFunc {
	return q3BodyEndpoint(func(_ context.Context, raw json.RawMessage) (any, error) {
		var in q3ShardConfRequest
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, q3BadRequest{err}
		}
		conf, installed := current(), binding()
		if conf == nil || in.Partition != uint32(conf.PartitionID) || in.Epoch != installed.ShardEpoch ||
			in.Epoch != conf.Epoch || (in.Shard != "" && in.Shard != conf.ShardID.String()) {
			return nil, errCheckpointDuty
		}
		hash, err := conf.Hash(crypto.SHA256)
		if err != nil || hex.EncodeToString(hash) != installed.ShardConfHash {
			return nil, errCheckpointDuty
		}
		return conf, nil
	})
}

// checkpointInstalledConfiguration supplies the configuration associated with one installed root activation.
// Pending enrollment uses these in lineage order, even after the shard has advanced past its first seat.
func checkpointInstalledConfiguration(active func() uint64, configuration func(uint64) *types.PartitionDescriptionRecord,
	installedHash func(uint64) ([]byte, bool)) http.HandlerFunc {
	return q3BodyEndpoint(func(_ context.Context, raw json.RawMessage) (any, error) {
		var in q3EpochRequest
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, q3BadRequest{err}
		}
		if in.Epoch == 0 || in.Epoch > active() {
			return nil, errCheckpointDuty
		}
		conf := configuration(in.Epoch)
		if conf == nil {
			return nil, errCheckpointDuty
		}
		hash, err := conf.Hash(crypto.SHA256)
		installed, ok := installedHash(conf.Epoch)
		if err != nil || !ok || !bytes.Equal(hash, installed) {
			return nil, errCheckpointDuty
		}
		return conf, nil
	})
}

// checkpointInstalledTrust reads the verified committee of an installed activation.
// A first-use authority can adopt this scope while its provisional root is still catching up.
func checkpointInstalledTrust(active func() uint64, trust func(context.Context, uint64) (*types.RootTrustBaseV1, error)) http.HandlerFunc {
	return q3BodyEndpoint(func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in q3EpochRequest
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, q3BadRequest{err}
		}
		if in.Epoch == 0 || in.Epoch > active() {
			return nil, errCheckpointDuty
		}
		base, err := trust(ctx, in.Epoch)
		if err != nil {
			return nil, err
		}
		if base == nil || base.Epoch != in.Epoch {
			return nil, errCheckpointDuty
		}
		return base, nil
	})
}
