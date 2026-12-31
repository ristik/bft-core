package archivewiring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-core/evm/rootmodel"
	"github.com/unicitynetwork/bft-go-base/types"
)

// CertifiedBinding uses the node's independently configured trust base. It
// never accepts a trust anchor from the archive record being checked.
type CertifiedBinding struct {
	Context configuredprogress.Context
	Subject archive.Context
}

func (v CertifiedBinding) VerifyCertified(r frontier.Record, rec *archive.Record) error {
	if rec == nil || !sameArchiveContext(r.Subject.Context, v.Subject) {
		return frontier.ErrContext
	}
	var header gethtypes.Header
	var body gethtypes.Body
	if rlp.DecodeBytes(rec.Body, &body) != nil {
		return fmt.Errorf("%w: invalid block body", frontier.ErrInvalid)
	}
	if rlp.DecodeBytes(rec.Header, &header) != nil || header.Number == nil || header.Number.Uint64() != r.Height || header.Hash() != common.Hash(r.Subject.BlockHash) || header.Root != common.Hash(r.StateRoot) || header.UncleHash != gethtypes.EmptyUncleHash || header.Difficulty == nil || header.Difficulty.Sign() != 0 {
		return fmt.Errorf("%w: invalid header or header commitments", frontier.ErrInvalid)
	}
	if header.TxHash != gethtypes.DeriveSha(gethtypes.Transactions(body.Transactions), trie.NewStackTrie(nil)) {
		return fmt.Errorf("%w: transactions differ from header", frontier.ErrInvalid)
	}
	if len(body.Uncles) != 0 || len(body.Withdrawals) != 0 || header.WithdrawalsHash == nil || *header.WithdrawalsHash != gethtypes.DeriveSha(gethtypes.Withdrawals{}, trie.NewStackTrie(nil)) {
		return fmt.Errorf("%w: unexpected uncles or withdrawals", frontier.ErrInvalid)
	}
	if err := ValidateReceiptCommitments(rec); err != nil {
		return fmt.Errorf("%w: receipt commitments: %v", frontier.ErrInvalid, err)
	}
	var original, result types.UnicityCertificate
	if types.Cbor.Unmarshal(rec.OriginalUC, &original) != nil || types.Cbor.Unmarshal(rec.ResultingUC, &result) != nil {
		return frontier.ErrInvalid
	}
	// Decode the technical records into their concrete type and authenticate
	// each pair against the local root trust base.
	var ot, rt certification.TechnicalRecord
	if types.Cbor.Unmarshal(rec.OriginalTR, &ot) != nil || types.Cbor.Unmarshal(rec.ResultingTR, &rt) != nil {
		return frontier.ErrInvalid
	}
	for _, pair := range []struct {
		value any
		raw   []byte
	}{{&original, rec.OriginalUC}, {&ot, rec.OriginalTR}, {&result, rec.ResultingUC}, {&rt, rec.ResultingTR}} {
		canonical, err := types.Cbor.Marshal(pair.value)
		if err != nil || !bytes.Equal(canonical, pair.raw) {
			return frontier.ErrInvalid
		}
	}
	ctx := context.Background()
	if _, err := rootinput.AuthenticateHistoricalObservationV2(ctx, v.Context.Observation, &original, &ot); err != nil {
		return fmt.Errorf("%w: original: %v", frontier.ErrInvalid, err)
	}
	if _, err := rootinput.AuthenticateHistoricalObservationV2(ctx, v.Context.Observation, &result, &rt); err != nil {
		return fmt.Errorf("%w: resulting: %v", frontier.ErrInvalid, err)
	}
	rootEpoch := r.Epoch
	if rootEpoch == 0 {
		rootEpoch = v.Subject.RootEpoch
	}
	if result.InputRecord == nil || result.GetRootEpoch() != rootEpoch || result.GetRootRoundNumber() != r.Round {
		return fmt.Errorf("%w: resulting certificate input or root position", frontier.ErrInvalid)
	}
	if !bytes.Equal(result.InputRecord.BlockHash, r.Subject.BlockHash[:]) {
		return fmt.Errorf("%w: certified block hash differs from request", frontier.ErrInvalid)
	}
	if !bytes.Equal(result.InputRecord.Hash, r.StateRoot[:]) {
		return fmt.Errorf("%w: certified state root differs from header", frontier.ErrInvalid)
	}
	if ot.Round != result.InputRecord.RoundNumber || rootinput.CheckEpochCertificates(&original, &result) != nil || original.GetRootEpoch() == result.GetRootEpoch() && original.GetRootRoundNumber() >= result.GetRootRoundNumber() {
		return fmt.Errorf("%w: inconsistent certificate rounds or epochs", frontier.ErrInvalid)
	}
	var companion engineapi.SealCompanion
	if json.Unmarshal(rec.Companion, &companion) != nil || len(companion.RootInput) == 0 || len(companion.Witnesses) != engineapi.SealCompanionWitnessCount || !bytes.Equal(companion.RootInput, rec.CanonicalRootInput) || !bytes.Equal(companion.Witnesses[0], rec.OriginalUC) || !bytes.Equal(companion.Witnesses[1], rec.OriginalTR) {
		return frontier.ErrInvalid
	}
	canonical, _ := json.Marshal(companion)
	commitment := sha256.Sum256(rec.CanonicalRootInput)
	beacon := common.Hash(evmroot.DeriveBeaconRoot(original.GetRootRoundNumber(), result.InputRecord.RoundNumber))
	if !bytes.Equal(canonical, rec.Companion) || !bytes.Equal(header.Extra, commitment[:]) || header.ParentBeaconRoot == nil || *header.ParentBeaconRoot != beacon {
		return frontier.ErrInvalid
	}
	return nil
}

func sameArchiveContext(a, b archive.Context) bool {
	if !bytes.Equal(a.ExecutionIdentity, b.ExecutionIdentity) {
		return false
	}
	a.ExecutionIdentity, b.ExecutionIdentity = nil, nil
	return reflect.DeepEqual(a, b)
}

// ReplicaAvailability re-reads a complete response from the static peer
// endpoint. A put acknowledgement never establishes this predicate.
type ReplicaAvailability struct {
	Context  context.Context
	Host     shardnode.EvidenceHost
	Replicas []peer.ID
	Limits   Limits
	// ReadBacks, when set, holds the batched read-backs of the running frontier advance (bft-core#1071): a replica that served exactly
	// the expected representation in one of them is not read again singly. Nil reads every block singly.
	ReadBacks *ReadBackCache
}

func (v ReplicaAvailability) VerifyAvailable(name string, q archive.Request, expected [32]byte) error {
	var id peer.ID
	for _, configured := range v.Replicas {
		if name == configured.String() {
			id = configured
			break
		}
	}
	if id == "" || v.Host == nil || !v.Limits.valid() {
		return frontier.ErrContext
	}
	if v.ReadBacks.holds(id, q, expected) {
		return nil // read back complete, with this manifest, by this advance's chain read
	}
	ctx := v.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if call := v.ReadBacks.callContext(); call != nil {
		ctx = call // an advance is running: a single read ends with its call
	}
	// the exact manifest the promise names, whichever representation the replica serves by default (bft-core#876)
	if _, err := FetchExact(ctx, v.Host, id, q, expected, v.Limits); err != nil {
		return fmt.Errorf("%w: %v", frontier.ErrUnavailable, err)
	}
	return nil
}
