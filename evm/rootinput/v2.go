package rootinput

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/evm/registry/genesis"
	"github.com/unicitynetwork/bft-core/evm/registry/proof"
	"github.com/unicitynetwork/bft-core/evm/rootmodel"
	"github.com/unicitynetwork/bft-go-base/types"
)

// MaxObservationRoots is the committee ceiling of the root trust base in the configured-progress observation context: the native 256 (owner
// §49). It is not B1 gas pricing, and the existing 1 MiB aggregate context budget is unchanged.

// ObservationProfileBindingV2 identifies an owned fixed observation context
// and root trust base. It is process-local comparison metadata and grants no
// authority by itself.

// AdmissionProfileBindingV2 additionally binds the configured genesis-origin
// identity used by an admission coordinator.

var (
	ErrV2Shape    = errors.New("rootinput: v2 authenticated origin shape invalid")
	ErrV2Ancestry = errors.New("rootinput: v2 execution ancestry mismatch")
)

// unsupportedObservationV2 reports that a correctly authenticated statement is outside
// the configured v2 profile. It grants no observation, freshness, or readiness authority.
// The classifier deliberately recognizes only the direct error returned by this package;
// trust-provider errors which happen to wrap the same sentinels are not authenticated evidence.
type unsupportedObservationV2 struct{ cause error }

func (e *unsupportedObservationV2) Error() string { return e.cause.Error() }
func (e *unsupportedObservationV2) Unwrap() error { return e.cause }

func unsupportedV2(cause error) error { return &unsupportedObservationV2{cause: cause} }

// IsUnsupportedObservationV2 classifies only a direct post-authentication profile refusal.
func IsUnsupportedObservationV2(err error) bool {
	_, ok := err.(*unsupportedObservationV2)
	return ok
}

// ErrConfEpochUnknown refuses an observation whose shard epoch has no installed configuration yet.
var ErrConfEpochUnknown = errors.New("rootinput: no installed shard configuration for the certificate's shard epoch")

// ObservationContextV2 contains only locally configured trust and identity pins.

// VerifyMemo remembers successful certificate verifications by an opaque key derived from every input of the verification. Only successes are ever
// remembered; an implementation must be safe for concurrent use.

// certificateVerificationKey binds a memoized verification to the certificate's canonical bytes and to the content (not the identity) of everything
// UnicityCertificate.Verify reads besides the certificate: the trust base, the partition, the shard and the configuration hash.
func certificateVerificationKey(u *types.UnicityCertificate, tb *types.RootTrustBaseV1, partition types.PartitionID, shard types.ShardID, conf []byte) ([32]byte, bool) {
	ub, err := types.Cbor.Marshal(u)
	if err != nil {
		return [32]byte{}, false
	}
	tbHash, err := tb.Hash(crypto.SHA256)
	if err != nil {
		return [32]byte{}, false
	}
	h := sha256.New()
	write := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	write([]byte("unicity-certificate-verification/1"))
	write(ub)
	write(tbHash)
	var pid [8]byte
	binary.BigEndian.PutUint64(pid[:], uint64(partition))
	write(pid[:])
	write(shard.Bytes())
	write(conf)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key, true
}

// verifyCertificate is UnicityCertificate.Verify through the optional memo.
func verifyCertificate(c observation.ObservationContextV2, u *types.UnicityCertificate, tb *types.RootTrustBaseV1, conf []byte) error {
	if c.VerifyMemo == nil {
		return quorumweight.VerifyUC(u, tb, crypto.SHA256, c.PartitionID, c.ShardID, conf)
	}
	key, ok := certificateVerificationKey(u, tb, c.PartitionID, c.ShardID, conf)
	if ok && c.VerifyMemo.Verified(key) {
		return nil
	}
	err := quorumweight.VerifyUC(u, tb, crypto.SHA256, c.PartitionID, c.ShardID, conf)
	if err == nil && ok {
		c.VerifyMemo.Remember(key)
	}
	return err
}

// RootEpochAuthority is backed by locally verified handoff state. A trust
// history lookup alone does not grant current-epoch authority.

// VerifiedObservationV2 is authenticated signed evidence, but makes no execution ancestry/readiness claim.
type VerifiedObservationV2 struct {
	network   types.NetworkID
	partition types.PartitionID
	shard     []byte
	conf      []byte
	rootEpoch uint64
	origin    observation.RootOriginV2
	class     observation.OriginClassV2
	uc        *types.UnicityCertificate
	tr        *certification.TechnicalRecord
}

func (o VerifiedObservationV2) Valid() bool {
	return o.uc != nil && o.tr != nil && o.class != observation.OriginInvalidV2
}
func (o VerifiedObservationV2) Class() observation.OriginClassV2  { return o.class }
func (o VerifiedObservationV2) OriginIdentity() epochtrust.Hash32 { return o.origin.Identity() }
func (o VerifiedObservationV2) Origin() observation.RootOriginV2  { return cloneOriginV2(o.origin) }
func (o VerifiedObservationV2) Certificate() *types.UnicityCertificate {
	if o.uc == nil {
		return nil
	}
	u, _, _ := own(o.uc, o.tr)
	return u
}
func (o VerifiedObservationV2) TechnicalRecord() *certification.TechnicalRecord {
	if o.tr == nil {
		return nil
	}
	_, t, _ := own(o.uc, o.tr)
	return t
}

// WithQualityPair attaches an immutable quality preimage to an already
// authenticated observation after verifying its historical context.
func (o VerifiedObservationV2) WithQualityPair(ctx context.Context, verify certification.QualityVerifier, raw []byte) (VerifiedObservationV2, error) {
	if !o.Valid() || verify == nil || len(raw) == 0 {
		return VerifiedObservationV2{}, fmt.Errorf("%w: quality evidence unavailable", ErrContextIncomplete)
	}
	if err := verify(ctx, o.uc, o.tr, raw); err != nil {
		return VerifiedObservationV2{}, err
	}
	tr := *o.tr
	tr.QualityPair = bytes.Clone(raw)
	o.tr = &tr
	return o, nil
}

// AuthenticateObservationV2 authenticates current signed evidence without an
// EVM witness. Historical callers use AuthenticateHistoricalObservationV2 and
// must never turn that result into current consumer authority.
func AuthenticateObservationV2(ctx context.Context, c observation.ObservationContextV2, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) (VerifiedObservationV2, error) {
	return authenticateObservationV2(ctx, c, uc, tr, false)
}

// AuthenticateHistoricalObservationV2 verifies a previously admitted record
// under its signer epoch, including after the local current epoch advances.
func AuthenticateHistoricalObservationV2(ctx context.Context, c observation.ObservationContextV2, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) (VerifiedObservationV2, error) {
	return authenticateObservationV2(ctx, c, uc, tr, true)
}

func authenticateObservationV2(ctx context.Context, c observation.ObservationContextV2, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, historical bool) (VerifiedObservationV2, error) {
	if c.TrustBases == nil || len(c.ShardConfHash) != 32 || uc == nil || tr == nil {
		return VerifiedObservationV2{}, fmt.Errorf("%w: incomplete observation context/evidence", ErrContextIncomplete)
	}
	u, t, err := own(uc, tr)
	if err != nil {
		return VerifiedObservationV2{}, fmt.Errorf("%w: %v", ErrContextIncomplete, err)
	}
	conf := bytes.Clone(c.ShardConfHash)
	shard := bytes.Clone(c.ShardID.Bytes())
	if err = t.IsValid(); err != nil {
		return VerifiedObservationV2{}, fmt.Errorf("%w: technical record: %w", ErrUnauthenticated, err)
	}
	if err = t.HashMatches(u.TRHash); err != nil {
		return VerifiedObservationV2{}, fmt.Errorf("%w: technical record binding: %w", ErrUnauthenticated, err)
	}
	tb, err := c.TrustBases.GetByEpoch(ctx, u.GetRootEpoch())
	if err != nil {
		return VerifiedObservationV2{}, fmt.Errorf("%w: local trust base epoch %d: %w", ErrUnauthenticated, u.GetRootEpoch(), err)
	}
	if tb == nil {
		return VerifiedObservationV2{}, fmt.Errorf("%w: no local trust base for epoch %d", ErrUnauthenticated, u.GetRootEpoch())
	}
	if c.ConfForEpoch != nil {
		installed, ok := c.ConfForEpoch(t.Epoch)
		if !ok || len(installed) != 32 {
			return VerifiedObservationV2{}, fmt.Errorf("%w: shard epoch %d", ErrConfEpochUnknown, t.Epoch)
		}
		conf = bytes.Clone(installed)
		if err = verifyCertificate(c, u, tb, conf); err != nil {
			return VerifiedObservationV2{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
		}
	} else if err = verifyCertificate(c, u, tb, conf); err != nil {
		return VerifiedObservationV2{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	if u.UnicitySeal == nil || uint64(u.UnicitySeal.NetworkID) != uint64(c.NetworkID) {
		return VerifiedObservationV2{}, fmt.Errorf("%w: network", ErrWrongContext)
	}
	current := c.RootEpoch
	if c.EpochAuthority != nil {
		var ready bool
		current, ready = c.EpochAuthority.CurrentRootEpoch()
		if !ready || current < c.RootEpoch {
			return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: current root epoch is unavailable", observation.ErrV2Context))
		}
	}
	if !historical && u.GetRootEpoch() != current {
		return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: certificate root epoch %d, current %d", observation.ErrV2Context, u.GetRootEpoch(), current))
	}
	if historical && (u.GetRootEpoch() > current || (c.EpochAuthority == nil && u.GetRootEpoch() != current)) {
		return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: historical root epoch %d exceeds installed %d", observation.ErrV2Context, u.GetRootEpoch(), current))
	}
	if u.InputRecord == nil {
		return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: missing input record", ErrV2Shape))
	}
	ir := u.InputRecord
	o := observation.RootOriginV2{NetworkID: uint64(u.UnicitySeal.NetworkID), RootRound: u.UnicitySeal.RootChainRoundNumber, RootEpoch: u.UnicitySeal.Epoch, ReferenceTime: u.UnicitySeal.Timestamp, UnicityTreeRoot: bytes.Clone(u.UnicitySeal.Hash), InputVersion: uint64(ir.Version), IR: observation.ShardInputRecord{Round: ir.RoundNumber, Epoch: ir.Epoch, PreviousHash: bytes.Clone(ir.PreviousHash), Hash: bytes.Clone(ir.Hash), Timestamp: ir.Timestamp, BlockHash: bytes.Clone(ir.BlockHash)}, TRHash: bytes.Clone(u.TRHash), ShardConfHash: bytes.Clone(u.ShardConfHash)}
	class, err := o.Class()
	if err != nil {
		return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: %v", ErrV2Shape, err))
	}
	if class == observation.OriginBootstrapV2 && (ir.SumOfEarnedFees != 0 || ir.SummaryValue != nil || ir.ETHash != nil) {
		return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: bootstrap requires the exact initial input record", ErrV2Shape))
	}
	// Shard epochs are authenticated by the certificate. The authorized (technical record) epoch
	// is never behind the certified one; DeriveV2 binds both to the registry's assignment.
	if t.Epoch < ir.Epoch {
		return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: authorized shard epoch %d is behind certified epoch %d", observation.ErrV2Context, t.Epoch, ir.Epoch))
	}
	if t.Round == 0 || t.Round <= ir.RoundNumber {
		return VerifiedObservationV2{}, unsupportedV2(fmt.Errorf("%w: authorized round %d must strictly advance certified round %d", ErrV2Shape, t.Round, ir.RoundNumber))
	}
	if len(t.QualityPair) != 0 {
		// The optional pair cannot give authority to an otherwise unverified
		// certificate. Historical catch-up can continue without quality data.
		if c.QualityVerifier == nil {
			t.QualityPair = nil
		} else if err := c.QualityVerifier(ctx, u, t, t.QualityPair); err != nil {
			if !historical {
				return VerifiedObservationV2{}, err
			}
			t.QualityPair = nil
		}
	}
	return VerifiedObservationV2{network: c.NetworkID, partition: c.PartitionID, shard: shard, conf: conf, rootEpoch: u.GetRootEpoch(), origin: o, class: class, uc: u, tr: t}, nil
}

// ContextV2 binds an authenticated observation to trusted genesis and one exact verified parent witness.
// ParentHash is a caller-owned authenticated continuity premise, as in v1; Snapshot alone does not certify it.
type ContextV2 struct {
	Context            context.Context
	B1                 *B1Config
	Genesis            registrygenesis.GenesisOrigin
	Parent             registryproof.Snapshot
	Round              uint64
	ParentHash         []byte
	TransitionsPending bool
	// Transition is supplied by the verified, installed root handoff anchor.
	// It is included exactly once, while the parent registry is still in the old epoch.
	Transition []byte
}

type ResultV2 struct {
	B1Update []byte
	// RecordsImport is the canonical root-record import companion the root input commits by hash (rootRecordsHash).
	RecordsImport []byte
	Input         evmroot.RootInputV2
	Encoded       []byte
	Commitment    epochtrust.Hash32
	Observation   VerifiedObservationV2
}

// input is the part of the root input that the pair and the parent alone decide. The round is the technical record's (DeriveV2 refuses any other).
func (o VerifiedObservationV2) input(parent []byte) evmroot.RootInputV2 {
	return evmroot.RootInputV2{Version: observation.ProfileVersionV2, NetworkID: uint64(o.network), PartitionID: uint64(o.partition), ShardID: bytes.Clone(o.shard), Round: o.tr.Round, CertifiedEpoch: o.origin.IR.Epoch, AuthorizedEpoch: o.tr.Epoch, ParentHash: parent, Origin: cloneOriginV2(o.origin), TE: observation.TechnicalRecord{Round: o.tr.Round, Epoch: o.tr.Epoch, Leader: o.tr.Leader, StatHash: bytes.Clone(o.tr.StatHash), FeeHash: bytes.Clone(o.tr.FeeHash)}}
}

// CertifiedInput reads the canonical root input of a block that this pair authorized on parent. Of the input only what the pair doesn't decide is
// taken from raw: the transition and the two companion hashes. Everything else must be exactly what the pair decides, so another genuine pair, of
// another round or with another technical record, is refused.
//
// It derives nothing from the parent's registry. The caller has raw from a block whose certified hash covers it: then a quorum has accepted it.
func (o VerifiedObservationV2) CertifiedInput(parent [32]byte, raw []byte) (ResultV2, error) {
	if !o.Valid() {
		return ResultV2{}, fmt.Errorf("%w: an authenticated observation is required", observation.ErrV2Context)
	}
	var fields []any
	if err := types.Cbor.Unmarshal(raw, &fields); err != nil || len(fields) != 11 && len(fields) != 13 {
		return ResultV2{}, fmt.Errorf("%w: not a root input", ErrV2Shape)
	}
	ri := o.input(parent[:])
	transitions, ok := fields[10].([]any)
	for _, t := range transitions {
		b, isBytes := t.([]byte)
		ok = ok && isBytes
		ri.Transitions = append(ri.Transitions, b)
	}
	if len(fields) == 13 {
		var update, records bool
		ri.B1UpdateHash, update = fields[11].([]byte)
		ri.RootRecordsHash, records = fields[12].([]byte)
		ok = ok && update && records
	}
	if !ok {
		return ResultV2{}, fmt.Errorf("%w: not a root input", ErrV2Shape)
	}
	if err := ri.Validate(); err != nil {
		return ResultV2{}, fmt.Errorf("%w: %v", ErrV2Shape, err)
	}
	if !bytes.Equal(ri.Encode(), raw) {
		return ResultV2{}, fmt.Errorf("%w: the root input is not of this certificate, technical record and parent", ErrNotPinned)
	}
	return ResultV2{Input: ri, Encoded: bytes.Clone(raw), Commitment: ri.ExtraData(), Observation: o.clone()}, nil
}

func DeriveV2(c ContextV2, o VerifiedObservationV2) (ResultV2, error) {
	if !o.Valid() || !c.Genesis.Valid() || !c.Parent.Valid() {
		return ResultV2{}, fmt.Errorf("%w: observation, genesis origin, and snapshot are required", observation.ErrV2Context)
	}
	var transition handoff.EVMTransition
	if c.TransitionsPending {
		var err error
		transition, err = handoff.DecodeEVMTransition(c.Transition)
		if err != nil {
			return ResultV2{}, fmt.Errorf("%w: missing or invalid installed transition", ErrUnsupported)
		}
	} else if len(c.Transition) != 0 {
		return ResultV2{}, fmt.Errorf("%w: transition without pending handoff", ErrUnsupported)
	}
	parent := bytes.Clone(c.ParentHash)
	if len(parent) != 32 || !bytes.Equal(parent, c.Parent.ParentHash().Bytes()) {
		return ResultV2{}, fmt.Errorf("%w: chosen snapshot subject is not the pinned parent", ErrV2Ancestry)
	}
	r := c.Genesis.Record()
	if uint64(o.network) != r.NetworkID || uint64(o.partition) != r.PartitionID || !bytes.Equal(o.shard, r.ShardID) {
		return ResultV2{}, fmt.Errorf("%w: observation and genesis origin name different deployment contexts", observation.ErrV2Context)
	}
	f := c.Parent.Fields()
	layout2 := (f.Layout == registryproof.LayoutVersion2 || f.Layout == registryproof.FreshB1)
	genesisConf := c.Genesis.FullShardConfHash().Bytes()
	activeConf := genesisConf
	var activeShardEpoch uint64
	if layout2 {
		activeConf, activeShardEpoch = f.ActiveConfHash.Bytes(), f.ShardEpoch
	}
	if c.TransitionsPending {
		expectedOldConf := genesisConf
		if layout2 {
			expectedOldConf = f.ActiveConfHash.Bytes()
		}
		if transition.OldRootEpoch != f.RootEpoch || transition.NewRootEpoch != o.rootEpoch ||
			transition.OldShardEpoch != activeShardEpoch || !bytes.Equal(transition.OldActiveConfHash[:], expectedOldConf) ||
			!bytes.Equal(transition.Ack.FrozenParent[:], parent) {
			return ResultV2{}, fmt.Errorf("%w: transition epoch, registry assignment or frozen parent mismatch", observation.ErrV2Context)
		}
		// The acknowledgement names the certified shard epoch of the parent and the latest
		// installed assignment: the origin's IR epoch and the authenticated technical record.
		if transition.OldShardEpoch != o.origin.IR.Epoch || transition.NewShardEpoch != o.tr.Epoch ||
			!bytes.Equal(transition.NewActiveConfHash[:], o.conf) {
			return ResultV2{}, fmt.Errorf("%w: transition does not match the certified origin and authorized assignment", observation.ErrV2Context)
		}
		if !layout2 && (transition.NewShardEpoch != 0 || transition.SupersessionSpan != 0) {
			return ResultV2{}, fmt.Errorf("%w: registry layout 1 cannot acknowledge an assignment change", observation.ErrV2Context)
		}
	} else {
		if o.rootEpoch != f.RootEpoch {
			return ResultV2{}, fmt.Errorf("%w: root epoch change requires installed transition", observation.ErrV2Context)
		}
		// Ordinary execution: certified epoch = authorized epoch = registry assignment, and the
		// certificate carries that assignment's configuration.
		if o.origin.IR.Epoch != activeShardEpoch || o.tr.Epoch != activeShardEpoch || !bytes.Equal(o.conf, activeConf) {
			return ResultV2{}, fmt.Errorf("%w: certified/authorized shard epoch or configuration differs from the registry assignment", observation.ErrV2Context)
		}
	}
	pc := c.Genesis.ProofContext()
	verified := c.Parent.VerifiedContext()
	verified.Active = registryproof.Assignment{} // the authenticated assignment narrows a read; it is not deployment identity
	if verified != pc {
		return ResultV2{}, fmt.Errorf("%w: snapshot and genesis origin use different proof contexts", observation.ErrV2Context)
	}
	if c.Round != o.tr.Round {
		return ResultV2{}, fmt.Errorf("%w: pinned round %d, authenticated assignment %d", ErrNotPinned, c.Round, o.tr.Round)
	}
	var boundTransition []byte
	if c.TransitionsPending {
		// The committed successor TR names the first assignment, but T2 may
		// advance it before the acknowledgement block is built. Bind the Ack
		// to the authenticated assignment used by this exact block.
		transition.Ack.EVMRound = c.Round
		var err error
		boundTransition, err = transition.Encode()
		if err != nil {
			return ResultV2{}, fmt.Errorf("%w: bound acknowledgement: %v", observation.ErrV2Context, err)
		}
	}
	if !c.TransitionsPending && o.origin.RootRound < c.Parent.LastAppliedRootRound() {
		return ResultV2{}, fmt.Errorf("%w: root round %d behind committed cursor %d", ErrNotPinned, o.origin.RootRound, c.Parent.LastAppliedRootRound())
	}
	b0, s0 := c.Genesis.BlockHash(), c.Genesis.StateRoot()
	switch o.class {
	case observation.OriginBootstrapV2:
		if !c.Parent.Genesis() || c.Parent.Number() != 0 || c.Parent.ParentHash() != b0 || c.Parent.StateRoot() != s0 || c.Parent.HeaderParentHash() != (common.Hash{}) || f.OutcomesRound != 0 {
			return ResultV2{}, fmt.Errorf("%w: bootstrap requires exact unexecuted B0 witness", ErrV2Ancestry)
		}
	case observation.OriginFirstCertifiedV2:
		if c.Parent.Genesis() || c.Parent.Number() != 1 || c.Parent.ParentHash() != common.BytesToHash(o.origin.IR.BlockHash) || c.Parent.StateRoot() != common.BytesToHash(o.origin.IR.Hash) || c.Parent.HeaderParentHash() != b0 || f.OutcomesRound != o.origin.IR.Round {
			return ResultV2{}, fmt.Errorf("%w: first-certified witness is not B1/S1 at executed round with predecessor B0", ErrV2Ancestry)
		}
	case observation.OriginOrdinaryV2:
		if c.Parent.Genesis() {
			return ResultV2{}, fmt.Errorf("%w: authenticated non-bootstrap history cannot use B0", ErrV2Ancestry)
		}
		if !bytes.Equal(o.origin.IR.PreviousHash, o.origin.IR.Hash) {
			if c.Parent.ParentHash() != common.BytesToHash(o.origin.IR.BlockHash) || c.Parent.StateRoot() != common.BytesToHash(o.origin.IR.Hash) || f.OutcomesRound != o.origin.IR.Round {
				return ResultV2{}, fmt.Errorf("%w: ordinary state-changing witness does not match certified block/state/round", ErrV2Ancestry)
			}
		} else if c.Parent.StateRoot() != common.BytesToHash(o.origin.IR.Hash) || f.OutcomesRound > o.origin.IR.Round {
			return ResultV2{}, fmt.Errorf("%w: quiet parent state/cursor contradicts authenticated history", ErrV2Ancestry)
		}
	default:
		return ResultV2{}, fmt.Errorf("%w: invalid class", ErrV2Shape)
	}
	ri := o.input(parent)
	if c.TransitionsPending {
		ri.Transitions = [][]byte{boundTransition}
	}
	var b1Update, recordsImport []byte
	if f.Layout == registryproof.FreshB1 {
		if c.B1 == nil {
			return ResultV2{}, ErrB1Admission
		}
		callCtx := c.Context
		if callCtx == nil {
			callCtx = context.Background()
		}
		projected, err := c.B1.Derive(callCtx, c.Parent, o)
		if err != nil {
			return ResultV2{}, err
		}
		b1Update = bytes.Clone(projected.Update)
		ri.B1UpdateHash = bytes.Clone(projected.Hash[:])
		imported, err := c.B1.DeriveRecords(callCtx, c.Parent, o)
		if err != nil {
			return ResultV2{}, err
		}
		recordsImport = bytes.Clone(imported.Import)
		ri.RootRecordsHash = bytes.Clone(imported.Hash[:])
	} else if c.B1 != nil {
		return ResultV2{}, ErrB1Admission
	}
	if err := ri.Validate(); err != nil {
		return ResultV2{}, fmt.Errorf("%w: %v", ErrV2Shape, err)
	}
	encoded := ri.Encode()
	if c.B1 != nil {
		ucBytes, err := types.Cbor.Marshal(o.uc)
		if err != nil {
			return ResultV2{}, err
		}
		trBytes, err := types.Cbor.Marshal(o.tr)
		if err != nil {
			return ResultV2{}, err
		}
		other := uint64(len(encoded) + len(ucBytes) + len(trBytes) + len(recordsImport))
		for _, t := range ri.Transitions {
			other += uint64(len(t))
		}
		if other > c.B1.Profile.OtherCompanionBytes || uint64(len(b1Update)) > c.B1.Profile.CompanionBytes-other {
			return ResultV2{}, ErrB1Admission
		}
	}
	return ResultV2{B1Update: b1Update, RecordsImport: recordsImport, Input: ri, Encoded: encoded, Commitment: ri.ExtraData(), Observation: o.clone()}, nil
}

func (o VerifiedObservationV2) clone() VerifiedObservationV2 {
	u, t, _ := own(o.uc, o.tr)
	o.uc, o.tr = u, t
	o.conf = bytes.Clone(o.conf)
	o.shard = bytes.Clone(o.shard)
	o.origin = cloneOriginV2(o.origin)
	return o
}
func cloneOriginV2(o observation.RootOriginV2) observation.RootOriginV2 {
	o.UnicityTreeRoot = bytes.Clone(o.UnicityTreeRoot)
	o.TRHash = bytes.Clone(o.TRHash)
	o.ShardConfHash = bytes.Clone(o.ShardConfHash)
	o.IR.PreviousHash = bytes.Clone(o.IR.PreviousHash)
	o.IR.Hash = bytes.Clone(o.IR.Hash)
	o.IR.BlockHash = bytes.Clone(o.IR.BlockHash)
	return o
}

// VerifyRootCommittee rechecks the owned observation under another local
// authenticated committee, preserving all original shard/config bindings.
// B1 uses this to bind observation authentication to its own verified history.
func (o VerifiedObservationV2) VerifyRootCommittee(tb *types.RootTrustBaseV1) error {
	if !o.Valid() || tb == nil || tb.Epoch != o.rootEpoch || uint64(tb.NetworkID) != uint64(o.network) {
		return ErrUnauthenticated
	}
	raw, _ := types.Cbor.Marshal(o.shard)
	var shard types.ShardID
	if err := shard.UnmarshalCBOR(raw); err != nil {
		return errors.Join(ErrUnauthenticated, err)
	}
	if err := quorumweight.VerifyUC(o.uc, tb, crypto.SHA256, o.partition, shard, o.conf); err != nil {
		return errors.Join(ErrUnauthenticated, err)
	}
	return nil
}
