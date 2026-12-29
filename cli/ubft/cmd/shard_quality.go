package cmd

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

const qualityProfileParam = "validator_quality_profile"

// shardQualityHistory resolves the installed assignment from the pinned
// genesis and the runtime's verified handoff history. The cache holds only
// immutable assignment objects, indexed by verified root epoch.
type shardQualityHistory struct {
	profile           quality.Profile
	genesis           *types.PartitionDescriptionRecord
	genesisRoot       uint64
	genesisAssignment *quality.Assignment
	genesisIDs        []assignment.Identity
	runtime           *q3active.Runtime
	mu                sync.Mutex
	assignments       map[uint64]quality.RecordContext
	issuance          map[uint64]qualityIssuance
}

// Read the active epoch, not the history tip: a verified successor may still
// be installing. AssignmentPreimage also covers intervening root-only epochs.
func (h *shardQualityHistory) pairedRoot(self peer.ID) func() peer.ID {
	var mu sync.Mutex
	var last uint64
	// ActiveEpoch is zero until the first activation. The checked genesis
	// assignment is already active throughout that interval.
	root := pairedRootFor(self, h.genesisIDs, nil)
	return func() peer.ID {
		mu.Lock()
		defer mu.Unlock()
		epoch := h.runtime.ActiveEpoch()
		if epoch != last {
			last, root = epoch, ""
			if entry, ok := h.runtime.Activated(epoch); ok {
				root = pairedRootFor(self, h.genesisIDs, entry.AssignmentPreimage())
			}
		}
		return root
	}
}

func pairedRootFor(self peer.ID, genesis []assignment.Identity, raw []byte) peer.ID {
	ids := genesis
	if len(raw) != 0 {
		candidate, err := assignment.DecodeCommittedCandidate(raw)
		if err != nil {
			return ""
		}
		ids = candidate.Identities
	}
	for _, id := range ids {
		if id.EVMNodeID == self.String() {
			root, err := peer.Decode(id.RootNodeID)
			if err == nil {
				return root
			}
		}
	}
	return ""
}

func qualityAssignment(ids []assignment.Identity) (*quality.Assignment, error) {
	members := make([]continuity.Member, len(ids))
	for i, id := range ids {
		if len(id.StakingID) != 32 {
			return nil, quality.ErrBounds
		}
		members[i] = continuity.Member{ID: continuity.StakingID(id.StakingID), RootNodeID: id.RootNodeID, RootKey: id.RootKey, EVMNodeID: id.EVMNodeID, EVMKey: id.EVMKey, Weight: id.Weight}
	}
	return quality.NewAssignment(members)
}

func newShardQualityHistory(conf *types.PartitionDescriptionRecord, tb *types.RootTrustBaseV1, identities string, rt *q3active.Runtime) (*shardQualityHistory, error) {
	var profile quality.Profile
	switch conf.PartitionParams[qualityProfileParam] {
	case "":
		return nil, nil
	case "1":
		profile = quality.TestProfile
	case "2":
		profile = quality.MainProfile
	default:
		return nil, quality.ErrBounds
	}
	if rt == nil || identities == "" {
		return nil, fmt.Errorf("%w: governed shard requires verified epoch history and genesis identity records", quality.ErrMissing)
	}
	ids, _, err := readIdentities(identities)
	if err != nil {
		return nil, err
	}
	if err = checkGenesisIdentities(ids, tb, conf); err != nil {
		return nil, err
	}
	a, err := qualityAssignment(ids)
	if err != nil {
		return nil, err
	}
	// PR F's immutable principal snapshot includes the acknowledged quality
	// assignment digest. It binds the genesis identity preimages to the PDR,
	// which the checked execution genesis and root certificates commit to.
	encoded := conf.PartitionParams["validator_quality_genesis_principals"]
	if len(encoded) != 2+64*(4+a.Size()) || encoded[:2] != "0x" {
		return nil, quality.ErrMissing
	}
	pin, err := hex.DecodeString(encoded[2:])
	digest := a.Digest()
	if err != nil || "0x"+hex.EncodeToString(pin) != encoded || !bytes.Equal(pin[:24], make([]byte, 24)) || binary.BigEndian.Uint64(pin[24:32]) != conf.Epoch || !bytes.Equal(pin[32:64], digest[:]) ||
		!bytes.Equal(pin[64:88], make([]byte, 24)) || binary.BigEndian.Uint64(pin[88:96]) != 96 || !bytes.Equal(pin[96:120], make([]byte, 24)) || binary.BigEndian.Uint64(pin[120:128]) != uint64(a.Size()) {
		return nil, quality.ErrMismatch
	}
	return &shardQualityHistory{profile: profile, genesis: conf, genesisRoot: tb.GetEpoch(), genesisAssignment: a, genesisIDs: ids, runtime: rt, assignments: make(map[uint64]quality.RecordContext), issuance: make(map[uint64]qualityIssuance)}, nil
}

func (h *shardQualityHistory) recordContext(summary quality.Summary) (quality.RecordContext, error) {
	if summary.Profile != h.profile {
		return quality.RecordContext{}, quality.ErrMismatch
	}
	entry, err := h.runtime.History().ForEpoch(summary.RootEpoch)
	if err != nil {
		return quality.RecordContext{}, err
	}
	if err = h.runtime.Admit(summary.RootEpoch); err != nil {
		return quality.RecordContext{}, err
	}
	if summary.ObservationRound != 0 {
		if err := h.runtime.History().Ordinary(summary.RootEpoch, summary.ObservationRound); err != nil {
			// The first summary after a parameter result is that of the closing epoch. qualityIssuance compares it byte for byte.
			carried, cerr := carriesSummary(entry, summary.ShardEpoch)
			if cerr != nil || !carried || summary.ObservationRound >= entry.Start() {
				return quality.RecordContext{}, errors.Join(quality.ErrStale, cerr)
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.assignments[summary.RootEpoch]
	if !ok {
		conf, a := h.genesis, h.genesisAssignment
		if raw := entry.AssignmentPreimage(); len(raw) != 0 {
			candidate, err := assignment.DecodeCommittedCandidate(raw)
			if err != nil {
				return quality.RecordContext{}, err
			}
			pdr, err := candidate.Successor()
			if err != nil {
				return quality.RecordContext{}, err
			}
			if pdr.NetworkID != conf.NetworkID || pdr.PartitionID != conf.PartitionID || !pdr.ShardID.Equal(conf.ShardID) || pdr.PartitionParams[qualityProfileParam] != conf.PartitionParams[qualityProfileParam] {
				return quality.RecordContext{}, quality.ErrMismatch
			}
			// The verified history names this committed candidate, including
			// the frozen full principals of J (or K for a recovery). Check
			// that projection against this issuing entry. The immutable
			// genesis principal commitment describes only the genesis source.
			if err := assignment.VerifyCommittedKind(raw, candidate, pdr, h.runtime.History().Protocol().StandingConsent()); err != nil {
				return quality.RecordContext{}, err
			}
			root := genesisCommittee(entry.Projection())
			if err := epochtrust.ValidateCoupling(root, pdr, candidate.Bindings); err != nil {
				return quality.RecordContext{}, err
			}
			if err := assignment.ValidateIdentityProjection(candidate.Identities, root, pdr, candidate.Bindings); err != nil {
				return quality.RecordContext{}, err
			}
			conf = pdr
			a, err = qualityAssignment(candidate.Identities)
			if err != nil {
				return quality.RecordContext{}, err
			}
		} else if err := checkGenesisIdentities(h.genesisIDs, entry.Projection(), conf); err != nil {
			return quality.RecordContext{}, err
		}
		c = quality.RecordContext{Profile: h.profile, RootEpoch: summary.RootEpoch, ShardEpoch: conf.Epoch, Assignment: a}
		h.assignments[summary.RootEpoch] = c
	}
	if c.ShardEpoch != summary.ShardEpoch {
		return quality.RecordContext{}, quality.ErrMismatch
	}
	c.ObservationRound = summary.ObservationRound
	return c, nil
}

// carriesSummary tells whether the root epoch of entry was started by a parameter result, for the shard epoch it installed.
func carriesSummary(entry q3format.Entry, shardEpoch uint64) (bool, error) {
	raw := entry.AssignmentPreimage()
	if len(raw) == 0 || entry.RootOnly() {
		return false, nil
	}
	candidate, err := assignment.DecodeCommittedCandidate(raw)
	if err != nil {
		return false, err
	}
	return candidate.Parameters && candidate.OldShardEpoch+1 == shardEpoch, nil
}

// qualityIssuance anchors one epoch's previous record and reset to the
// authenticated closing checkpoint and the new epoch genesis commitment.
type qualityIssuance struct {
	previous, reset []byte
	resetTR         []byte
	round, start    uint64 // observation round of the reset record (zero unless it is carried), first round of the epoch
}

func (i qualityIssuance) check(pair *quality.Pair, trHash []byte, genesis bool) error {
	if !bytes.Equal(i.previous, pair.PreviousBytes()) {
		return quality.ErrMismatch
	}
	observed := pair.Current().Summary.ObservationRound
	if observed == i.round {
		if !bytes.Equal(i.reset, pair.CurrentBytes()) || (len(i.resetTR) != 0 && !bytes.Equal(i.resetTR, trHash)) || (len(i.resetTR) == 0 && !genesis) {
			return quality.ErrMismatch
		}
	} else if genesis || observed < i.start || bytes.Equal(i.resetTR, trHash) {
		return quality.ErrMismatch
	}
	return nil
}

func (h *shardQualityHistory) epochIssuance(ctx context.Context, c quality.RecordContext) (qualityIssuance, error) {
	h.mu.Lock()
	cached, ok := h.issuance[c.RootEpoch]
	h.mu.Unlock()
	if ok {
		return cached, nil
	}
	state, err := quality.NewState(c.Profile, c.RootEpoch, c.Assignment)
	if err != nil {
		return qualityIssuance{}, err
	}
	initial := state.Summary(c.ShardEpoch, 0)
	var issuance qualityIssuance
	if c.RootEpoch == h.genesisRoot {
		issuance.previous, err = (quality.Record{Summary: initial}).Encode()
		if err != nil {
			return issuance, err
		}
		issuance.reset = issuance.previous
	} else {
		issuance, err = h.rotationIssuance(ctx, c, initial)
		if err != nil {
			return qualityIssuance{}, err
		}
	}
	h.mu.Lock()
	h.issuance[c.RootEpoch] = issuance
	h.mu.Unlock()
	return issuance, nil
}

func (h *shardQualityHistory) rotationIssuance(ctx context.Context, c quality.RecordContext, initial quality.Summary) (qualityIssuance, error) {
	history := h.runtime.History()
	entry, err := history.ForEpoch(c.RootEpoch)
	if err != nil {
		return qualityIssuance{}, err
	}
	prior, err := history.ForEpoch(c.RootEpoch - 1)
	if err != nil {
		return qualityIssuance{}, err
	}
	_, anchor, ok := entry.Handoff()
	if !ok || len(anchor.SuccessorTRHash) != 32 {
		return qualityIssuance{}, quality.ErrMissing
	}
	bundle, ok, err := h.runtime.StagedBundleAt(ctx, c.RootEpoch)
	if err != nil || !ok {
		return qualityIssuance{}, fmt.Errorf("%w: closing checkpoint for epoch %d: %v", quality.ErrMissing, c.RootEpoch, err)
	}
	envelope, err := q3format.DecodeEnvelope(bundle.Envelope)
	if err != nil {
		return qualityIssuance{}, err
	}
	if len(envelope.Links) == 0 {
		return qualityIssuance{}, quality.ErrMissing
	}
	var proof handoff.OldCommitProof
	if err := types.Cbor.Unmarshal(envelope.Links[len(envelope.Links)-1].Proof, &proof); err != nil {
		return qualityIssuance{}, err
	}
	cfg, err := history.Signing(prior.Epoch())
	if err != nil {
		return qualityIssuance{}, err
	}
	verified, _, err := handoff.VerifyActivationProof(proof, prior.Projection(), cfg)
	if err != nil {
		return qualityIssuance{}, err
	}
	if verified.RecordID != entry.ActivationCommitID() {
		return qualityIssuance{}, quality.ErrMismatch
	}
	conf := h.genesis
	if raw := prior.AssignmentPreimage(); len(raw) != 0 {
		candidate, err := assignment.DecodeCommittedCandidate(raw)
		if err != nil {
			return qualityIssuance{}, err
		}
		conf = new(types.PartitionDescriptionRecord)
		if err := types.Cbor.Unmarshal(candidate.Assignment, conf); err != nil {
			return qualityIssuance{}, err
		}
		installed := prior
		for installed.RootOnly() {
			installed, err = history.ForEpoch(installed.Epoch() - 1)
			if err != nil {
				return qualityIssuance{}, err
			}
		}
		conf, err = epochtrust.Activate(conf, installed.Start())
		if err != nil {
			return qualityIssuance{}, err
		}
	}
	confHash, err := conf.Hash(crypto.SHA256)
	if err != nil {
		return qualityIssuance{}, err
	}
	closing, err := handoffdelivery.VerifySnapshot(proof, verified, bundle.Snapshot, conf.PartitionID, conf.ShardID, confHash)
	if err != nil {
		return qualityIssuance{}, err
	}
	current, err := types.Cbor.Marshal(closing.Stat)
	if err != nil {
		return qualityIssuance{}, err
	}
	last, err := quality.DecodeRecord(current)
	if err != nil {
		return qualityIssuance{}, err
	}
	previous, err := quality.DecodeRecord(closing.PrevEpochStat)
	if err != nil {
		return qualityIssuance{}, err
	}
	if last.Summary.RootEpoch != prior.Epoch() || last.Summary.ShardEpoch != conf.Epoch {
		return qualityIssuance{}, quality.ErrMismatch
	}
	encoded, err := quality.EncodePair(previous, last)
	if err != nil {
		return qualityIssuance{}, err
	}
	old, err := quality.DecodePair(encoded)
	if err != nil {
		return qualityIssuance{}, err
	}
	carried, err := carriesSummary(entry, c.ShardEpoch)
	if err != nil {
		return qualityIssuance{}, err
	}
	var reset *quality.Pair
	if carried {
		reset, err = old.CarrySummary(c.RootEpoch, c.ShardEpoch, c.Assignment)
	} else {
		reset, err = old.ResetSummary(initial)
	}
	if err != nil {
		return qualityIssuance{}, err
	}
	return qualityIssuance{previous: reset.PreviousBytes(), reset: reset.CurrentBytes(), resetTR: bytes.Clone(anchor.SuccessorTRHash),
		round: reset.Current().Summary.ObservationRound, start: entry.Start()}, nil
}

// verify is invoked only after ordinary UC authentication. A historical
// record uses the assignment of its own issuing epoch, not the live roster.
func (h *shardQualityHistory) verify(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, raw []byte) error {
	if uc == nil || uc.UnicitySeal == nil || uc.UnicityTreeCertificate == nil || uc.UnicitySeal.NetworkID != h.genesis.NetworkID || uc.GetPartitionID() != h.genesis.PartitionID || !uc.GetShardID().Equal(h.genesis.ShardID) {
		return quality.ErrMismatch
	}
	p, err := certification.CheckQualityPair(uc, tr, raw)
	if err != nil {
		return err
	}
	current, previous := p.Current().Summary, p.Previous().Summary
	c, err := h.recordContext(current)
	if err != nil {
		return err
	}
	prev, err := h.recordContext(previous)
	if err != nil {
		return err
	}
	issuance, err := h.epochIssuance(ctx, c)
	if err != nil {
		return err
	}
	// The initial technical record authorizes shard round one. A timeout
	// retains input record zero but can authorize a later round with an
	// ordinary observation, which must follow the usual issuance rules.
	genesis := current.RootEpoch == h.genesisRoot && current.ShardEpoch == h.genesis.Epoch && uc.GetRoundNumber() == 0 && tr.Round == 1
	if err := issuance.check(p, uc.TRHash, genesis); err != nil {
		return err
	}
	return p.ValidateContext(quality.PairContext{Current: c, Previous: prev, SealRound: uc.GetRootRoundNumber(), Genesis: genesis})
}
