package q3active

import (
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// ErrFreeze is returned by the V3 freeze rules for a body, predecessor or receipt set the old committee must not endorse.
var ErrFreeze = errors.New("q3active: V3 freeze refused")

// FreezeRules is storage.V3FreezeRules over the q3format body and receipt formats, for one chain: a V3 body is validated in full by
// q3format, must carry exactly Config and must be one that every root can install, and the receipts are checked against the body they name.
// The zero value judges a body as the older binaries did (q3format.FreezeBodyRule).
type FreezeRules struct {
	Config  q3format.ProtocolConfig
	history func() *q3format.History
}

var _ storage.V3FreezeRules = FreezeRules{}

// FreezeRules is the V3 rule set the old committee applies at Freeze: the tuple is the one this chain's own plans carry, which no epoch
// changes. Without a verified history no body is accepted.
func (r *Runtime) FreezeRules() storage.V3FreezeRules {
	cfg, err := r.ProtocolConfig()
	if err != nil {
		return FreezeRules{}
	}
	return FreezeRules{Config: cfg, history: r.History}
}

// Derived reports whether the chain's pinned tuple is of protocol revision 4.
func (r FreezeRules) Derived() bool { return r.Config.Derived() }

func (r FreezeRules) VerifyBody(raw []byte) (storage.V3Body, error) {
	b, err := q3format.DecodeBody(raw)
	if err != nil {
		return storage.V3Body{}, errors.Join(ErrFreeze, err)
	}
	members := make([]trust.RootMember, len(b.Members))
	for i, m := range b.Members {
		members[i] = trust.RootMember{NodeID: m.NodeID, Key: m.ConsensusKey, Weight: m.Weight}
	}
	// The version gate every Freeze route passes (q3format.FreezeBodyRule): on a chain of protocol revision 4 the body carries exactly its tuple;
	// on an older chain the older decoder's domain, which refuses revision 4 and admits the bodies it always did.
	legacy, err := q3format.FreezeBodyRule(r.Config, b.Config)
	if err != nil {
		return storage.V3Body{}, errors.Join(ErrFreeze, err)
	}
	// Checked here, before the body is endorsed or ordered, on a chain of protocol revision 4: a committed epoch change cannot be aborted, and
	// no root installs a summary that is no hash or a node ID that is no canonical peer ID. A chain of an older tuple keeps the checks its
	// binaries have always applied at Freeze (#1511 final review B1).
	if !legacy {
		if len(b.StateSummary) != 32 { // the history and the trust base entry of the epoch carry it as a hash
			return storage.V3Body{}, fmt.Errorf("%w: state summary of %d bytes", ErrFreeze, len(b.StateSummary))
		}
		if err := trust.CheckNodeIDs(members, nil); err != nil {
			return storage.V3Body{}, errors.Join(ErrFreeze, err)
		}
	}
	operator, err := handoffstate.D4OperatorCandidateDigest(b.Members)
	if err != nil {
		return storage.V3Body{}, errors.Join(ErrFreeze, err)
	}
	return storage.V3Body{ID: b.Identity(), Network: b.Network, Epoch: b.Epoch, EarliestActivation: b.EarliestActivation, Members: members,
		StateSummary: b.StateSummary, ChangeRecordHash: b.ChangeRecordHash, PredecessorHash: b.PredecessorHash, Operator: operator}, nil
}

func (FreezeRules) Prior(network, epoch, version uint64, identity []byte) ([]byte, error) {
	h, err := q3format.Prior{Network: network, Epoch: epoch, BodyVersion: version, Identity: identity}.Hash()
	if err != nil {
		return nil, errors.Join(ErrFreeze, err)
	}
	return h, nil
}

func (r FreezeRules) VerifyCandidate(body, preimage []byte, attempt uint64, candidate []byte) error {
	if !r.Derived() {
		return nil
	}
	b, err := q3format.DecodeBody(body)
	if err != nil {
		return errors.Join(ErrFreeze, err)
	}
	if len(candidate) != 32 {
		return fmt.Errorf("%w: candidate digest of %d bytes", ErrFreeze, len(candidate))
	}
	if b.Config != r.Config {
		return errors.Join(ErrFreeze, q3format.ErrConfig)
	}
	roster, err := q3format.SuccessorRoster(b, attempt, [32]byte(candidate), preimage)
	if err != nil {
		return errors.Join(ErrFreeze, err)
	}
	if roster.RootOnly {
		return nil
	}
	c, err := assignment.DecodeCommittedCandidate(preimage)
	if err != nil {
		return errors.Join(ErrFreeze, err)
	}
	if c.Kind == assignment.KindRecovery {
		if r.history == nil {
			return errors.Join(ErrFreeze, q3format.ErrRecoveryExemption, q3format.ErrMissingHistory)
		}
		if err := r.history().VerifyRecoveryCandidate(b, c); err != nil {
			return errors.Join(ErrFreeze, err)
		}
	}
	return nil
}

func (r FreezeRules) VerifyReceipts(body, preimage, receipts []byte, attempt uint64, candidate []byte) error {
	b, err := q3format.DecodeBody(body)
	if err != nil {
		return errors.Join(ErrFreeze, err)
	}
	if _, err := q3format.FreezeBodyRule(r.Config, b.Config); err != nil {
		return errors.Join(ErrFreeze, err)
	}
	if len(candidate) != 32 {
		return fmt.Errorf("%w: candidate digest of %d bytes", ErrFreeze, len(candidate))
	}
	rs, err := q3format.DecodeReceipts(receipts)
	if err != nil {
		return errors.Join(ErrFreeze, err)
	}
	ctx := q3format.ContextFor(b, attempt, [32]byte(candidate))
	err = q3format.VerifyHandoffReadiness(r.Config, b, ctx, preimage, rs)
	if err != nil {
		return errors.Join(ErrFreeze, err)
	}
	return nil
}

// ProtocolConfig is the tuple of a V3 body planned on this history: the deployment's pinned one, which no epoch changes (WithV3).
func (r *Runtime) ProtocolConfig() (q3format.ProtocolConfig, error) {
	h := r.History()
	if h == nil {
		return q3format.ProtocolConfig{}, ErrFreeze
	}
	return h.Protocol(), nil
}
