package vradmit

import (
	"fmt"

	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

var posModuleTag = vrword.Keccak([]byte("unicity.vr.pos-p85.v1"))

// QualityChangesCommit verifies the additional preimage against the same
// proven output record as the legacy members and K commitments. The wrapper
// binds the exact ABI result, not a separately trusted RPC assertion.
func QualityChangesCommit(raw []byte, state OutputState, changes []rootregistry.RegistryChange) (vrword.Word, error) {
	if len(raw) == 0 {
		return vrschema.ChangesDigestOf(changes)
	}
	base, err := rootregistry.BaseChangesDigest(changes)
	if err != nil {
		return vrword.Word{}, err
	}
	q, err := assignment.DecodeQualityResult(raw)
	if err != nil {
		return vrword.Word{}, err
	}
	o := state.Output
	if q.ResultId != state.ResultID || q.Predecessor != o.Predecessor || q.Attempt != o.Attempt || q.PolicyDigest != o.PolicyDigest || q.BaseChanges != base || uint32(q.Policy.MinSeats) != state.Limits.NMin || uint32(q.Policy.MaxSeats) != state.Limits.NMax {
		return vrword.Word{}, fmt.Errorf("%w: quality result header", ErrCommit)
	}
	authority := continuity.Authority(q.Authority)
	if o.Native != (authority == continuity.Native) {
		return vrword.Word{}, fmt.Errorf("%w: quality authority", ErrCommit)
	}
	if !o.Native {
		if q.Policy.ModuleTag != o.ModuleTag {
			return vrword.Word{}, fmt.Errorf("%w: quality module tag", ErrCommit)
		}
		want := continuity.Hybrid
		switch o.ModuleTag {
		case posModuleTag:
			want = continuity.ServicePoS
		case vrschema.PoaModuleTag:
			want = continuity.PoA
		}
		if authority != want {
			return vrword.Word{}, fmt.Errorf("%w: quality authority/module tag", ErrCommit)
		}
	}
	snapshot, err := q.SnapshotDigest()
	if err != nil || snapshot != o.SnapshotDigest {
		return vrword.Word{}, fmt.Errorf("%w: quality snapshot commitment", ErrCommit)
	}
	return q.ChangesDigest()
}
