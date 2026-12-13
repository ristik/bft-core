package vrstate

import (
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	evmstate "github.com/unicitynetwork/bft-core/evm/pos/state"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

var posP85ModuleTag = vrschema.DomainWord("unicity.vr.pos-p85.v1")

// pendingReservation reads the pinned registry's still-open publication of a committed staged result. PoA keeps the reservation in VR.
// PoS also requires the open session in the StakeCustody account whose address and code hash VR binds to the active module.
func pendingReservation(r Reader, want storage.CustodyObligations) (vrschema.OutputRecord, vrschema.Holder, error) {
	var out vrschema.OutputRecord
	var holder vrschema.Holder
	if len(want.Pending) == 0 {
		return out, holder, nil
	}
	binding := want.VRReservation
	if len(want.Pending) != 1 || binding.BodyID == ([32]byte{}) || want.Pending[0] != binding.BodyID ||
		binding.ResultID == ([32]byte{}) || binding.Acknowledged == ([32]byte{}) {
		return out, holder, fmt.Errorf("%w: no matching committed VR reservation for the pending handoff", ErrState)
	}
	for _, field := range []struct {
		slot uint64
		want [32]byte
	}{
		{vrschema.SlotOpenOutput, binding.ResultID},
		{vrschema.SlotLastAcked, binding.Acknowledged},
		{vrschema.SlotPendingPair, [32]byte{}},
	} {
		got, err := r.Scalar(field.slot)
		if err != nil {
			return out, holder, err
		}
		if got != field.want {
			return out, holder, fmt.Errorf("%w: the registry's open reservation disagrees with the committed handoff (slot %d)", ErrState, field.slot)
		}
	}
	out, err := r.Output(binding.ResultID)
	if err != nil {
		return out, holder, err
	}
	if out.State != vrschema.OutPublished || out.Predecessor != binding.Acknowledged || out.OutputCommit == ([32]byte{}) ||
		out.MembersDigest == ([32]byte{}) || out.InvalidReason != 0 {
		return out, holder, fmt.Errorf("%w: the staged result does not hold a published reservation", ErrState)
	}
	moduleWord, err := r.Scalar(vrschema.SlotActiveModule)
	if err != nil {
		return out, holder, err
	}
	module, err := vrword.WordAddr(moduleWord)
	if err != nil || module == ([20]byte{}) || (!out.Native && module != out.SourceModule) ||
		(out.Native && out.SourceModule != ([20]byte{})) {
		return out, holder, fmt.Errorf("%w: the staged result belongs to another module", ErrState)
	}
	custody, err := r.Scalar(vrschema.SlotStandingCustody)
	if err != nil {
		return out, holder, err
	}
	status, err := r.Status()
	if err != nil {
		return out, holder, err
	}
	if status.Health == vrschema.HealthInconsistent {
		return out, holder, fmt.Errorf("%w: the registry reports inconsistent state", ErrState)
	}
	switch {
	case custody == ([32]byte{}) && (out.ModuleTag == vrschema.PoaModuleTag || out.Native && status.HolderCount == 0):
		return out, holder, nil
	case custody != ([32]byte{}) && status.HolderCount > 0 && (out.ModuleTag == posP85ModuleTag || out.Native):
		holder, err = r.Holder(0)
		if err != nil {
			return out, holder, err
		}
		if custody == vrword.AddrWord(holder.Holder) && module == holder.Module {
			return out, holder, nil
		}
	}
	return out, holder, fmt.Errorf("%w: the staged result has no matching custody holder", ErrState)
}

func attestCustodyReservation(custody evmstate.SlotReader, holder vrschema.Holder, out vrschema.OutputRecord,
	pins Pins, want storage.CustodyObligations, facts *storage.CustodyFacts,
) error {
	if holder.Holder != ([20]byte{}) {
		if custody == nil {
			return fmt.Errorf("%w: the pending reservation lacks the proven custody account", ErrState)
		}
		if err := evmstate.VerifyVRReservation(custody, pins.NetworkWord, want.VRReservation.ResultID, out.MembersDigest, out.Attempt, out.Native); err != nil {
			return err
		}
	}
	if len(want.Pending) != 0 {
		facts.Pending = []storage.CustodyPending{{BodyID: want.VRReservation.BodyID, Reserved: true, SessionOpen: true}}
	}
	return nil
}
