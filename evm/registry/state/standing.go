package vrstate

import (
	"context"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	evmstate "github.com/unicitynetwork/bft-core/evm/pos/state"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func readStandingOutput(r Reader, resultID vrword.Word, members []vrschema.Member) (vradmit.OutputState, []assignment.StandingReference, error) {
	s, err := ReadOutputState(r, resultID)
	if err != nil {
		return s, nil, err
	}
	if len(members) == 0 || len(members) > backoff.MaxCommittee {
		return s, nil, fmt.Errorf("%w: invalid standing roster length", ErrState)
	}
	memberDigest, err := vrschema.MembersDigest(members)
	if err != nil || memberDigest != s.Output.MembersDigest {
		return s, nil, fmt.Errorf("%w: standing output members do not match the stored roster", ErrState)
	}
	custodyWord, err := r.Scalar(vrschema.SlotStandingCustody)
	if err != nil {
		return s, nil, err
	}
	custody, err := vrword.WordAddr(custodyWord)
	if err != nil {
		return s, nil, wrap(err)
	}
	pos := custody != ([20]byte{})
	roster := vrschema.Keccak([]byte("UNICITY_STANDING_ROSTER_V1"))
	refs := make([]assignment.StandingReference, len(members))
	for i, m := range members {
		if m.ID == 0 {
			return s, nil, fmt.Errorf("%w: standing roster has identity zero", ErrState)
		}
		ref, err := r.standingReference(resultID, m, pos)
		if err != nil {
			return s, nil, err
		}
		refs[i] = ref
		id := vrword.U64(m.ID)
		roster = vrschema.Keccak(roster[:], id[:], ref.Digest[:])
	}
	proven, err := r.word(vrschema.StandingRosterSlot(resultID))
	if err != nil {
		return s, nil, err
	}
	if roster != proven {
		return s, nil, fmt.Errorf("%w: standing roster commitment mismatch", ErrState)
	}
	return s, refs, nil
}

func (r Reader) standingReference(resultID vrword.Word, m vrschema.Member, pos bool) (assignment.StandingReference, error) {
	var ref assignment.StandingReference
	w, err := r.word(vrschema.OutputConsentSlot(resultID, m.ID))
	if err != nil {
		return ref, err
	}
	ref.Version, err = uintWord(w, "captured standing consent version")
	if err != nil || ref.Version == 0 {
		return ref, fmt.Errorf("%w: standing consent version of identity %d", ErrState, m.ID)
	}
	binding, err := r.word(vrschema.StandingOfferSlot(m.ID, ref.Version, 0))
	if err != nil {
		return ref, err
	}
	if binding != m.BindingRef() {
		return ref, fmt.Errorf("%w: identity %d has a different admitted binding", ErrState, m.ID)
	}
	ref.Digest, err = r.word(vrschema.StandingOfferSlot(m.ID, ref.Version, 1))
	if err != nil {
		return ref, err
	}
	if ref.Digest == (vrword.Word{}) {
		return ref, fmt.Errorf("%w: standing consent digest of identity %d is missing", ErrState, m.ID)
	}
	gen, err := r.word(vrschema.StandingOfferSlot(m.ID, ref.Version, 2))
	if err != nil {
		return ref, err
	}
	var want uint64
	if pos {
		want = m.Generation
	}
	if gen != vrword.U64(want) || (pos && want == 0) {
		return ref, fmt.Errorf("%w: identity %d has a different admitted custody generation", ErrState, m.ID)
	}
	return ref, nil
}

// nativeHolder returns the authenticated holder only while it backs the active module.
func nativeHolder(r Reader, output vrschema.OutputRecord) (vrschema.Holder, error) {
	if !output.Native {
		return vrschema.Holder{}, nil
	}
	custody, err := r.Scalar(vrschema.SlotStandingCustody)
	if err != nil || custody == (vrword.Word{}) {
		return vrschema.Holder{}, err
	}
	active, err := r.Scalar(vrschema.SlotActiveModule)
	if err != nil {
		return vrschema.Holder{}, err
	}
	holder, err := r.Holder(0)
	if err != nil {
		return vrschema.Holder{}, err
	}
	if vrword.AddrWord(holder.Holder) != custody {
		return vrschema.Holder{}, fmt.Errorf("%w: standing custody differs from holder zero", ErrState)
	}
	if vrword.AddrWord(holder.Module) != active {
		return vrschema.Holder{}, nil
	}
	return holder, nil
}

// VerifyStandingOutput verifies each captured offer, the roster fold and any
// native custody reservation at the certified parent.
func VerifyStandingOutput(raw []byte, root [32]byte, pins Pins, id vrword.Word, members []vrschema.Member) (vradmit.OutputState, error) {
	var s vradmit.OutputState
	accounts, err := evmstate.VerifyWitness(raw, root)
	if err != nil {
		return s, err
	}
	var vr, custody *evmstate.ProvenAccount
	for i := range accounts {
		if accounts[i].Address == pins.Registry {
			vr = &accounts[i]
		} else {
			custody = &accounts[i]
		}
	}
	if vr == nil || len(accounts) > 2 {
		return s, fmt.Errorf("%w: unexpected standing witness accounts", ErrState)
	}
	if err = checkCode(*vr, pins.RegistryCode, "VR"); err != nil {
		return s, err
	}
	s, refs, err := readStandingOutput(Reader{*vr}, id, members)
	if err != nil {
		return s, err
	}
	s.Standing = refs
	holder, err := nativeHolder(Reader{*vr}, s.Output)
	if err != nil {
		return s, err
	}
	if holder.Holder != ([20]byte{}) {
		if custody == nil || custody.Address != holder.Holder {
			return s, fmt.Errorf("%w: missing pinned native custody holder", ErrState)
		}
		if err = checkCode(*custody, holder.CodeHash, "native custody"); err != nil {
			return s, err
		}
		incumbent, err := evmstate.ReadNativeReservation(*custody, id, s.Output.MembersDigest, s.Output.Attempt)
		if err != nil {
			return s, err
		}
		s.NativeCustodyIncumbent = incumbent
		if err = custody.Unused(); err != nil {
			return s, err
		}
	} else if custody != nil {
		return s, fmt.Errorf("%w: unexpected custody account in standing witness", ErrState)
	}
	return s, vr.Unused()
}

func BuildStandingOutputWitness(ctx context.Context, src evmstate.ProofSource, pins Pins, id vrword.Word, members []vrschema.Member) ([]byte, error) {
	var holder vrschema.Holder
	read := func(accounts []evmstate.SlotReader) error {
		r := Reader{accounts[0]}
		s, _, err := readStandingOutput(r, id, members)
		if err != nil {
			return err
		}
		h, err := nativeHolder(r, s.Output)
		if err != nil {
			return err
		}
		if len(accounts) == 1 {
			holder = h
			return nil
		}
		if holder != h {
			return fmt.Errorf("%w: native holder changed during witness construction", ErrState)
		}
		_, err = evmstate.ReadNativeReservation(accounts[1], id, s.Output.MembersDigest, s.Output.Attempt)
		return err
	}
	raw, err := evmstate.BuildAccounts(ctx, src, [][20]byte{pins.Registry}, read)
	if err != nil || holder.Holder == ([20]byte{}) {
		return raw, err
	}
	return evmstate.BuildAccounts(ctx, src, [][20]byte{pins.Registry, holder.Holder}, read)
}
