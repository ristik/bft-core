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

// VerifyStandingOutput verifies each captured offer and the roster fold at the
// certified parent against the genesis-pinned validator registry.
func VerifyStandingOutput(raw []byte, root [32]byte, pins Pins, id vrword.Word, members []vrschema.Member) (vradmit.OutputState, error) {
	accounts, err := evmstate.VerifyAccounts(raw, root, pins.Registry)
	if err != nil {
		return vradmit.OutputState{}, err
	}
	a := accounts[0]
	if err = checkCode(a, pins.RegistryCode, "VR"); err != nil {
		return vradmit.OutputState{}, err
	}
	s, refs, err := readStandingOutput(Reader{a}, id, members)
	if err != nil {
		return s, err
	}
	s.Standing = refs
	return s, a.Unused()
}

func BuildStandingOutputWitness(ctx context.Context, src evmstate.ProofSource, pins Pins, id vrword.Word, members []vrschema.Member) ([]byte, error) {
	return evmstate.BuildAccounts(ctx, src, [][20]byte{pins.Registry}, func(accounts []evmstate.SlotReader) error {
		_, _, err := readStandingOutput(Reader{accounts[0]}, id, members)
		return err
	})
}
