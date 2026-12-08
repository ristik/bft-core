package evmstate

import (
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
)

var nativeReservationNamespace = keccak([]byte("unicity.p85.native-reservation.v1"))

// ReadNativeReservation authenticates an open, result-derived custody assignment
// and its commitment to the exact VR roster, including each member's historical lots.
func ReadNativeReservation(custody SlotReader, result, members [32]byte, attempt uint64) ([32]byte, error) {
	assignment := possign.PrimaryAssignmentID(result)
	session := mapSlot(baseSlot(custodySessions), result[:])
	reservation, err := custody.Word(mapSlot(nativeReservationNamespace, result[:]))
	if err != nil {
		return [32]byte{}, err
	}
	state, err := custody.Word(slotWord(session, sessionStateSlot))
	if err != nil {
		return [32]byte{}, err
	}
	asg, err := custody.Word(slotWord(session, sessionAssignmentSlot))
	if err != nil {
		return [32]byte{}, err
	}
	savedAttempt, err := custody.Word(slotWord(session, sessionAttemptSlot))
	if err != nil {
		return [32]byte{}, err
	}
	incumbent, err := custody.Word(slotWord(session, sessionIncumbentSlot))
	if err != nil {
		return [32]byte{}, err
	}
	last, err := custody.Word(baseSlot(custodyLastAckedAssignment))
	if err != nil {
		return [32]byte{}, err
	}
	reserved, err := custody.Word(mapSlot(baseSlot(custodyAssignments), assignment[:]))
	if err != nil {
		return [32]byte{}, err
	}
	if reservation == ([32]byte{}) || reservation != keccak(result[:], assignment[:], incumbent[:], members[:]) ||
		fieldUint(state, 0, 1) != sessionOpen || asg != assignment || savedAttempt != vrword.U64(attempt) ||
		incumbent == ([32]byte{}) || incumbent != last || fieldUint(reserved, 0, 1) != assignmentReserved {
		return [32]byte{}, fmt.Errorf("%w: missing or mismatched native custody reservation for %x", ErrWitness, result)
	}
	return incumbent, nil
}
