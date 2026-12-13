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
	incumbent, err := readOpenReservation(custody, result, attempt)
	if err != nil {
		return [32]byte{}, err
	}
	assignment := possign.PrimaryAssignmentID(result)
	reservation, err := custody.Word(mapSlot(nativeReservationNamespace, result[:]))
	if err != nil {
		return [32]byte{}, err
	}
	if reservation != keccak(result[:], assignment[:], incumbent[:], members[:]) {
		return [32]byte{}, fmt.Errorf("%w: native custody reservation for %x names another roster", ErrWitness, result)
	}
	return incumbent, nil
}

// VerifyVRReservation verifies a result's open StakeCustody session on the deployment.
// For a registry-native result it also verifies the native reservation's roster commitment.
func VerifyVRReservation(custody SlotReader, network, result, members [32]byte, attempt uint64, native bool) error {
	word, err := custody.Word(baseSlot(custodyNetwork))
	if err != nil {
		return err
	}
	if word != network {
		return fmt.Errorf("%w: custody.network is not the deployment's", ErrProof)
	}
	if native {
		_, err = ReadNativeReservation(custody, result, members, attempt)
	} else {
		_, err = readOpenReservation(custody, result, attempt)
	}
	return err
}

func readOpenReservation(custody SlotReader, result [32]byte, attempt uint64) ([32]byte, error) {
	assignment := possign.PrimaryAssignmentID(result)
	session := mapSlot(baseSlot(custodySessions), result[:])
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
	if fieldUint(state, 0, 1) != sessionOpen || asg != assignment || savedAttempt != vrword.U64(attempt) ||
		incumbent == ([32]byte{}) || incumbent != last || fieldUint(reserved, 0, 1) != assignmentReserved {
		return [32]byte{}, fmt.Errorf("%w: missing or mismatched custody reservation for %x", ErrWitness, result)
	}
	return incumbent, nil
}
