package votesig

import "errors"

// EnvelopeUTB is the version of the vote and certificate envelope that carries the signed trust-base endorsement: [3, inner, utb], where inner is the
// unchanged scheme 1 or scheme 2 encoding of the same message. The envelope version is separate from the signing scheme and is chosen by the epoch's
// authenticated Config.UTB, never by arity or signature length.
const EnvelopeUTB uint64 = 3

// EnvelopeUTBFinal is the version of the envelope of an epoch configured with Config.UTBFinal: the same shape as version 3, [4, inner, utb], with the
// endorsement on a vote whose justification already proves the handoff final instead of on the vote that first commits it. The version is what keeps
// the two rules apart on the wire: a vote or certificate of one is refused, and never counted, in an epoch of the other.
const EnvelopeUTBFinal uint64 = 4

// IsEnvelopeUTB reports whether v is a version of the envelope that carries the endorsement.
func IsEnvelopeUTB(v uint64) bool { return v == EnvelopeUTB || v == EnvelopeUTBFinal }

var (
	// ErrEnvelope is returned for a vote or certificate whose envelope is not the one its epoch requires.
	ErrEnvelope = errors.New("message envelope does not match the epoch's configuration")
	// ErrUTB is returned for an invalid trust-base endorsement of a vote or certificate.
	ErrUTB = errors.New("invalid trust-base endorsement")
)

// PeekEnvelopeUTB is the version of the endorsement envelope data starts: a three-item array whose first item is the integer 3 or 4. It is 0 for
// any other data.
func PeekEnvelopeUTB(data []byte) uint64 {
	if len(data) >= 2 && data[0] == 0x83 && IsEnvelopeUTB(uint64(data[1])) {
		return uint64(data[1])
	}
	return 0
}
