package shardnode

import (
	"errors"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// heldRetryPause is the pause before the client gives the held certificate to the round again.
const heldRetryPause = 500 * time.Millisecond

// transientError marks a failure of the round before it made, verified or signed a block that can pass by itself, for example an execution
// client that doesn't answer. The certificate is not applied then, and the same delivery can succeed later without another message.
type transientError struct{ error }

func (e transientError) Unwrap() error { return e.error }

func isTransient(err error) bool {
	var t transientError
	return errors.As(err, &t)
}

// heldRetry is the held certificate that the round could not apply for a transient reason. In direct delivery the client's loop repeats it until
// the round applies it, a newer certificate takes its place, or it is refused for a lasting reason, its closed root epoch included. The
// admission journal repeats failed deliveries itself. Only the goroutine of Run uses it.
type heldRetry struct {
	response *certification.CertificationResponse
	due      <-chan time.Time // nil while the repeat is being delivered
}

func (h *heldRetry) arm() { h.due = time.After(heldRetryPause) }

// decided takes the round's answer to a certificate: to the one that is repeated, or to a newer one.
func (h *heldRetry) decided(cr *certification.CertificationResponse, err error) {
	*h = heldRetry{}
	if isTransient(err) {
		h.response = cr
		h.arm()
	}
}

// returned ends the repeat of cr if it did not reach the round. A trust base that could not be loaded is no refusal.
func (h *heldRetry) returned(cr *certification.CertificationResponse, err error) {
	var load *trustBaseLoadError
	if h.response == cr && h.due == nil && !errors.As(err, &load) {
		*h = heldRetry{}
	}
}
