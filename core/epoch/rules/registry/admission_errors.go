package registry

import (
	"errors"
	"fmt"
)

// Admission refusals used by root proposal policy.
var (
	ErrAdmission  = errors.New("vradmit: registry output refused")
	ErrH3         = fmt.Errorf("%w: (5) H3 candidate checks", ErrAdmission)
	ErrAckGate    = fmt.Errorf("%w: (6) shard acknowledgement gate", ErrAdmission)
	ErrActivation = fmt.Errorf("%w: (7) activation gates", ErrAdmission)
)
