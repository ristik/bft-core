// Package b1paired exposes the per-pair B1 admission configuration and
// result used by the Engine API adapter. The rootinput derivation applies
// admission to each certified input.
package b1paired

import "github.com/unicitynetwork/bft-core/evm/rootinput"

type Config = rootinput.B1Config
type Result = rootinput.B1Result

var ErrAdmission = rootinput.ErrB1Admission
