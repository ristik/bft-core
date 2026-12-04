package cmd

import (
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
)

const utbProtocolPinUsage = "the identity of the protocol tuple of the UTB deployment (protocolConfigId of its utb-manifest, 0x-prefixed SHA-256). It selects when the old committee endorses " +
	"the next trust-base entry: with the vote that commits the handoff (vote codec 3, also without this flag), or only once the handoff is final (vote codec 4, #1493; only with --q3-lane). Every node of the deployment takes the same value"

// utbFinalRule reads the endorsement rule of a UTB deployment from the pinned identity of its protocol tuple. The tuple binds the network and the root
// genesis, so a pin of another deployment is refused, and a node never takes the rule from a peer. No pin is the committing-vote rule. The final-handoff
// rule exists only on a chain with the V3 rules from its genesis epoch on (v3): a node that would run it with a V2 body or installer does not start.
func utbFinalRule(genesis *types.RootTrustBaseV1, utb, v3 bool, pin string) (bool, error) {
	if pin == "" {
		return false, nil
	}
	if !utb {
		return false, errors.New("a protocol tuple pin is given and the UTB profile is off")
	}
	want, err := hex.DecodeString(strings.TrimPrefix(pin, "0x"))
	if err != nil || len(want) != 32 {
		return false, fmt.Errorf("the protocol tuple pin %q is not a 0x-prefixed 32-byte hex string", pin)
	}
	raw, err := genesis.Hash(crypto.SHA256)
	if err != nil {
		return false, fmt.Errorf("hashing the genesis trust base: %w", err)
	}
	network, id := uint64(genesis.NetworkID), [32]byte(raw)
	switch [32]byte(want) {
	case q3format.Q3ConfigUTB(network, id).Identity():
		return false, nil
	case q3format.Q3ConfigUTBFinal(network, id).Identity():
		if !v3 {
			return false, fmt.Errorf("%w: start the node with --q3-lane", handoff.ErrFinalNeedsV3)
		}
		return true, nil
	}
	return false, fmt.Errorf("the protocol tuple pin %s is of no tuple this binary knows for network %d and root genesis 0x%x", pin, network, raw)
}
