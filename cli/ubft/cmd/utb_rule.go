package cmd

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
)

const utbProtocolPinUsage = "the identity of the protocol tuple of the UTB deployment (protocolConfigId of its utb-manifest, 0x-prefixed SHA-256). It selects the rules of every epoch change: " +
	"vote codec 3 (also without this flag on legacy deployments), vote codec 4, where the old committee endorses the next trust-base entry only once the handoff is final (#1493), revision 4 (#1511), or the fresh governed genesis tuple; " +
	"the last two only with --q3-lane. Every node of the deployment takes the same value"

// pinnedProtocol is the protocol tuple of the deployment: of a UTB deployment the one whose identity is pinned. The tuple binds the network and the root
// genesis, so a pin of another deployment is refused, and a node never takes a rule from a peer. No pin is the committing-vote rule. The tuples of vote codec
// 4 exist only on a chain with the V3 rules from its genesis epoch on (v3): a node that would run one with a V2 body or installer does not start.
func pinnedProtocol(genesis *types.RootTrustBaseV1, utb, v3 bool, pin string) (q3format.ProtocolConfig, error) {
	var none q3format.ProtocolConfig
	if pin == "" {
		if utb {
			return q3format.ConfigOf(genesis, q3format.Q3ConfigUTB)
		}
		return q3format.ConfigOf(genesis, q3format.Q3Config)
	}
	if !utb {
		return none, errors.New("a protocol tuple pin is given and the UTB profile is off")
	}
	want, err := hex.DecodeString(strings.TrimPrefix(pin, "0x"))
	if err != nil || len(want) != 32 {
		return none, fmt.Errorf("the protocol tuple pin %q is not a 0x-prefixed 32-byte hex string", pin)
	}
	for _, tuple := range []func(uint64, [32]byte) q3format.ProtocolConfig{q3format.Q3ConfigUTB, q3format.Q3ConfigUTBFinal, q3format.Q3ConfigCheckpointConsent, q3format.Q3ConfigGovernedGenesis} {
		cfg, err := q3format.ConfigOf(genesis, tuple)
		if err != nil {
			return none, err
		}
		if cfg.Identity() != [32]byte(want) {
			continue
		}
		if cfg.UTBFinal() && !v3 {
			return none, fmt.Errorf("%w: start the node with --q3-lane", handoff.ErrFinalNeedsV3)
		}
		return cfg, nil
	}
	return none, fmt.Errorf("the protocol tuple pin %s is of no tuple this binary knows for network %d and its root genesis", pin, genesis.NetworkID)
}
