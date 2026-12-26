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

const utbProtocolPinUsage = "protocolConfigId of the deployment's checked UTB manifest (0x-prefixed SHA-256). Required on fresh UTB networks, with --q3-lane on nodes"

// requiredRevision is the protocol revision of a network with a validator registry.
const requiredRevision = q3format.ConfigRevisionDerived

// A fresh UTB deployment is pinned independently of the received history.
func pinnedProtocol(genesis *types.RootTrustBaseV1, utb, v3 bool, pin string) (q3format.ProtocolConfig, error) {
	var none q3format.ProtocolConfig
	if !utb {
		if pin != "" {
			return none, errors.New("a protocol tuple pin is given and the UTB profile is off")
		}
		return q3format.ConfigOf(genesis, q3format.Q3Config)
	}
	if pin == "" {
		return none, errors.New("fresh UTB deployment requires the protocol config pin from its manifest")
	}
	want, err := hex.DecodeString(strings.TrimPrefix(pin, "0x"))
	if err != nil || len(want) != 32 || !strings.HasPrefix(pin, "0x") {
		return none, fmt.Errorf("the protocol tuple pin %q is not a 0x-prefixed 32-byte hex string", pin)
	}
	for _, tuple := range []func(uint64, [32]byte) q3format.ProtocolConfig{q3format.Q3ConfigUTBFinal, q3format.Q3ConfigCheckpointConsent, q3format.Q3ConfigGovernedGenesis} {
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
	if id, err := genesis.Hash(crypto.SHA256); err == nil && q3format.ThreeBlocks(uint64(genesis.NetworkID), [32]byte(id), [32]byte(want)) {
		return none, fmt.Errorf("the protocol tuple pin %s is of protocol revision %d, whose validator handoffs take three root blocks: it is of no tuple this binary knows (revision %d: one root block); "+
			"run this network with a binary of its own revision, or generate a new network", pin, q3format.ConfigRevisionThreeBlocks, q3format.ConfigRevisionDerived)
	}
	return none, fmt.Errorf("the protocol tuple pin %s is of no tuple this binary knows for network %d and its root genesis", pin, genesis.NetworkID)
}
