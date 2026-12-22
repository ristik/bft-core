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

const utbProtocolPinUsage = "protocolConfigId of the deployment's checked UTB manifest (0x-prefixed SHA-256). Required on fresh UTB networks, with --q3-lane on nodes. Only the two archived committing-vote deployments can omit it"

// The two archived manifests predate the required pin. Each protocol identity
// commits to network, root genesis and the complete revision 3, codec 3 tuple.
// Neither a network number nor an activation supplied by a peer selects it.
func archivedUTB(network uint64, genesis [32]byte) bool {
	id := q3format.Q3ConfigUTB(network, genesis).Identity()
	switch hex.EncodeToString(id[:]) {
	case "59b774cd32b26a797af6afe109a4ad089d0b8313669dfd923eb32d4eb105088e": // epoch proof generation
		return true
	case "702be29b9fe1d894d8c7e077fcdab5b7c60a785b851c5640ecdfa1ad14f69ee0": // certified base pin
		return true
	}
	return false
}

// A fresh UTB deployment is pinned independently of the received history.
func pinnedProtocol(genesis *types.RootTrustBaseV1, utb, v3 bool, pin string) (q3format.ProtocolConfig, error) {
	var none q3format.ProtocolConfig
	if !utb {
		if pin != "" {
			return none, errors.New("a protocol tuple pin is given and the UTB profile is off")
		}
		return q3format.ConfigOf(genesis, q3format.Q3Config)
	}
	legacy, err := q3format.ConfigOf(genesis, q3format.Q3ConfigUTB)
	if err != nil {
		return none, err
	}
	archive := archivedUTB(legacy.Network, legacy.Genesis)
	if pin == "" {
		if archive {
			return legacy, nil
		}
		return none, errors.New("fresh UTB deployment requires the protocol config pin from its manifest")
	}
	want, err := hex.DecodeString(strings.TrimPrefix(pin, "0x"))
	if err != nil || len(want) != 32 || !strings.HasPrefix(pin, "0x") {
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
		if (cfg == legacy) != archive {
			return none, errors.New("the committing-vote protocol is reserved for its two archived UTB manifests")
		}
		if cfg.UTBFinal() && !v3 {
			return none, fmt.Errorf("%w: start the node with --q3-lane", handoff.ErrFinalNeedsV3)
		}
		return cfg, nil
	}
	return none, fmt.Errorf("the protocol tuple pin %s is of no tuple this binary knows for network %d and its root genesis", pin, genesis.NetworkID)
}
