// Command history lists the epoch and EntryID of every authenticated entry in an offline bridge rehearsal export.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/unicitynetwork/bft-go-base/types"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: history PIN BUNDLE")
	}
	pin, err := hex.DecodeString(strings.TrimPrefix(os.Args[1], "0x"))
	if err != nil || len(pin) != types.TrustBaseV2IDLen {
		log.Fatal("invalid genesis EntryID")
	}
	raw, err := os.ReadFile(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	ids, err := verifiedIDs(raw, [types.TrustBaseV2IDLen]byte(pin))
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(ids); err != nil {
		log.Fatal(err)
	}
}

func verifiedIDs(raw []byte, pin [types.TrustBaseV2IDLen]byte) (map[uint64]string, error) {
	bundle, err := types.DecodeTrustBaseBundle(raw, types.TrustBaseLimits{MaxBytes: len(raw), MaxEntries: len(raw)/16 + 1})
	if err != nil {
		return nil, err
	}
	if err := types.VerifyTrustBaseBundle(bundle, pin); err != nil {
		return nil, err
	}
	ids := make(map[uint64]string, len(bundle.Entries))
	for _, entry := range bundle.Entries {
		id, err := entry.EntryID()
		if err != nil {
			return nil, err
		}
		ids[entry.Epoch] = fmt.Sprintf("0x%x", id)
	}
	return ids, nil
}
