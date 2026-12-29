package assignment

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Everything but the exposure and the backing must stay, and the backing can't grow.
func TestKeepsCommittee(t *testing.T) {
	member := func(id byte) Identity {
		return Identity{StakingID: append(make([]byte, 31), id), Generation: 2, RootNodeID: "r" + string(id), RootKey: []byte{1, id}, EVMNodeID: "e" + string(id),
			EVMKey: []byte{2, id}, Weight: 1, RawWeight: 5, OperatorPayee: []byte{3, id}, ExposureDigest: []byte{4, id}, Principal: big.NewInt(50)}
	}
	old := []Identity{member(1), member(2), member(3), member(4)}
	for name, tc := range map[string]struct {
		change func(*Identity)
		keeps  bool
	}{
		"nothing":           {func(*Identity) {}, true},
		"exposure":          {func(i *Identity) { i.ExposureDigest = []byte{9} }, true},
		"smaller principal": {func(i *Identity) { i.Principal = big.NewInt(49) }, true},
		"larger principal":  {func(i *Identity) { i.Principal = big.NewInt(51) }, false},
		"identity":          {func(i *Identity) { i.StakingID = append(make([]byte, 31), 9) }, false},
		"generation":        {func(i *Identity) { i.Generation++ }, false},
		"root node":         {func(i *Identity) { i.RootNodeID = "x" }, false},
		"root key":          {func(i *Identity) { i.RootKey = []byte{9} }, false},
		"EVM node":          {func(i *Identity) { i.EVMNodeID = "x" }, false},
		"EVM key":           {func(i *Identity) { i.EVMKey = []byte{9} }, false},
		"payee":             {func(i *Identity) { i.OperatorPayee = []byte{9} }, false},
		"weight":            {func(i *Identity) { i.Weight++ }, false},
		"raw weight":        {func(i *Identity) { i.RawWeight-- }, false},
	} {
		t.Run(name, func(t *testing.T) {
			next := append([]Identity(nil), old...)
			tc.change(&next[2])
			require.Equal(t, tc.keeps, keepsCommittee(old, next) == nil)
		})
	}
	require.Error(t, keepsCommittee(old, old[:3]))
	require.Error(t, keepsCommittee(old[:3], old))
}
