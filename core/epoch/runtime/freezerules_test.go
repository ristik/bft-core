package q3active_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// The tuple, summary and node ID checks of a body at the Freeze are rules of protocol revision 4. A chain of an older tuple keeps the Freeze
// its binaries have always ordered, so a body that one of its leaders could order is accepted on replay by this binary too (#1511 final
// review B1).
func TestTheFreezeBodyChecksAreRulesOfRevisionFour(t *testing.T) {
	body := func(t *testing.T, tuple func(uint64, [32]byte) q3format.ProtocolConfig, mutate func(*q3format.BodyV3)) []byte {
		s, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		v, err := s.Verifier()
		require.NoError(t, err)
		key, err := v.MarshalPublicKey()
		require.NoError(t, err)
		b := q3format.BodyV3{Network: 5, Epoch: 2, EarliestActivation: 40, RootThreshold: 1, StateSummary: bytes.Repeat([]byte{2}, 32),
			ChangeRecordHash: bytes.Repeat([]byte{3}, 32), PredecessorHash: bytes.Repeat([]byte{4}, 32), Config: tuple(5, [32]byte{1}),
			Members: []trust.Member{{StakingID: "s1", NodeID: nodeid.Named("a"), ConsensusKey: key, Weight: 1}}}
		mutate(&b)
		require.NoError(t, b.Validate())
		return b.Encode()
	}
	cases := map[string]func(*q3format.BodyV3){
		"a node ID that is no peer ID": func(b *q3format.BodyV3) { b.Members[0].NodeID = "n1" },
		"a summary of 64 bytes":        func(b *q3format.BodyV3) { b.StateSummary = bytes.Repeat([]byte{2}, 64) },
	}
	for name, tuple := range map[string]func(uint64, [32]byte) q3format.ProtocolConfig{
		"revision 2": q3format.Q3Config, "revision 3": q3format.Q3ConfigUTB, "revision 3, final rule": q3format.Q3ConfigUTBFinal, "revision 4": q3format.Q3ConfigDerived,
	} {
		rules := q3active.FreezeRules{Config: tuple(5, [32]byte{1})}
		_, err := rules.VerifyBody(body(t, tuple, func(*q3format.BodyV3) {}))
		require.NoError(t, err, name)
		for what, mutate := range cases {
			_, err := rules.VerifyBody(body(t, tuple, mutate))
			if rules.Derived() {
				require.ErrorIs(t, err, q3active.ErrFreeze, "%s: %s", name, what)
			} else {
				require.NoError(t, err, "%s: %s", name, what)
			}
		}
	}
	// a body of another tuple than the chain's
	_, err := q3active.FreezeRules{Config: q3format.Q3ConfigDerived(5, [32]byte{1})}.VerifyBody(body(t, q3format.Q3ConfigUTBFinal, func(*q3format.BodyV3) {}))
	require.ErrorIs(t, err, q3active.ErrFreeze)
	_, err = q3active.FreezeRules{Config: q3format.Q3ConfigUTBFinal(5, [32]byte{1})}.VerifyBody(body(t, q3format.Q3ConfigUTB, func(*q3format.BodyV3) {}))
	require.NoError(t, err, "an older chain refuses another tuple at the install, as before")
	// the older decoder refuses revision 4, so an older chain does at the Freeze (q3format.FreezeBodyRule, #1511 final review B1)
	for _, pin := range []func(uint64, [32]byte) q3format.ProtocolConfig{q3format.Q3Config, q3format.Q3ConfigUTB, q3format.Q3ConfigUTBFinal} {
		_, err = q3active.FreezeRules{Config: pin(5, [32]byte{1})}.VerifyBody(body(t, q3format.Q3ConfigDerived, func(*q3format.BodyV3) {}))
		require.ErrorIs(t, err, q3active.ErrFreeze)
		require.ErrorIs(t, err, q3format.ErrConfig)
	}
	_, err = q3active.FreezeRules{}.VerifyBody(body(t, q3format.Q3ConfigDerived, func(*q3format.BodyV3) {}))
	require.ErrorIs(t, err, q3format.ErrConfig, "rules without a verified history judge as the older binaries")
	_, err = q3active.FreezeRules{}.VerifyBody(body(t, q3format.Q3ConfigUTB, func(*q3format.BodyV3) {}))
	require.NoError(t, err, "rules without a verified history judge as the older binaries")
}
