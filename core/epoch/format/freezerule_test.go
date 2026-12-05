package q3format

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The version gate of the Freeze (#1511 final review B1, A2), in both directions of the pin/body matrix: an older pin admits the older
// decoder's domain (revisions 2 and 3, either vote codec of revision 3, whatever the pin's own tuple) as legacy and refuses revision 4; a pin of
// revision 4 admits exactly itself. The zero pin is an older one; an invalid one admits nothing.
func TestFreezeBodyRule(t *testing.T) {
	genesis := [32]byte{1}
	tuples := map[string]ProtocolConfig{
		"revision 2": Q3Config(5, genesis), "revision 3, vote codec 3": Q3ConfigUTB(5, genesis), "revision 3, vote codec 4": Q3ConfigUTBFinal(5, genesis),
		"revision 4": Q3ConfigDerived(5, genesis),
	}
	pins := map[string]ProtocolConfig{"none": {}}
	for name, c := range tuples {
		pins[name] = c
	}
	for pinName, pin := range pins {
		for bodyName, body := range tuples {
			legacy, err := FreezeBodyRule(pin, body)
			switch {
			case !pin.Derived() && !body.Derived():
				require.NoError(t, err, "pin %s, body %s", pinName, bodyName)
				require.True(t, legacy, "pin %s, body %s", pinName, bodyName)
			case pin.Derived() && body == pin:
				require.NoError(t, err, "pin %s, body %s", pinName, bodyName)
				require.False(t, legacy, "pin %s, body %s", pinName, bodyName)
			default:
				require.ErrorIs(t, err, ErrConfig, "pin %s, body %s", pinName, bodyName)
			}
		}
	}
	other := Q3ConfigDerived(5, [32]byte{2})
	_, err := FreezeBodyRule(Q3ConfigDerived(5, genesis), other)
	require.ErrorIs(t, err, ErrConfig, "revision 4 of another genesis")
	mixed := Q3ConfigUTB(5, genesis)
	mixed.LeaderPolicy = "another"
	_, err = FreezeBodyRule(Q3ConfigUTB(5, genesis), mixed)
	require.ErrorIs(t, err, ErrConfig, "a body tuple the older decoder refuses")
	_, err = FreezeBodyRule(mixed, Q3ConfigUTB(5, genesis))
	require.ErrorIs(t, err, ErrConfig, "an invalid pin")
}
