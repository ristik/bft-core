package testutils

import (
	"github.com/stretchr/testify/require"
	"reflect"
	"testing"
)

func Test_convertTo(t *testing.T) {
	t.Parallel()

	type MsgA struct {
		Value string
	}

	ptrA := func(a *MsgA) any { return &a }

	// cases where conversion should succeed
	var testCases = []struct {
		name  string // comment for the test case
		value any    // input value
		dest  any    // type we want to convert to
	}{
		{name: "values",
			value: MsgA{},
			dest:  MsgA{},
		},
		{name: "pointers",
			value: &MsgA{},
			dest:  &MsgA{},
		},
		{name: "pointer to value",
			value: &MsgA{},
			dest:  MsgA{},
		},
		{name: "new to pointer",
			value: new(MsgA), // == &MsgA{}
			dest:  &MsgA{},
		},
		{name: "pointer to pointer -> pointer",
			value: new(*MsgA),
			dest:  &MsgA{},
		},
		{name: "**pointer to value",
			value: ptrA(&MsgA{}),
			dest:  MsgA{},
		},
		{name: "**pointer to value",
			value: ptrA(&MsgA{}),
			dest:  &MsgA{},
		},
	}

	for _, tc := range testCases {
		dstTyp := reflect.TypeOf(tc.dest)
		cnv := convertTo(tc.value, dstTyp)
		if typ := reflect.TypeOf(cnv); typ != dstTyp {
			t.Errorf("expected %s got %s for %q", dstTyp, typ, tc.name)
		}
	}

	// bad case, attempting to get pointer to the value
	require.PanicsWithValue(t,
		`reflect.Value.Addr of unaddressable value`,
		func() { convertTo(MsgA{}, reflect.TypeOf(&MsgA{})) },
	)

	// "normal" failure cases

	type MsgB struct {
		Value int
	}
	require.Nil(t, convertTo(MsgA{}, reflect.TypeOf(MsgB{})), `cant convert A to B`)
	require.Nil(t, convertTo(&MsgA{}, reflect.TypeOf(MsgB{})), `cant convert *A to B`)
}
