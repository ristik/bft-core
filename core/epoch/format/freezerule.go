package q3format

import "fmt"

// FreezeBodyRule is the tuple domain of the successor bodies a Freeze admits on a chain pinned to pin: the one version gate that every Freeze
// route passes, the ordinary receipt route and the receipt-free exact-K recovery alike, at plan checking, block validation and replay (#1511
// final review B1 and A2).
//
// On a pin of protocol revision 4 the body must carry exactly the pin, and legacy is false.
//
// On an older pin it is the domain of the older binaries' decoder: a body of revision 2 or 3, with either vote codec of revision 3, is admitted
// as before, whatever its tuple is next to the pin's (the installation alone requires the pinned tuple, as it always did), and legacy is true: its
// receipts are verified as the older binaries verify them, over the full member set in the context of the body its members signed. A body of
// revision 4, which the older decoder refuses, is refused. The zero pin (a runtime without a verified history, whose Freeze the older binaries
// judged by the body alone) is an older pin; any other pin must be a valid tuple.
func FreezeBodyRule(pin, body ProtocolConfig) (legacy bool, err error) {
	if pin != (ProtocolConfig{}) {
		if err := pin.Validate(); err != nil {
			return false, fmt.Errorf("%w: the pinned tuple is invalid: %w", ErrConfig, err)
		}
	}
	if err := body.Validate(); err != nil {
		return false, err
	}
	if pin.Derived() {
		if body != pin {
			return false, fmt.Errorf("%w: the body's protocol tuple (revision %d) is not this chain's (revision %d)", ErrConfig, body.Revision, pin.Revision)
		}
		return false, nil
	}
	if body.Derived() {
		return false, fmt.Errorf("%w: a body of protocol revision %d on a chain pinned to revision %d", ErrConfig, body.Revision, pin.Revision)
	}
	return true, nil
}
