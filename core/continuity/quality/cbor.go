package quality

import (
	"encoding/binary"
	"math"
)

// reader accepts only the definite, shortest-form CBOR items used by the
// evidence schema. It keeps the first error and bounds lengths before slicing
// or allocating. Encoders use core/encoding/canonicalcbor.
type reader struct {
	data []byte
	err  error
}

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.data) {
		r.fail(ErrLength)
		return nil
	}
	b := r.data[:n]
	r.data = r.data[n:]
	return b
}

func (r *reader) head(major byte) uint64 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	if b[0]>>5 != major {
		r.fail(ErrCanonical)
		return 0
	}
	arg := b[0] & 31
	if arg < 24 {
		return uint64(arg)
	}
	if arg > 27 {
		r.fail(ErrCanonical)
		return 0
	}
	n := 1 << (arg - 24)
	b = r.take(n)
	if b == nil {
		return 0
	}
	var value uint64
	for _, c := range b {
		value = value<<8 | uint64(c)
	}
	minimum := [...]uint64{24, 256, 65536, math.MaxUint32 + 1}[arg-24]
	if value < minimum {
		r.fail(ErrCanonical)
	}
	return value
}

func (r *reader) uint() uint64 { return r.head(0) }

func (r *reader) u8() uint8 {
	v := r.uint()
	if v > math.MaxUint8 {
		r.fail(ErrBounds)
	}
	return uint8(v)
}

func (r *reader) array(max int) int {
	v := r.head(4)
	if v > uint64(max) {
		r.fail(ErrLength)
		return 0
	}
	return int(v)
}

func (r *reader) exactArray(n int) {
	if r.head(4) != uint64(n) {
		r.fail(ErrCanonical)
	}
}

func (r *reader) str(major byte, max int) []byte {
	v := r.head(major)
	if v > uint64(max) {
		r.fail(ErrLength)
		return nil
	}
	return r.take(int(v))
}

func (r *reader) bstr(max int) []byte { return r.str(2, max) }

func (r *reader) done() error {
	if len(r.data) != 0 {
		r.fail(ErrCanonical)
	}
	return r.err
}

func read64(b []byte, offset int) uint64 { return binary.BigEndian.Uint64(b[offset : offset+8]) }
func read16(b []byte, offset int) uint16 { return binary.BigEndian.Uint16(b[offset : offset+2]) }
