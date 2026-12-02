// Package word encodes fields packed from the low-order end of a 32-byte word.
package word

import (
	"errors"
	"fmt"
)

// Word is one 32-byte EVM word, big-endian.
type Word = [32]byte

var (
	ErrBool     = errors.New("vrschema: non-canonical bool")
	ErrReserved = errors.New("vrschema: nonzero reserved bits")
	ErrRange    = errors.New("vrschema: value out of range")
	ErrOversize = errors.New("vrschema: oversize")
)

// U64 is a uint64 as a big-endian word.
func U64(v uint64) Word {
	var w Word
	for i := 0; i < 8; i++ {
		w[31-i] = byte(v >> (8 * i))
	}
	return w
}

// ---- packed storage words (fields packed from the low-order byte, Solidity's struct packing) ----

// Field is one packed field of a storage word: Offset bytes from the low-order end, Size bytes wide.
type Field struct {
	Name   string `json:"name"`
	Offset int    `json:"offset"`
	Size   int    `json:"size"`
	Kind   string `json:"kind"` // "uint", "bool", "address"
}

// PackedWord is the layout of one packed storage word; every byte outside the fields is reserved and must be zero.
type PackedWord []Field

// Pack writes the field values (uint64 for uint/bool, the low 20 bytes of an address passed as [20]byte) into a word.
func (p PackedWord) Pack(vals map[string]any) (Word, error) {
	var w Word
	for _, f := range p {
		v, ok := vals[f.Name]
		if !ok {
			continue
		}
		var raw []byte
		switch x := v.(type) {
		case uint64:
			if f.Kind == "bool" && x > 1 {
				return w, ErrBool
			}
			if f.Size < 8 && x>>(8*uint(f.Size)) != 0 {
				return w, ErrRange
			}
			b := U64(x)
			raw = b[32-f.Size:]
		case [20]byte:
			raw = x[:]
		case bool:
			if x {
				raw = []byte{1}
			} else {
				raw = []byte{0}
			}
		default:
			return w, fmt.Errorf("vrschema: field %s: unsupported value %T", f.Name, v)
		}
		copy(w[32-f.Offset-f.Size:32-f.Offset], raw)
	}
	return w, nil
}

// Unpack reads every field, refusing nonzero reserved bytes and non-canonical bools. uint and bool fields are returned as uint64, an
// address as [20]byte.
func (p PackedWord) Unpack(w Word) (map[string]any, error) {
	used := make([]bool, 32)
	out := make(map[string]any, len(p))
	for _, f := range p {
		seg := w[32-f.Offset-f.Size : 32-f.Offset]
		for i := 32 - f.Offset - f.Size; i < 32-f.Offset; i++ {
			used[i] = true
		}
		switch f.Kind {
		case "address":
			var a [20]byte
			copy(a[:], seg)
			out[f.Name] = a
		default:
			var v uint64
			for _, b := range seg {
				v = v<<8 | uint64(b)
			}
			if f.Kind == "bool" && v > 1 {
				return nil, fmt.Errorf("%w: %s", ErrBool, f.Name)
			}
			out[f.Name] = v
		}
	}
	for i, u := range used {
		if !u && w[i] != 0 {
			return nil, fmt.Errorf("%w: byte %d from the low end", ErrReserved, 31-i)
		}
	}
	return out, nil
}
