package rsmt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestCrossLanguageFixtures loads envelope fixtures produced by the Rust
// side (crates/rsmt/examples/dump_envelope_fixtures.rs) and verifies that
// the Go implementation accepts each one. This is the authoritative check
// that the two implementations stay wire-compatible.
//
// Regenerate with:
//
//	cargo run --example dump_envelope_fixtures -- \
//	    bft-core/core/rootchain/consensus/zkverifier/rsmt/testdata
func TestCrossLanguageFixtures(t *testing.T) {
	path := filepath.Join("testdata", "fixtures.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var doc struct {
		ReferenceTime     uint64 `json:"reference_time"`
		SeedReferenceTime uint64 `json:"seed_reference_time"`
		Fixtures          []struct {
			SeedBatch [][2]string `json:"seed_batch"`
			Batch     [][2]string `json:"batch"`
			Name      string      `json:"name"`
			PrevRoot  string      `json:"prev_root"`
			NewRoot   string      `json:"new_root"`
			Envelope  string      `json:"envelope"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse fixtures.json: %v", err)
	}
	if doc.ReferenceTime == 0 {
		t.Fatal("fixtures.json carries no reference_time: regenerate it with the pinned rugregator's dump_envelope_fixtures")
	}
	if len(doc.Fixtures) == 0 {
		t.Fatal("no fixtures loaded")
	}
	if doc.SeedReferenceTime == 0 || doc.SeedReferenceTime >= doc.ReferenceTime {
		t.Fatal("expected an earlier seed reference time")
	}

	decodeRoot := func(s string) (Root, error) {
		if s == "" {
			return Root{}, nil
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			return Root{}, err
		}
		return RootFromBytes(b)
	}

	for _, f := range doc.Fixtures {
		t.Run(f.Name, func(t *testing.T) {
			envBytes, err := hex.DecodeString(f.Envelope)
			if err != nil {
				t.Fatalf("decode envelope: %v", err)
			}
			env, err := DecodeEnvelope(envBytes)
			if err != nil {
				t.Fatalf("DecodeEnvelope: %v", err)
			}
			prev, err := decodeRoot(f.PrevRoot)
			if err != nil {
				t.Fatalf("prev_root: %v", err)
			}
			newR, err := decodeRoot(f.NewRoot)
			if err != nil {
				t.Fatalf("new_root: %v", err)
			}
			if err := Verify(env, prev, newR, doc.ReferenceTime); err != nil {
				t.Fatalf("Verify(%s): %v", f.Name, err)
			}

			// The envelope declares the first transaction for each fresh key.
			seen := make(map[string]bool)
			for _, pair := range f.SeedBatch {
				seen[pair[0]] = true
			}
			expected := make(map[string]string)
			for _, pair := range f.Batch {
				if !seen[pair[0]] {
					expected[pair[0]] = pair[1]
					seen[pair[0]] = true
				}
			}
			if len(env.Leaves) != len(expected) {
				t.Fatalf("got %d declared leaves, want %d", len(env.Leaves), len(expected))
			}
			for _, leaf := range env.Leaves {
				tx, ok := expected[hex.EncodeToString(leaf.Key[:])]
				if !ok || tx != hex.EncodeToString(leaf.Value) {
					t.Fatalf("unexpected declaration for %x", leaf.Key)
				}
			}

			// Round-trip: re-encode the decoded envelope and confirm it
			// matches the original bytes exactly, locking the wire format.
			reenc, err := EncodeEnvelope(env.Leaves, env.Proof)
			if err != nil {
				t.Fatalf("re-encode: %v", err)
			}
			if !bytes.Equal(reenc, envBytes) {
				t.Fatalf("envelope re-encode mismatch for %s", f.Name)
			}
		})
	}
}
