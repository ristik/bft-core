// Package registryvectors loads frozen validator-registry test vectors.
package registryvectors

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

type vectorFile struct {
	Vectors []struct {
		Name   string          `json:"name"`
		Op     string          `json:"op"`
		Input  json.RawMessage `json:"input"`
		Expect json.RawMessage `json:"expect"`
	} `json:"vectors"`
}

func Read(t *testing.T, path, op string) []struct {
	Name          string
	Input, Expect json.RawMessage
} {
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var f vectorFile
	require.NoError(t, json.Unmarshal(raw, &f))
	var out []struct {
		Name          string
		Input, Expect json.RawMessage
	}
	for _, v := range f.Vectors {
		if v.Op == op {
			out = append(out, struct {
				Name          string
				Input, Expect json.RawMessage
			}{v.Name, v.Input, v.Expect})
		}
	}
	require.NotEmpty(t, out, op)
	return out
}
