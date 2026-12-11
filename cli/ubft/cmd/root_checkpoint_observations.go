package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// The duty replay export. A checkpoint-started root of the same chain needs every certified EVM observation between the boundary it starts
// from and the boundary it publishes, in commit order and with repeats, and it can only get them from a root that observed them. This is
// that root's side: a bounded, validated set of the observations it committed, served as the archive's own object so the operator tool
// writes the bytes unchanged and the importer validates the same object again.

// checkpointObservationsRequest is the inclusive root position range to export.
type checkpointObservationsRequest struct {
	FromEpoch uint64 `json:"fromEpoch"`
	FromRound uint64 `json:"fromRound"`
	ToEpoch   uint64 `json:"toEpoch"`
	ToRound   uint64 `json:"toRound"`
}

// checkpointObservationsResponse carries the set exactly as the archive carries it: the encoded ReplayInputs object, base64, plus the
// position and the count so an operator can read what they got without decoding it.
type checkpointObservationsResponse struct {
	Epoch uint64 `json:"epoch"`
	Round uint64 `json:"round"`
	Count int    `json:"count"`
	// Unproven counts the observations this root retained without the shard certificate that proves them (a round it reached by a recovery
	// jump, say). They travel with the set and are reported rather than hidden: the importer will not stage them.
	Unproven int    `json:"unproven"`
	Cbor     string `json:"cbor"`
}

// checkpointObservationsHandler serves the export of one range. A range that is incomplete, empty, past the root's committed position or
// longer than one replay stages is refused with the reason, never answered with a shorter set.
func checkpointObservationsHandler(export func(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error)) http.HandlerFunc {
	return q3BodyEndpoint(func(_ context.Context, body json.RawMessage) (any, error) {
		var req checkpointObservationsRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, q3BadRequest{errors.New("the body must name fromEpoch, fromRound, toEpoch and toRound")}
		}
		if req.FromEpoch == 0 || req.ToEpoch == 0 {
			return nil, q3BadRequest{errors.New("the range must name an epoch on both sides")}
		}
		inputs, err := export(req.FromEpoch, req.FromRound, req.ToEpoch, req.ToRound)
		if err != nil {
			return nil, err
		}
		raw, err := inputs.Encode()
		if err != nil {
			return nil, err
		}
		return checkpointObservationsResponse{Epoch: inputs.Epoch, Round: inputs.Round, Count: len(inputs.Inputs),
			Unproven: inputs.Unproven(), Cbor: base64.StdEncoding.EncodeToString(raw)}, nil
	})
}
