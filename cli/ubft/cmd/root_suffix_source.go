package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// The follower's side of the duty replay export. A checkpoint follower that a peer's commit QC carries over committed rounds reconstructs
// the observer's history for them from a root that committed them (consensus.SuffixSource): the same POST /api/v1/checkpoint/observations
// object `checkpoint-archive` writes into an archive, read here while the follower runs. Nothing is trusted on arrival: the manager judges
// every observation against the shard certificate it carries and the shard configuration this root holds, and holds the set to the rounds
// the jump left unexecuted.
//
// The source is a locator only, like the record fetcher: it supplies bytes, and a source that answers with a wrong or incomplete set is
// refused and the next one is asked.

// suffixExportTimeout bounds one export. A jump is bounded by the gap and by one replay (MaxReplayInputs), so a source that needs longer
// than this is a source that is not answering.
const suffixExportTimeout = 2 * time.Minute

// suffixObservationSource is one root's operator RPC, serving the replay export of the ranges it committed.
type suffixObservationSource struct {
	url    string
	client *http.Client
}

func (s suffixObservationSource) Name() string { return redactURL(s.url) }

// excerpt is a source's own error text, shortened and stripped of control characters: it goes into the status endpoint and the log, and it is
// the one part of an answer that is not this root's.
func excerpt(msg []byte) string {
	const limit = 200
	text := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(string(msg)))
	if len(text) > limit {
		return text[:limit] + "..."
	}
	return text
}

// redactURL is a source's locator without its userinfo: an operator RPC URL may carry credentials, and the status endpoint is read by
// whoever can reach the local listener.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("redacted")
	return u.String()
}

// SuffixObservations asks the root for one range and returns the set it served, validated as a replay input set. The judgement against this
// root's own positions and certificates is the manager's.
func (s suffixObservationSource) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	var out storage.ReplayInputs
	body, err := json.Marshal(checkpointObservationsRequest{FromEpoch: fromEpoch, FromRound: fromRound, ToEpoch: toEpoch, ToRound: toRound})
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(s.url, "/")+"/api/v1/checkpoint/observations", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return out, fmt.Errorf("%s: %s: %s", redactURL(s.url), resp.Status, excerpt(msg))
	}
	var answer checkpointObservationsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&answer); err != nil {
		return out, fmt.Errorf("reading the export: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(answer.Cbor)
	if err != nil {
		return out, fmt.Errorf("decoding the export: %w", err)
	}
	replay, err := storage.DecodeReplayInputs(raw)
	if err != nil {
		return out, err
	}
	// The answer's own description has to be the object it carries, or an operator reading the log has the wrong picture of what was staged.
	if uint64(len(replay.Inputs)) != uint64(answer.Count) || replay.Epoch != answer.Epoch || replay.Round != answer.Round {
		return out, fmt.Errorf("%s says %d observations to (%d,%d), its object %d to (%d,%d)", s.url, answer.Count, answer.Epoch, answer.Round,
			len(replay.Inputs), replay.Epoch, replay.Round)
	}
	if unproven := replay.Unproven(); unproven != answer.Unproven {
		return out, fmt.Errorf("%s says %d observations carry no certificate, its object %d", s.url, answer.Unproven, unproven)
	}
	if replay.Unproven() > 0 {
		return out, fmt.Errorf("%w: %d of %d observations in the range carry no shard certificate", storage.ErrObservationUnproven,
			replay.Unproven(), len(replay.Inputs))
	}
	return replay, nil
}

// suffixSourcesOf builds the sources from operator RPC URLs. Each must be an http(s) URL; a malformed one is refused at startup rather than
// at the moment a jump needs it.
func suffixSourcesOf(urls []string) ([]consensus.SuffixSource, error) {
	// Redirects are not followed: a source is a locator this operator configured, and a redirect would let it point the follower (and the
	// certificate-shaped bytes it reads) at a host nobody named here.
	client := &http.Client{Timeout: suffixExportTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	sources := make([]consensus.SuffixSource, 0, len(urls))
	for _, raw := range urls {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("--checkpoint-suffix-source %q: %w", raw, err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("--checkpoint-suffix-source %q: an operator RPC URL is http(s)://host:port", raw)
		}
		sources = append(sources, suffixObservationSource{url: strings.TrimSuffix(raw, "/"), client: client})
	}
	if len(sources) == 0 {
		return nil, nil
	}
	return sources, nil
}

// checkSuffixSources is the startup check: a list that names nothing usable is refused, and an empty list is the default (a follower that
// installs the heads it is carried to and reports the gap). A root that votes (voting) needs a source: it votes only while its duties are
// reconstructed, and it cannot reconstruct the rounds of a jump on its own.
func checkSuffixSources(urls []string, voting bool) ([]consensus.SuffixSource, error) {
	sources, err := suffixSourcesOf(urls)
	if err != nil {
		return nil, err
	}
	if len(urls) > 0 && len(sources) == 0 {
		return nil, errors.New("--checkpoint-suffix-source names no source")
	}
	if voting && len(sources) == 0 {
		return nil, errors.New("--signer-custody needs --checkpoint-suffix-source with the operator RPC URL of another root of this chain: when this " +
			"root falls behind and jumps to a newer block, it needs the skipped rounds from there. Without a source it would stop voting at its " +
			"first jump, until a restart with one")
	}
	return sources, nil
}
